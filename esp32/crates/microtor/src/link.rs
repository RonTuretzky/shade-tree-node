//! A link: one TLS connection to a relay, carrying cells (tor-spec 2 and 4).
//!
//! The relay's TLS certificate is not checked. Tor relays present self-signed certificates and
//! authenticate themselves inside the protocol; this client authenticates every hop with the
//! ntor handshake against a key from the signed consensus instead of verifying the CERTS cell.
//! The one unauthenticated use, CREATE_FAST directory circuits, only ever carries documents
//! that are checked against directory-authority signatures or consensus digests.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::rc::Rc;
use std::time::{Duration, Instant};

use embedded_tls::blocking::{
    Aes128GcmSha256, TlsConfig, TlsConnection, TlsContext, UnsecureProvider,
};

use crate::cell::{cmd, Cell, CELL_LEN, PAYLOAD_LEN};
use crate::crypto::SysRng;
use crate::rt::note_progress;
use crate::{Error, Result};

/// The largest TLS record a relay may send, plus header and tag.
pub(crate) const TLS_READ_BUF: usize = 16_640;
/// One outgoing record, 4,176 bytes. The buffer also holds the record's header and tag, so
/// a record carries a little under eight cells (7.87).
pub(crate) const TLS_WRITE_BUF: usize = 8 * CELL_LEN + 64;
/// Variable-length cells after the handshake are padding; nothing legitimate is larger.
const MAX_VAR_CELL: usize = 8 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(20);

/// Past this much waiting in the outbox the loop stops reading the link (see
/// [`Link::backlogged`]): more than one whole record means the socket's send buffer is full
/// and a record more is queued. Replies to what is read (an END for a refused BEGIN, a
/// SENDME) are not gated like stream data, so without this a peer that sends them faster
/// than the uplink drains filled the outbox in about a second and the link was dropped.
/// Normal traffic never gets here: stream data waits while anything at all is queued.
const READ_PAUSE: usize = TLS_WRITE_BUF;

/// Bytes of finished TLS records the socket has not taken yet. What can be queued while the
/// link is backed up is bounded by construction, whatever the peers send:
/// - stream data waits while anything at all is queued (see [`Link::congested`]);
/// - replies to the cells being read stop with the reading, above [`READ_PAUSE`], at most
///   one record later (a record joins the outbox when it fills);
/// - replies tasks make that can wait (CONNECTED, END) wait in the core, not here;
/// - what is left goes out at once: SENDMEs, DESTROYs and the cells of circuit handshakes in
///   progress, a few per circuit.
///
/// That is two records plus those few cells; reaching six means the relay has stopped taking
/// our bytes for good.
const OUTBOX_MAX: usize = 6 * TLS_WRITE_BUF;

/// TLS records waiting for room in the socket's send buffer.
///
/// Writing must never block the loop (reading still can, for the rest of a record already on
/// its way; see `Sock`). While it waited for the guard to acknowledge data,
/// nothing read the sockets, their unread segments held every Wi-Fi receive buffer, and the
/// driver then dropped the very acknowledgements the write was waiting for: the link stalled
/// until `IO_TIMEOUT` killed it and every circuit on it.
struct Outbox {
    bytes: VecDeque<u8>,
    /// When the socket last took bytes while some were waiting.
    progress: Instant,
    /// Since when bytes have been waiting without the outbox emptying; `None` while empty.
    backed_up: Option<Instant>,
    /// This backed-up stretch has been logged (see [`Outbox::congestion_report`]).
    reported: bool,
}

/// A link backed up this long, without its outbox emptying once, is logged.
const CONGESTION_REPORT: Duration = Duration::from_secs(5);

impl Outbox {
    fn new() -> Result<Self> {
        let mut bytes = VecDeque::new();
        crate::util::try_reserve_deque(&mut bytes, TLS_WRITE_BUF)?;
        Ok(Self {
            // Room for the rest of one record, reserved now while the heap is in one piece
            // rather than on the first backlog in the middle of a transfer.
            bytes,
            progress: Instant::now(),
            backed_up: None,
            reported: false,
        })
    }

    /// Queue what the socket did not take. Grows one record (4,176 bytes) at a time: left to
    /// itself the deque doubles, and past four records that is one 33,408-byte block, on a
    /// device whose largest free block is often 35 to 45 KB. In steps the largest block is
    /// the cap's 25,056 bytes. Each step can briefly need the old block and the new one: at
    /// four records that is 12,528 + 16,704 = 29.2 KB, slightly worse than doubling's
    /// 8,352 + 16,704 = 25 KB there; at five and six records 37.6 and 45.9 KB, against
    /// doubling's 50.1 KB. All of this happens only while the guard has stopped taking our
    /// bytes, and the common case (one record waiting) never grows at all. Reserving the cap
    /// up front would hold 20.9 KB more on every link for good.
    fn push(&mut self, rest: &[u8]) -> Result<()> {
        let needed = self.bytes.len() + rest.len();
        if needed > self.bytes.capacity() {
            let target = needed.div_ceil(TLS_WRITE_BUF) * TLS_WRITE_BUF;
            // Up to 25 KB in one block: fallibly, so a heap without one fails the write
            // (and with it the link) instead of restarting the node.
            let grow = target - self.bytes.len();
            crate::util::try_reserve_exact_deque(&mut self.bytes, grow)?;
        }
        if self.bytes.is_empty() && !rest.is_empty() {
            self.backed_up = Some(Instant::now());
        }
        self.bytes.extend(rest);
        Ok(())
    }

    /// Move as much as the socket takes right now.
    fn drain(&mut self, stream: &TcpStream) -> std::io::Result<()> {
        while !self.bytes.is_empty() {
            let (front, _) = self.bytes.as_slices();
            match (&*stream).write(front) {
                Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    self.bytes.drain(..n);
                    self.progress = Instant::now();
                    note_progress();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        if self.bytes.is_empty() {
            self.backed_up = None;
            self.reported = false;
            if self.bytes.capacity() > TLS_WRITE_BUF {
                // A burst of control cells grew it; do not keep that memory.
                self.bytes.shrink_to(TLS_WRITE_BUF);
            }
        } else if self.progress.elapsed() > IO_TIMEOUT {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }

    /// Once per backed-up stretch longer than [`CONGESTION_REPORT`]: the bytes waiting, how
    /// long the outbox has not emptied and how long since the socket last took any. Costs a
    /// comparison while the outbox is empty.
    fn congestion_report(&mut self, now: Instant) -> Option<(usize, Duration, Duration)> {
        let since = self.backed_up?;
        if self.reported || now.saturating_duration_since(since) <= CONGESTION_REPORT {
            return None;
        }
        self.reported = true;
        Some((
            self.bytes.len(),
            now.saturating_duration_since(since),
            now.saturating_duration_since(self.progress),
        ))
    }
}

/// A non-blocking socket presented to the TLS layer as a blocking one. Writes always succeed
/// at once and queue what the socket cannot take in the outbox. Reads wait with a deadline;
/// the loop polls the socket for readability first, so a read here only waits for the rest of
/// a TLS record that is already on its way. That wait does block the loop (up to
/// `IO_TIMEOUT`; 367 ms was seen on a desktop). It drains the outbox meanwhile, and on the
/// device received frames are copied out of the radio's buffers, so sockets left unread
/// meanwhile cannot starve the link of its ACKs.
struct Sock {
    stream: Rc<TcpStream>,
    outbox: Rc<RefCell<Outbox>>,
    /// While the link is being set up: when the whole setup must be done. A read does not
    /// wait past it (see [`Link::connect_by`]).
    setup_deadline: Rc<std::cell::Cell<Option<Instant>>>,
}

impl embedded_io::ErrorType for Sock {
    type Error = std::io::Error;
}

impl embedded_io::Read for Sock {
    fn read(&mut self, buf: &mut [u8]) -> core::result::Result<usize, Self::Error> {
        let start = Instant::now();
        loop {
            match (&*self.stream).read(buf) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let now = Instant::now();
                    let past_setup = self.setup_deadline.get().is_some_and(|d| now >= d);
                    if now.duration_since(start) > IO_TIMEOUT || past_setup {
                        return Err(std::io::ErrorKind::TimedOut.into());
                    }
                    // The relay may be waiting for our bytes before it sends the rest.
                    self.outbox.borrow_mut().drain(&self.stream)?;
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }
}

impl embedded_io::Write for Sock {
    fn write(&mut self, buf: &[u8]) -> core::result::Result<usize, Self::Error> {
        let mut outbox = self.outbox.borrow_mut();
        outbox.drain(&self.stream)?;
        let mut rest = buf;
        if outbox.bytes.is_empty() {
            outbox.progress = Instant::now();
            while !rest.is_empty() {
                match (&*self.stream).write(rest) {
                    Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                    Ok(n) => rest = &rest[n..],
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
        }
        if outbox.bytes.len() + rest.len() > OUTBOX_MAX {
            // Only control cells bypass `Link::congested`; this many means the relay has
            // stopped reading for good.
            log::warn!("link outbox full ({} bytes queued)", outbox.bytes.len());
            return Err(std::io::ErrorKind::OutOfMemory.into());
        }
        if outbox.push(rest).is_err() {
            log::warn!(
                "link outbox could not grow ({} bytes queued)",
                outbox.bytes.len()
            );
            return Err(std::io::ErrorKind::OutOfMemory.into());
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> core::result::Result<(), Self::Error> {
        Ok(())
    }
}

/// Reassembles cells from a byte stream that splits them arbitrarily.
struct CellParser {
    carry: Vec<u8>,
    /// 2 until VERSIONS has been negotiated, then 4.
    circ_id_len: usize,
}

/// A cell off the wire. The fixed variant is the hot path and stays inline.
#[allow(clippy::large_enum_variant)]
pub enum Incoming {
    Fixed(Cell),
    Variable { cmd: u8, body: Vec<u8> },
}

impl CellParser {
    fn new() -> Self {
        Self {
            carry: Vec::with_capacity(CELL_LEN),
            circ_id_len: 2,
        }
    }

    /// How many more bytes the cell under assembly needs before the next decision point
    /// (zero means it is complete).
    fn wanted(&self) -> Result<usize> {
        let n = self.circ_id_len;
        let have = self.carry.len();
        if have < n + 1 {
            return Ok(n + 1 - have);
        }
        if !cmd::is_variable(self.carry[n]) {
            return Ok(n + 1 + PAYLOAD_LEN - have);
        }
        if have < n + 3 {
            return Ok(n + 3 - have);
        }
        let len = u16::from_be_bytes([self.carry[n + 1], self.carry[n + 2]]) as usize;
        if len > MAX_VAR_CELL {
            return Err(Error::Proto("oversized variable cell"));
        }
        Ok(n + 3 + len - have)
    }

    /// Add bytes to the cell under assembly; a variable cell can reach 8 KB, so its buffer
    /// grows fallibly.
    fn push(&mut self, data: &[u8]) -> Result<()> {
        crate::util::try_reserve(&mut self.carry, data.len())?;
        self.carry.extend_from_slice(data);
        Ok(())
    }

    /// Take the completed cell out. Only valid when `wanted()` is zero. A variable cell's
    /// body is the assembly buffer itself, its header removed in place, so no second copy of
    /// up to 8 KB is made; the next cell gets a new cell-sized buffer.
    fn take(&mut self) -> Result<Incoming> {
        let n = self.circ_id_len;
        let command = self.carry[n];
        let out = if cmd::is_variable(command) {
            let fresh = crate::util::try_vec(CELL_LEN)?;
            let mut body = core::mem::replace(&mut self.carry, fresh);
            body.drain(..n + 3);
            return Ok(Incoming::Variable { cmd: command, body });
        } else {
            let circ_id = if n == 4 {
                u32::from_be_bytes(self.carry[..4].try_into().unwrap())
            } else {
                u32::from(u16::from_be_bytes([self.carry[0], self.carry[1]]))
            };
            let mut cell = Cell::new(circ_id, command);
            cell.payload
                .copy_from_slice(&self.carry[n + 1..n + 1 + PAYLOAD_LEN]);
            Incoming::Fixed(cell)
        };
        self.carry.clear();
        Ok(out)
    }
}

pub struct Link {
    // Field order matters: `tls` borrows the two buffers below and must drop first.
    tls: TlsConnection<'static, Sock, Aes128GcmSha256>,
    _read_buf: Box<[u8]>,
    _write_buf: Box<[u8]>,
    stream: Rc<TcpStream>,
    outbox: Rc<RefCell<Outbox>>,
    /// Shared with the socket under the TLS layer (see [`Sock`]).
    setup_deadline: Rc<std::cell::Cell<Option<Instant>>>,
    parser: CellParser,
    /// The TLS layer still holds decrypted bytes we have not taken.
    buffered: bool,
    dirty: bool,
    pub peer: SocketAddrV4,
    /// Our address as the relay sees it (from its NETINFO cell).
    pub observed_addr: Option<Ipv4Addr>,
    /// The relay's clock when the link came up.
    pub peer_time: u32,
    pub link_version: u16,
    pub last_rx: Instant,
    /// Cells received for circuits that were open (relay cells, CREATED, DESTROY); padding
    /// and cells for unknown circuits do not count. See `first_hop_silent` in `circuit`.
    pub(crate) circuit_cells_in: u64,
}

impl Link {
    /// Connect, run the TLS handshake and the link handshake. Blocks for up to `timeout`
    /// on the TCP connect and up to 20 s on each handshake (see [`Link::connect_by`]).
    pub fn connect(peer: SocketAddrV4, timeout: Duration) -> Result<Self> {
        Self::connect_by(peer, timeout, Instant::now() + timeout + 2 * IO_TIMEOUT)
    }

    /// [`Link::connect`] that is done, one way or the other, by `deadline`: the TCP connect
    /// waits up to `timeout` or until then, and the TLS and link handshakes stop waiting at
    /// it too. A relay that accepts the connection and then says nothing used to hold the
    /// loop for 20 s in each handshake whatever the caller's bound.
    pub fn connect_by(peer: SocketAddrV4, timeout: Duration, deadline: Instant) -> Result<Self> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Error::Timeout("link setup"));
        }
        // 16.6 KB and 4.2 KB, allocated fallibly and before connecting: a link that cannot
        // have them is a failed attempt, which every caller already retries, not a restart,
        // and no relay sees a connection that was never going to be used.
        let mut read_buf = crate::util::try_vec(TLS_READ_BUF)?;
        read_buf.resize(TLS_READ_BUF, 0);
        let read_buf = read_buf.into_boxed_slice();
        let mut write_buf = crate::util::try_vec(TLS_WRITE_BUF)?;
        write_buf.resize(TLS_WRITE_BUF, 0);
        let write_buf = write_buf.into_boxed_slice();
        let outbox = Rc::new(RefCell::new(Outbox::new()?));
        let stream = TcpStream::connect_timeout(&SocketAddr::V4(peer), timeout.min(left))?;
        let mut link = Self::assemble(peer, stream, read_buf, write_buf, outbox)?;
        link.set_up_by(deadline, |link| {
            let config = TlsConfig::new();
            link.tls
                .open(TlsContext::new(
                    &config,
                    UnsecureProvider::new::<Aes128GcmSha256>(SysRng),
                ))
                .map_err(|e| {
                    log::debug!("tls open to {peer} failed: {e:?}");
                    Error::Tls
                })?;
            link.handshake()
        })?;
        Ok(link)
    }

    /// Run `setup` (the TLS and link handshakes) with every read bounded by `deadline`, and
    /// lift that bound once it is done: an established link waits for the rest of a record
    /// as long as it always has, whenever that is.
    fn set_up_by(
        &mut self,
        deadline: Instant,
        setup: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        self.setup_deadline.set(Some(deadline));
        setup(self)?;
        self.setup_deadline.set(None);
        Ok(())
    }

    /// A link over `stream` with the buffers given, before any handshake.
    fn assemble(
        peer: SocketAddrV4,
        stream: TcpStream,
        mut read_buf: Box<[u8]>,
        mut write_buf: Box<[u8]>,
        outbox: Rc<RefCell<Outbox>>,
    ) -> Result<Self> {
        stream.set_nodelay(true).ok();
        stream.set_nonblocking(true)?;
        let stream = Rc::new(stream);

        // SAFETY: the boxes are owned by the returned `Link`, are never moved out of or
        // reallocated, and outlive `tls`, which is declared first and so dropped first.
        let (read_ref, write_ref): (&'static mut [u8], &'static mut [u8]) = unsafe {
            (
                core::slice::from_raw_parts_mut(read_buf.as_mut_ptr(), read_buf.len()),
                core::slice::from_raw_parts_mut(write_buf.as_mut_ptr(), write_buf.len()),
            )
        };
        let setup_deadline = Rc::new(std::cell::Cell::new(None));
        let sock = Sock {
            stream: stream.clone(),
            outbox: outbox.clone(),
            setup_deadline: setup_deadline.clone(),
        };
        let tls: TlsConnection<'static, Sock, Aes128GcmSha256> =
            TlsConnection::new(sock, read_ref, write_ref);
        Ok(Self {
            tls,
            _read_buf: read_buf,
            _write_buf: write_buf,
            stream,
            outbox,
            setup_deadline,
            parser: CellParser::new(),
            buffered: false,
            dirty: false,
            peer,
            observed_addr: None,
            peer_time: 0,
            link_version: 0,
            last_rx: Instant::now(),
            circuit_cells_in: 0,
        })
    }

    fn handshake(&mut self) -> Result<()> {
        // VERSIONS: 2-byte circuit id, command, length, then the versions we speak (4 and 5).
        self.write_all(&[0, 0, cmd::VERSIONS, 0, 4, 0, 4, 0, 5])?;
        self.flush_record()?;

        let own = Instant::now() + IO_TIMEOUT;
        let deadline = self.setup_deadline.get().map_or(own, |d| d.min(own));
        let mut version = 0u16;
        loop {
            if Instant::now() > deadline {
                return Err(Error::Timeout("link handshake"));
            }
            match self.read_cell(true)? {
                Some(Incoming::Variable {
                    cmd: cmd::VERSIONS,
                    body,
                }) => {
                    version = body
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|v| u16::from_be_bytes([v[0], v[1]]))
                        .filter(|v| *v == 4 || *v == 5)
                        .max()
                        .ok_or(Error::Proto("no common link version"))?;
                    self.parser.circ_id_len = 4;
                }
                Some(Incoming::Fixed(cell)) if cell.cmd == cmd::NETINFO => {
                    if version == 0 {
                        return Err(Error::Proto("netinfo before versions"));
                    }
                    let p = &cell.payload;
                    self.peer_time = u32::from_be_bytes(p[..4].try_into().unwrap());
                    self.observed_addr =
                        (p[4] == 4 && p[5] == 4).then(|| Ipv4Addr::new(p[6], p[7], p[8], p[9]));
                    break;
                }
                // CERTS, AUTH_CHALLENGE and padding: not used (see the module comment).
                _ => {}
            }
        }
        self.link_version = version;

        // Our NETINFO: no timestamp (clients send zero), the relay's address, none of ours.
        let mut cell = Cell::new(0, cmd::NETINFO);
        cell.payload[4] = 4;
        cell.payload[5] = 4;
        cell.payload[6..10].copy_from_slice(&self.peer.ip().octets());
        self.send_cell(&cell)?;
        self.flush()?;
        Ok(())
    }

    fn write_all(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let n = self.tls.write(data).map_err(|_| Error::Tls)?;
            data = &data[n..];
        }
        self.dirty = true;
        Ok(())
    }

    /// Queue a cell; it reaches the wire when the record fills or on `flush`.
    pub fn send_cell(&mut self, cell: &Cell) -> Result<()> {
        let mut buf = [0u8; CELL_LEN];
        cell.encode(&mut buf);
        note_progress();
        self.write_all(&buf)
    }

    /// Hand the socket what it will take and close the record under construction. Never
    /// waits; the rest goes out on later calls. While earlier records are still waiting the
    /// open record stays open, so the control cells sent meanwhile share one record instead
    /// of each becoming its own.
    pub fn flush(&mut self) -> Result<()> {
        self.outbox.borrow_mut().drain(&self.stream)?;
        if self.dirty && !self.congested() {
            self.flush_record()?;
            self.outbox.borrow_mut().drain(&self.stream)?;
        }
        Ok(())
    }

    fn flush_record(&mut self) -> Result<()> {
        self.tls.flush().map_err(|_| Error::Tls)?;
        self.dirty = false;
        Ok(())
    }

    /// The socket's send buffer is full and records are waiting. Stream data should wait too:
    /// queueing it here would only move the backlog from the kernel into our heap.
    pub fn congested(&self) -> bool {
        !self.outbox.borrow().bytes.is_empty()
    }

    /// So much is waiting that reading more (and so producing more replies) should wait too.
    /// What we do not read stays in the kernel's receive window; the outbox keeps draining as
    /// the relay takes our bytes, whether or not we read.
    pub fn backlogged(&self) -> bool {
        self.outbox.borrow().bytes.len() > READ_PAUSE
    }

    /// Bytes waiting in the outbox.
    pub fn queued(&self) -> usize {
        self.outbox.borrow().bytes.len()
    }

    /// How long bytes have been waiting in the outbox without it emptying once (zero while it
    /// is empty).
    pub fn backed_up_for(&self) -> Duration {
        self.outbox
            .borrow()
            .backed_up
            .map_or(Duration::ZERO, |since| since.elapsed())
    }

    /// Log once when the outbox has stayed non-empty for more than five seconds: the guard
    /// is taking our bytes slowly or not at all, and every stream on the link waits for it.
    /// Called every loop turn; while nothing waits it is one comparison.
    pub(crate) fn report_congestion(&self, idx: usize) {
        let mut outbox = self.outbox.borrow_mut();
        if outbox.backed_up.is_none() {
            return;
        }
        if let Some((queued, backed_up, moved)) = outbox.congestion_report(Instant::now()) {
            log::info!(
                "link {idx}: congested for {} ms, {queued} bytes queued, socket last took bytes {} ms ago",
                backed_up.as_millis(),
                moved.as_millis()
            );
        }
    }

    fn readable(&self) -> Result<bool> {
        let mut probe = [0u8; 1];
        match self.stream.peek(&mut probe) {
            Ok(0) => Err(Error::Io(std::io::ErrorKind::UnexpectedEof)),
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Assemble the next cell. With `block` false this returns `None` as soon as the socket
    /// has nothing more to give; with `block` true it waits for a whole cell.
    fn read_cell(&mut self, block: bool) -> Result<Option<Incoming>> {
        loop {
            let wanted = self.parser.wanted()?;
            if wanted == 0 {
                return self.parser.take().map(Some);
            }
            if !block && !self.buffered && !self.readable()? {
                return Ok(None);
            }
            let mut buffer = self.tls.read_buffered().map_err(|e| {
                log::debug!("tls read from {} failed: {e:?}", self.peer);
                Error::Tls
            })?;
            let chunk = buffer.pop(wanted);
            self.buffered = !buffer.is_empty();
            self.parser.push(chunk)?;
            self.last_rx = Instant::now();
        }
    }

    /// The next fixed-length cell that has fully arrived, if any. Never waits for the
    /// network beyond the remainder of a TLS record that is already in flight.
    pub fn next_cell(&mut self) -> Result<Option<Cell>> {
        loop {
            match self.read_cell(false)? {
                Some(Incoming::Fixed(cell)) => {
                    note_progress();
                    return Ok(Some(cell));
                }
                Some(Incoming::Variable { .. }) => {}
                None => return Ok(None),
            }
        }
    }
}

/// A link over a loopback connection that has had no handshake, for tests of the link table
/// and of what happens to circuits when links go.
#[cfg(test)]
pub(crate) fn loopback_test_link() -> Link {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let SocketAddr::V4(peer) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let buf = |n: usize| vec![0u8; n].into_boxed_slice();
    Link::assemble(
        peer,
        TcpStream::connect(peer).unwrap(),
        buf(TLS_READ_BUF),
        buf(TLS_WRITE_BUF),
        Rc::new(RefCell::new(Outbox::new().unwrap())),
    )
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A socket pair over loopback; the far end reads only when told to.
    fn socket_pair() -> (Sock, TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (far, _) = listener.accept().unwrap();
        near.set_nonblocking(true).unwrap();
        let sock = Sock {
            stream: Rc::new(near),
            outbox: Rc::new(RefCell::new(Outbox::new().unwrap())),
            setup_deadline: Rc::new(std::cell::Cell::new(None)),
        };
        (sock, far)
    }

    /// Once set up, a link's reads no longer stop at the setup deadline: a record whose rest
    /// comes after a pause longer than the deadline, read after the deadline has passed, is
    /// read whole.
    #[test]
    fn an_established_link_reads_past_its_setup_deadline() {
        use embedded_io::Read as _;
        use std::io::Write as _;
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let SocketAddr::V4(peer) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let near = TcpStream::connect(peer).unwrap();
        let (mut far, _) = listener.accept().unwrap();
        let buf = |n: usize| vec![0u8; n].into_boxed_slice();
        let outbox = Rc::new(RefCell::new(Outbox::new().unwrap()));
        let mut link =
            Link::assemble(peer, near, buf(TLS_READ_BUF), buf(TLS_WRITE_BUF), outbox).unwrap();
        let deadline = Instant::now() + Duration::from_millis(50);
        link.set_up_by(deadline, |_| Ok(())).unwrap();
        // The socket under the TLS layer, as the link's reads see it.
        let mut sock = Sock {
            stream: link.stream.clone(),
            outbox: link.outbox.clone(),
            setup_deadline: link.setup_deadline.clone(),
        };
        far.write_all(&[1]).unwrap();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            far.write_all(&[2]).unwrap();
            far
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(Instant::now() > deadline);
        let mut record = [0u8; 2];
        sock.read_exact(&mut record).unwrap();
        assert_eq!(record, [1, 2]);
        drop(writer.join().unwrap());
    }

    #[test]
    fn a_relay_that_accepts_and_says_nothing_cannot_hold_the_setup_past_its_deadline() {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let std::net::SocketAddr::V4(peer) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        // The far end accepts and keeps the connection open without a byte.
        let held = std::thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_secs(3));
            drop(conn);
        });
        let started = Instant::now();
        let deadline = started + Duration::from_millis(400);
        let result = Link::connect_by(peer, Duration::from_secs(8), deadline);
        let took = started.elapsed();
        assert!(result.is_err());
        // Without the deadline the TLS open waits out `IO_TIMEOUT` (20 s).
        assert!(took < Duration::from_millis(1500), "setup took {took:?}");
        held.join().unwrap();

        // A deadline already past refuses before connecting at all.
        let result = Link::connect_by(peer, Duration::from_secs(8), Instant::now());
        assert!(matches!(result, Err(Error::Timeout(_))));
    }

    /// Records of distinct content, so a lost, repeated or reordered byte shows.
    fn record(n: u32) -> Vec<u8> {
        (0..TLS_WRITE_BUF as u32)
            .map(|i| (n.wrapping_mul(131).wrapping_add(i * 7) % 251) as u8)
            .collect()
    }

    #[test]
    fn outbox_keeps_order_across_partial_writes_and_has_a_cap() {
        use embedded_io::Write as _;
        let (mut sock, mut far) = socket_pair();
        // Write whole records until the kernel's buffers are full and the outbox holds the
        // rest; every write is taken whole until the cap.
        let mut sent = Vec::new();
        let mut n = 0u32;
        let mut capacity = sock.outbox.borrow().bytes.capacity();
        let refused = loop {
            let r = record(n);
            let result = sock.write(&r);
            // The outbox grows a record at a time, never by doubling: doubling took it to one
            // 33,408-byte block past four records.
            let now = sock.outbox.borrow().bytes.capacity();
            assert!(now <= capacity + TLS_WRITE_BUF, "grew {capacity} -> {now}");
            assert!(now <= OUTBOX_MAX + TLS_WRITE_BUF, "capacity {now}");
            capacity = now;
            match result {
                Ok(len) => {
                    assert_eq!(len, r.len(), "writes are taken whole");
                    sent.extend_from_slice(&r);
                }
                Err(e) => break e,
            }
            n += 1;
            assert!(n < 100_000, "the kernel never pushed back");
        };
        assert_eq!(refused.kind(), std::io::ErrorKind::OutOfMemory);
        let queued = sock.outbox.borrow().bytes.len();
        assert!(
            queued > OUTBOX_MAX - TLS_WRITE_BUF && queued <= OUTBOX_MAX,
            "{queued}"
        );

        // The far end reads; the outbox drains without any further writes, in order.
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            let mut buf = vec![0u8; 65536];
            far.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            while let Ok(k) = far.read(&mut buf) {
                if k == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..k]);
            }
            got
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while !sock.outbox.borrow().bytes.is_empty() {
            assert!(Instant::now() < deadline);
            sock.outbox.borrow_mut().drain(&sock.stream).unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(sock.outbox.borrow().bytes.capacity() <= 2 * TLS_WRITE_BUF);
        drop(sock);
        let got = reader.join().unwrap();
        assert_eq!(got.len(), sent.len());
        assert!(got == sent, "bytes reordered or corrupted");
    }

    /// An outbox or a cell under assembly that cannot grow is an error for the link, which
    /// is dropped and rebuilt, not an abort.
    #[test]
    fn link_buffers_that_cannot_grow_are_errors() {
        let mut outbox = Outbox::new().unwrap();
        outbox.push(&[0u8; TLS_WRITE_BUF]).unwrap();
        {
            let _limit = crate::util::fail_allocations_above(TLS_WRITE_BUF);
            assert!(outbox.push(&[0u8; 100]).is_err());
            assert!(Outbox::new().is_ok(), "one record still fits");
        }
        let _limit = crate::util::fail_allocations_above(1024);
        let mut parser = CellParser::new();
        assert!(parser.push(&[0u8; 2000]).is_err());
    }

    /// A link backed up for more than five seconds is reported once per stretch, with what
    /// is queued and how long the socket has taken nothing; once the outbox empties, the next
    /// stretch is reported again.
    #[test]
    fn a_long_backlog_is_reported_once_per_stretch() {
        let mut outbox = Outbox::new().unwrap();
        let t0 = Instant::now();
        assert_eq!(outbox.congestion_report(t0), None, "nothing waiting");
        outbox.push(&[7u8; 100]).unwrap();
        let since = outbox.backed_up.expect("backed up from the first byte");
        outbox.progress = since;
        assert_eq!(
            outbox.congestion_report(since + Duration::from_secs(5)),
            None
        );
        let later = since + Duration::from_millis(5200);
        assert_eq!(
            outbox.congestion_report(later),
            Some((
                100,
                Duration::from_millis(5200),
                Duration::from_millis(5200)
            ))
        );
        // More bytes and more time in the same stretch: not again.
        outbox.push(&[7u8; 100]).unwrap();
        assert_eq!(outbox.backed_up, Some(since), "the stretch did not restart");
        assert_eq!(
            outbox.congestion_report(since + Duration::from_secs(60)),
            None
        );

        // The socket takes everything: the stretch ends, and the next one is reported.
        let (sock, mut far) = socket_pair();
        outbox.drain(&sock.stream).unwrap();
        assert!(outbox.bytes.is_empty());
        let mut got = [0u8; 200];
        far.read_exact(&mut got).unwrap();
        assert_eq!(outbox.backed_up, None);
        outbox.push(&[1u8; 10]).unwrap();
        let since = outbox.backed_up.unwrap();
        assert_eq!(
            outbox
                .congestion_report(since + Duration::from_secs(6))
                .map(|r| r.0),
            Some(10)
        );
    }

    #[test]
    fn outbox_gives_up_after_the_timeout_without_progress() {
        let (sock, _far) = socket_pair();
        let mut outbox = sock.outbox.borrow_mut();
        outbox.bytes.extend([1u8, 2, 3]);
        // Pretend the socket last took bytes long ago, and make it unable to take any now by
        // filling it first.
        // Fill it until the kernel takes nothing at all, also after what was queued has had
        // time to move to the far end's receive buffer.
        let filler = vec![0u8; 1 << 20];
        loop {
            let mut took = false;
            while (&*sock.stream).write(&filler).is_ok() {
                took = true;
            }
            if !took {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        outbox.progress = Instant::now() - IO_TIMEOUT - Duration::from_secs(1);
        let e = outbox.drain(&sock.stream).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn parser_reassembles_split_cells() {
        let mut stream = Vec::new();
        // A VERSIONS cell (2-byte circ id), then two fixed cells with 4-byte ids and a
        // variable cell between them.
        stream.extend_from_slice(&[0, 0, cmd::VERSIONS, 0, 2, 0, 4]);
        let mut fixed = [0u8; CELL_LEN];
        Cell::with_payload(0x8000_0001, cmd::RELAY, b"one").encode(&mut fixed);
        stream.extend_from_slice(&fixed);
        stream.extend_from_slice(&[0, 0, 0, 0, cmd::VPADDING, 0, 3, 9, 9, 9]);
        Cell::with_payload(0x8000_0002, cmd::DESTROY, b"two").encode(&mut fixed);
        stream.extend_from_slice(&fixed);

        for chunk in [1usize, 2, 3, 7, 100, 513, 514, 515, 4096] {
            let mut parser = CellParser::new();
            let mut seen = Vec::new();
            for piece in stream.chunks(chunk) {
                let mut piece = piece;
                loop {
                    let wanted = parser.wanted().unwrap();
                    if wanted == 0 {
                        match parser.take().unwrap() {
                            Incoming::Variable {
                                cmd: cmd::VERSIONS, ..
                            } => {
                                seen.push((0, cmd::VERSIONS));
                                parser.circ_id_len = 4;
                            }
                            Incoming::Variable { cmd, body } => {
                                assert_eq!(body, &[9, 9, 9]);
                                seen.push((0, cmd));
                            }
                            Incoming::Fixed(cell) => seen.push((cell.circ_id, cell.cmd)),
                        }
                        continue;
                    }
                    if piece.is_empty() {
                        break;
                    }
                    let take = wanted.min(piece.len());
                    parser.push(&piece[..take]).unwrap();
                    piece = &piece[take..];
                }
            }
            assert_eq!(
                seen,
                vec![
                    (0, cmd::VERSIONS),
                    (0x8000_0001, cmd::RELAY),
                    (0, cmd::VPADDING),
                    (0x8000_0002, cmd::DESTROY)
                ],
                "chunk size {chunk}"
            );
        }
    }
}
