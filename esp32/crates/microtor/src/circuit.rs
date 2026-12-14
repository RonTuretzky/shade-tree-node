//! Links, circuits and streams: the cell dispatcher and the async operations built on it.
//!
//! `Core` owns every link and circuit. The loop calls [`pump`] to move cells in, tasks call
//! the async functions here to build circuits and move stream data out. Tasks never hold a
//! borrow of the core across an `.await`.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::rc::Rc;
use std::task::Poll;
use std::time::{Duration, Instant};

use crate::cell::{
    build_relay, cmd, end_reason, parse_relay, relay, Cell, CircCrypto, HopCrypto, RelayMsg,
    PAYLOAD_LEN, RELAY_DATA_MAX,
};
use crate::crypto::{kdf_tor, rand_array, rand_u32, NtorClient, CIRC_KEYS_LEN};
use crate::link::Link;
use crate::rt::{note_progress, timeout, yield_now};
use crate::{Error, Result};

const CIRC_WINDOW_START: i32 = 1000;
const CIRC_WINDOW_INCREMENT: i32 = 100;
const STREAM_WINDOW_START: i32 = 500;
const STREAM_WINDOW_INCREMENT: i32 = 50;
/// Control messages queued per circuit before new ones are dropped.
const CTRL_QUEUE_MAX: usize = 12;
const PENDING_BEGIN_MAX: usize = 8;
pub const STEP_TIMEOUT: Duration = Duration::from_secs(25);

/// What it takes to extend a circuit to a relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayInfo {
    pub rsa_id: [u8; 20],
    pub ed_id: Option<[u8; 32]>,
    pub ntor_key: [u8; 32],
    pub addr: SocketAddrV4,
}

impl RelayInfo {
    /// The link specifiers for an EXTEND2 cell or an introduction point: IPv4, legacy
    /// identity, ed25519 identity.
    pub fn link_specifiers(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 8 + 22 + 34);
        out.push(if self.ed_id.is_some() { 3 } else { 2 });
        out.extend_from_slice(&[0, 6]);
        out.extend_from_slice(&self.addr.ip().octets());
        out.extend_from_slice(&self.addr.port().to_be_bytes());
        out.extend_from_slice(&[2, 20]);
        out.extend_from_slice(&self.rsa_id);
        if let Some(ed) = &self.ed_id {
            out.extend_from_slice(&[3, 32]);
            out.extend_from_slice(ed);
        }
        out
    }

    /// Rebuild from `NSPEC | specifiers...` plus the ntor key (how INTRODUCE2 names a
    /// rendezvous point). Returns the relay and the number of bytes consumed.
    pub fn from_link_specifiers(data: &[u8], ntor_key: [u8; 32]) -> Result<(Self, usize)> {
        let bad = Error::Proto("link specifiers");
        let n = *data.first().ok_or(bad.clone())? as usize;
        let mut at = 1;
        let mut addr = None;
        let mut rsa_id = None;
        let mut ed_id = None;
        for _ in 0..n {
            let header = data.get(at..at + 2).ok_or(bad.clone())?;
            let (kind, len) = (header[0], header[1] as usize);
            let body = data.get(at + 2..at + 2 + len).ok_or(bad.clone())?;
            match (kind, len) {
                (0, 6) => {
                    addr = Some(SocketAddrV4::new(
                        Ipv4Addr::new(body[0], body[1], body[2], body[3]),
                        u16::from_be_bytes([body[4], body[5]]),
                    ));
                }
                (2, 20) => rsa_id = Some(body.try_into().unwrap()),
                (3, 32) => ed_id = Some(body.try_into().unwrap()),
                _ => {}
            }
            at += 2 + len;
        }
        Ok((
            Self {
                rsa_id: rsa_id.ok_or(bad.clone())?,
                ed_id,
                ntor_key,
                addr: addr.ok_or(bad)?,
            },
            at,
        ))
    }
}

struct StreamState {
    id: u16,
    hop: u8,
    inbuf: VecDeque<u8>,
    connected: bool,
    remote_end: Option<u8>,
    deliver_window: i32,
    package_window: i32,
}

struct Circ {
    id: u32,
    link: usize,
    crypto: CircCrypto,
    ctrl: VecDeque<RelayMsg>,
    streams: Vec<StreamState>,
    /// BEGIN requests waiting for the service to accept them: `(stream id, port)`.
    begins: VecDeque<(u16, u16)>,
    accept_begins: bool,
    deliver_window: i32,
    package_window: i32,
    early_left: u8,
    next_stream_id: u16,
    closed: Option<Error>,
}

/// A reply a task sends that may wait while its link is backed up (see
/// [`Core::send_or_defer`]).
struct Deferred {
    link: usize,
    circ: u32,
    hop: u8,
    cmd: u8,
    stream: u16,
    /// The END reason, if any.
    reason: Option<u8>,
}

/// The open links, each under an id that is never given to another link. Ids outlive their
/// links in places (a circuit, a refresh's bootstrap mirror, the spare): when ids were slot
/// numbers that were reused, closing a link that had already failed could close the link that
/// had since taken its slot, a new guard link among them.
struct Links {
    entries: Vec<(usize, Link)>,
    next_id: usize,
}

impl Links {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_id: 0,
        }
    }

    fn insert(&mut self, link: Link) -> usize {
        let id = self.next_id;
        // 2^32 links at one a second is 136 years.
        self.next_id = id.wrapping_add(1);
        self.entries.push((id, link));
        id
    }

    fn get(&self, id: usize) -> Option<&Link> {
        self.entries.iter().find(|e| e.0 == id).map(|e| &e.1)
    }

    fn get_mut(&mut self, id: usize) -> Option<&mut Link> {
        self.entries
            .iter_mut()
            .find(|e| e.0 == id)
            .map(|e| &mut e.1)
    }

    fn remove(&mut self, id: usize) -> bool {
        match self.entries.iter().position(|e| e.0 == id) {
            Some(pos) => {
                self.entries.swap_remove(pos);
                true
            }
            None => false,
        }
    }

    /// The id of the link at `pos` (`0..len`). Callers walk the positions from the last one
    /// down, so a link dropped on the way (`swap_remove`) moves only one already visited.
    fn id_at(&self, pos: usize) -> Option<usize> {
        self.entries.get(pos).map(|e| e.0)
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

pub struct Core {
    links: Links,
    circs: Vec<Circ>,
    /// Task replies waiting for a backed-up link, oldest first.
    deferred: VecDeque<Deferred>,
    /// Circuits and streams whose handles were dropped; torn down on the next pump.
    graveyard: Graveyard,
    pub cells_in: u64,
    pub cells_out: u64,
    /// Every relay cell handed to `send_relay`: `(circuit, command, stream)`.
    #[cfg(test)]
    relayed: Vec<(u32, u8, u16)>,
}

pub type Shared = Rc<RefCell<Core>>;
/// `(circuit id, stream id)`; stream id zero means the whole circuit.
type Graveyard = Rc<RefCell<Vec<(u32, u16)>>>;

impl Core {
    pub fn new() -> Shared {
        Rc::new(RefCell::new(Self {
            links: Links::new(),
            circs: Vec::new(),
            deferred: VecDeque::new(),
            graveyard: Rc::new(RefCell::new(Vec::new())),
            cells_in: 0,
            cells_out: 0,
            #[cfg(test)]
            relayed: Vec::new(),
        }))
    }

    /// Add a link; the returned id is never given to another link.
    pub fn add_link(&mut self, link: Link) -> usize {
        self.links.insert(link)
    }

    pub fn link(&self, id: usize) -> Option<&Link> {
        self.links.get(id)
    }

    pub fn link_alive(&self, id: usize) -> bool {
        self.link(id).is_some()
    }

    /// Drop a link and fail every circuit on it. A link already gone is left alone.
    pub fn drop_link(&mut self, id: usize, why: Error) {
        if !self.links.remove(id) {
            return;
        }
        for c in self.circs.iter_mut().filter(|c| c.link == id) {
            c.closed.get_or_insert(why.clone());
        }
        // Their circuits are closed, so these could never be sent.
        self.deferred.retain(|d| d.link != id);
        note_progress();
    }

    /// Drop every link (the network under them is gone): every circuit fails, and the next
    /// one connects afresh.
    pub fn close_links(&mut self) {
        while let Some(id) = self
            .links
            .len()
            .checked_sub(1)
            .and_then(|p| self.links.id_at(p))
        {
            self.drop_link(id, Error::Io(std::io::ErrorKind::NotConnected));
        }
    }

    /// Whether circuit `id` on `link` is open: neither closed (by its relay, or with its link)
    /// nor gone. Link ids are never reused, so a circuit of the same id elsewhere is not it.
    pub fn circuit_open(&self, link: usize, id: u32) -> bool {
        self.circs
            .iter()
            .any(|c| c.id == id && c.link == link && c.closed.is_none())
    }

    pub fn circuit_count(&self) -> usize {
        self.circs.len()
    }

    fn circ(&mut self, id: u32) -> Result<&mut Circ> {
        let circ = self
            .circs
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or(Error::Closed(end_reason::DESTROY))?;
        match &circ.closed {
            Some(e) => Err(e.clone()),
            None => Ok(circ),
        }
    }

    fn send_cell(&mut self, link: usize, cell: &Cell) -> Result<()> {
        let result = match self.links.get_mut(link) {
            Some(l) => l.send_cell(cell),
            None => Err(Error::Io(std::io::ErrorKind::NotConnected)),
        };
        if let Err(e) = &result {
            log::debug!("link {link}: send failed: {e}");
            self.drop_link(link, e.clone());
        } else {
            self.cells_out += 1;
        }
        result
    }

    fn new_circ(&mut self, link: usize) -> u32 {
        let id = loop {
            let id = rand_u32() | 0x8000_0000;
            if !self.circs.iter().any(|c| c.id == id) {
                break id;
            }
        };
        self.add_circ(id, link);
        id
    }

    fn add_circ(&mut self, id: u32, link: usize) {
        self.circs.push(Circ {
            id,
            link,
            crypto: CircCrypto::default(),
            ctrl: VecDeque::new(),
            streams: Vec::new(),
            begins: VecDeque::new(),
            accept_begins: false,
            deliver_window: CIRC_WINDOW_START,
            package_window: CIRC_WINDOW_START,
            early_left: 8,
            next_stream_id: 1,
            closed: None,
        });
    }

    /// Remove a circuit, telling the relay if it is still open.
    fn remove_circ(&mut self, id: u32) {
        if let Some(pos) = self.circs.iter().position(|c| c.id == id) {
            let circ = self.circs.swap_remove(pos);
            // Its replies still waiting go with it. Ids are random and reused once free, so a
            // circuit built later with the same id would otherwise send this one's END (or
            // CONNECTED) under its own keys.
            self.deferred.retain(|d| d.circ != id);
            if circ.closed.is_none() && self.link_alive(circ.link) {
                let mut cell = Cell::new(id, cmd::DESTROY);
                cell.payload[0] = 0;
                let _ = self.send_cell(circ.link, &cell);
            }
            note_progress();
        }
    }

    /// Encrypt and send one relay cell from the origin to `hop`.
    fn send_relay(
        &mut self,
        id: u32,
        hop: usize,
        command: u8,
        stream_id: u16,
        data: &[u8],
        early: bool,
    ) -> Result<()> {
        let circ = self.circ(id)?;
        if hop >= circ.crypto.len() {
            return Err(Error::Proto("no such hop"));
        }
        let cell_cmd = if early {
            if circ.early_left == 0 {
                return Err(Error::Proto("out of RELAY_EARLY cells"));
            }
            circ.early_left -= 1;
            cmd::RELAY_EARLY
        } else {
            cmd::RELAY
        };
        let mut cell = Cell::new(id, cell_cmd);
        build_relay(&mut cell.payload, command, stream_id, data);
        circ.crypto.encrypt_outbound(hop, &mut cell.payload);
        let link = circ.link;
        #[cfg(test)]
        self.relayed.push((id, command, stream_id));
        self.send_cell(link, &cell)
    }

    fn on_cell(&mut self, link: usize, mut cell: Cell) {
        self.cells_in += 1;
        let Some(pos) = self
            .circs
            .iter()
            .position(|c| c.id == cell.circ_id && c.link == link)
        else {
            return;
        };
        if self.circs[pos].closed.is_none()
            && matches!(
                cell.cmd,
                cmd::RELAY | cmd::RELAY_EARLY | cmd::CREATED_FAST | cmd::CREATED2 | cmd::DESTROY
            )
        {
            if let Some(l) = self.links.get_mut(link) {
                l.circuit_cells_in = l.circuit_cells_in.wrapping_add(1);
            }
        }
        match cell.cmd {
            cmd::RELAY | cmd::RELAY_EARLY => {
                let circ = &mut self.circs[pos];
                if circ.closed.is_some() {
                    return;
                }
                let Some((hop, digest)) = circ.crypto.decrypt_inbound(&mut cell.payload) else {
                    circ.closed = Some(Error::Proto("unrecognized relay cell"));
                    return;
                };
                self.on_relay(pos, hop, digest, &cell.payload);
            }
            cmd::CREATED2 | cmd::CREATED_FAST => {
                let circ = &mut self.circs[pos];
                circ.ctrl.push_back(RelayMsg {
                    cmd: relay::X_CREATED,
                    stream_id: 0,
                    hop: 0,
                    data: cell.payload[..66].to_vec(),
                });
            }
            cmd::DESTROY => {
                let reason = cell.payload[0];
                log::debug!("circuit {:08x}: DESTROY reason {reason}", cell.circ_id);
                self.circs[pos].closed.get_or_insert(Error::Closed(reason));
            }
            _ => {}
        }
    }

    fn on_relay(&mut self, pos: usize, hop: usize, digest: [u8; 20], payload: &[u8; PAYLOAD_LEN]) {
        let Some((command, stream_id, data)) = parse_relay(payload) else {
            self.circs[pos].closed = Some(Error::Proto("bad relay length"));
            return;
        };
        let circ = &mut self.circs[pos];
        let id = circ.id;
        match command {
            relay::DATA => {
                circ.deliver_window -= 1;
                let need_sendme = circ.deliver_window <= CIRC_WINDOW_START - CIRC_WINDOW_INCREMENT;
                if need_sendme {
                    circ.deliver_window += CIRC_WINDOW_INCREMENT;
                }
                if let Some(s) = circ.streams.iter_mut().find(|s| s.id == stream_id) {
                    s.deliver_window -= 1;
                    // The buffer grows by doubling, up to 8 to 16 KB under a fast stream;
                    // growing it fallibly turns a heap with no such block into a closed
                    // circuit (every stream on it sees the error, none a cut-short end)
                    // rather than a restart.
                    if crate::util::try_reserve_deque(&mut s.inbuf, data.len()).is_err() {
                        log::warn!("stream receive buffer could not grow; closing the circuit");
                        circ.closed = Some(Error::Io(std::io::ErrorKind::OutOfMemory));
                        return;
                    }
                    s.inbuf.extend(data);
                }
                if need_sendme {
                    // Authenticated SENDME (version 1): echo the digest of the cell that
                    // crossed the window boundary.
                    let mut body = [0u8; 23];
                    body[0] = 1;
                    body[2] = 20;
                    body[3..].copy_from_slice(&digest);
                    let _ = self.send_relay(id, hop, relay::SENDME, 0, &body, false);
                }
            }
            relay::SENDME => {
                if stream_id == 0 {
                    circ.package_window += CIRC_WINDOW_INCREMENT;
                } else if let Some(s) = circ.streams.iter_mut().find(|s| s.id == stream_id) {
                    s.package_window += STREAM_WINDOW_INCREMENT;
                }
            }
            relay::END => {
                if let Some(s) = circ.streams.iter_mut().find(|s| s.id == stream_id) {
                    s.remote_end = Some(data.first().copied().unwrap_or(end_reason::MISC));
                }
            }
            relay::CONNECTED => {
                if let Some(s) = circ.streams.iter_mut().find(|s| s.id == stream_id) {
                    s.connected = true;
                }
            }
            relay::BEGIN => {
                let last_hop = hop + 1 == circ.crypto.len();
                let known = circ.streams.iter().any(|s| s.id == stream_id);
                if !circ.accept_begins || !last_hop || known || stream_id == 0 {
                    return;
                }
                match parse_begin_port(data) {
                    Some(port) if circ.begins.len() < PENDING_BEGIN_MAX => {
                        circ.begins.push_back((stream_id, port));
                    }
                    _ => {
                        let _ = self.send_relay(
                            id,
                            hop,
                            relay::END,
                            stream_id,
                            &[end_reason::RESOURCELIMIT],
                            false,
                        );
                    }
                }
            }
            relay::TRUNCATED => {
                log::debug!(
                    "circuit {id:08x}: TRUNCATED by hop {hop} reason {:?}",
                    data.first()
                );
                circ.closed = Some(Error::Closed(data.first().copied().unwrap_or(0)));
            }
            relay::DROP => {}
            _ => {
                if circ.ctrl.len() < CTRL_QUEUE_MAX {
                    circ.ctrl.push_back(RelayMsg {
                        cmd: command,
                        stream_id,
                        hop: hop as u8,
                        data: data.to_vec(),
                    });
                }
            }
        }
        note_progress();
    }

    /// Whether some stream holds so much undelivered data that reading more cells should wait.
    /// The relay side of the link then backs up in TCP, which is the only flow control a
    /// 500-cell window leaves a device with this little memory.
    fn rx_blocked(&self) -> bool {
        let high_water = crate::rt::limits().stream_high_water;
        // A closed circuit's streams hold data nobody will read from this link: left in,
        // they would stop every link, a new guard's included, until their handles go.
        self.circs
            .iter()
            .filter(|c| c.closed.is_none())
            .flat_map(|c| c.streams.iter())
            .any(|s| s.inbuf.len() > high_water)
    }

    /// Send a reply a task makes that can wait (a CONNECTED for an accepted stream, an END
    /// for a refused or finished one), or queue it while the link is backed up or replies
    /// are already queued for it. Unlike replies to the cells being read, these do not stop
    /// when reading stops: a burst of queued BEGINs answered at once overfilled the outbox
    /// and dropped the link. Stream data waits behind them (see [`Stream::can_send`]), so a
    /// stream's CONNECTED still comes before its data and its END after.
    fn send_or_defer(&mut self, circ: u32, hop: u8, cmd: u8, stream: u16, reason: Option<u8>) {
        let Some(link) = self.circs.iter().find(|c| c.id == circ).map(|c| c.link) else {
            return;
        };
        let wait = self.link(link).is_some_and(Link::backlogged) || self.deferred_for(link);
        if wait {
            self.deferred.push_back(Deferred {
                link,
                circ,
                hop,
                cmd,
                stream,
                reason,
            });
        } else {
            let data = reason.map(|r| [r]);
            let _ = self.send_relay(
                circ,
                hop as usize,
                cmd,
                stream,
                data.as_ref().map_or(&[][..], |d| &d[..]),
                false,
            );
        }
    }

    fn deferred_for(&self, link: usize) -> bool {
        self.deferred.iter().any(|d| d.link == link)
    }

    /// Send queued replies while their link can take them, one at a time.
    fn send_deferred(&mut self) {
        while let Some(d) = self.deferred.front() {
            if self.link(d.link).is_some_and(Link::backlogged) {
                break;
            }
            let d = self.deferred.pop_front().expect("front was just seen");
            let data = d.reason.map(|r| [r]);
            // A circuit closed meanwhile takes its replies with it.
            let _ = self.send_relay(
                d.circ,
                d.hop as usize,
                d.cmd,
                d.stream,
                data.as_ref().map_or(&[][..], |r| &r[..]),
                false,
            );
        }
    }

    fn bury(&mut self) {
        let graveyard = self.graveyard.clone();
        let dead: Vec<(u32, u16)> = graveyard.borrow_mut().drain(..).collect();
        for (circ_id, stream_id) in dead {
            if stream_id == 0 {
                self.remove_circ(circ_id);
                continue;
            }
            let Some(circ) = self.circs.iter_mut().find(|c| c.id == circ_id) else {
                continue;
            };
            let Some(pos) = circ.streams.iter().position(|s| s.id == stream_id) else {
                continue;
            };
            let stream = circ.streams.swap_remove(pos);
            if stream.remote_end.is_none() && circ.closed.is_none() {
                self.send_or_defer(
                    circ_id,
                    stream.hop,
                    relay::END,
                    stream_id,
                    Some(end_reason::DONE),
                );
            }
        }
    }
}

/// `ADDRPORT` in a BEGIN cell is `host:port\0` (the host is empty for onion streams).
fn parse_begin_port(data: &[u8]) -> Option<u16> {
    let end = data.iter().position(|&b| b == 0)?;
    let text = core::str::from_utf8(&data[..end]).ok()?;
    text.rsplit_once(':')?.1.parse().ok()
}

/// Move cells in from every link and flush what tasks queued. Call once per loop turn.
pub fn pump(core: &Shared) {
    let cells_per_turn = crate::rt::limits().cells_per_turn;
    let mut c = core.borrow_mut();
    // A DESTROY goes at once; a dead stream's END waits like any task reply.
    c.bury();
    c.send_deferred();
    for pos in (0..c.links.len()).rev() {
        let Some(idx) = c.links.id_at(pos) else {
            continue;
        };
        if let Some(link) = c.links.get(idx) {
            link.report_congestion(idx);
        }
        // While the socket's buffer is full, take in only a few cells a turn: each may be
        // answered at once, and the answers queue in the outbox.
        let congested = c.links.get(idx).is_some_and(Link::congested);
        let limit = if congested {
            cells_per_turn.min(CONGESTED_CELLS_PER_TURN)
        } else {
            cells_per_turn
        };
        for _ in 0..limit {
            // Checked before every cell: what a cell provokes is queued at once.
            let backlogged = c.links.get(idx).is_some_and(Link::backlogged);
            if c.rx_blocked() || backlogged {
                break;
            }
            let next = match c.links.get_mut(idx) {
                Some(link) => link.next_cell(),
                None => break,
            };
            match next {
                Ok(Some(cell)) => c.on_cell(idx, cell),
                Ok(None) => break,
                Err(e) => {
                    log::warn!("link {idx} failed: {e}");
                    c.drop_link(idx, e);
                    break;
                }
            }
        }
    }
    flush_locked(&mut c);
}

fn flush_locked(c: &mut Core) {
    flush_links(c);
    // The flush may have made room for replies that were waiting.
    if !c.deferred.is_empty() {
        c.send_deferred();
        flush_links(c);
    }
}

fn flush_links(c: &mut Core) {
    for pos in (0..c.links.len()).rev() {
        let Some(idx) = c.links.id_at(pos) else {
            continue;
        };
        let result = match c.links.get_mut(idx) {
            Some(link) => link.flush(),
            None => continue,
        };
        if let Err(e) = result {
            c.drop_link(idx, e);
        }
    }
}

/// Cells read from a link per turn while its socket's send buffer is full.
const CONGESTED_CELLS_PER_TURN: usize = 4;

pub fn flush(core: &Shared) {
    flush_locked(&mut core.borrow_mut());
}

/// An open circuit. Dropping the handle tears the circuit down.
pub struct Circuit {
    core: Shared,
    graveyard: Graveyard,
    pub id: u32,
}

impl Drop for Circuit {
    fn drop(&mut self) {
        self.graveyard.borrow_mut().push((self.id, 0));
    }
}

/// Why the circuits on a guard link that stopped answering were closed (see
/// [`Circuit::create`]). A transport failure, not an [`Error::Timeout`]: every circuit on the
/// link carries this as its close reason, and a task that waits on a circuit with a timeout of
/// its own reads a `Timeout` as "nothing yet, wait again".
pub const SILENT_GUARD: Error = Error::Io(std::io::ErrorKind::TimedOut);

/// Whether a link received nothing for its circuits between two readings of
/// `circuit_cells_in` (`None`: the link was gone).
fn first_hop_silent(before: Option<u64>, after: Option<u64>) -> bool {
    before.is_some() && before == after
}

impl Circuit {
    pub(crate) fn new_on(core: &Shared, link: usize) -> Self {
        let (id, graveyard) = {
            let mut c = core.borrow_mut();
            (c.new_circ(link), c.graveyard.clone())
        };
        Self {
            core: core.clone(),
            graveyard,
            id,
        }
    }

    pub fn core(&self) -> &Shared {
        &self.core
    }

    pub fn hops(&self) -> usize {
        self.core
            .borrow_mut()
            .circ(self.id)
            .map(|c| c.crypto.len())
            .unwrap_or(0)
    }

    /// Streams currently open on this circuit.
    pub fn stream_count(&self) -> usize {
        self.core
            .borrow_mut()
            .circ(self.id)
            .map(|c| c.streams.len())
            .unwrap_or(0)
    }

    /// Fails once the circuit has been closed by either side.
    /// The link this circuit is on, while it is open.
    pub fn link(&self) -> Option<usize> {
        let mut core = self.core.borrow_mut();
        core.circ(self.id).ok().map(|c| c.link)
    }

    pub fn check(&self) -> Result<()> {
        self.core.borrow_mut().circ(self.id).map(|_| ())
    }

    pub fn kh(&self, hop: usize) -> Result<[u8; 20]> {
        Ok(self.core.borrow_mut().circ(self.id)?.crypto.kh(hop))
    }

    /// A one-hop circuit made with CREATE_FAST: no relay key needed, so it is how the first
    /// directory documents are fetched. Only ever used for directory requests.
    pub async fn create_fast(core: &Shared, link: usize) -> Result<Self> {
        let circ = Self::new_on(core, link);
        let x: [u8; 20] = rand_array();
        let cell = Cell::with_payload(circ.id, cmd::CREATE_FAST, &x);
        core.borrow_mut().send_cell(link, &cell)?;
        let reply = circ.recv_ctrl(relay::X_CREATED, "CREATED_FAST").await?;
        let (y, kh) = reply.data[..40].split_at(20);
        let mut k0 = [0u8; 40];
        k0[..20].copy_from_slice(&x);
        k0[20..].copy_from_slice(y);
        // KDF-TOR output order: KH, Df, Db, Kf, Kb. Rearranged to Df | Db | Kf | Kb | KH.
        let mut k = [0u8; CIRC_KEYS_LEN];
        kdf_tor(&k0, &mut k);
        if k[..20] != *kh {
            return Err(Error::Proto("CREATED_FAST key check"));
        }
        let mut keys = [0u8; CIRC_KEYS_LEN];
        keys[..72].copy_from_slice(&k[20..]);
        keys[72..].copy_from_slice(&k[..20]);
        circ.install_hop(Ok(HopCrypto::relay_hop(&keys)))?;
        Ok(circ)
    }

    /// A one-hop circuit to `relay` with the ntor handshake.
    pub async fn create(core: &Shared, link: usize, relay_info: &RelayInfo) -> Result<Self> {
        let circ = Self::new_on(core, link);
        let (ntor, skin) = NtorClient::start(relay_info.rsa_id, relay_info.ntor_key);
        let mut body = [0u8; 4 + 84];
        body[1] = 2; // HTYPE ntor
        body[3] = 84; // HLEN
        body[4..].copy_from_slice(&skin);
        let cell = Cell::with_payload(circ.id, cmd::CREATE2, &body);
        core.borrow_mut().send_cell(link, &cell)?;
        let before = core.borrow().link(link).map(|l| l.circuit_cells_in);
        let reply = circ.recv_ctrl(relay::X_CREATED, "CREATED2").await;
        if matches!(reply, Err(Error::Timeout(_))) {
            // Only the guard answers a CREATE2. If nothing at all came in for any circuit on
            // its link while we waited, the link is dead without having said so (the station
            // lost its network and TCP has not noticed): drop it, so the next circuit
            // connects again instead of every build waiting out its timeout on it. Not while
            // we had stopped reading it ourselves.
            let mut c = core.borrow_mut();
            let after = c.link(link).map(|l| l.circuit_cells_in);
            let reading = !c.rx_blocked() && !c.link(link).is_some_and(Link::backlogged);
            if reading && first_hop_silent(before, after) {
                log::warn!("guard did not answer CREATE2 and its link is silent; reconnecting");
                c.drop_link(link, SILENT_GUARD);
            }
        }
        let reply = reply?;
        let keys = ntor.finish(&reply.data[2..66])?;
        circ.install_hop(Ok(HopCrypto::relay_hop(&keys)))?;
        Ok(circ)
    }

    /// Extend the circuit by one hop.
    pub async fn extend(&self, relay_info: &RelayInfo) -> Result<()> {
        let (ntor, skin) = NtorClient::start(relay_info.rsa_id, relay_info.ntor_key);
        let mut body = relay_info.link_specifiers();
        body.extend_from_slice(&[0, 2, 0, 84]);
        body.extend_from_slice(&skin);
        let last = self
            .hops()
            .checked_sub(1)
            .ok_or(Error::Proto("empty circuit"))?;
        self.core
            .borrow_mut()
            .send_relay(self.id, last, relay::EXTEND2, 0, &body, true)?;
        let reply = self.recv_ctrl(relay::EXTENDED2, "EXTENDED2").await?;
        if reply.data.len() < 66 {
            return Err(Error::Proto("short EXTENDED2"));
        }
        let keys = ntor.finish(&reply.data[2..66])?;
        self.install_hop(Ok(HopCrypto::relay_hop(&keys)))
    }

    /// Add a hop whose handshake has completed. Without the memory for it the circuit alone
    /// fails (closed, its keys freed, a DESTROY sent); other circuits are untouched and the
    /// caller's usual retry builds another. From hudsonhrh's 4e95b75. `hop` is the hop's
    /// state, or the failure to allocate it (the onion hop's SHA3 states).
    fn install_hop(&self, hop: Result<HopCrypto>) -> Result<()> {
        let mut c = self.core.borrow_mut();
        let circ = c.circ(self.id)?;
        if let Err(e) = hop.and_then(|hop| circ.crypto.try_push(hop)) {
            circ.crypto = CircCrypto::default();
            circ.closed = Some(e.clone());
            let link = circ.link;
            if c.link_alive(link) {
                let _ = c.send_cell(link, &Cell::new(self.id, cmd::DESTROY));
            }
            return Err(e);
        }
        Ok(())
    }

    /// Build a circuit through `path` over the link to its first relay.
    pub async fn build(core: &Shared, link: usize, path: &[RelayInfo]) -> Result<Self> {
        let first = path.first().ok_or(Error::Proto("empty path"))?;
        let circ = Self::create(core, link, first).await.inspect_err(|e| {
            log::debug!("circuit: create at {} failed: {e}", first.addr);
        })?;
        for (i, hop) in path[1..].iter().enumerate() {
            circ.extend(hop).await.inspect_err(|e| {
                log::debug!(
                    "circuit {:08x}: extend {} -> {} failed: {e}",
                    circ.id,
                    path[i].addr,
                    hop.addr
                );
            })?;
        }
        Ok(circ)
    }

    /// Add the virtual hop for the far end of a rendezvous circuit.
    pub fn add_onion_hop(
        &self,
        keys: &[u8; crate::crypto::HS_KEYS_LEN],
        we_are_service: bool,
    ) -> Result<()> {
        self.install_hop(HopCrypto::onion_hop(keys, we_are_service))?;
        let mut c = self.core.borrow_mut();
        let circ = c.circ(self.id)?;
        // The far end starts with fresh windows of its own.
        circ.deliver_window = CIRC_WINDOW_START;
        circ.package_window = CIRC_WINDOW_START;
        circ.accept_begins = we_are_service;
        Ok(())
    }

    /// Send a relay message to the last hop.
    pub fn send(&self, command: u8, data: &[u8]) -> Result<()> {
        let last = self
            .hops()
            .checked_sub(1)
            .ok_or(Error::Proto("empty circuit"))?;
        self.core
            .borrow_mut()
            .send_relay(self.id, last, command, 0, data, false)
    }

    /// Wait for the next control message; anything other than `expect` is an error.
    pub async fn recv_ctrl(&self, expect: u8, what: &'static str) -> Result<RelayMsg> {
        let msg = timeout(STEP_TIMEOUT, what, self.next_ctrl()).await?;
        if msg.cmd != expect {
            log::debug!("expected {what}, got relay command {}", msg.cmd);
            return Err(Error::Proto("unexpected relay message"));
        }
        Ok(msg)
    }

    /// Wait (without a deadline) for the next control message on this circuit.
    pub async fn next_ctrl(&self) -> Result<RelayMsg> {
        poll_fn(|_| {
            let mut c = self.core.borrow_mut();
            let Some(circ) = c.circs.iter_mut().find(|c| c.id == self.id) else {
                return Poll::Ready(Err(Error::Closed(end_reason::DESTROY)));
            };
            if let Some(msg) = circ.ctrl.pop_front() {
                return Poll::Ready(Ok(msg));
            }
            match &circ.closed {
                Some(e) => Poll::Ready(Err(e.clone())),
                None => Poll::Pending,
            }
        })
        .await
    }

    /// Open a directory stream to the last hop (BEGIN_DIR).
    pub async fn begin_dir(&self) -> Result<Stream> {
        let (stream_id, hop) = {
            let mut c = self.core.borrow_mut();
            let circ = c.circ(self.id)?;
            let hop = circ
                .crypto
                .len()
                .checked_sub(1)
                .ok_or(Error::Proto("empty circuit"))?;
            let stream_id = circ.next_stream_id;
            circ.next_stream_id = circ.next_stream_id.checked_add(1).unwrap_or(1);
            circ.streams
                .push(StreamState::new(stream_id, hop as u8, false));
            c.send_relay(self.id, hop, relay::BEGIN_DIR, stream_id, &[], false)?;
            (stream_id, hop)
        };
        let stream = Stream {
            core: self.core.clone(),
            graveyard: self.graveyard.clone(),
            circ: self.id,
            id: stream_id,
            hop: hop as u8,
        };
        timeout(STEP_TIMEOUT, "CONNECTED", stream.wait_connected()).await?;
        Ok(stream)
    }

    /// Open a stream to `host:port` through the last hop (an exit or, with an empty host, the
    /// onion service at the far end of a rendezvous circuit).
    pub async fn begin(&self, host: &str, port: u16) -> Result<Stream> {
        let mut body = format!("{host}:{port}").into_bytes();
        body.push(0);
        body.extend_from_slice(&[0, 0, 0, 0]);
        let (stream_id, hop) = {
            let mut c = self.core.borrow_mut();
            let circ = c.circ(self.id)?;
            let hop = circ
                .crypto
                .len()
                .checked_sub(1)
                .ok_or(Error::Proto("empty circuit"))?;
            let stream_id = circ.next_stream_id;
            circ.next_stream_id = circ.next_stream_id.checked_add(1).unwrap_or(1);
            circ.streams
                .push(StreamState::new(stream_id, hop as u8, false));
            c.send_relay(self.id, hop, relay::BEGIN, stream_id, &body, false)?;
            (stream_id, hop)
        };
        let stream = Stream {
            core: self.core.clone(),
            graveyard: self.graveyard.clone(),
            circ: self.id,
            id: stream_id,
            hop: hop as u8,
        };
        timeout(STEP_TIMEOUT, "CONNECTED", stream.wait_connected()).await?;
        Ok(stream)
    }

    /// Wait for the far end to open a stream (service side of a rendezvous circuit). Returns
    /// the requested port and a handle that must be accepted or rejected.
    pub async fn next_begin(&self) -> Result<PendingStream> {
        poll_fn(|_| {
            let mut c = self.core.borrow_mut();
            let Some(circ) = c.circs.iter_mut().find(|c| c.id == self.id) else {
                return Poll::Ready(Err(Error::Closed(end_reason::DESTROY)));
            };
            if let Some((stream_id, port)) = circ.begins.pop_front() {
                let hop = (circ.crypto.len() - 1) as u8;
                circ.streams.push(StreamState::new(stream_id, hop, false));
                return Poll::Ready(Ok(PendingStream {
                    port,
                    stream: Stream {
                        core: self.core.clone(),
                        graveyard: self.graveyard.clone(),
                        circ: self.id,
                        id: stream_id,
                        hop,
                    },
                }));
            }
            match &circ.closed {
                Some(e) => Poll::Ready(Err(e.clone())),
                None => Poll::Pending,
            }
        })
        .await
    }
}

impl StreamState {
    fn new(id: u16, hop: u8, connected: bool) -> Self {
        Self {
            id,
            hop,
            inbuf: VecDeque::new(),
            connected,
            remote_end: None,
            deliver_window: STREAM_WINDOW_START,
            package_window: STREAM_WINDOW_START,
        }
    }
}

/// A stream the other side asked for and we have not answered yet.
pub struct PendingStream {
    pub port: u16,
    stream: Stream,
}

impl PendingStream {
    /// Answer CONNECTED and start carrying data.
    pub fn accept(self) -> Result<Stream> {
        {
            let mut c = self.stream.core.borrow_mut();
            c.circ(self.stream.circ)?;
            c.send_or_defer(
                self.stream.circ,
                self.stream.hop,
                relay::CONNECTED,
                self.stream.id,
                None,
            );
            if let Some(s) = c
                .circ(self.stream.circ)?
                .streams
                .iter_mut()
                .find(|s| s.id == self.stream.id)
            {
                s.connected = true;
            }
        }
        Ok(self.stream)
    }

    /// Refuse with a RELAY_END carrying `reason`.
    pub fn reject(self, reason: u8) {
        self.stream.end(reason);
    }
}

/// A snapshot of what may be holding a stream up (see [`Stream::status`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamStatus {
    /// DATA cells this stream may still send before the far end's SENDME.
    pub stream_window: i32,
    /// The same for the whole circuit.
    pub circ_window: i32,
    /// Bytes received on this stream that its reader has not taken.
    pub buffered: usize,
    /// Bytes of finished TLS records waiting for the link's socket.
    pub link_queued: usize,
    /// How long the link's outbox has held bytes without emptying (zero when empty).
    pub link_backed_up: Duration,
    /// Replies (CONNECTED, END) waiting for the link; stream data waits behind them.
    pub deferred: usize,
    /// Another stream holds so much unread data that the link is not being read at all.
    pub reads_blocked_by_other: bool,
}

/// One stream on a circuit. Dropping it sends RELAY_END if the stream is still open.
pub struct Stream {
    core: Shared,
    graveyard: Graveyard,
    circ: u32,
    id: u16,
    hop: u8,
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.graveyard.borrow_mut().push((self.circ, self.id));
    }
}

impl Stream {
    async fn wait_connected(&self) -> Result<()> {
        poll_fn(|_| {
            let mut c = self.core.borrow_mut();
            let circ = match c.circ(self.circ) {
                Ok(circ) => circ,
                Err(e) => return Poll::Ready(Err(e)),
            };
            match circ.streams.iter().find(|s| s.id == self.id) {
                Some(s) if s.connected => Poll::Ready(Ok(())),
                Some(s) => match s.remote_end {
                    Some(reason) => Poll::Ready(Err(Error::Closed(reason))),
                    None => Poll::Pending,
                },
                None => Poll::Ready(Err(Error::Closed(end_reason::MISC))),
            }
        })
        .await
    }

    /// Flow control and link state for this stream right now, to explain a stream that has
    /// stopped moving. `None` once the stream or its circuit is gone. Walks every stream, so
    /// it is for an occasional log line, not for every turn.
    pub fn status(&self) -> Option<StreamStatus> {
        let c = self.core.borrow();
        let circ = c.circs.iter().find(|c| c.id == self.circ)?;
        let stream = circ.streams.iter().find(|s| s.id == self.id)?;
        let link = c.link(circ.link);
        let high_water = crate::rt::limits().stream_high_water;
        // By the rule `rx_blocked` applies: a closed circuit's streams stop no reading.
        let others_blocking =
            c.circs
                .iter()
                .filter(|other| other.closed.is_none())
                .any(|other| {
                    other.streams.iter().any(|s| {
                        s.inbuf.len() > high_water && (other.id, s.id) != (self.circ, self.id)
                    })
                });
        Some(StreamStatus {
            stream_window: stream.package_window,
            circ_window: circ.package_window,
            buffered: stream.inbuf.len(),
            link_queued: link.map_or(0, Link::queued),
            link_backed_up: link.map_or(Duration::ZERO, Link::backed_up_for),
            deferred: c.deferred.iter().filter(|d| d.link == circ.link).count(),
            reads_blocked_by_other: others_blocking,
        })
    }

    /// Bytes waiting to be read.
    pub fn buffered(&self) -> usize {
        let mut c = self.core.borrow_mut();
        c.circ(self.circ)
            .ok()
            .and_then(|circ| circ.streams.iter().find(|s| s.id == self.id))
            .map_or(0, |s| s.inbuf.len())
    }

    /// Read without waiting: `Ok(Some(0))` is end of stream, `Ok(None)` means nothing yet.
    pub fn try_read(&self, buf: &mut [u8]) -> Result<Option<usize>> {
        let mut c = self.core.borrow_mut();
        let circ = match c.circs.iter_mut().find(|c| c.id == self.circ) {
            Some(circ) => circ,
            None => return Err(Error::Closed(end_reason::DESTROY)),
        };
        let circ_closed = circ.closed.clone();
        let Some(s) = circ.streams.iter_mut().find(|s| s.id == self.id) else {
            return Err(Error::Closed(end_reason::MISC));
        };
        if s.inbuf.is_empty() {
            if s.remote_end.is_some() {
                return Ok(Some(0));
            }
            return match circ_closed {
                Some(e) => Err(e),
                None => Ok(None),
            };
        }
        let n = buf.len().min(s.inbuf.len());
        for (dst, src) in buf.iter_mut().zip(s.inbuf.drain(..n)) {
            *dst = src;
        }
        // Re-open the window once the consumer has caught up.
        let mut sendmes = 0;
        while s.deliver_window <= STREAM_WINDOW_START - STREAM_WINDOW_INCREMENT
            && s.inbuf.len() < crate::rt::limits().stream_high_water / 2
        {
            s.deliver_window += STREAM_WINDOW_INCREMENT;
            sendmes += 1;
        }
        let hop = s.hop as usize;
        if circ_closed.is_none() && s.remote_end.is_none() {
            for _ in 0..sendmes {
                c.send_relay(self.circ, hop, relay::SENDME, self.id, &[], false)?;
            }
        }
        note_progress();
        Ok(Some(n))
    }

    /// Read some bytes; zero means the other side ended the stream.
    pub async fn read(&self, buf: &mut [u8]) -> Result<usize> {
        poll_fn(|_| match self.try_read(buf) {
            Ok(Some(n)) => Poll::Ready(Ok(n)),
            Ok(None) => Poll::Pending,
            Err(e) => Poll::Ready(Err(e)),
        })
        .await
    }

    /// Whether one more DATA cell fits in both flow-control windows and the link can take it
    /// right now.
    pub fn can_send(&self) -> Result<bool> {
        let mut c = self.core.borrow_mut();
        let circ = c.circ(self.circ)?;
        let link = circ.link;
        let circ_ok = circ.package_window > 0;
        let s = circ
            .streams
            .iter()
            .find(|s| s.id == self.id)
            .ok_or(Error::Closed(end_reason::MISC))?;
        if let Some(reason) = s.remote_end {
            return Err(Error::Closed(reason));
        }
        let windows_ok = circ_ok && s.package_window > 0;
        let link_ready = !c.link(link).is_some_and(Link::congested) && !c.deferred_for(link);
        Ok(windows_ok && link_ready)
    }

    /// Send up to one cell of data without waiting. Returns how much was taken.
    pub fn try_write(&self, data: &[u8]) -> Result<usize> {
        if data.is_empty() || !self.can_send()? {
            return Ok(0);
        }
        let n = data.len().min(RELAY_DATA_MAX);
        let mut c = self.core.borrow_mut();
        c.send_relay(
            self.circ,
            self.hop as usize,
            relay::DATA,
            self.id,
            &data[..n],
            false,
        )?;
        let circ = c.circ(self.circ)?;
        circ.package_window -= 1;
        if let Some(s) = circ.streams.iter_mut().find(|s| s.id == self.id) {
            s.package_window -= 1;
        }
        Ok(n)
    }

    pub async fn write_all(&self, mut data: &[u8]) -> Result<()> {
        let mut burst = 0;
        while !data.is_empty() {
            let n = self.try_write(data)?;
            data = &data[n..];
            burst += 1;
            if n == 0 || burst % 8 == 0 {
                yield_now().await;
            }
        }
        Ok(())
    }

    /// End the stream with a reason; the handle is consumed.
    pub fn end(self, reason: u8) {
        {
            let mut c = self.core.borrow_mut();
            let open = c
                .circ(self.circ)
                .ok()
                .and_then(|circ| circ.streams.iter_mut().find(|s| s.id == self.id))
                .map(|s| {
                    let open = s.remote_end.is_none();
                    // Mark it so the drop below does not send a second END.
                    s.remote_end.get_or_insert(end_reason::DONE);
                    open
                })
                .unwrap_or(false);
            if open {
                c.send_or_defer(self.circ, self.hop, relay::END, self.id, Some(reason));
            }
        }
        drop(self);
    }
}

/// Connect a link to `addr` and register it. Blocks the loop for the TCP and TLS handshakes.
pub fn connect_link(core: &Shared, addr: SocketAddrV4, connect_timeout: Duration) -> Result<usize> {
    let started = Instant::now();
    let link = Link::connect(addr, connect_timeout)?;
    log::debug!(
        "link to {addr} up in {:?} (v{})",
        started.elapsed(),
        link.link_version
    );
    Ok(core.borrow_mut().add_link(link))
}

/// [`connect_link`] that blocks the loop until `deadline` at the latest, handshakes included
/// (see [`Link::connect_by`]).
pub fn connect_link_by(
    core: &Shared,
    addr: SocketAddrV4,
    connect_timeout: Duration,
    deadline: Instant,
) -> Result<usize> {
    let started = Instant::now();
    let link = Link::connect_by(addr, connect_timeout, deadline)?;
    log::debug!(
        "link to {addr} up in {:?} (v{})",
        started.elapsed(),
        link.link_version
    );
    Ok(core.borrow_mut().add_link(link))
}

/// One turn of the event loop: cells in, every task polled once, cells out. Sleeps briefly
/// when nothing moved. Returns the number of live tasks.
pub fn turn(core: &Shared, exec: &mut crate::rt::Executor) -> usize {
    let before = crate::rt::progress();
    let t0 = Instant::now();
    pump(core);
    let t1 = Instant::now();
    let alive = exec.turn();
    let t2 = Instant::now();
    flush(core);
    let t3 = Instant::now();
    let total = t3 - t0;
    if total > Duration::from_millis(1500) {
        // Everything shares this loop; a turn this long delays every circuit.
        log::warn!(
            "slow loop turn: link read {:?}, tasks {:?}, flush {:?}",
            t1 - t0,
            t2 - t1,
            t3 - t2
        );
    } else if total > Duration::from_millis(250) {
        log::debug!(
            "slow loop turn: link read {:?}, tasks {:?}, flush {:?}",
            t1 - t0,
            t2 - t1,
            t3 - t2
        );
    }
    if crate::rt::progress() == before {
        std::thread::sleep(Duration::from_millis(2));
        LAST_PAUSE.with(|p| p.set(Instant::now()));
    } else if LAST_PAUSE.with(|p| p.get().elapsed()) > BUSY_STRETCH {
        // Under sustained load the loop never idles. On an RTOS that starves the idle task,
        // which is what frees the stacks of finished threads and feeds the watchdog, so give
        // it one tick at a fixed cadence.
        std::thread::sleep(Duration::from_millis(1));
        LAST_PAUSE.with(|p| p.set(Instant::now()));
    }
    alive
}

/// The longest the loop runs without sleeping at all.
const BUSY_STRETCH: Duration = Duration::from_millis(100);

thread_local! {
    static LAST_PAUSE: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A circuit with one hop on `link`, under a chosen id (ids are otherwise random).
    fn circuit_with_id(core: &mut Core, id: u32, link: usize) {
        core.add_circ(id, link);
        let circ = core.circ(id).unwrap();
        circ.crypto
            .try_push(HopCrypto::relay_hop(&[7u8; CIRC_KEYS_LEN]))
            .unwrap();
        circ.streams.push(StreamState::new(5, 0, true));
    }

    fn defer(core: &mut Core, circ: u32, cmd: u8, stream: u16, reason: Option<u8>) {
        // What `send_or_defer` queues while the link is backed up.
        core.deferred.push_back(Deferred {
            link: 0,
            circ,
            hop: 0,
            cmd,
            stream,
            reason,
        });
    }

    /// Replies waiting for a backed-up link leave with their circuit. Before, they stayed
    /// queued, and a circuit built later under the same id sent the old one's END.
    #[test]
    fn a_removed_circuit_takes_its_deferred_replies_with_it() {
        let shared = Core::new();
        let mut core = shared.borrow_mut();
        let id = 0x8000_1234;
        circuit_with_id(&mut core, id, 0);
        circuit_with_id(&mut core, 0x8000_9999, 0);
        defer(&mut core, id, relay::CONNECTED, 5, None);
        defer(&mut core, id, relay::END, 5, Some(end_reason::DONE));
        defer(
            &mut core,
            0x8000_9999,
            relay::END,
            5,
            Some(end_reason::DONE),
        );

        core.remove_circ(id);
        assert_eq!(
            core.deferred.len(),
            1,
            "only the other circuit's reply is left"
        );
        assert!(core.deferred.iter().all(|d| d.circ != id));

        // The same id drawn again: none of the old circuit's replies may reach it.
        circuit_with_id(&mut core, id, 0);
        core.relayed.clear();
        core.send_deferred();
        assert!(
            core.relayed.iter().all(|(circ, _, _)| *circ != id),
            "stale replies sent on the new circuit: {:?}",
            core.relayed
        );
        assert!(core.deferred.is_empty());
    }

    /// A dropped link's replies can never be sent: they go with it.
    #[test]
    fn a_dropped_link_takes_its_deferred_replies_with_it() {
        let shared = Core::new();
        let mut core = shared.borrow_mut();
        let link = core.add_link(crate::link::loopback_test_link());
        assert_eq!(link, 0);
        circuit_with_id(&mut core, 0x8000_0001, link);
        defer(
            &mut core,
            0x8000_0001,
            relay::END,
            5,
            Some(end_reason::DONE),
        );
        assert!(core.deferred_for(link));
        core.drop_link(link, Error::Io(std::io::ErrorKind::BrokenPipe));
        assert!(!core.deferred_for(link));
    }

    /// From hudsonhrh's 4e95b75: a hop that cannot have its memory fails its own circuit
    /// only, and another circuit can be built afterwards.
    #[test]
    fn a_failed_hop_allocation_retires_only_its_circuit() {
        let core = Core::new();
        // Only local circuit state is needed; both circuits name the same (absent) link.
        let existing = Circuit::new_on(&core, 0);
        existing
            .install_hop(Ok(HopCrypto::relay_hop(&[2; CIRC_KEYS_LEN])))
            .unwrap();
        let failed = Circuit::new_on(&core, 0);
        failed
            .install_hop(Ok(HopCrypto::relay_hop(&[3; CIRC_KEYS_LEN])))
            .unwrap();
        let result =
            crate::test_alloc::fail_one_allocation_of(crate::cell::HOP_STATE_BYTES, || {
                failed.add_onion_hop(&[6; crate::crypto::HS_KEYS_LEN], true)
            });
        assert_eq!(result, Err(crate::util::OUT_OF_MEMORY));
        assert_eq!(failed.check(), result);
        assert_eq!(existing.kh(0).unwrap(), [2; 20]);
        drop(failed);
        core.borrow_mut().bury();
        assert_eq!(core.borrow().circuit_count(), 1);
        let retry = Circuit::new_on(&core, 0);
        retry
            .add_onion_hop(&[6; crate::crypto::HS_KEYS_LEN], true)
            .unwrap();
        assert_eq!(retry.hops(), 1);
        assert!(existing.check().is_ok());
    }

    /// The onion hop's two SHA3 states are allocated fallibly too: without the memory for
    /// one, the circuit alone fails, as it does without the memory for the hop.
    #[test]
    fn a_failed_onion_digest_allocation_retires_only_its_circuit() {
        let core = Core::new();
        let existing = Circuit::new_on(&core, 0);
        existing
            .install_hop(Ok(HopCrypto::relay_hop(&[2; CIRC_KEYS_LEN])))
            .unwrap();
        let failed = Circuit::new_on(&core, 0);
        failed
            .install_hop(Ok(HopCrypto::relay_hop(&[3; CIRC_KEYS_LEN])))
            .unwrap();
        let sha3 = core::mem::size_of::<sha3::Sha3_256>();
        assert_ne!(sha3, crate::cell::HOP_STATE_BYTES);
        let result = crate::test_alloc::fail_one_allocation_of(sha3, || {
            failed.add_onion_hop(&[6; crate::crypto::HS_KEYS_LEN], true)
        });
        assert_eq!(result, Err(crate::util::OUT_OF_MEMORY));
        assert_eq!(failed.check(), result);
        assert!(existing.check().is_ok());
        let retry = Circuit::new_on(&core, 0);
        retry
            .add_onion_hop(&[6; crate::crypto::HS_KEYS_LEN], true)
            .unwrap();
        assert_eq!(retry.hops(), 1);
    }

    /// A stream's status does not blame a closed circuit's unread data for reads that stop:
    /// reading does not stop for it (see `rx_blocked`).
    #[test]
    fn a_closed_circuits_queued_data_is_not_reported_as_blocking_reads() {
        let shared = Core::new();
        let (old, mine) = {
            let mut core = shared.borrow_mut();
            let old = core.add_link(crate::link::loopback_test_link());
            let full = core.new_circ(old);
            let mut stream = StreamState::new(1, 0, true);
            stream
                .inbuf
                .resize(crate::rt::limits().stream_high_water + 1, 0);
            core.circ(full).unwrap().streams.push(stream);
            let link = core.add_link(crate::link::loopback_test_link());
            let mine = core.new_circ(link);
            core.circ(mine)
                .unwrap()
                .streams
                .push(StreamState::new(1, 0, true));
            (old, mine)
        };
        let graveyard = shared.borrow().graveyard.clone();
        let stream = Stream {
            core: shared.clone(),
            graveyard,
            circ: mine,
            id: 1,
            hop: 0,
        };
        assert!(stream.status().unwrap().reads_blocked_by_other);
        shared
            .borrow_mut()
            .drop_link(old, Error::Io(std::io::ErrorKind::BrokenPipe));
        assert!(!shared.borrow().rx_blocked());
        assert!(!stream.status().unwrap().reads_blocked_by_other);
    }

    // From hudsonhrh's 0414fa2 (pull request #1 on the fork), adapted.

    /// A link that failed and is closed again later (by a refresh that used it, say) cannot
    /// close the link that came after it.
    #[test]
    fn a_late_close_cannot_touch_a_replacement_link() {
        let shared = Core::new();
        let mut core = shared.borrow_mut();
        let old = core.add_link(crate::link::loopback_test_link());
        let other = core.add_link(crate::link::loopback_test_link());
        core.drop_link(old, Error::Timeout("old guard"));
        let replacement = core.add_link(crate::link::loopback_test_link());
        assert_ne!(replacement, old);
        core.drop_link(old, Error::Timeout("late close"));
        assert!(core.link_alive(other));
        assert!(core.link_alive(replacement));
    }

    /// Losing the network fails the circuits on every link, and a link made afterwards works.
    #[test]
    fn network_loss_fails_existing_circuits_and_leaves_replacement_usable() {
        use crate::{link::loopback_test_link, netdir::MemScratch, tor::Tor};
        let tor = Tor::new(Box::<MemScratch>::default(), [0; 32]);
        let old_guard = tor.core().borrow_mut().add_link(loopback_test_link());
        let old_mirror = tor.core().borrow_mut().add_link(loopback_test_link());
        let intro = Circuit::new_on(tor.core(), old_guard);
        let directory = Circuit::new_on(tor.core(), old_mirror);
        tor.reset_transport();
        assert!(intro.check().is_err());
        assert!(directory.check().is_err());
        assert!(!tor.core().borrow().link_alive(old_mirror));
        let new_guard = tor.core().borrow_mut().add_link(loopback_test_link());
        let replacement = Circuit::new_on(tor.core(), new_guard);
        tor.core()
            .borrow_mut()
            .drop_link(old_guard, Error::Timeout("old circuit"));
        assert!(replacement.check().is_ok());
        assert!(tor.core().borrow().link_alive(new_guard));
    }

    /// Link padding is not a sign of a working link; a cell for an open circuit is.
    #[test]
    fn padding_does_not_count_as_a_working_circuit() {
        let shared = Core::new();
        let mut core = shared.borrow_mut();
        let link = core.add_link(crate::link::loopback_test_link());
        let circ = core.new_circ(link);
        core.on_cell(link, Cell::new(0, cmd::PADDING));
        core.on_cell(link, Cell::new(circ, cmd::PADDING));
        assert_eq!(core.link(link).unwrap().circuit_cells_in, 0);
        core.on_cell(link, Cell::new(circ, cmd::CREATED_FAST));
        assert_eq!(core.link(link).unwrap().circuit_cells_in, 1);
    }

    #[test]
    fn a_first_hop_timeout_needs_a_live_link_without_progress() {
        assert!(first_hop_silent(Some(10), Some(10)));
        assert!(!first_hop_silent(Some(10), Some(11)));
        assert!(!first_hop_silent(Some(10), None));
        assert!(!first_hop_silent(None, None));
    }

    /// Data a closed circuit's stream still holds does not stop reading on the link that
    /// replaced its own.
    #[test]
    fn a_closed_circuits_queued_data_does_not_block_its_replacement() {
        let shared = Core::new();
        let mut core = shared.borrow_mut();
        let old = core.add_link(crate::link::loopback_test_link());
        let id = core.new_circ(old);
        let mut stream = StreamState::new(1, 0, true);
        stream
            .inbuf
            .resize(crate::rt::limits().stream_high_water + 1, 0);
        core.circ(id).unwrap().streams.push(stream);
        assert!(core.rx_blocked());
        core.drop_link(old, Error::Timeout("test"));
        core.add_link(crate::link::loopback_test_link());
        assert!(!core.rx_blocked());
        assert!(!core.circs[0].streams[0].inbuf.is_empty());
    }
}
