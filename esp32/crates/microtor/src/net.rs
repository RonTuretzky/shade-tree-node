//! Lanes: which network interface a node's sockets and name lookups use.
//!
//! A board with one cellular modem per node has two or more PPP interfaces and no default
//! route that is right for all of them: each node must send everything through its own modem,
//! and when that modem is down its node must fail rather than borrow another's. A [`Lane`] is
//! that rule for one node. An unbound lane is today's behaviour (default route, system
//! resolver). A bound lane asks its provider, on every connect and lookup, for the interface's
//! name, its current IPv4 address and its DNS servers (a PPP address can change on every
//! reconnect), pins each socket to that interface and address, and resolves names itself over
//! a socket pinned the same way. A provider that answers `Err` means the lane is down: the
//! operation fails, and nothing ever falls back to an unbound socket.
//!
//! Pinning is `SO_BINDTODEVICE` on ESP-IDF's lwIP (a `struct ifreq`, which sets the PCB's
//! netif so `tcp_route` uses it directly) and on Linux (a plain name), and `IP_BOUND_IF` on
//! Apple platforms. The local address is bound as well, so a socket cannot leave with another
//! interface's address, and a connect that finishes after the address changed is refused.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Where a bound lane's traffic goes right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Via {
    /// The interface's name as the IP stack knows it (`ppp1` style on lwIP, at most 5 bytes
    /// there; `en0`, `lo0` on a desktop).
    pub ifname: String,
    /// Its current IPv4 address.
    pub addr: Ipv4Addr,
    /// DNS servers reachable through it, asked in order.
    pub dns: Vec<Ipv4Addr>,
}

type Provider = dyn Fn() -> Result<Via, String> + Send + Sync;

struct Bound {
    label: String,
    provider: Box<Provider>,
}

impl Bound {
    fn via(&self) -> Result<Via, String> {
        (self.provider)().map_err(|e| format!("lane {} down: {e}", self.label))
    }
}

/// One node's way out. Cheap to clone; an unbound lane holds nothing.
#[derive(Clone, Default)]
pub struct Lane {
    bound: Option<Arc<Bound>>,
}

impl core::fmt::Debug for Lane {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.bound {
            None => f.write_str("Lane(unbound)"),
            Some(b) => write!(f, "Lane({})", b.label),
        }
    }
}

/// DNS over UDP, port 53.
const DNS_PORT: u16 = 53;

fn down(what: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::NetworkDown, what.into())
}

impl Lane {
    /// The default route and the system resolver: exactly what the node did before lanes.
    pub fn unbound() -> Lane {
        Lane { bound: None }
    }

    /// A lane pinned to the interface `provider` names. `provider` is called on every connect
    /// and every lookup; `Err` means the interface is down right now.
    pub fn bound(
        label: &str,
        provider: impl Fn() -> Result<Via, String> + Send + Sync + 'static,
    ) -> Lane {
        Lane {
            bound: Some(Arc::new(Bound {
                label: label.to_string(),
                provider: Box::new(provider),
            })),
        }
    }

    /// The lane's name for logs; empty for an unbound lane.
    pub fn label(&self) -> &str {
        self.bound.as_ref().map_or("", |b| b.label.as_str())
    }

    pub fn is_bound(&self) -> bool {
        self.bound.is_some()
    }

    /// `Ok(None)` for an unbound lane; `Err` when this lane's interface is down right now.
    pub fn via(&self) -> Result<Option<Via>, String> {
        match &self.bound {
            None => Ok(None),
            Some(b) => b.via().map(Some),
        }
    }

    /// A TCP connection to `peer`, in blocking mode, like `TcpStream::connect_timeout`.
    ///
    /// On a bound lane: the socket is pinned to the interface and bound to its address before
    /// connecting, IPv6 peers are refused, and after the connect the socket's local address
    /// and the lane's current address must both still be the one it started with. Every
    /// failure is an error; there is no unbound retry.
    pub fn connect(&self, peer: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        let Some(b) = &self.bound else {
            return TcpStream::connect_timeout(&peer, timeout);
        };
        let SocketAddr::V4(peer) = peer else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("lane {}: IPv6 peer refused", b.label),
            ));
        };
        if timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero connect timeout",
            ));
        }
        let via = b.via().map_err(down)?;
        let stream = sys::connect(&via, peer, timeout)?;
        // The connect can take seconds; a PPP link that dropped and came back meanwhile has a
        // new address, and a socket still holding the old one is dead or leaves the wrong way.
        if stream.local_addr()?.ip() != IpAddr::V4(via.addr) {
            return Err(down(format!(
                "lane {}: socket left from {} not {}",
                b.label,
                stream.local_addr()?.ip(),
                via.addr
            )));
        }
        let after = b.via().map_err(down)?;
        if after.addr != via.addr || after.ifname != via.ifname {
            return Err(down(format!(
                "lane {}: {} {} became {} {} while connecting",
                b.label, via.ifname, via.addr, after.ifname, after.addr
            )));
        }
        Ok(stream)
    }

    /// The addresses of `host` (an IP literal or a name), with `port`.
    ///
    /// An unbound lane asks the system resolver, which has no deadline of its own (callers
    /// already bound the wait); `timeout` is then unused. A bound lane asks the lane's DNS
    /// servers in order for A records only, over a socket pinned like its connections, within
    /// `timeout` in all; with no DNS servers known it fails.
    pub fn resolve(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<Vec<SocketAddr>, String> {
        let Some(b) = &self.bound else {
            return (host, port)
                .to_socket_addrs()
                .map(|addresses| addresses.collect())
                .map_err(|e| e.to_string());
        };
        resolve_bound(b, host, port, timeout, DNS_PORT)
    }
}

fn resolve_bound(
    b: &Bound,
    host: &str,
    port: u16,
    timeout: Duration,
    dns_port: u16,
) -> Result<Vec<SocketAddr>, String> {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => return Ok(vec![SocketAddr::from((ip, port))]),
        Ok(IpAddr::V6(_)) => return Err(format!("lane {}: IPv6 refused", b.label)),
        Err(_) => {}
    }
    let via = b.via()?;
    if via.dns.is_empty() {
        return Err(format!("lane {}: no DNS servers", b.label));
    }
    let mut query = [0u8; dns::MAX_QUERY];
    // Checked before any socket is opened: a name that cannot be asked is not sent.
    dns::build_query(&mut query, 0, host).map_err(|e| format!("dns: {e}"))?;
    let sock = sys::udp(&via).map_err(|e| format!("lane {}: dns socket: {e}", b.label))?;
    let deadline = Instant::now() + timeout;
    let mut last = String::from("timed out");
    for (i, server) in via.dns.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let until = Instant::now() + remaining / (via.dns.len() - i) as u32;
        let id = crate::crypto::rand_u32() as u16;
        let len = dns::build_query(&mut query, id, host).map_err(|e| format!("dns: {e}"))?;
        let server = SocketAddr::from((*server, dns_port));
        if let Err(e) = sock.send_to(&query[..len], server) {
            last = format!("{server}: {e}");
            continue;
        }
        // One byte more than a DNS message over UDP may be, to see one that is larger.
        let mut buf = [0u8; dns::MAX_RESPONSE + 1];
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                last = format!("{server}: timed out");
                break;
            }
            sock.set_read_timeout(Some(left.max(Duration::from_millis(1))))
                .map_err(|e| e.to_string())?;
            let (n, from) = match sock.recv_from(&mut buf) {
                Ok(got) => got,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    last = format!("{server}: timed out");
                    break;
                }
                Err(e) => {
                    last = format!("{server}: {e}");
                    break;
                }
            };
            // Anything not from the server, or not an answer to this query, is ignored and
            // the wait goes on: a stray or forged datagram must not end the lookup.
            if from != server {
                continue;
            }
            match dns::parse_response(&buf[..n], id, host) {
                Ok(addresses) => {
                    return Ok(addresses
                        .into_iter()
                        .map(|ip| SocketAddr::from((ip, port)))
                        .collect())
                }
                Err(dns::DnsError::WrongId) => continue,
                // The name does not exist: another server will not say otherwise.
                Err(dns::DnsError::NoSuchName) => return Err(format!("dns: {host}: no such name")),
                Err(e) => {
                    last = format!("{server}: {e}");
                    break;
                }
            }
        }
    }
    Err(format!("lane {}: dns: {last}", b.label))
}

/// A DNS client for A records, small enough for a helper thread's 8 KB stack: one query, one
/// response of at most 512 bytes, both on the stack.
pub(crate) mod dns {
    use std::net::Ipv4Addr;

    /// Header, a name of at most 255 bytes, type and class.
    pub const MAX_QUERY: usize = 12 + 255 + 4;
    /// A DNS message over UDP without EDNS (RFC 1035 4.2.1). Longer answers set TC and are
    /// refused: no TCP fallback.
    pub const MAX_RESPONSE: usize = 512;
    /// Records looked at in one answer.
    const MAX_ANSWERS: usize = 32;
    /// CNAMEs followed from the question to its A records.
    const MAX_CHAIN: usize = 8;
    /// Compression pointers followed while reading one name. Each must point backwards, which
    /// alone ends every loop; this bounds the work as well.
    const MAX_JUMPS: usize = 16;
    const TYPE_A: u16 = 1;
    const TYPE_CNAME: u16 = 5;
    const CLASS_IN: u16 = 1;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum DnsError {
        /// Not an answer to this query (another ID): keep waiting.
        WrongId,
        NoSuchName,
        Truncated,
        NoAnswers,
        Server(u8),
        BadName,
        Malformed(&'static str),
    }

    impl core::fmt::Display for DnsError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                DnsError::WrongId => f.write_str("answer to another query"),
                DnsError::NoSuchName => f.write_str("no such name"),
                DnsError::Truncated => f.write_str("answer truncated"),
                DnsError::NoAnswers => f.write_str("no A records"),
                DnsError::Server(rcode) => write!(f, "server failure (rcode {rcode})"),
                DnsError::BadName => f.write_str("not a valid host name"),
                DnsError::Malformed(what) => write!(f, "malformed answer: {what}"),
            }
        }
    }

    fn trimmed(host: &str) -> &str {
        host.strip_suffix('.').unwrap_or(host)
    }

    /// Write a recursive query for `host`'s A records into `out`; returns its length.
    pub fn build_query(out: &mut [u8; MAX_QUERY], id: u16, host: &str) -> Result<usize, DnsError> {
        let host = trimmed(host);
        if host.is_empty() || host.len() > 253 {
            return Err(DnsError::BadName);
        }
        out[..12].copy_from_slice(&[0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        out[..2].copy_from_slice(&id.to_be_bytes());
        let mut at = 12;
        for label in host.split('.') {
            let ok = !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if !ok {
                return Err(DnsError::BadName);
            }
            out[at] = label.len() as u8;
            out[at + 1..at + 1 + label.len()].copy_from_slice(label.as_bytes());
            at += 1 + label.len();
        }
        out[at] = 0;
        out[at + 1..at + 5].copy_from_slice(&[0, TYPE_A as u8, 0, CLASS_IN as u8]);
        Ok(at + 5)
    }

    fn u16_at(msg: &[u8], at: usize) -> Result<u16, DnsError> {
        msg.get(at..at + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
            .ok_or(DnsError::Malformed("short"))
    }

    /// Read the (possibly compressed) name at `at`, lowercased and without a trailing dot.
    /// Returns it and the offset just past it where it starts.
    fn read_name(msg: &[u8], mut at: usize) -> Result<(String, usize), DnsError> {
        let mut name = String::new();
        let mut end = None;
        let mut jumps = 0;
        loop {
            let len = *msg.get(at).ok_or(DnsError::Malformed("short name"))? as usize;
            match len & 0xC0 {
                0x00 if len == 0 => {
                    return Ok((name, end.unwrap_or(at + 1)));
                }
                0x00 => {
                    let label = msg
                        .get(at + 1..at + 1 + len)
                        .ok_or(DnsError::Malformed("short label"))?;
                    if name.len() + len + 1 > 255 {
                        return Err(DnsError::Malformed("name too long"));
                    }
                    if !name.is_empty() {
                        name.push('.');
                    }
                    for &b in label {
                        name.push(b.to_ascii_lowercase() as char);
                    }
                    at += 1 + len;
                }
                0xC0 => {
                    let target = (usize::from(u16_at(msg, at)?)) & 0x3FFF;
                    // Only backwards, never to itself: no pointer can start a loop.
                    if target >= at {
                        return Err(DnsError::Malformed("compression pointer loop"));
                    }
                    jumps += 1;
                    if jumps > MAX_JUMPS {
                        return Err(DnsError::Malformed("too many compression pointers"));
                    }
                    end.get_or_insert(at + 2);
                    at = target;
                }
                _ => return Err(DnsError::Malformed("label type")),
            }
        }
    }

    enum Data {
        A(Ipv4Addr),
        Cname(String),
    }

    /// The IPv4 addresses `msg` gives for `host`, following CNAMEs from the question.
    pub fn parse_response(msg: &[u8], id: u16, host: &str) -> Result<Vec<Ipv4Addr>, DnsError> {
        if msg.len() < 12 {
            return Err(DnsError::Malformed("short header"));
        }
        if msg.len() > MAX_RESPONSE {
            return Err(DnsError::Malformed("longer than 512 bytes"));
        }
        if u16_at(msg, 0)? != id {
            return Err(DnsError::WrongId);
        }
        let flags = u16_at(msg, 2)?;
        if flags & 0x8000 == 0 {
            return Err(DnsError::Malformed("not a response"));
        }
        if (flags >> 11) & 0xF != 0 {
            return Err(DnsError::Malformed("opcode"));
        }
        if flags & 0x0200 != 0 {
            return Err(DnsError::Truncated);
        }
        match (flags & 0xF) as u8 {
            0 => {}
            3 => return Err(DnsError::NoSuchName),
            rcode => return Err(DnsError::Server(rcode)),
        }
        if u16_at(msg, 4)? != 1 {
            return Err(DnsError::Malformed("question count"));
        }
        let answers = usize::from(u16_at(msg, 6)?);
        if answers > MAX_ANSWERS {
            return Err(DnsError::Malformed("too many answers"));
        }
        let (qname, mut at) = read_name(msg, 12)?;
        let wanted = trimmed(host).to_ascii_lowercase();
        if qname != wanted || u16_at(msg, at)? != TYPE_A || u16_at(msg, at + 2)? != CLASS_IN {
            return Err(DnsError::Malformed("question does not match"));
        }
        at += 4;
        let mut records: Vec<(String, Data)> = Vec::new();
        for _ in 0..answers {
            let (owner, next) = read_name(msg, at)?;
            let rtype = u16_at(msg, next)?;
            let class = u16_at(msg, next + 2)?;
            let rdlen = usize::from(u16_at(msg, next + 8)?);
            let rdata = next + 10;
            if rdata + rdlen > msg.len() {
                return Err(DnsError::Malformed("short record"));
            }
            at = rdata + rdlen;
            if class != CLASS_IN {
                continue;
            }
            match rtype {
                TYPE_A if rdlen == 4 => {
                    let b = &msg[rdata..rdata + 4];
                    records.push((owner, Data::A(Ipv4Addr::new(b[0], b[1], b[2], b[3]))));
                }
                TYPE_A => return Err(DnsError::Malformed("A record length")),
                TYPE_CNAME => {
                    let (target, end) = read_name(msg, rdata)?;
                    if end != rdata + rdlen {
                        return Err(DnsError::Malformed("CNAME length"));
                    }
                    records.push((owner, Data::Cname(target)));
                }
                _ => {}
            }
        }
        // From the question along its CNAMEs: the first name in the chain that has A
        // records is the answer. Records for names outside the chain are ignored.
        let mut name = wanted;
        for _ in 0..=MAX_CHAIN {
            let found: Vec<Ipv4Addr> = records
                .iter()
                .filter_map(|(owner, data)| match data {
                    Data::A(ip) if *owner == name => Some(*ip),
                    _ => None,
                })
                .collect();
            if !found.is_empty() {
                return Ok(found);
            }
            let next = records.iter().find_map(|(owner, data)| match data {
                Data::Cname(target) if *owner == name => Some(target.clone()),
                _ => None,
            });
            match next {
                Some(target) => name = target,
                None => return Err(DnsError::NoAnswers),
            }
        }
        Err(DnsError::Malformed("CNAME chain too long"))
    }
}

#[cfg(unix)]
mod sys {
    use std::io;
    use std::net::{SocketAddrV4, TcpStream, UdpSocket};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::time::{Duration, Instant};

    use super::Via;

    fn cvt(r: libc::c_int) -> io::Result<()> {
        if r < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn sockaddr(addr: SocketAddrV4) -> libc::sockaddr_in {
        // SAFETY: all-zero is a valid sockaddr_in on every platform.
        let mut sa: libc::sockaddr_in = unsafe { core::mem::zeroed() };
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "espidf",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        {
            sa.sin_len = core::mem::size_of::<libc::sockaddr_in>() as u8;
        }
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = addr.port().to_be();
        sa.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(addr.ip().octets()),
        };
        sa
    }

    /// lwIP's `SO_BINDTODEVICE` (lwip/sockets.h); the libc crate does not have it for ESP-IDF.
    /// It takes a `struct ifreq`, which in lwIP is the name alone in `IFNAMSIZ` (6) bytes.
    #[cfg(target_os = "espidf")]
    fn bind_device(fd: RawFd, ifname: &str) -> io::Result<()> {
        const SO_BINDTODEVICE: libc::c_int = 0x100b;
        const IFNAMSIZ: usize = 6;
        #[repr(C)]
        struct IfReq {
            ifr_name: [libc::c_char; IFNAMSIZ],
        }
        let name = ifname.as_bytes();
        // An empty name would unbind (lwIP binds to "no netif"): refused, as is a name that
        // does not fit with its terminator.
        if name.is_empty() || name.len() >= IFNAMSIZ || name.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interface name must be 1 to 5 bytes",
            ));
        }
        let mut req = IfReq {
            ifr_name: [0; IFNAMSIZ],
        };
        for (dst, src) in req.ifr_name.iter_mut().zip(name) {
            *dst = *src as libc::c_char;
        }
        // SAFETY: `req` is a live, correctly sized `struct ifreq` for this call.
        cvt(unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                SO_BINDTODEVICE,
                &req as *const IfReq as *const libc::c_void,
                core::mem::size_of::<IfReq>() as libc::socklen_t,
            )
        })
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn bind_device(fd: RawFd, ifname: &str) -> io::Result<()> {
        let name = ifname.as_bytes();
        if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bad interface name",
            ));
        }
        // SAFETY: `name` is live for the call and its length is passed with it.
        cvt(unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr() as *const libc::c_void,
                name.len() as libc::socklen_t,
            )
        })
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    fn bind_device(fd: RawFd, ifname: &str) -> io::Result<()> {
        let name = std::ffi::CString::new(ifname)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad interface name"))?;
        // SAFETY: `name` is a valid C string for the call.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no interface {ifname}"),
            ));
        }
        let index = index as libc::c_int;
        // SAFETY: `index` is live for the call and its size is passed with it.
        cvt(unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_BOUND_IF,
                &index as *const libc::c_int as *const libc::c_void,
                core::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        })
    }

    #[cfg(not(any(
        target_os = "espidf",
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    fn bind_device(_fd: RawFd, _ifname: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "binding to an interface is not implemented on this platform",
        ))
    }

    /// Wait until a non-blocking connect has finished, one way or the other.
    fn wait_connected(stream: &TcpStream, timeout: Duration) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let mut fds = libc::pollfd {
                fd: stream.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            let ms = left.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
            // SAFETY: one live pollfd.
            match unsafe { libc::poll(&mut fds, 1, ms) } {
                -1 => {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::Interrupted {
                        return Err(e);
                    }
                }
                0 => {}
                _ => {
                    if let Some(e) = stream.take_error()? {
                        return Err(e);
                    }
                    // Writable with no error pending means connected; a peer address
                    // confirms it where a failure is reported as a hang-up instead.
                    stream.peer_addr()?;
                    return Ok(());
                }
            }
        }
    }

    pub(super) fn connect(
        via: &Via,
        peer: SocketAddrV4,
        timeout: Duration,
    ) -> io::Result<TcpStream> {
        // SAFETY: plain socket creation; the descriptor is owned at once.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh descriptor nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // Interface first, then address, as the lwIP bench does: a socket never exists bound
        // to the address but not yet to the interface.
        bind_device(fd.as_raw_fd(), &via.ifname)?;
        let local = sockaddr(SocketAddrV4::new(via.addr, 0));
        // SAFETY: `local` is a live sockaddr_in of the size passed.
        cvt(unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &local as *const libc::sockaddr_in as *const libc::sockaddr,
                core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        })?;
        let stream = TcpStream::from(fd);
        stream.set_nonblocking(true)?;
        let remote = sockaddr(peer);
        // SAFETY: `remote` is a live sockaddr_in of the size passed.
        let r = unsafe {
            libc::connect(
                stream.as_raw_fd(),
                &remote as *const libc::sockaddr_in as *const libc::sockaddr,
                core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if r != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EINPROGRESS) {
                return Err(e);
            }
            wait_connected(&stream, timeout)?;
        }
        stream.set_nonblocking(false)?;
        Ok(stream)
    }

    pub(super) fn udp(via: &Via) -> io::Result<UdpSocket> {
        let sock = UdpSocket::bind(SocketAddrV4::new(via.addr, 0))?;
        bind_device(sock.as_raw_fd(), &via.ifname)?;
        Ok(sock)
    }
}

#[cfg(not(unix))]
mod sys {
    use std::io;
    use std::net::{SocketAddrV4, TcpStream, UdpSocket};
    use std::time::Duration;

    use super::Via;

    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "bound lanes are not implemented on this platform",
        )
    }

    pub(super) fn connect(_: &Via, _: SocketAddrV4, _: Duration) -> io::Result<TcpStream> {
        Err(unsupported())
    }

    pub(super) fn udp(_: &Via) -> io::Result<UdpSocket> {
        Err(unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::dns::{build_query, parse_response, DnsError, MAX_QUERY};
    use super::*;
    use std::net::{TcpListener, UdpSocket};
    use std::sync::atomic::{AtomicU32, Ordering};

    #[cfg(target_os = "macos")]
    const LOOPBACK: &str = "lo0";
    #[cfg(not(target_os = "macos"))]
    const LOOPBACK: &str = "lo";

    fn loopback_lane(dns: Vec<Ipv4Addr>) -> Lane {
        Lane::bound("test", move || {
            Ok(Via {
                ifname: LOOPBACK.into(),
                addr: Ipv4Addr::LOCALHOST,
                dns: dns.clone(),
            })
        })
    }

    /// A response to `host`'s query with `id`, its records written by `answers` after the
    /// question (which starts at offset 12, so a pointer to the question name is 0xC00C).
    fn response(id: u16, flags: u16, host: &str, count: u16, answers: &[u8]) -> Vec<u8> {
        let mut q = [0u8; MAX_QUERY];
        let n = build_query(&mut q, id, host).unwrap();
        let mut msg = q[..n].to_vec();
        msg[2..4].copy_from_slice(&flags.to_be_bytes());
        msg[6..8].copy_from_slice(&count.to_be_bytes());
        msg.extend_from_slice(answers);
        msg
    }

    fn a_record(name: &[u8], ip: [u8; 4]) -> Vec<u8> {
        let mut r = name.to_vec();
        r.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        r.extend_from_slice(&ip);
        r
    }

    fn encode(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    const OK: u16 = 0x8180;

    #[test]
    fn dns_query_layout_and_bad_names() {
        let mut q = [0u8; MAX_QUERY];
        let n = build_query(&mut q, 0xBEEF, "Example.COM.").unwrap();
        assert_eq!(&q[..2], &[0xBE, 0xEF]);
        assert_eq!(&q[2..4], &[0x01, 0x00], "recursion desired");
        assert_eq!(&q[12..n], b"\x07Example\x03COM\x00\x00\x01\x00\x01");
        for bad in [
            "",
            ".",
            "a..b",
            "a b",
            &"x".repeat(64),
            &["abc"; 70].join("."),
        ] {
            assert_eq!(build_query(&mut q, 1, bad), Err(DnsError::BadName), "{bad}");
        }
    }

    #[test]
    fn dns_good_answer() {
        let mut answers = a_record(&[0xC0, 0x0C], [93, 184, 216, 34]);
        answers.extend(a_record(&[0xC0, 0x0C], [93, 184, 216, 35]));
        let msg = response(7, OK, "example.com", 2, &answers);
        assert_eq!(
            parse_response(&msg, 7, "EXAMPLE.com."),
            Ok(vec![
                Ipv4Addr::new(93, 184, 216, 34),
                Ipv4Addr::new(93, 184, 216, 35)
            ])
        );
    }

    #[test]
    fn dns_truncated() {
        let answers = a_record(&[0xC0, 0x0C], [1, 2, 3, 4]);
        // The TC flag: refused, no TCP fallback.
        let msg = response(7, OK | 0x0200, "example.com", 1, &answers);
        assert_eq!(
            parse_response(&msg, 7, "example.com"),
            Err(DnsError::Truncated)
        );
        // Cut short anywhere: an error, never a panic or a partial answer.
        let msg = response(7, OK, "example.com", 1, &answers);
        for cut in 0..msg.len() {
            assert!(
                parse_response(&msg[..cut], 7, "example.com").is_err(),
                "{cut}"
            );
        }
        // Over 512 bytes.
        let mut big = msg.clone();
        big.resize(513, 0);
        assert!(parse_response(&big, 7, "example.com").is_err());
    }

    #[test]
    fn dns_wrong_id_and_wrong_question() {
        let answers = a_record(&[0xC0, 0x0C], [1, 2, 3, 4]);
        let msg = response(7, OK, "example.com", 1, &answers);
        assert_eq!(
            parse_response(&msg, 8, "example.com"),
            Err(DnsError::WrongId)
        );
        assert_eq!(
            parse_response(&msg, 7, "example.org"),
            Err(DnsError::Malformed("question does not match"))
        );
        // A query echoed back (QR clear) is not an answer.
        let msg = response(7, 0x0100, "example.com", 1, &answers);
        assert!(parse_response(&msg, 7, "example.com").is_err());
    }

    #[test]
    fn dns_compression_loops_are_refused() {
        // An answer whose owner name points at itself.
        let at = 12 + encode("example.com").len() + 4;
        let mut answers = vec![0xC0 | (at >> 8) as u8, at as u8];
        answers.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        let msg = response(7, OK, "example.com", 1, &answers);
        assert_eq!(
            parse_response(&msg, 7, "example.com"),
            Err(DnsError::Malformed("compression pointer loop"))
        );
        // Two names pointing at each other: the forward one is refused.
        let mut answers = vec![0xC0 | ((at + 2) >> 8) as u8, (at + 2) as u8];
        answers.extend_from_slice(&[0xC0 | (at >> 8) as u8, at as u8]);
        let msg = response(7, OK, "example.com", 1, &answers);
        assert!(parse_response(&msg, 7, "example.com").is_err());
    }

    #[test]
    fn dns_cname_chain_to_a() {
        // example.com CNAME a.cdn.net, a.cdn.net CNAME b.cdn.net, b.cdn.net A; plus an A for
        // a name outside the chain, which must be ignored.
        let mut answers = Vec::new();
        let cname = |owner: &[u8], target: &str| {
            let t = encode(target);
            let mut r = owner.to_vec();
            r.extend_from_slice(&[0, 5, 0, 1, 0, 0, 0, 60, 0, t.len() as u8]);
            r.extend_from_slice(&t);
            r
        };
        answers.extend(a_record(&encode("evil.example"), [6, 6, 6, 6]));
        answers.extend(cname(&[0xC0, 0x0C], "a.cdn.net"));
        answers.extend(cname(&encode("a.cdn.net"), "b.cdn.net"));
        answers.extend(a_record(&encode("B.cdn.net"), [1, 2, 3, 4]));
        let msg = response(9, OK, "example.com", 4, &answers);
        assert_eq!(
            parse_response(&msg, 9, "example.com"),
            Ok(vec![Ipv4Addr::new(1, 2, 3, 4)])
        );
        // The chain without its end: no answer.
        let mut answers = cname(&[0xC0, 0x0C], "a.cdn.net");
        answers.extend(a_record(&encode("evil.example"), [6, 6, 6, 6]));
        let msg = response(9, OK, "example.com", 2, &answers);
        assert_eq!(
            parse_response(&msg, 9, "example.com"),
            Err(DnsError::NoAnswers)
        );
        // A CNAME loop ends.
        let mut answers = cname(&[0xC0, 0x0C], "a.cdn.net");
        answers.extend(cname(&encode("a.cdn.net"), "example.com"));
        let msg = response(9, OK, "example.com", 2, &answers);
        assert!(parse_response(&msg, 9, "example.com").is_err());
    }

    #[test]
    fn dns_no_answers_and_errors() {
        let msg = response(3, OK, "example.com", 0, &[]);
        assert_eq!(
            parse_response(&msg, 3, "example.com"),
            Err(DnsError::NoAnswers)
        );
        let msg = response(3, 0x8183, "example.com", 0, &[]);
        assert_eq!(
            parse_response(&msg, 3, "example.com"),
            Err(DnsError::NoSuchName)
        );
        let msg = response(3, 0x8182, "example.com", 0, &[]);
        assert_eq!(
            parse_response(&msg, 3, "example.com"),
            Err(DnsError::Server(2))
        );
        // Only an AAAA record: no A.
        let mut aaaa = vec![0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16];
        aaaa.extend_from_slice(&[0; 16]);
        let msg = response(3, OK, "example.com", 1, &aaaa);
        assert_eq!(
            parse_response(&msg, 3, "example.com"),
            Err(DnsError::NoAnswers)
        );
        // More answers than the limit.
        let msg = response(3, OK, "example.com", 33, &[]);
        assert!(parse_response(&msg, 3, "example.com").is_err());
    }

    #[test]
    fn unbound_lane_is_the_default_route() {
        let lane = Lane::default();
        assert!(!lane.is_bound());
        assert_eq!(lane.label(), "");
        assert_eq!(lane.via(), Ok(None));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let s = lane
            .connect(listener.local_addr().unwrap(), Duration::from_secs(2))
            .unwrap();
        assert_eq!(s.peer_addr().unwrap(), listener.local_addr().unwrap());
        let got = lane
            .resolve("127.0.0.1", 9, Duration::from_secs(1))
            .unwrap();
        assert_eq!(got, vec!["127.0.0.1:9".parse().unwrap()]);
    }

    #[test]
    fn bound_connect_through_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let lane = loopback_lane(vec![]);
        assert!(lane.is_bound());
        assert_eq!(lane.label(), "test");
        let mut s = lane
            .connect(listener.local_addr().unwrap(), Duration::from_secs(2))
            .unwrap();
        assert_eq!(s.local_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
        let (mut far, _) = listener.accept().unwrap();
        use std::io::{Read, Write};
        s.write_all(b"ping").unwrap();
        let mut got = [0u8; 4];
        far.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
        // Blocking, as from `TcpStream::connect_timeout`.
        s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        assert!(s.read(&mut got).is_err());
        // A refused port is an error, not a hang.
        let closed = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        assert!(lane.connect(closed, Duration::from_secs(2)).is_err());
    }

    #[test]
    fn bound_lane_refuses_ipv6() {
        let lane = loopback_lane(vec![Ipv4Addr::LOCALHOST]);
        let e = lane
            .connect("[::1]:443".parse().unwrap(), Duration::from_secs(1))
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
        assert!(lane.resolve("::1", 443, Duration::from_secs(1)).is_err());
    }

    #[test]
    fn a_lane_that_is_down_never_connects() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let asked = Arc::new(AtomicU32::new(0));
        let a = asked.clone();
        let lane = Lane::bound("down", move || {
            a.fetch_add(1, Ordering::SeqCst);
            Err("modem detached".into())
        });
        assert!(lane.via().unwrap_err().contains("modem detached"));
        let e = lane
            .connect(listener.local_addr().unwrap(), Duration::from_secs(2))
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
        assert!(e.to_string().contains("lane down down"), "{e}");
        let e = lane
            .resolve("example.com", 443, Duration::from_secs(1))
            .unwrap_err();
        assert!(e.contains("modem detached"), "{e}");
        assert_eq!(asked.load(Ordering::SeqCst), 3);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "nothing reached the listener"
        );
        // An interface that does not exist is an error too.
        let lane = Lane::bound("gone", || {
            Ok(Via {
                ifname: "nosuch9".into(),
                addr: Ipv4Addr::LOCALHOST,
                dns: vec![],
            })
        });
        assert!(lane
            .connect(listener.local_addr().unwrap(), Duration::from_secs(2))
            .is_err());
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    /// Pinned to loopback, a public address is out of reach: the socket does not quietly
    /// leave by the default route instead.
    #[test]
    fn a_loopback_lane_cannot_reach_a_public_address() {
        let lane = loopback_lane(vec![]);
        let started = Instant::now();
        let e = lane
            .connect("1.1.1.1:443".parse().unwrap(), Duration::from_secs(3))
            .unwrap_err();
        eprintln!(
            "refused after {:?}: {e} ({:?})",
            started.elapsed(),
            e.kind()
        );
        // Even with the address unbound, the interface pin alone keeps it off the uplink.
        let pinned_only = Lane::bound("pin", || {
            Ok(Via {
                ifname: LOOPBACK.into(),
                addr: Ipv4Addr::UNSPECIFIED,
                dns: vec![],
            })
        });
        assert!(pinned_only
            .connect("1.1.1.1:443".parse().unwrap(), Duration::from_secs(3))
            .is_err());
        // And its DNS cannot go out either.
        let lane = loopback_lane(vec![Ipv4Addr::new(1, 1, 1, 1)]);
        assert!(lane
            .resolve("example.com", 443, Duration::from_secs(2))
            .is_err());
    }

    #[test]
    fn an_address_change_during_connect_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let calls = Arc::new(AtomicU32::new(0));
        let c = calls.clone();
        // The PPP link came back with a new address while the connect was under way.
        let lane = Lane::bound("flappy", move || {
            let n = c.fetch_add(1, Ordering::SeqCst);
            Ok(Via {
                ifname: LOOPBACK.into(),
                addr: if n == 0 {
                    Ipv4Addr::LOCALHOST
                } else {
                    Ipv4Addr::new(127, 0, 0, 2)
                },
                dns: vec![],
            })
        });
        let e = lane
            .connect(listener.local_addr().unwrap(), Duration::from_secs(2))
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
        assert!(e.to_string().contains("while connecting"), "{e}");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // The connection that was made is closed, not handed out.
        let (mut far, _) = listener.accept().unwrap();
        far.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut b = [0u8; 1];
        use std::io::Read;
        assert_eq!(far.read(&mut b).unwrap_or(0), 0);
        // The lane down after the connect: refused the same way.
        let calls = Arc::new(AtomicU32::new(0));
        let c = calls.clone();
        let lane = Lane::bound("dropped", move || {
            if c.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(Via {
                    ifname: LOOPBACK.into(),
                    addr: Ipv4Addr::LOCALHOST,
                    dns: vec![],
                })
            } else {
                Err("link lost".into())
            }
        });
        let e = lane
            .connect(listener.local_addr().unwrap(), Duration::from_secs(2))
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NetworkDown);
    }

    /// A DNS server on loopback: a stray datagram with the wrong ID first, then the answer.
    #[test]
    fn bound_resolve_end_to_end() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let answering = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let (n, from) = server.recv_from(&mut buf).unwrap();
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                let host = if n > 30 {
                    "nosuch.example"
                } else {
                    "example.com"
                };
                if host == "nosuch.example" {
                    let msg = response(id, 0x8183, host, 0, &[]);
                    server.send_to(&msg, from).unwrap();
                    continue;
                }
                let wrong = response(
                    id.wrapping_add(1),
                    OK,
                    host,
                    1,
                    &a_record(&[0xC0, 0x0C], [6, 6, 6, 6]),
                );
                server.send_to(&wrong, from).unwrap();
                let right = response(id, OK, host, 1, &a_record(&[0xC0, 0x0C], [9, 9, 9, 9]));
                server.send_to(&right, from).unwrap();
            }
        });
        let lane = loopback_lane(vec![Ipv4Addr::LOCALHOST]);
        let b = lane.bound.as_ref().unwrap();
        let got = resolve_bound(b, "example.com", 443, Duration::from_secs(3), port).unwrap();
        assert_eq!(got, vec!["9.9.9.9:443".parse().unwrap()]);
        let e = resolve_bound(b, "nosuch.example", 443, Duration::from_secs(3), port).unwrap_err();
        assert!(e.contains("no such name"), "{e}");
        answering.join().unwrap();
        // No server answering: the timeout bounds it.
        let started = Instant::now();
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = silent.local_addr().unwrap().port();
        let e = resolve_bound(b, "example.com", 443, Duration::from_millis(300), port).unwrap_err();
        assert!(e.contains("timed out"), "{e}");
        assert!(started.elapsed() < Duration::from_secs(2));
        // No DNS servers: an error, not the system resolver.
        let lane = loopback_lane(vec![]);
        assert!(lane
            .resolve("localhost", 443, Duration::from_secs(1))
            .unwrap_err()
            .contains("no DNS servers"));
    }
}
