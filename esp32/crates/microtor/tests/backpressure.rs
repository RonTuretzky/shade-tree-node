//! A real `Link` against a relay that stops reading while it keeps sending cells that each
//! provoke a reply, under the device's limits and the desktop's.
//!
//! The relay here is a TLS server (rustls) that speaks just enough of the link protocol:
//! VERSIONS, NETINFO, CREATED_FAST, then relay cells on several circuits that the node treats
//! as the service end of rendezvous circuits. On each it opens one stream the node accepts,
//! then floods BEGIN cells. The node queues up to eight per circuit and refuses the rest
//! with an END at once; a task per circuit takes the queued ones eight at a time and accepts
//! some (CONNECTED, then END when it drops them) and refuses the others (END), so replies
//! also come from tasks, in bursts. The relay reads nothing until the node's uplink has backed up,
//! then reads everything.
//!
//! The link must survive, every stream must get exactly one END and every accepted stream
//! its CONNECTED before it, and stream data must wait while the link is backed up.
//!
//! The test does not depend on the platform's socket buffer sizes: the relay keeps flooding
//! until the node is seen backed up (however much the kernels buffer), and asks for a small
//! receive buffer so that happens soon.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use microtor::cell::{
    build_relay, cmd, end_reason, parse_relay, relay, Cell, CircCrypto, HopCrypto, CELL_LEN,
    PAYLOAD_LEN,
};
use microtor::circuit::{connect_link_via, turn, Circuit, Core, Shared, Stream};
use microtor::crypto::{kdf_tor, CIRC_KEYS_LEN, HS_KEYS_LEN};
use microtor::net::{Lane, Via};
use microtor::rt::{set_limits, spawn, Executor, Limits};

/// BEGINs per circuit sent after the node is seen backed up, so replies keep coming while
/// it is.
const AFTER_BACKED_UP: u16 = 200;
/// Never more than this per circuit (the node must back up long before).
const MOST_PER_CIRCUIT: u16 = 30_000;

fn hs_keys(n: usize) -> [u8; HS_KEYS_LEN] {
    core::array::from_fn(|i| (i * 7 + n * 13 + 1) as u8)
}

/// The relay's half of a CREATE_FAST hop: the node's keys with the directions swapped.
fn mirror(keys: &[u8; CIRC_KEYS_LEN]) -> HopCrypto {
    let mut swapped = *keys;
    swapped[..20].copy_from_slice(&keys[20..40]);
    swapped[20..40].copy_from_slice(&keys[..20]);
    swapped[40..56].copy_from_slice(&keys[56..72]);
    swapped[56..72].copy_from_slice(&keys[40..56]);
    HopCrypto::relay_hop(&swapped)
}

/// Ask for a small socket buffer (the kernel may round it up; that only makes the flood
/// longer, see the module comment).
#[cfg(unix)]
fn small_buffer(fd: std::os::fd::RawFd, option: libc::c_int) {
    let size: libc::c_int = 16 * 1024;
    // SAFETY: a valid socket, and a pointer to an int of the size passed.
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            option,
            (&size as *const libc::c_int).cast(),
            core::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(r, 0, "setsockopt");
}

/// A TLS connection over a non-blocking socket, driven by hand.
struct Peer {
    tls: rustls::ServerConnection,
    sock: TcpStream,
    plain: Vec<u8>,
}

impl Peer {
    /// Move TLS bytes both ways as far as the socket allows. Reading is optional: a relay
    /// that has stopped reading.
    fn pump(&mut self, read: bool) {
        while self.tls.wants_write() {
            match self.tls.write_tls(&mut self.sock) {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => panic!("peer write: {e}"),
            }
        }
        if !read {
            return;
        }
        loop {
            match self.tls.read_tls(&mut self.sock) {
                Ok(0) => panic!("node closed the link"),
                Ok(_) => {
                    self.tls.process_new_packets().expect("TLS from the node");
                    let mut buf = [0u8; 8192];
                    loop {
                        match self.tls.reader().read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => self.plain.extend_from_slice(&buf[..n]),
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(e) => panic!("peer read: {e}"),
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => panic!("peer read: {e}"),
            }
        }
    }

    /// Wait for `n` plaintext bytes and take them.
    fn take(&mut self, n: usize) -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.plain.len() < n {
            assert!(
                Instant::now() < deadline,
                "peer timed out waiting for {n} bytes"
            );
            self.pump(true);
            std::thread::sleep(Duration::from_millis(1));
        }
        self.plain.drain(..n).collect()
    }

    fn send(&mut self, bytes: &[u8]) {
        self.tls.writer().write_all(bytes).unwrap();
    }

    fn send_cell(&mut self, cell: &Cell) {
        let mut buf = [0u8; CELL_LEN];
        cell.encode(&mut buf);
        self.send(&buf);
    }
}

fn tls_config() -> Arc<rustls::ServerConfig> {
    let cert =
        rustls::pki_types::CertificateDer::from(include_bytes!("data/relay-cert.der").to_vec());
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        include_bytes!("data/relay-key.der").to_vec().into(),
    );
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    Arc::new(config)
}

/// Shared between the test and the relay thread.
struct Signals {
    /// The test saw the node's outbox back up.
    backed_up: AtomicBool,
    /// The test wants the relay to read again.
    read_again: AtomicBool,
}

/// What the relay saw on one circuit, in arrival order: `(command, stream id)`.
type Seen = HashMap<u32, Vec<(u8, u16)>>;

fn relay(
    listener: TcpListener,
    circuits: usize,
    go: mpsc::Receiver<()>,
    signals: Arc<Signals>,
) -> (Seen, HashMap<u32, u16>, Peer) {
    let (sock, _) = listener.accept().unwrap();
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        small_buffer(sock.as_raw_fd(), libc::SO_RCVBUF);
    }
    sock.set_nonblocking(true).unwrap();
    let mut tls = rustls::ServerConnection::new(tls_config()).unwrap();
    // The flood is queued up front; the socket decides when it goes.
    tls.set_buffer_limit(None);
    let mut peer = Peer {
        tls,
        sock,
        plain: Vec::new(),
    };

    // VERSIONS (2-byte circuit ids), then NETINFO with 4-byte ids.
    let header = peer.take(5);
    assert_eq!(header[2], cmd::VERSIONS);
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    peer.take(len);
    peer.send(&[0, 0, cmd::VERSIONS, 0, 2, 0, 4]);
    let mut netinfo = Cell::new(0, cmd::NETINFO);
    netinfo.payload[4] = 4;
    netinfo.payload[5] = 4;
    netinfo.payload[6..10].copy_from_slice(&[127, 0, 0, 1]);
    peer.send_cell(&netinfo);
    let theirs = peer.take(CELL_LEN);
    assert_eq!(theirs[4], cmd::NETINFO);

    // One CREATE_FAST per circuit: KDF-TOR over X | Y, keys as the node arranges them.
    let mut crypto: HashMap<u32, CircCrypto> = HashMap::new();
    let mut order = Vec::new();
    for n in 0..circuits {
        let create = peer.take(CELL_LEN);
        assert_eq!(create[4], cmd::CREATE_FAST);
        let circ_id = u32::from_be_bytes(create[..4].try_into().unwrap());
        let y = [0x5a ^ n as u8; 20];
        let mut k0 = [0u8; 40];
        k0[..20].copy_from_slice(&create[5..25]);
        k0[20..].copy_from_slice(&y);
        let mut k = [0u8; CIRC_KEYS_LEN];
        kdf_tor(&k0, &mut k);
        let mut reply = Cell::new(circ_id, cmd::CREATED_FAST);
        reply.payload[..20].copy_from_slice(&y);
        reply.payload[20..40].copy_from_slice(&k[..20]);
        peer.send_cell(&reply);
        let mut keys = [0u8; CIRC_KEYS_LEN];
        keys[..72].copy_from_slice(&k[20..]);
        keys[72..].copy_from_slice(&k[..20]);
        let mut c = CircCrypto::default();
        c.try_push(mirror(&keys)).unwrap();
        c.try_push(HopCrypto::onion_hop(&hs_keys(n), false).unwrap())
            .unwrap();
        crypto.insert(circ_id, c);
        order.push(circ_id);
    }
    let wait_for_go = |peer: &mut Peer| loop {
        match go.try_recv() {
            Ok(()) => break,
            Err(mpsc::TryRecvError::Empty) => {
                peer.pump(true);
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("test gave up: {e}"),
        }
    };
    let begin = |peer: &mut Peer, crypto: &mut HashMap<u32, CircCrypto>, circ: u32, id: u16| {
        let mut cell = Cell::new(circ, cmd::RELAY);
        build_relay(&mut cell.payload, relay::BEGIN, id, b":80\0");
        crypto
            .get_mut(&circ)
            .unwrap()
            .encrypt_outbound(1, &mut cell.payload);
        peer.send_cell(&cell);
    };
    wait_for_go(&mut peer);

    // The flood: round after round over every circuit, reading nothing, until the node has
    // been seen backed up and some more.
    let mut sent: HashMap<u32, u16> = order.iter().map(|c| (*c, 0)).collect();
    let mut after = 0u16;
    let mut seen: Seen = HashMap::new();
    while after < AFTER_BACKED_UP {
        for &circ in &order {
            let id = sent[&circ] + 1;
            assert!(id < MOST_PER_CIRCUIT, "the node never backed up");
            begin(&mut peer, &mut crypto, circ, id);
            sent.insert(circ, id);
        }
        if signals.backed_up.load(Ordering::Relaxed) {
            after += 1;
        }
        peer.pump(false);
    }

    // Wait for the test to let the relay read, then take every reply.
    // Every stream but each circuit's long-lived first one ends.
    let expected: usize = sent.values().map(|n| usize::from(*n)).sum::<usize>() - circuits;
    let mut ends = 0usize;
    let deadline = Instant::now() + Duration::from_secs(120);
    while ends < expected {
        assert!(
            Instant::now() < deadline,
            "only {ends} of {expected} ENDs arrived"
        );
        let reading = signals.read_again.load(Ordering::Relaxed);
        peer.pump(reading);
        while peer.plain.len() >= CELL_LEN {
            let raw: Vec<u8> = peer.plain.drain(..CELL_LEN).collect();
            if raw[4] != cmd::RELAY {
                continue;
            }
            let circ = u32::from_be_bytes(raw[..4].try_into().unwrap());
            let mut payload: [u8; PAYLOAD_LEN] = raw[5..].try_into().unwrap();
            let (hop, _) = crypto
                .get_mut(&circ)
                .expect("a known circuit")
                .decrypt_inbound(&mut payload)
                .expect("a relay cell the relay can read");
            assert_eq!(hop, 1);
            let (command, stream_id, _) = parse_relay(&payload).unwrap();
            assert!(
                command == relay::CONNECTED || command == relay::END,
                "unexpected relay command {command}"
            );
            if command == relay::END {
                ends += 1;
            }
            seen.entry(circ).or_default().push((command, stream_id));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    (seen, sent, peer)
}

fn flood(limits: Limits, circuits: usize, lane: Lane) {
    set_limits(limits);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    // Accepted sockets start with the listener's buffer size (and take it into their window).
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        small_buffer(listener.as_raw_fd(), libc::SO_RCVBUF);
    }
    let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let (go_tx, go) = mpsc::channel();
    let signals = Arc::new(Signals {
        backed_up: AtomicBool::new(false),
        read_again: AtomicBool::new(false),
    });
    let relay_thread = {
        let signals = signals.clone();
        std::thread::spawn(move || relay(listener, circuits, go, signals))
    };

    let core: Shared = Core::new();
    let link = connect_link_via(
        &core,
        &lane,
        SocketAddrV4::new(*addr.ip(), addr.port()),
        Duration::from_secs(5),
    )
    .unwrap();
    let mut exec = Executor::new();
    // Per circuit: a long-lived accepted stream to send on, and a task answering every
    // other queued BEGIN, accepting one in three (CONNECTED, then END when dropped) and
    // refusing the rest (END).
    let streams: Rc<RefCell<Vec<Stream>>> = Default::default();
    let ready = Rc::new(RefCell::new(0usize));
    for n in 0..circuits {
        let (core, streams, ready) = (core.clone(), streams.clone(), ready.clone());
        spawn(async move {
            let circ = Circuit::create_fast(&core, link).await.unwrap();
            circ.add_onion_hop(&hs_keys(n), true).unwrap();
            *ready.borrow_mut() += 1;
            let first = circ.next_begin().await.unwrap();
            streams.borrow_mut().push(first.accept().unwrap());
            // Answer queued BEGINs eight at a time, as a slow handler would: a burst of task
            // replies in one turn.
            let mut held = Vec::new();
            let mut count = 0u32;
            loop {
                // What is held is answered after a quiet moment too, so the last few are.
                match microtor::rt::timeout(Duration::from_millis(300), "begin", circ.next_begin())
                    .await
                {
                    Ok(pending) => {
                        held.push(pending);
                        if held.len() < 8 {
                            continue;
                        }
                    }
                    // A quiet moment on a circuit still open; a closed one ends the task,
                    // whatever its close reason (a timeout reason would answer every wait).
                    Err(microtor::Error::Timeout(_)) if circ.check().is_err() => return,
                    Err(microtor::Error::Timeout(_)) if !held.is_empty() => {}
                    Err(microtor::Error::Timeout(_)) => continue,
                    Err(_) => return,
                }
                for pending in held.drain(..) {
                    if count.is_multiple_of(3) {
                        drop(pending.accept().unwrap());
                    } else {
                        pending.reject(end_reason::RESOURCELIMIT);
                    }
                    count += 1;
                }
            }
        });
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while *ready.borrow() < circuits {
        assert!(Instant::now() < deadline, "circuits not built");
        turn(&core, &mut exec);
    }
    go_tx.send(()).unwrap();

    // Run the loop while the relay floods without reading, until well after the link has
    // backed up.
    let mut refused_while_backed_up = false;
    let mut most = 0usize;
    let mut backed_up_at: Option<Instant> = None;
    let started = Instant::now();
    loop {
        turn(&core, &mut exec);
        let (queued, congested, backlogged) = {
            let c = core.borrow();
            let l = c
                .link(link)
                .expect("the link survives a relay that stops reading");
            (l.queued(), l.congested(), l.backlogged())
        };
        most = most.max(queued);
        if backlogged && backed_up_at.is_none() {
            backed_up_at = Some(Instant::now());
            signals.backed_up.store(true, Ordering::Relaxed);
        }
        if congested {
            let s = streams.borrow();
            if !s.is_empty() && s.iter().all(|s| !s.can_send().unwrap()) {
                refused_while_backed_up = true;
            }
        }
        if backed_up_at.is_some_and(|at| at.elapsed() > Duration::from_secs(2)) {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the uplink never backed up ({most} bytes queued at most)"
        );
    }
    eprintln!("{circuits} circuits: outbox peaked at {most} bytes");
    assert!(
        refused_while_backed_up,
        "stream data must wait while the link is backed up"
    );

    // The relay reads again: everything drains.
    signals.read_again.store(true, Ordering::Relaxed);
    while !relay_thread.is_finished() {
        turn(&core, &mut exec);
        assert!(
            core.borrow().link_alive(link),
            "link dropped while draining"
        );
    }
    let (seen, sent, _peer) = relay_thread.join().unwrap();
    for (circ, last) in sent {
        let events = &seen[&circ];
        let mut ended = HashMap::new();
        let mut connected = HashMap::new();
        for (i, (command, id)) in events.iter().enumerate() {
            let map = if *command == relay::END {
                &mut ended
            } else {
                &mut connected
            };
            assert!(map.insert(*id, i).is_none(), "stream {id} answered twice");
        }
        // Stream 1 is the long-lived one: CONNECTED, no END yet.
        assert!(connected.contains_key(&1) && !ended.contains_key(&1));
        for id in 2..=last {
            let end = ended
                .get(&id)
                .unwrap_or_else(|| panic!("stream {id} on {circ:08x} never ended"));
            if let Some(c) = connected.get(&id) {
                assert!(c < end, "stream {id}: END before CONNECTED");
            }
        }
        assert_eq!(
            ended.len(),
            usize::from(last) - 1,
            "ENDs for unknown streams"
        );
    }
    for _ in 0..100 {
        turn(&core, &mut exec);
    }
    assert!(core.borrow().link_alive(link));
    assert_eq!(core.borrow().link(link).unwrap().queued(), 0);
    assert!(
        streams.borrow().iter().all(|s| s.can_send().unwrap()),
        "streams take data again once the link drains"
    );
}

/// The device: 16 cells a turn, four rendezvous circuits.
#[test]
fn a_flood_does_not_cost_the_link_with_device_limits() {
    flood(Limits::SMALL, 4, Lane::unbound());
}

/// A desktop: 64 cells a turn, six circuits.
#[test]
fn a_flood_does_not_cost_the_link_with_desktop_limits() {
    flood(Limits::DESKTOP, 6, Lane::unbound());
}

/// The device's limits again, the link on a lane pinned to the loopback interface: the TLS
/// and link handshakes and the whole flood go through a bound socket.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn a_flood_through_a_bound_lane() {
    let ifname = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let lane = Lane::bound("loopback", move || {
        Ok(Via {
            ifname: ifname.into(),
            addr: std::net::Ipv4Addr::LOCALHOST,
            dns: Vec::new(),
        })
    });
    flood(Limits::SMALL, 4, lane);
}
