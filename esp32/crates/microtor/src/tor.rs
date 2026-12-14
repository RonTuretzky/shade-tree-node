//! The client: one guard link, the current network view, and circuits on demand.

use std::cell::RefCell;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::bootstrap_data::{AUTHORITIES, FALLBACKS};
use crate::circuit::{connect_link_via, Circuit, Core, RelayInfo, Shared};
use crate::crypto::rand_u32;
use crate::dir::{AuthCert, ConsensusMeta, Inflater};
use crate::net::Lane;
use crate::netdir::DirTurn;
use crate::netdir::{
    clock_is_plausible, fetch_certs, fetch_netdir, set_clock, NetDir, RingQuery, Scratch,
};
use crate::rt::{sleep, spawn, timeout};
use crate::{Error, Result};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// The longest one guard search may block the event loop connecting (two whole connect
/// timeouts). It tried the guard in use and then eight candidates at 8 s each, 72 s.
const GUARD_SEARCH_BUDGET: Duration = Duration::from_secs(16);
/// After a guard search that reached no guard, how long further calls fail at once rather
/// than block the loop again: three introduction points, the spare and the uploads each
/// asking in turn would otherwise keep it blocked for as long as the network is out.
const GUARD_SEARCH_PAUSE: Duration = Duration::from_secs(10);
/// The shortest connect worth starting with what is left of the budget.
const GUARD_CONNECT_MIN: Duration = Duration::from_secs(1);
const NO_GUARD: Error = Error::Unavailable("no guard reachable");
const BUILD_TIMEOUT: Duration = Duration::from_secs(60);
const BOOTSTRAP_ATTEMPTS: usize = 16;
/// A spare circuit is replaced after this long, used or not.
const SPARE_MAX_AGE: Duration = Duration::from_secs(10 * 60);
const SPARE_BUILD_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a bound lane's interface is looked at while its guard link is in use.
const LANE_CHECK: Duration = Duration::from_secs(1);

/// A two-hop circuit built ahead of time: guard and a middle relay, waiting for its last hop.
struct Spare {
    circ: Circuit,
    link: usize,
    guard: [u8; 20],
    middle: [u8; 20],
    built: Instant,
}

struct Guard {
    link: usize,
    info: RelayInfo,
}

/// The link to a directory mirror that one bootstrap refresh uses, closed when the refresh
/// ends however it ends. A CREATE_FAST that failed used to return before the link was closed,
/// leaving it and its 21 KB of buffers open for good, one more for every failed attempt; so
/// would a refresh dropped part way.
struct MirrorLink<'a> {
    core: &'a Shared,
    id: usize,
}

impl Drop for MirrorLink<'_> {
    fn drop(&mut self) {
        self.core
            .borrow_mut()
            .drop_link(self.id, Error::Closed(crate::cell::end_reason::DONE));
    }
}

struct Inner {
    netdir: Option<Rc<NetDir>>,
    certs: Rc<Vec<AuthCert>>,
    guard: Option<Guard>,
    scratch: Option<Box<dyn Scratch>>,
    guard_seed: [u8; 32],
    /// Answers to the ring queries of the last refresh: `(target, directories)`.
    ring: Vec<([u8; 32], Vec<RelayInfo>)>,
    /// Our address as relays report it.
    observed_addr: Option<Ipv4Addr>,
    spare: Option<Spare>,
    keeping_spare: bool,
    /// No spare circuit is built before this (set when its memory was asked back).
    spare_after: Option<Instant>,
    /// When a bound lane's interface was last looked at (see [`Tor::lane_lost`]).
    lane_checked: Option<Instant>,
    /// No guard search before this (set when one reached no guard).
    guard_search_after: Option<Instant>,
    /// How many times the transport has been reset (see [`Tor::transport_resets`]).
    transport_resets: u64,
}

/// A handle to the client; cheap to clone, single-threaded.
#[derive(Clone)]
pub struct Tor {
    core: Shared,
    inner: Rc<RefCell<Inner>>,
    /// Every link this client opens goes through it.
    lane: Lane,
}

impl Tor {
    /// `guard_seed` should be random and persistent: it keeps the guard choice stable across
    /// restarts. `scratch` holds one refresh worth of relay records (64 bytes per HSDir).
    pub fn new(scratch: Box<dyn Scratch>, guard_seed: [u8; 32]) -> Self {
        Self::with_lane(scratch, guard_seed, Lane::unbound())
    }

    /// [`Tor::new`] whose guard, relay and directory links all go through `lane`. While a
    /// bound lane is down no link is opened, and the guard link it had is dropped, with every
    /// circuit on it: this client is off the network until its own interface is back.
    pub fn with_lane(scratch: Box<dyn Scratch>, guard_seed: [u8; 32], lane: Lane) -> Self {
        Self {
            lane,
            core: Core::new(),
            inner: Rc::new(RefCell::new(Inner {
                netdir: None,
                certs: Rc::new(Vec::new()),
                guard: None,
                scratch: Some(scratch),
                guard_seed,
                ring: Vec::new(),
                observed_addr: None,
                spare: None,
                keeping_spare: false,
                spare_after: None,
                lane_checked: None,
                guard_search_after: None,
                transport_resets: 0,
            })),
        }
    }

    pub fn lane(&self) -> &Lane {
        &self.lane
    }

    /// Why a bound lane cannot carry links now (its interface is down), if it cannot.
    fn lane_down(&self) -> Option<String> {
        if !self.lane.is_bound() {
            return None;
        }
        self.lane.via().err()
    }

    /// Whether the link `link_addr` was made from has been lost to its lane: the interface is
    /// down, or came back with another address (a PPP reconnect), so the socket is dead or
    /// would leave the wrong way. Looks at most once per [`LANE_CHECK`]; never on an unbound
    /// lane.
    fn lane_lost(&self, link_addr: Option<Ipv4Addr>) -> Option<String> {
        if !self.lane.is_bound() {
            return None;
        }
        {
            let mut inner = self.inner.borrow_mut();
            if inner
                .lane_checked
                .is_some_and(|at| at.elapsed() < LANE_CHECK)
            {
                return None;
            }
            inner.lane_checked = Some(Instant::now());
        }
        match self.lane.via() {
            Err(e) => Some(e),
            Ok(Some(via)) if link_addr != Some(via.addr) => Some(format!(
                "lane {} now has {} {}",
                self.lane.label(),
                via.ifname,
                via.addr
            )),
            Ok(_) => None,
        }
    }

    pub fn core(&self) -> &Shared {
        &self.core
    }

    /// The network under every link is gone (the station lost its Wi-Fi): drop every link,
    /// so every circuit fails now rather than when TCP gives up, minutes later or never.
    /// The consensus and the guard choice stay: the next circuit tries the same guard first,
    /// and keeps it unless another candidate answers when it does not (see
    /// [`Tor::ensure_guard_within`]). The onion service then rebuilds its introduction points
    /// and publishes again.
    pub fn reset_transport(&self) {
        self.core.borrow_mut().close_links();
        let mut inner = self.inner.borrow_mut();
        inner.observed_addr = None;
        inner.spare = None;
        // A search that failed on the old network says nothing about the new one.
        inner.guard_search_after = None;
        inner.transport_resets += 1;
    }

    /// How many times [`Tor::reset_transport`] has run: what was set up over the network
    /// before the last one (introduction points, a published descriptor) is gone.
    pub fn transport_resets(&self) -> u64 {
        self.inner.borrow().transport_resets
    }

    pub fn netdir(&self) -> Result<Rc<NetDir>> {
        self.inner
            .borrow()
            .netdir
            .clone()
            .ok_or(Error::Unavailable("no consensus yet"))
    }

    pub fn observed_addr(&self) -> Option<Ipv4Addr> {
        self.inner.borrow().observed_addr
    }

    pub fn guard(&self) -> Option<RelayInfo> {
        self.inner.borrow().guard.as_ref().map(|g| g.info.clone())
    }

    /// The directories found for a ring target at the last refresh.
    pub fn hsdirs_for(&self, target: &[u8; 32]) -> Vec<RelayInfo> {
        self.inner
            .borrow()
            .ring
            .iter()
            .find(|(t, _)| t == target)
            .map(|(_, relays)| relays.clone())
            .unwrap_or_default()
    }

    fn guard_alive(&self) -> Option<(usize, RelayInfo)> {
        let (link, info) = {
            let inner = self.inner.borrow();
            let guard = inner.guard.as_ref()?;
            (guard.link, guard.info.clone())
        };
        if !self.core.borrow().link_alive(link) {
            return None;
        }
        if self.lane.is_bound() {
            let link_addr = self.core.borrow().link(link).and_then(|l| l.lane_addr);
            if let Some(why) = self.lane_lost(link_addr) {
                // The network under every link of this lane is gone, as when a station
                // loses its Wi-Fi: the same reset, so the service counts as unpublished until
                // a descriptor built on the new link has landed.
                log::warn!("lane lost, every link dropped: {why}");
                self.reset_transport();
                return None;
            }
        }
        Some((link, info))
    }

    /// Drop the link to the guard, as if it had failed: its circuits close and the next use
    /// connects again. A diagnostic (the console's `link-drop` in a diagnostics build), to see
    /// a link rebuilt when memory is short.
    pub fn drop_guard_link(&self) {
        if let Some((link, _)) = self.guard_alive() {
            self.core
                .borrow_mut()
                .drop_link(link, Error::Closed(crate::cell::end_reason::DONE));
        }
    }

    /// Connect to some directory mirror for the very first fetch.
    fn bootstrap_link(&self) -> Result<usize> {
        if let Some(why) = self.lane_down() {
            log::info!("no directory mirror tried: {why}");
            return Err(Error::Unavailable("lane down"));
        }
        for attempt in 0..BOOTSTRAP_ATTEMPTS {
            // Mirrors first; the authorities only when several mirrors in a row failed.
            let addr = if attempt < BOOTSTRAP_ATTEMPTS - 4 {
                let f = &FALLBACKS[rand_u32() as usize % FALLBACKS.len()];
                SocketAddrV4::new(Ipv4Addr::from(f.ip), f.or_port)
            } else {
                let a = &AUTHORITIES[rand_u32() as usize % AUTHORITIES.len()];
                SocketAddrV4::new(Ipv4Addr::from(a.ip), a.or_port)
            };
            match connect_link_via(&self.core, &self.lane, addr, CONNECT_TIMEOUT) {
                Ok(link) => {
                    self.note_link(link);
                    log::info!("bootstrapping through {addr}");
                    return Ok(link);
                }
                Err(e) => log::debug!("directory mirror {addr}: {e}"),
            }
        }
        Err(Error::Unavailable("no directory mirror reachable"))
    }

    fn note_link(&self, link: usize) {
        let core = self.core.borrow();
        let Some(l) = core.link(link) else { return };
        if !clock_is_plausible() && l.peer_time > 1_735_689_600 {
            log::info!("no clock; taking the time from the relay ({})", l.peer_time);
            set_clock(u64::from(l.peer_time));
        }
        if let Some(addr) = l.observed_addr {
            self.inner.borrow_mut().observed_addr = Some(addr);
        }
    }

    /// Make sure there is a live link to a guard; connects if needed (see
    /// [`Tor::ensure_guard_within`]).
    fn ensure_guard(&self) -> Result<(usize, RelayInfo)> {
        self.ensure_guard_within(GUARD_SEARCH_BUDGET, CONNECT_TIMEOUT)
    }

    /// [`Tor::ensure_guard`] with its bounds: `budget` for the whole search, `per_guard` for
    /// one TCP connect. Connecting blocks the event loop, so the search stops once its budget
    /// is spent; a search that reached no guard is not repeated for [`GUARD_SEARCH_PAUSE`],
    /// and calls meanwhile fail at once. The guard in use stays the guard: it is tried first,
    /// and it is replaced only by a candidate that answers when it does not. A search in which
    /// nothing answers (the access point back before the network behind it, say) keeps it.
    fn ensure_guard_within(
        &self,
        budget: Duration,
        per_guard: Duration,
    ) -> Result<(usize, RelayInfo)> {
        if let Some(alive) = self.guard_alive() {
            return Ok(alive);
        }
        if self
            .inner
            .borrow()
            .guard_search_after
            .is_some_and(|t| Instant::now() < t)
        {
            return Err(NO_GUARD);
        }
        let netdir = self.netdir()?;
        // A lane that is down would fail every candidate in turn; say so once instead.
        if let Some(why) = self.lane_down() {
            log::info!("guard link not rebuilt: {why}");
            return Err(Error::Unavailable("lane down"));
        }
        let previous = self.guard();
        // The guard in use first, then the other candidates in their stable order.
        let candidates = previous.iter().chain(
            netdir
                .guards
                .iter()
                .filter(|g| previous.as_ref().is_none_or(|p| p.rsa_id != g.rsa_id)),
        );
        let started = Instant::now();
        let mut tried = 0;
        for info in candidates {
            let Some(limit) = connect_limit(started + budget, Instant::now(), per_guard) else {
                break;
            };
            tried += 1;
            match connect_link_via(&self.core, &self.lane, info.addr, limit) {
                Ok(link) => {
                    self.note_link(link);
                    log::info!("guard link up: {}", info.addr);
                    let mut inner = self.inner.borrow_mut();
                    inner.guard = Some(Guard {
                        link,
                        info: info.clone(),
                    });
                    inner.guard_search_after = None;
                    return Ok((link, info.clone()));
                }
                // Short of memory here, not a guard that does not answer: trying the other
                // candidates would only connect to guards this node does not use.
                Err(e) if e == crate::util::OUT_OF_MEMORY => {
                    log::info!("guard link not rebuilt: {e}");
                    return Err(e);
                }
                Err(e) => log::info!("guard {} unreachable: {e}", info.addr),
            }
        }
        log::info!(
            "no guard answered ({tried} tried in {} ms){}; not trying again for {} s",
            started.elapsed().as_millis(),
            if previous.is_some() {
                ", the guard in use stays first"
            } else {
                ""
            },
            GUARD_SEARCH_PAUSE.as_secs()
        );
        self.inner.borrow_mut().guard_search_after = Some(Instant::now() + GUARD_SEARCH_PAUSE);
        Err(NO_GUARD)
    }

    /// Fetch a fresh consensus and answer ring queries. The first call bootstraps through a
    /// directory mirror; later calls go through the guard. Inflates with an inflater of its
    /// own if one can be had (see [`Inflater::try_new`]); a caller that manages the memory
    /// itself uses [`Tor::refresh_with`].
    pub async fn refresh(
        &self,
        make_queries: &mut dyn FnMut(&ConsensusMeta) -> Vec<RingQuery>,
    ) -> Result<()> {
        let mut turn = DirTurn {
            inflater: Inflater::try_new().ok(),
            ..Default::default()
        };
        self.refresh_with(make_queries, &mut turn).await
    }

    /// [`Tor::refresh`] with what the caller took for it: an inflater, or none (then every
    /// document is fetched uncompressed), and the background slot (see [`DirTurn`]). The
    /// inflater is used for every document of the refresh and may be let go part way.
    pub async fn refresh_with(
        &self,
        make_queries: &mut dyn FnMut(&ConsensusMeta) -> Vec<RingQuery>,
        turn: &mut DirTurn,
    ) -> Result<()> {
        let mirror;
        let circ = match self.guard_alive() {
            Some((link, guard)) => {
                mirror = None;
                Circuit::create(&self.core, link, &guard).await?
            }
            None => {
                let link = self.bootstrap_link()?;
                mirror = Some(MirrorLink {
                    core: &self.core,
                    id: link,
                });
                Circuit::create_fast(&self.core, link).await?
            }
        };
        let result = self.refresh_over(&circ, make_queries, turn).await;
        drop(circ);
        if mirror.is_some() {
            // Let the DESTROY go out, then close the mirror link.
            crate::rt::yield_now().await;
        }
        drop(mirror);
        result?;
        // The new consensus is installed: the refresh has succeeded. A guard link that cannot
        // be rebuilt now is the next circuit's problem, which retries it; reporting the
        // refresh as failed would only have its retries refused as not newer.
        if let Err(e) = self.ensure_guard() {
            log::info!("consensus refreshed, but no guard link yet: {e}");
        }
        Ok(())
    }

    async fn refresh_over(
        &self,
        circ: &Circuit,
        make_queries: &mut dyn FnMut(&ConsensusMeta) -> Vec<RingQuery>,
        turn: &mut DirTurn,
    ) -> Result<()> {
        if self.inner.borrow().certs.is_empty() {
            let certs = fetch_certs(circ, turn).await?;
            self.inner.borrow_mut().certs = Rc::new(certs);
        }
        let mut scratch = self
            .inner
            .borrow_mut()
            .scratch
            .take()
            .ok_or(Error::Unavailable("a refresh is already running"))?;
        let seed = self.inner.borrow().guard_seed;
        let mut attempt = 0;
        let result = loop {
            let certs = self.inner.borrow().certs.clone();
            let r = fetch_netdir(circ, &certs, scratch.as_mut(), &seed, make_queries, turn).await;
            match r {
                // An authority rotated its signing key: fetch certificates again, once.
                Err(Error::Proto("too few authority signatures on consensus")) if attempt == 0 => {
                    attempt += 1;
                    match fetch_certs(circ, turn).await {
                        Ok(certs) => self.inner.borrow_mut().certs = Rc::new(certs),
                        Err(e) => break Err(e),
                    }
                }
                other => break other,
            }
        };
        let mut inner = self.inner.borrow_mut();
        inner.scratch = Some(scratch);
        let (netdir, queries) = result?;
        inner.netdir = Some(Rc::new(netdir));
        inner.ring = queries
            .iter()
            .map(|q| (q.target, q.relays().cloned().collect()))
            .collect();
        Ok(())
    }

    /// A one-hop circuit to the guard, for directory requests.
    pub async fn dir_circuit(&self) -> Result<Circuit> {
        let (link, guard) = self.ensure_guard()?;
        timeout(
            BUILD_TIMEOUT,
            "directory circuit",
            Circuit::create(&self.core, link, &guard),
        )
        .await
    }

    /// A three-hop circuit ending at `target`: guard, a random middle, target.
    pub async fn circuit_to(&self, target: &RelayInfo) -> Result<Circuit> {
        self.circuit_to_within(target, BUILD_TIMEOUT).await
    }

    /// [`Tor::circuit_to`] with the caller's bound on the whole build. A relay that does not
    /// answer an extend otherwise holds the build for the full step timeout.
    pub async fn circuit_to_within(&self, target: &RelayInfo, limit: Duration) -> Result<Circuit> {
        let (link, guard) = self.ensure_guard()?;
        let netdir = self.netdir()?;
        let middle = netdir.pick(&[&guard, target])?;
        let path = [guard, middle, target.clone()];
        timeout(
            limit,
            "circuit build",
            Circuit::build(&self.core, link, &path),
        )
        .await
    }

    /// Keep one two-hop circuit built ahead of time, for [`Tor::spare_to`]. Each handshake
    /// is three curve operations, which is most of what a circuit costs on a small
    /// processor; with two hops already done, reaching a relay named by a peer takes one
    /// handshake instead of three. Costs one idle circuit of memory. Call once.
    pub fn keep_spare(&self) {
        if std::mem::replace(&mut self.inner.borrow_mut().keeping_spare, true) {
            return;
        }
        let tor = self.clone();
        spawn(async move {
            loop {
                sleep(Duration::from_millis(500)).await;
                let paused = tor
                    .inner
                    .borrow()
                    .spare_after
                    .is_some_and(|t| Instant::now() < t);
                if paused {
                    continue;
                }
                let Some((link, guard)) = tor.guard_alive() else {
                    tor.inner.borrow_mut().spare = None;
                    continue;
                };
                let fresh = tor.inner.borrow().spare.as_ref().is_some_and(|s| {
                    s.link == link && s.built.elapsed() < SPARE_MAX_AGE && s.circ.check().is_ok()
                });
                if fresh {
                    continue;
                }
                tor.inner.borrow_mut().spare = None;
                let Ok(netdir) = tor.netdir() else { continue };
                let Ok(middle) = netdir.pick(&[&guard]) else {
                    continue;
                };
                let path = [guard, middle];
                let built = timeout(
                    SPARE_BUILD_TIMEOUT,
                    "spare circuit",
                    Circuit::build(&tor.core, link, &path),
                )
                .await;
                match built {
                    Ok(circ) => {
                        tor.inner.borrow_mut().spare = Some(Spare {
                            circ,
                            link,
                            guard: path[0].rsa_id,
                            middle: path[1].rsa_id,
                            built: Instant::now(),
                        });
                    }
                    Err(e) => {
                        log::debug!("spare circuit: {e}");
                        sleep(Duration::from_secs(5)).await;
                    }
                }
            }
        });
    }

    /// Give the spare circuit's memory back and build no other for `pause`.
    pub fn release_spare(&self, pause: Duration) {
        let mut inner = self.inner.borrow_mut();
        inner.spare = None;
        inner.spare_after = Some(Instant::now() + pause);
    }

    /// Finish the spare circuit at `target`. `None` when there is no spare to use (none
    /// built yet, or `target` is already on it); the caller then builds a circuit as usual.
    pub async fn spare_to(&self, target: &RelayInfo, limit: Duration) -> Option<Result<Circuit>> {
        let spare = {
            let mut inner = self.inner.borrow_mut();
            let usable = inner.spare.as_ref().is_some_and(|s| {
                s.guard != target.rsa_id && s.middle != target.rsa_id && s.circ.check().is_ok()
            });
            if !usable {
                return None;
            }
            inner.spare.take()?
        };
        let circ = spare.circ;
        Some(
            timeout(limit, "circuit extend", async {
                circ.extend(target).await?;
                Ok(circ)
            })
            .await,
        )
    }

    /// A random relay from the pool, for an introduction or rendezvous point.
    pub fn pick_relay(&self, exclude: &[&RelayInfo]) -> Result<RelayInfo> {
        let netdir = self.netdir()?;
        let guard = self.guard();
        let mut all: Vec<&RelayInfo> = exclude.to_vec();
        if let Some(g) = guard.as_ref() {
            all.push(g);
        }
        netdir.pick(&all)
    }
}

/// The connect timeout for the next guard candidate: `per_guard`, or what is left before
/// `deadline` if that is less; `None` when too little is left to be worth a try.
fn connect_limit(deadline: Instant, now: Instant, per_guard: Duration) -> Option<Duration> {
    let left = deadline.saturating_duration_since(now);
    (left >= GUARD_CONNECT_MIN.min(per_guard)).then(|| left.min(per_guard))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relay_at(n: u8, addr: SocketAddrV4) -> RelayInfo {
        RelayInfo {
            rsa_id: [n; 20],
            ed_id: None,
            ntor_key: [0; 32],
            addr,
        }
    }

    fn tor_with_guards(guards: Vec<RelayInfo>) -> Tor {
        let tor = Tor::new(Box::<crate::netdir::MemScratch>::default(), [1; 32]);
        tor.inner.borrow_mut().netdir = Some(Rc::new(NetDir {
            meta: ConsensusMeta::default(),
            guards,
            pool: Vec::new(),
            hsdirs: 0,
            fetched: Instant::now(),
            wire_bytes: 0,
            consensus_bytes: 0,
        }));
        tor
    }

    /// A local port nothing listens on: a connect to it is refused at once.
    fn closed_port() -> SocketAddrV4 {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let std::net::SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        addr
    }

    /// Out of memory for a link, the guard candidates are not tried one after another: the
    /// first refusal ends it, and no other guard is contacted.
    #[test]
    fn a_link_without_memory_tries_no_other_guard() {
        let guard = |port: u16| relay_at(port as u8, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        let tor = tor_with_guards(vec![guard(1), guard(2), guard(3)]);
        let _limit = crate::util::fail_allocations_above(4096);
        assert_eq!(tor.ensure_guard().err(), Some(crate::util::OUT_OF_MEMORY));
    }

    /// A lane that is down opens nothing: no guard candidate and no directory mirror is
    /// tried (the guards here listen, and would be reached), and the answer is "lane down".
    #[test]
    fn a_lane_that_is_down_opens_no_link() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = std::sync::Arc::new(AtomicU32::new(0));
        let a = asked.clone();
        let lane = Lane::bound("cell1", move || {
            a.fetch_add(1, Ordering::SeqCst);
            Err("ppp down".into())
        });
        let tor = Tor::with_lane(Box::<crate::netdir::MemScratch>::default(), [1; 32], lane);
        assert_eq!(tor.lane().label(), "cell1");
        let guard = RelayInfo {
            rsa_id: [1; 20],
            ed_id: None,
            ntor_key: [0; 32],
            addr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
        };
        tor.inner.borrow_mut().netdir = Some(Rc::new(NetDir {
            meta: ConsensusMeta::default(),
            guards: vec![guard.clone(), guard],
            pool: Vec::new(),
            hsdirs: 0,
            fetched: Instant::now(),
            wire_bytes: 0,
            consensus_bytes: 0,
        }));
        assert_eq!(
            tor.ensure_guard().err(),
            Some(Error::Unavailable("lane down"))
        );
        assert_eq!(
            tor.bootstrap_link().err(),
            Some(Error::Unavailable("lane down"))
        );
        assert_eq!(
            asked.load(Ordering::SeqCst),
            2,
            "asked once each, no candidate tried"
        );
        std::thread::sleep(Duration::from_millis(50));
        assert!(listener.accept().is_err(), "nothing connected");
    }

    /// A bound lane whose interface comes back with another address (a PPP reconnect) has
    /// lost every link made from the old one: the transport is reset, once, and the guard
    /// choice stays.
    #[test]
    fn a_lane_with_a_new_address_resets_the_transport() {
        use crate::link::loopback_test_link;
        let lane = Lane::bound("cell1", || {
            Ok(crate::net::Via {
                ifname: "lo0".into(),
                addr: Ipv4Addr::new(10, 0, 0, 2),
                dns: Vec::new(),
            })
        });
        let tor = Tor::with_lane(Box::<crate::netdir::MemScratch>::default(), [1; 32], lane);
        // A link made before the lane had this address (the test link records none).
        let link = tor.core.borrow_mut().add_link(loopback_test_link());
        let in_use = relay_at(9, closed_port());
        tor.inner.borrow_mut().guard = Some(Guard {
            link,
            info: in_use.clone(),
        });
        assert_eq!(tor.transport_resets(), 0);
        assert!(tor.guard_alive().is_none());
        assert!(!tor.core.borrow().link_alive(link));
        assert_eq!(tor.transport_resets(), 1);
        assert_eq!(tor.guard(), Some(in_use));
        // The dead link is not a second loss.
        assert!(tor.guard_alive().is_none());
        assert_eq!(tor.transport_resets(), 1);
    }

    /// When no candidate answers, the guard in use stays the guard; the next search is put
    /// off (a call meanwhile fails without connecting), until the transport is reset.
    #[test]
    fn a_search_that_reaches_no_guard_keeps_the_guard_in_use() {
        let tor = tor_with_guards((1..=4).map(|n| relay_at(n, closed_port())).collect());
        let in_use = relay_at(9, closed_port());
        tor.inner.borrow_mut().guard = Some(Guard {
            link: usize::MAX,
            info: in_use.clone(),
        });
        assert_eq!(tor.ensure_guard().err(), Some(NO_GUARD));
        assert_eq!(tor.guard(), Some(in_use.clone()));
        assert!(tor.inner.borrow().guard_search_after.is_some());
        // Put off: fails without a search (none could take less than a refused connect).
        assert_eq!(tor.ensure_guard().err(), Some(NO_GUARD));
        tor.reset_transport();
        assert!(tor.inner.borrow().guard_search_after.is_none());
        assert_eq!(tor.guard(), Some(in_use));
    }

    /// The search stops when its budget is spent, however many candidates are left, and the
    /// last connect gets only what is left of it.
    #[test]
    fn a_guard_search_keeps_to_its_budget() {
        let now = Instant::now();
        let second = Duration::from_secs(1);
        assert_eq!(
            connect_limit(now + 16 * second, now, 8 * second),
            Some(8 * second)
        );
        assert_eq!(
            connect_limit(now + 3 * second, now, 8 * second),
            Some(3 * second)
        );
        assert_eq!(connect_limit(now + second / 2, now, 8 * second), None);
        assert_eq!(connect_limit(now, now + second, 8 * second), None);

        // A search whose budget is spent tries no candidate, and keeps the guard in use.
        let tor = tor_with_guards((1..=8).map(|n| relay_at(n, closed_port())).collect());
        let in_use = relay_at(9, closed_port());
        tor.inner.borrow_mut().guard = Some(Guard {
            link: usize::MAX,
            info: in_use.clone(),
        });
        let result = tor.ensure_guard_within(Duration::ZERO, CONNECT_TIMEOUT);
        assert_eq!(result.err(), Some(NO_GUARD));
        assert_eq!(tor.guard(), Some(in_use));
    }

    /// From hudsonhrh's 0414fa2: a bootstrap refresh's mirror link is closed when the refresh
    /// is dropped, and closing it late leaves alone a link made after it.
    #[test]
    fn an_abandoned_bootstrap_releases_only_its_own_link() {
        use crate::link::loopback_test_link;
        let core = Core::new();
        let id = core.borrow_mut().add_link(loopback_test_link());
        drop(MirrorLink { core: &core, id });
        assert!(!core.borrow().link_alive(id));

        let id = core.borrow_mut().add_link(loopback_test_link());
        let interrupted = MirrorLink { core: &core, id };
        core.borrow_mut().close_links();
        let replacement = core.borrow_mut().add_link(loopback_test_link());
        drop(interrupted);
        assert!(core.borrow().link_alive(replacement));
    }
}
