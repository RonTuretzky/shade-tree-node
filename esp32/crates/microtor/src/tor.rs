//! The client: one guard link, the current network view, and circuits on demand.

use std::cell::RefCell;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::bootstrap_data::{AUTHORITIES, FALLBACKS};
use crate::circuit::{connect_link_by, Circuit, Core, RelayInfo, Shared};
use crate::crypto::rand_u32;
use crate::dir::{AuthCert, ConsensusMeta, Inflater};
use crate::netdir::DirTurn;
use crate::netdir::{
    clock_is_plausible, fetch_certs, fetch_netdir, set_clock, NetDir, RingQuery, Scratch,
};
use crate::rt::{sleep, spawn, timeout};
use crate::{Error, Result};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// The longest one guard search may block the event loop connecting (two whole connect
/// timeouts), the TLS and link handshakes included. It tried the guard in use and then eight
/// candidates at 8 s each, 72 s, and each handshake could add 20 s more to that.
const GUARD_SEARCH_BUDGET: Duration = Duration::from_secs(16);
/// After a guard search that reached no guard, how long further calls fail at once rather
/// than block the loop again: three introduction points, the spare and the uploads each
/// asking in turn would otherwise keep it blocked for as long as the network is out.
const GUARD_SEARCH_PAUSE: Duration = Duration::from_secs(10);
/// The shortest connect worth starting with what is left of the budget, as a fraction of a
/// whole one: 1 s of 8 s.
const GUARD_CONNECT_MIN_PART: u32 = 8;
const NO_GUARD: Error = Error::Unavailable("no guard reachable");
const BUILD_TIMEOUT: Duration = Duration::from_secs(60);
/// The longest one bootstrap may block the event loop connecting to directory mirrors,
/// handshakes included. It made up to 16 attempts at 8 s each, 128 s and more.
const BOOTSTRAP_BUDGET: Duration = Duration::from_secs(16);
/// The most attempts one bootstrap makes, four of them to authorities (see [`mirror_addr`]),
/// however fast they fail: refusals that take milliseconds would otherwise make thousands
/// within the budget, each taking and giving back a link's buffers.
const BOOTSTRAP_ATTEMPTS: usize = 16;
/// How many refreshes in a row must fail to get a circuit through a guard whose link is up
/// before one goes through a directory mirror instead. A guard that rotated its onion key
/// fails every time; one that refused once (overloaded, say) does not, and is not worth a
/// second link.
const GUARD_REFRESH_FAILURES: u32 = 2;
/// What a directory mirror's link takes: its TLS buffers, its outbox and its cell parser.
const MIRROR_LINK_BYTES: usize =
    crate::link::TLS_READ_BUF + 2 * crate::link::TLS_WRITE_BUF + 4 * 1024;
/// A spare circuit is replaced after this long, used or not.
const SPARE_MAX_AGE: Duration = Duration::from_secs(10 * 60);
const SPARE_BUILD_TIMEOUT: Duration = Duration::from_secs(10);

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
    /// No guard search before this (set when one reached no guard).
    guard_search_after: Option<Instant>,
    /// Where the next guard search starts among the candidates other than the guard in use
    /// (see [`Tor::ensure_guard_within`]).
    guard_cursor: usize,
    /// The guard in use has failed a search since it was last reached or the transport was
    /// reset: it gets half a candidate's time from then on (see [`Tor::ensure_guard_by`]).
    guard_in_use_failed: bool,
    /// Directory mirrors tried so far, and where in the lists this node started (random):
    /// each bootstrap goes on from where the last one stopped (see [`mirror_addr`]).
    mirror_attempts: usize,
    mirror_start: usize,
    /// Refreshes in a row that got no circuit through the guard (see
    /// [`GUARD_REFRESH_FAILURES`]).
    guard_refresh_failures: u32,
}

/// A handle to the client; cheap to clone, single-threaded.
#[derive(Clone)]
pub struct Tor {
    core: Shared,
    inner: Rc<RefCell<Inner>>,
}

impl Tor {
    /// `guard_seed` should be random and persistent: it keeps the guard choice stable across
    /// restarts. `scratch` holds one refresh worth of relay records (64 bytes per HSDir).
    pub fn new(scratch: Box<dyn Scratch>, guard_seed: [u8; 32]) -> Self {
        Self {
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
                guard_search_after: None,
                guard_cursor: 0,
                guard_in_use_failed: false,
                mirror_attempts: 0,
                mirror_start: rand_u32() as usize,
                guard_refresh_failures: 0,
            })),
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
        inner.guard_cursor = 0;
        inner.guard_in_use_failed = false;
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
        let inner = self.inner.borrow();
        let guard = inner.guard.as_ref()?;
        self.core
            .borrow()
            .link_alive(guard.link)
            .then(|| (guard.link, guard.info.clone()))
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

    /// Connect to some directory mirror, for the very first fetch or when the guard cannot
    /// be used for one, blocking the loop for `budget` at most ([`BOOTSTRAP_BUDGET`] outside
    /// tests); `per_mirror` for one, handshakes included. The mirrors are tried in turn from where the
    /// last bootstrap stopped, so a bootstrap that did not get through does not try the same
    /// ones again; every fourth attempt goes to an authority.
    fn bootstrap_link_by(
        &self,
        budget: Duration,
        per_mirror: Duration,
        connect: &mut dyn FnMut(SocketAddrV4, Duration, Instant) -> Result<usize>,
    ) -> Result<usize> {
        let deadline = Instant::now() + budget;
        for _ in 0..BOOTSTRAP_ATTEMPTS {
            let Some(limit) = connect_limit(deadline, Instant::now(), per_mirror) else {
                break;
            };
            let addr = {
                let mut inner = self.inner.borrow_mut();
                let attempt = inner.mirror_attempts;
                inner.mirror_attempts = attempt.wrapping_add(1);
                mirror_addr(attempt, inner.mirror_start)
            };
            match connect(addr, limit, Instant::now() + limit) {
                Ok(link) => {
                    self.note_link(link);
                    log::info!("bootstrapping through {addr}");
                    return Ok(link);
                }
                Err(e) if e == crate::util::OUT_OF_MEMORY => return Err(e),
                Err(e) if no_network(&e) => {
                    log::info!("no directory mirror tried further: {e}");
                    return Err(e);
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

    /// Take the guard in use's details from the consensus: a relay that moved or rotated its
    /// onion key is reached at its new address and with its new key, rather than with what
    /// was known when it was chosen. A guard the consensus no longer lists (among the guard
    /// candidates, or the sampled pool) is kept while its link works, and given up once its
    /// link is down, so the next search chooses among the listed candidates.
    fn sync_guard(&self) {
        let Ok(netdir) = self.netdir() else { return };
        let mut inner = self.inner.borrow_mut();
        let Some(guard) = inner.guard.as_mut() else {
            return;
        };
        let id = guard.info.rsa_id;
        let listed = netdir
            .guards
            .iter()
            .chain(netdir.pool.iter().map(|r| &r.info))
            .find(|g| g.rsa_id == id);
        match listed {
            Some(info) if *info != guard.info => {
                let changed = |yes: bool| if yes { "changed" } else { "same" };
                log::info!(
                    "guard in use updated from the consensus: address {}, keys {}",
                    changed(info.addr != guard.info.addr),
                    changed(info.ntor_key != guard.info.ntor_key || info.ed_id != guard.info.ed_id)
                );
                guard.info = info.clone();
            }
            Some(_) => {}
            None if self.core.borrow().link_alive(guard.link) => {}
            None => {
                log::info!("the guard in use is no longer listed; choosing another");
                inner.guard = None;
            }
        }
    }

    /// Make sure there is a live link to a guard; connects if needed (see
    /// [`Tor::ensure_guard_within`]).
    fn ensure_guard(&self) -> Result<(usize, RelayInfo)> {
        self.ensure_guard_within(GUARD_SEARCH_BUDGET, CONNECT_TIMEOUT)
    }

    /// [`Tor::ensure_guard`] with its bounds: `budget` for the whole search, `per_guard` for
    /// one candidate, handshakes included (see [`connect_link_by`]).
    fn ensure_guard_within(
        &self,
        budget: Duration,
        per_guard: Duration,
    ) -> Result<(usize, RelayInfo)> {
        self.ensure_guard_by(budget, per_guard, &mut |addr, limit, deadline| {
            connect_link_by(&self.core, addr, limit, deadline)
        })
    }

    /// The guard search, with `connect(addr, timeout, deadline)` to make a link.
    ///
    /// Connecting blocks the event loop, so the search stops once its budget is spent; a
    /// search that reached no guard is not repeated for [`GUARD_SEARCH_PAUSE`], and calls
    /// meanwhile fail at once. The guard in use stays the guard: it is tried first, and it is
    /// replaced only by a candidate that answers when it does not. It gets a candidate's
    /// whole time on the first search after it was reached or the transport was reset (a
    /// shorter slice would lose it to a challenger over one more lost SYN), and half once it
    /// has failed a search, so later searches leave time for the others. A search in which nothing answers (the access point back before the network
    /// behind it, say) keeps it.
    ///
    /// The other candidates are tried from a cursor that is kept across searches: each one
    /// that did not answer moves it on, so the next search starts where this one stopped
    /// instead of at the first candidate again. With every search starting there, two silent
    /// candidates at the head of the list (or the guard in use and one) used up the budget
    /// every time and the third was never tried. The cursor goes back to the head when a
    /// guard is reached, when a new consensus is installed and when the transport is reset.
    fn ensure_guard_by(
        &self,
        budget: Duration,
        per_guard: Duration,
        connect: &mut dyn FnMut(SocketAddrV4, Duration, Instant) -> Result<usize>,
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
        self.sync_guard();
        let previous = self.guard();
        let others = || {
            netdir
                .guards
                .iter()
                .filter(|g| previous.as_ref().is_none_or(|p| p.rsa_id != g.rsa_id))
        };
        let count = others().count();
        let started = Instant::now();
        let deadline = started + budget;
        let mut tried = 0;
        let mut try_one = |info: &RelayInfo, slice: Duration| -> Option<Result<usize>> {
            let limit = connect_limit(deadline, Instant::now(), slice)?;
            tried += 1;
            Some(connect(info.addr, limit, Instant::now() + limit))
        };
        let mut reached = None;
        if let Some(info) = previous.as_ref() {
            let slice = if self.inner.borrow().guard_in_use_failed {
                per_guard / 2
            } else {
                per_guard
            };
            match try_one(info, slice) {
                Some(Ok(link)) => reached = Some((link, info.clone())),
                Some(Err(e)) if e == crate::util::OUT_OF_MEMORY => return Err(self.no_memory(e)),
                Some(Err(e)) if no_network(&e) => return Err(self.no_network_here(e)),
                Some(Err(e)) => {
                    log::info!("guard in use {} unreachable: {e}", info.addr);
                    self.inner.borrow_mut().guard_in_use_failed = true;
                }
                None => {}
            }
        }
        if reached.is_none() {
            let first = self.inner.borrow().guard_cursor;
            for step in 0..count {
                let at = (first + step) % count;
                let Some(info) = others().nth(at) else { break };
                let Some(result) = try_one(info, per_guard) else {
                    break;
                };
                match result {
                    Ok(link) => {
                        reached = Some((link, info.clone()));
                        break;
                    }
                    Err(e) if e == crate::util::OUT_OF_MEMORY => return Err(self.no_memory(e)),
                    Err(e) if no_network(&e) => return Err(self.no_network_here(e)),
                    Err(e) => {
                        log::info!("guard {} unreachable: {e}", info.addr);
                        self.inner.borrow_mut().guard_cursor = (at + 1) % count;
                    }
                }
            }
        }
        if let Some((link, info)) = reached {
            self.note_link(link);
            log::info!("guard link up: {}", info.addr);
            let mut inner = self.inner.borrow_mut();
            inner.guard = Some(Guard {
                link,
                info: info.clone(),
            });
            inner.guard_search_after = None;
            inner.guard_cursor = 0;
            inner.guard_in_use_failed = false;
            inner.guard_refresh_failures = 0;
            return Ok((link, info));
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

    /// This station has no network (see [`no_network`]), not a guard that does not answer:
    /// the search stops, the cursor stays where it is, and the search is put off as after
    /// one that reached no guard.
    fn no_network_here(&self, e: Error) -> Error {
        log::info!(
            "guard search stopped: {e}; not trying again for {} s",
            GUARD_SEARCH_PAUSE.as_secs()
        );
        self.inner.borrow_mut().guard_search_after = Some(Instant::now() + GUARD_SEARCH_PAUSE);
        e
    }

    /// Short of memory for a link, not a guard that does not answer: trying the other
    /// candidates would only connect to guards this node does not use.
    fn no_memory(&self, e: Error) -> Error {
        log::info!("guard link not rebuilt: {e}");
        e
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
        self.refresh_with_by(make_queries, turn, &mut |addr, limit, deadline| {
            connect_link_by(&self.core, addr, limit, deadline)
        })
        .await
    }

    /// [`Tor::refresh_with`] with the connector for a directory mirror's link.
    async fn refresh_with_by(
        &self,
        make_queries: &mut dyn FnMut(&ConsensusMeta) -> Vec<RingQuery>,
        turn: &mut DirTurn,
        connect: &mut dyn FnMut(SocketAddrV4, Duration, Instant) -> Result<usize>,
    ) -> Result<()> {
        let mut mirror = None;
        // Through the guard if it builds. A guard whose link is up but which refuses the
        // CREATE2 every time (a rotated onion key, say) would fail every refresh, and the
        // refresh is what brings its new key: after a few such failures, and when a second
        // link is affordable, the refresh goes through a directory mirror (see
        // [`Tor::mirror_instead`]).
        let circ = match self.guard_alive() {
            Some((link, guard)) => match Circuit::create(&self.core, link, &guard).await {
                Ok(circ) => {
                    self.inner.borrow_mut().guard_refresh_failures = 0;
                    circ
                }
                Err(e) if e == crate::util::OUT_OF_MEMORY => return Err(e),
                Err(e) => {
                    let link = self.mirror_instead(e, turn, connect)?;
                    let id = link.id;
                    mirror = Some(link);
                    Circuit::create_fast(&self.core, id).await?
                }
            },
            None => {
                let id = self.bootstrap_link_by(BOOTSTRAP_BUDGET, CONNECT_TIMEOUT, connect)?;
                mirror = Some(MirrorLink {
                    core: &self.core,
                    id,
                });
                Circuit::create_fast(&self.core, id).await?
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

    /// A refresh got no circuit through a guard whose link is up (`e`): a directory mirror's
    /// link for it instead, closed when the returned value drops; or `e` when a mirror is not
    /// warranted or not affordable now. Not on the first such failure in a row (see
    /// [`GUARD_REFRESH_FAILURES`]), not while any tunnel is open or tunnels carried bulk
    /// traffic lately, and not without the room for the second link on top of what the
    /// refresh itself takes, the 43 KB inflater given back first (the refresh then takes the
    /// small-memory path, as when there was no room for it).
    fn mirror_instead(
        &self,
        e: Error,
        turn: &mut DirTurn,
        connect: &mut dyn FnMut(SocketAddrV4, Duration, Instant) -> Result<usize>,
    ) -> Result<MirrorLink<'_>> {
        let failures = {
            let mut inner = self.inner.borrow_mut();
            inner.guard_refresh_failures = inner.guard_refresh_failures.saturating_add(1);
            inner.guard_refresh_failures
        };
        if failures < GUARD_REFRESH_FAILURES {
            log::info!("refresh: no circuit through the guard ({e}); {failures} in a row");
            return Err(e);
        }
        if crate::rt::tunnels_open() > 0 || crate::rt::tunnels_bulk_within(MIRROR_QUIET) {
            log::info!(
                "refresh: no circuit through the guard ({e}); {failures} in a row, not using a mirror while tunnels are open"
            );
            return Err(e);
        }
        turn.inflater = None;
        turn.background = None;
        let free = crate::rt::free_heap().unwrap_or(usize::MAX);
        let largest = crate::rt::largest_free().unwrap_or(usize::MAX);
        if !mirror_affordable(free, largest) {
            log::info!(
                "refresh: no circuit through the guard ({e}); {failures} in a row, no room for a mirror ({free} bytes free, largest block {largest})"
            );
            return Err(e);
        }
        log::info!(
            "refresh: no circuit through the guard ({e}); {failures} in a row, using a mirror"
        );
        let id = self.bootstrap_link_by(BOOTSTRAP_BUDGET, CONNECT_TIMEOUT, connect)?;
        Ok(MirrorLink {
            core: &self.core,
            id,
        })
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
        drop(inner);
        let (netdir, queries) = result?;
        let ring = queries
            .iter()
            .map(|q| (q.target, q.relays().cloned().collect()))
            .collect();
        self.install(netdir, ring);
        Ok(())
    }

    /// Put a new consensus in place, with the answers to its ring queries.
    fn install(&self, netdir: NetDir, ring: Vec<([u8; 32], Vec<RelayInfo>)>) {
        {
            let mut inner = self.inner.borrow_mut();
            inner.netdir = Some(Rc::new(netdir));
            inner.ring = ring;
            // The candidates may have changed: the next search starts at the head again.
            inner.guard_cursor = 0;
        }
        self.sync_guard();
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

/// Whether a connect failed because this station has no network now (no address, no route),
/// rather than because the relay is down: the next relay would fail the same way at once. A
/// station that has just lost its address fails every connect within a millisecond.
fn no_network(e: &Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        e,
        Error::Io(HostUnreachable | NetworkUnreachable | NetworkDown | AddrNotAvailable)
    )
}

/// How long tunnels must have carried no bulk traffic for a refresh to open a mirror link
/// beside the guard's.
const MIRROR_QUIET: Duration = Duration::from_secs(10);

/// Whether a directory mirror's link fits beside a refresh: its own memory, and still what a
/// document and the scratch sector need after it (see [`crate::netdir`]), with a block for
/// its largest buffer.
fn mirror_affordable(free: usize, largest: usize) -> bool {
    let wanted = MIRROR_LINK_BYTES + crate::netdir::DOCUMENT_FREE + crate::netdir::SECTOR;
    free >= wanted && largest >= crate::link::TLS_READ_BUF
}

/// The `attempt`th directory mirror to try, the lists starting at `start`: fallback mirrors in
/// turn, and every fourth attempt an authority in turn.
fn mirror_addr(attempt: usize, start: usize) -> SocketAddrV4 {
    let (ip, port) = if attempt % 4 == 3 {
        let a = &AUTHORITIES[start.wrapping_add(attempt / 4) % AUTHORITIES.len()];
        (a.ip, a.or_port)
    } else {
        let f = &FALLBACKS[start.wrapping_add(attempt - attempt / 4) % FALLBACKS.len()];
        (f.ip, f.or_port)
    };
    SocketAddrV4::new(Ipv4Addr::from(ip), port)
}

/// The time for the next guard candidate: `per_guard`, or what is left before `deadline` if
/// that is less; `None` when too little is left to be worth a try (an eighth of `per_guard`).
fn connect_limit(deadline: Instant, now: Instant, per_guard: Duration) -> Option<Duration> {
    let left = deadline.saturating_duration_since(now);
    (left >= per_guard / GUARD_CONNECT_MIN_PART).then(|| left.min(per_guard))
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
        tor.inner.borrow_mut().netdir = Some(Rc::new(netdir_with(guards)));
        tor
    }

    fn netdir_with(guards: Vec<RelayInfo>) -> NetDir {
        NetDir {
            meta: ConsensusMeta::default(),
            guards,
            pool: Vec::new(),
            hsdirs: 0,
            fetched: Instant::now(),
            wire_bytes: 0,
            consensus_bytes: 0,
        }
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

    /// When no candidate answers, the guard in use stays the guard; the next search is put
    /// off (a call meanwhile fails without connecting), until the transport is reset.
    #[test]
    fn a_search_that_reaches_no_guard_keeps_the_guard_in_use() {
        let in_use = relay_at(9, closed_port());
        let listed = (1..=4).map(|n| relay_at(n, closed_port()));
        let tor = tor_with_guards(listed.chain([in_use.clone()]).collect());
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
        let in_use = relay_at(9, closed_port());
        let listed = (1..=8).map(|n| relay_at(n, closed_port()));
        let tor = tor_with_guards(listed.chain([in_use.clone()]).collect());
        tor.inner.borrow_mut().guard = Some(Guard {
            link: usize::MAX,
            info: in_use.clone(),
        });
        let result = tor.ensure_guard_within(Duration::ZERO, CONNECT_TIMEOUT);
        assert_eq!(result.err(), Some(NO_GUARD));
        assert_eq!(tor.guard(), Some(in_use));
    }

    /// A relay on the loopback whose port is its number (never connected to: see
    /// [`fake_connect`]).
    fn local(n: u8) -> RelayInfo {
        relay_at(n, SocketAddrV4::new(Ipv4Addr::LOCALHOST, u16::from(n)))
    }

    /// A connector for the search tests: a relay in `silent` takes all the time it is given
    /// and fails, as one that does not answer; any other answers at once with a link. Every
    /// relay tried is noted in `tried`.
    fn fake_connect<'a>(
        tor: &'a Tor,
        silent: &'a [u8],
        tried: &'a RefCell<Vec<u8>>,
    ) -> impl FnMut(SocketAddrV4, Duration, Instant) -> Result<usize> + 'a {
        move |addr, _limit, deadline| {
            let n = addr.port() as u8;
            tried.borrow_mut().push(n);
            if silent.contains(&n) {
                std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                Err(Error::Io(std::io::ErrorKind::TimedOut))
            } else {
                Ok(tor
                    .core
                    .borrow_mut()
                    .add_link(crate::link::loopback_test_link()))
            }
        }
    }

    /// The search's bounds in these tests: a tenth of 8 s per candidate and of 16 s in all.
    const PER: Duration = Duration::from_millis(800);
    const BUDGET: Duration = Duration::from_millis(1600);

    /// One search with the fake connector; the guard it reached, if any, and what it tried.
    fn search(tor: &Tor, silent: &[u8]) -> (Option<u8>, Vec<u8>) {
        let tried = RefCell::new(Vec::new());
        let started = Instant::now();
        let result = tor.ensure_guard_by(BUDGET, PER, &mut fake_connect(tor, silent, &tried));
        let took = started.elapsed();
        assert!(took < BUDGET + PER / 4, "the search took {took:?}");
        // The pause after a failed search is over by the next one.
        tor.inner.borrow_mut().guard_search_after = None;
        (result.ok().map(|(_, g)| g.rsa_id[0]), tried.into_inner())
    }

    /// Mark the guard in use as down, as when its link has failed.
    fn lose_guard_link(tor: &Tor) {
        if let Some((link, _)) = tor.guard_alive() {
            tor.core.borrow_mut().drop_link(link, Error::Closed(0));
        }
    }

    fn use_guard(tor: &Tor, info: RelayInfo) {
        tor.inner.borrow_mut().guard = Some(Guard {
            link: usize::MAX,
            info,
        });
    }

    /// The guard in use and the first candidate silent, the next two reachable: the first
    /// search gives the guard in use a candidate's whole time and so tries only it and the
    /// first candidate; the second gives it half and reaches the second candidate. It used
    /// to spend the whole budget on the two silent ones, every time.
    #[test]
    fn a_silent_guard_in_use_and_a_silent_candidate_do_not_stop_the_search() {
        let tor = tor_with_guards(vec![local(9), local(1), local(2), local(3)]);
        use_guard(&tor, local(9));
        let (reached, tried) = search(&tor, &[9, 1]);
        assert_eq!((reached, tried.as_slice()), (None, &[9, 1][..]));
        let (reached, tried) = search(&tor, &[9, 1]);
        assert_eq!((reached, tried.as_slice()), (Some(2), &[9, 2][..]));
        assert_eq!(tor.guard(), Some(local(2)));
        assert!(tor.guard_alive().is_some());
    }

    /// The guard in use gets a challenger's whole slice on the first search after it was
    /// reached or the transport was reset, so it survives as many lost SYNs as they do;
    /// half once it has failed a search.
    #[test]
    fn the_guard_in_use_gets_a_whole_slice_until_it_has_failed_once() {
        let tor = tor_with_guards(vec![local(9), local(1)]);
        use_guard(&tor, local(9));
        let slices = RefCell::new(Vec::new());
        let once = |tor: &Tor| {
            slices.borrow_mut().clear();
            let _ = tor.ensure_guard_by(BUDGET, PER, &mut |addr, limit, _| {
                slices.borrow_mut().push((addr.port() as u8, limit));
                Err(Error::Io(std::io::ErrorKind::ConnectionRefused))
            });
            tor.inner.borrow_mut().guard_search_after = None;
            slices.borrow().clone()
        };
        assert_eq!(once(&tor), [(9, PER), (1, PER)]);
        assert_eq!(once(&tor), [(9, PER / 2), (1, PER)]);
        tor.reset_transport();
        assert_eq!(once(&tor), [(9, PER), (1, PER)]);
    }

    /// More silent candidates than one search has time for: the next search starts where
    /// the last one stopped, so a reachable candidate is reached within three searches, and
    /// the guard in use is still tried first each time. The cursor goes back to the head
    /// when a guard is reached and when the transport is reset.
    #[test]
    fn successive_guard_searches_move_on_through_the_candidates() {
        let tor = tor_with_guards(vec![local(9), local(1), local(2), local(3), local(4)]);
        use_guard(&tor, local(9));
        let silent = [9, 1, 2, 3];
        let (reached, first) = search(&tor, &silent);
        assert_eq!((reached, first.as_slice()), (None, &[9, 1][..]));
        assert_eq!(tor.guard(), Some(local(9)), "the guard in use stays");
        let (reached, second) = search(&tor, &silent);
        assert_eq!((reached, second.as_slice()), (None, &[9, 2, 3][..]));
        let (reached, third) = search(&tor, &silent);
        assert_eq!((reached, third.as_slice()), (Some(4), &[9, 4][..]));
        assert_eq!(tor.inner.borrow().guard_cursor, 0);

        // At boot there is no guard in use: two silent candidates, then the third.
        let tor = tor_with_guards(vec![local(1), local(2), local(3)]);
        let (reached, first) = search(&tor, &[1, 2]);
        assert_eq!((reached, first.as_slice()), (None, &[1, 2][..]));
        let (reached, second) = search(&tor, &[1, 2]);
        assert_eq!((reached, second.as_slice()), (Some(3), &[3][..]));

        // Once the guard is reached and lost again, the search starts at the head.
        lose_guard_link(&tor);
        let (_, tried) = search(&tor, &[1, 2, 3]);
        assert_eq!(
            tried,
            [3, 1],
            "the guard in use (a whole slice again), then the head of the list"
        );
        tor.inner.borrow_mut().guard_cursor = 1;
        tor.reset_transport();
        assert_eq!(tor.inner.borrow().guard_cursor, 0);
    }

    /// Replace the consensus's guard candidates, as a refresh would.
    fn list_guards(tor: &Tor, guards: Vec<RelayInfo>) {
        let mut inner = tor.inner.borrow_mut();
        let netdir = inner.netdir.as_mut().unwrap();
        Rc::get_mut(netdir).unwrap().guards = guards;
    }

    /// A guard in use that the consensus now lists at another address is reached there; the
    /// old address is not tried.
    #[test]
    fn a_guard_that_moved_is_reached_at_its_new_address() {
        let moved = relay_at(9, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 19));
        let tor = tor_with_guards(vec![moved.clone(), local(1)]);
        use_guard(&tor, local(9));
        let (reached, tried) = search(&tor, &[]);
        assert_eq!((reached, tried.as_slice()), (Some(9), &[19][..]));
        assert_eq!(tor.guard(), Some(moved));
    }

    /// A guard in use whose link is up takes its new onion key from each refreshed
    /// consensus, without its link being touched.
    #[test]
    fn a_guard_that_rotated_its_key_is_used_with_the_new_one() {
        let tor = tor_with_guards(vec![local(9), local(1)]);
        let (reached, _) = search(&tor, &[]);
        assert_eq!(reached, Some(9));
        let (link, _) = tor.guard_alive().unwrap();
        let rotated = RelayInfo {
            ntor_key: [7; 32],
            ..local(9)
        };
        list_guards(&tor, vec![rotated.clone(), local(1)]);
        tor.sync_guard();
        assert_eq!(tor.guard_alive(), Some((link, rotated)));
    }

    /// Installing a new consensus starts the next search at the head of the candidates, and
    /// takes the guard in use's details from it.
    #[test]
    fn a_new_consensus_resets_the_cursor_and_updates_the_guard_in_use() {
        let tor = tor_with_guards(vec![local(9), local(1), local(2)]);
        let (reached, _) = search(&tor, &[]);
        assert_eq!(reached, Some(9));
        tor.inner.borrow_mut().guard_cursor = 1;
        let rotated = RelayInfo {
            ntor_key: [7; 32],
            ..local(9)
        };
        tor.install(
            netdir_with(vec![rotated.clone(), local(1), local(2)]),
            Vec::new(),
        );
        assert_eq!(tor.inner.borrow().guard_cursor, 0);
        assert_eq!(tor.guard_alive().map(|(_, g)| g), Some(rotated));
    }

    /// A guard the consensus no longer lists is kept while its link works, and given up once
    /// the link is down: the next search does not try it.
    #[test]
    fn a_delisted_guard_is_kept_while_its_link_works_and_no_longer() {
        let tor = tor_with_guards(vec![local(9), local(1), local(2)]);
        let (reached, _) = search(&tor, &[]);
        assert_eq!(reached, Some(9));
        list_guards(&tor, vec![local(1), local(2)]);
        tor.sync_guard();
        assert_eq!(tor.guard().map(|g| g.rsa_id[0]), Some(9));
        assert!(tor.guard_alive().is_some());

        lose_guard_link(&tor);
        let (reached, tried) = search(&tor, &[1]);
        assert_eq!((reached, tried.as_slice()), (Some(2), &[1, 2][..]));
    }

    /// Each bootstrap keeps to its budget, and the next goes on through the lists from where
    /// the last stopped: no mirror is tried twice before the list comes round, and every
    /// fourth attempt is an authority. It used to make 16 attempts at random, 8 s each.
    #[test]
    fn successive_bootstraps_keep_to_their_budget_and_move_on() {
        let tor = tor_with_guards(Vec::new());
        let start = tor.inner.borrow().mirror_start;
        let tried = RefCell::new(Vec::new());
        let mut silent = |addr, _limit, deadline: Instant| {
            tried.borrow_mut().push(addr);
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
            Err(Error::Io(std::io::ErrorKind::TimedOut))
        };
        for _ in 0..4 {
            let started = Instant::now();
            assert!(tor.bootstrap_link_by(BUDGET, PER, &mut silent).is_err());
            let took = started.elapsed();
            assert!(took < BUDGET + PER / 4, "the bootstrap took {took:?}");
        }
        let tried = tried.into_inner();
        assert_eq!(tried.len(), 8, "two attempts in each budget");
        let expected: Vec<_> = (0..8).map(|n| mirror_addr(n, start)).collect();
        assert_eq!(tried, expected);
        let authority = |a: &SocketAddrV4| {
            AUTHORITIES
                .iter()
                .any(|x| Ipv4Addr::from(x.ip) == *a.ip() && x.or_port == a.port())
        };
        let kinds: Vec<bool> = tried.iter().map(authority).collect();
        assert_eq!(
            kinds,
            [false, false, false, true, false, false, false, true]
        );
        let mut mirrors: Vec<_> = tried.iter().filter(|a| !authority(a)).collect();
        mirrors.sort();
        mirrors.dedup();
        assert_eq!(mirrors.len(), 6, "no mirror tried twice");

        // A mirror that answers ends the bootstrap with its link.
        let link = tor.bootstrap_link_by(BUDGET, PER, &mut |_, _, _| {
            Ok(tor
                .core
                .borrow_mut()
                .add_link(crate::link::loopback_test_link()))
        });
        assert!(tor.core.borrow().link_alive(link.unwrap()));
    }

    /// A refresh whose circuit through a live guard failed goes through a mirror only when
    /// that is warranted and affordable: not on the first failure in a row, not with a tunnel
    /// open, not without room for a second link; and then with the large inflater given
    /// back, and its link closed when the refresh lets it go.
    #[test]
    fn a_refresh_falls_back_to_a_mirror_only_when_warranted_and_affordable() {
        let tor = tor_with_guards(vec![local(1)]);
        let _quiet = crate::rt::set_test_bulk(false);
        let connects = std::cell::Cell::new(0);
        let mut connect = |_, _, _| {
            connects.set(connects.get() + 1);
            Ok(tor
                .core
                .borrow_mut()
                .add_link(crate::link::loopback_test_link()))
        };
        let refused = Error::Closed(0);
        let mut turn = DirTurn::default();

        // The first failure in a row: no mirror.
        let first = tor.mirror_instead(refused.clone(), &mut turn, &mut connect);
        assert_eq!(first.err(), Some(refused.clone()));
        // A tunnel open: no mirror, however many failures.
        {
            let _open = crate::rt::set_test_tunnels_open(1);
            let busy = tor.mirror_instead(refused.clone(), &mut turn, &mut connect);
            assert_eq!(busy.err(), Some(refused.clone()));
        }
        // Short of memory for a second link beside the refresh: no mirror.
        {
            // Room for the refresh's document and sector, and the link, less one byte.
            let refresh = crate::netdir::DOCUMENT_FREE + crate::netdir::SECTOR;
            let free = refresh + MIRROR_LINK_BYTES - 1;
            let _gauges = crate::rt::set_test_gauges(free, 40 * 1024);
            let short = tor.mirror_instead(refused.clone(), &mut turn, &mut connect);
            assert_eq!(short.err(), Some(refused.clone()));
        }
        assert_eq!(connects.get(), 0, "no mirror link was opened");

        // Repeated failures, quiet tunnels, room: a mirror, the inflater given back.
        turn.inflater = crate::dir::Inflater::try_new().ok();
        assert!(turn.inflater.is_some());
        let mirror = tor.mirror_instead(refused.clone(), &mut turn, &mut connect);
        let mirror = mirror.expect("a mirror link");
        assert_eq!(connects.get(), 1);
        assert!(
            turn.inflater.is_none(),
            "the refresh takes the small-memory path"
        );
        let id = mirror.id;
        assert!(tor.core.borrow().link_alive(id));
        drop(mirror);
        assert!(
            !tor.core.borrow().link_alive(id),
            "the mirror link is closed"
        );

        // A guard reached starts the count again.
        tor.inner.borrow_mut().guard_search_after = None;
        let _ = tor.ensure_guard_by(BUDGET, PER, &mut |_, _, _| {
            Ok(tor
                .core
                .borrow_mut()
                .add_link(crate::link::loopback_test_link()))
        });
        assert_eq!(tor.inner.borrow().guard_refresh_failures, 0);
    }

    /// A bootstrap makes at most [`BOOTSTRAP_ATTEMPTS`] attempts however fast they fail, and
    /// stops at the first that says the station has no network, or no memory for a link.
    #[test]
    fn a_bootstrap_makes_a_bounded_number_of_attempts() {
        let tor = tor_with_guards(Vec::new());
        let attempts = std::cell::Cell::new(0);
        let failing = |kind: std::io::ErrorKind| {
            attempts.set(0);
            let started = Instant::now();
            let result = tor.bootstrap_link_by(BUDGET, PER, &mut |_, _, _| {
                attempts.set(attempts.get() + 1);
                Err(Error::Io(kind))
            });
            assert!(result.is_err());
            assert!(started.elapsed() < PER, "instant failures, no waiting");
            attempts.get()
        };
        assert_eq!(
            failing(std::io::ErrorKind::ConnectionRefused),
            BOOTSTRAP_ATTEMPTS
        );
        assert_eq!(failing(std::io::ErrorKind::NetworkUnreachable), 1);
        assert_eq!(failing(std::io::ErrorKind::HostUnreachable), 1);

        let mut tries = 0;
        let oom = tor.bootstrap_link_by(BUDGET, PER, &mut |_, _, _| {
            tries += 1;
            Err(crate::util::OUT_OF_MEMORY)
        });
        assert_eq!((oom.err(), tries), (Some(crate::util::OUT_OF_MEMORY), 1));
    }

    /// A guard search tries each candidate once at most, and stops at the first failure that
    /// says the station has no network, leaving its cursor where it was.
    #[test]
    fn a_guard_search_is_bounded_by_its_candidates_and_stops_without_a_network() {
        let tor = tor_with_guards(vec![local(9), local(1), local(2), local(3)]);
        use_guard(&tor, local(9));
        let mut tried = Vec::new();
        let refused = tor.ensure_guard_by(BUDGET, PER, &mut |addr, _, _| {
            tried.push(addr.port() as u8);
            Err(Error::Io(std::io::ErrorKind::ConnectionRefused))
        });
        assert_eq!(refused.err(), Some(NO_GUARD));
        assert_eq!(tried, [9, 1, 2, 3]);

        // With a guard in use and without one: the first no-network failure ends it.
        for in_use in [true, false] {
            let tor = tor_with_guards(vec![local(9), local(1), local(2), local(3)]);
            if in_use {
                use_guard(&tor, local(9));
            }
            tor.inner.borrow_mut().guard_cursor = 1;
            let mut tried = 0;
            let unreachable = tor.ensure_guard_by(BUDGET, PER, &mut |_, _, _| {
                tried += 1;
                Err(Error::Io(std::io::ErrorKind::NetworkUnreachable))
            });
            assert!(unreachable.is_err());
            assert_eq!(tried, 1);
            assert_eq!(tor.inner.borrow().guard_cursor, 1);
            assert!(tor.inner.borrow().guard_search_after.is_some());
        }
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
