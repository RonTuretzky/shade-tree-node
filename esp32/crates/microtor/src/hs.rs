//! Hosting a v3 onion service, and dialing one (rend-spec-v3 section 3).
//!
//! The service keeps a few introduction circuits open, publishes two descriptors (one per
//! overlapping time period), and answers each INTRODUCE2 by meeting the client at the
//! rendezvous point it named. Streams the client opens are handed to the application through
//! [`OnionService::accept`].

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::poll_fn;
use std::rc::Rc;
use std::task::Poll;
use std::time::{Duration, Instant};

use x25519_dalek::StaticSecret;

use crate::cell::{end_reason, relay};
use crate::circuit::{Circuit, PendingStream, RelayInfo, Stream};
use crate::crypto::{
    aes256_ctr_apply, ed_blind_public, hs_mac, hs_service_open_intro_any, hs_service_rendezvous,
    rand_array, rand_u32, x25519_keypair, EdExpanded, HsNtorClient,
};
use crate::dir::{dir_get_identity, dir_post, ConsensusMeta, Inflater, INFLATER_ROOM};
use crate::hsdesc::{
    append_descriptor, build_descriptor, descriptor_buffer, onion_address, parse_inner,
    parse_outer, subcredential, Descriptor, IntroInfo, DESCRIPTOR_MAX,
};
use crate::netdir::{backoff, hs_service_index, now_unix, DirTurn, RingQuery, TUNNELS_BUSY};
use crate::rt::{sleep, spawn, timeout};
use crate::tor::Tor;
use crate::util::b64_encode;
use crate::{Error, Result};

/// Rendezvous circuits torn down after this long with no stream open.
const REND_IDLE: Duration = Duration::from_secs(60);
/// When every rendezvous slot is taken, one that has had no stream for this long gives way
/// to a new introduction. A client opens its stream within a round trip of the rendezvous,
/// so a circuit this quiet is one its client is merely keeping around.
const REND_EVICT_AFTER: Duration = Duration::from_secs(5);
/// Bounds on reaching the rendezvous point. A client stops waiting after some seconds, so a
/// build stuck on one unresponsive relay is abandoned and tried through another.
const REND_EXTEND_TIMEOUT: Duration = Duration::from_secs(4);
const REND_BUILD_TIMEOUT: Duration = Duration::from_secs(6);
const REND_BUILD_ATTEMPTS: usize = 2;
/// After memory was asked back, how long before a spare circuit is built again.
const SPARE_PAUSE: Duration = Duration::from_secs(20);
/// Descriptors are valid for three hours on the directories; refresh well inside that.
const REPUBLISH_EVERY: Duration = Duration::from_secs(75 * 60);
const INTRO_REPLAY_WINDOW: usize = 64;
/// The hourly refresh waits until no tunnel has moved data for this long. On the board, an
/// uncompressed refresh run beside a 10 MB download slowed the download to 8 KB/s (the
/// client gave up at 180 s), took 214 s, and the free heap fell to 11.5 KB; holding the 43 KB
/// inflater for the half minute a compressed one takes beside the download's buffers, which
/// swing by tens of kilobytes, would run the heap out.
const REFRESH_QUIET: Duration = Duration::from_secs(10);
/// While tunnels stay busy, how often the waiting refresh looks again.
const REFRESH_BUSY_RETRY: Duration = Duration::from_secs(5);
/// How long the refresh waits for quiet tunnels before going ahead uncompressed anyway. The
/// consensus in hand is valid for three hours from its start and the refresh is first due
/// an hour and a quarter or more into them, so this still leaves over an hour.
const REFRESH_PATIENCE: Duration = Duration::from_secs(30 * 60);
/// Free heap the hourly refresh wants before it fetches compressed. A compressed refresh took
/// 86 KB at its peak on the board (an uncompressed one 43 KB); a client that arrives meanwhile
/// needs about 24 KB more (its rendezvous, its envelope, the wait for its proof check), and
/// 16 KB stay spare. With the 108 KB a serving node has free at idle that is never the case,
/// so only the boot refresh is compressed: a client that arrived during a compressed refresh
/// on the board found the heap empty and the node restarted.
const DEFLATE_FREE: usize = 126 * 1024;
/// After closing idle circuits for the inflater's block, how long a refresh looks for it.
const REFRESH_SHED_WAIT: Duration = Duration::from_millis(1500);
/// Smallest INTRODUCE1 body a client sends (Tor pads to this).
const INTRODUCE1_MIN: usize = 246;

#[derive(Clone)]
pub struct ServiceConfig {
    pub intro_points: usize,
    /// Rendezvous circuits allowed at once; introductions beyond that are dropped.
    pub max_rendezvous: usize,
    /// Streams waiting in the accept queue before new ones are refused.
    pub accept_backlog: usize,
    /// Other onion services this node dials (their ring positions are resolved on every
    /// consensus refresh so a descriptor fetch needs no extra directory work).
    pub peers: Vec<[u8; 32]>,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            intro_points: 3,
            max_rendezvous: 6,
            accept_backlog: 8,
            peers: Vec::new(),
        }
    }
}

struct IntroSlot {
    info: IntroInfo,
    established: Instant,
}

/// Blinded identity for one time period.
struct PeriodKeys {
    period: u64,
    blinded: EdExpanded,
    subcred: [u8; 32],
}

#[derive(Default, Clone, Debug)]
pub struct ServiceStats {
    pub introductions: u64,
    pub rendezvous_ok: u64,
    pub rendezvous_failed: u64,
    /// Idle rendezvous circuits closed to make room for a new introduction.
    pub rendezvous_evicted: u64,
    pub streams: u64,
    pub publishes: u64,
    pub uploads_ok: u64,
    pub uploads_failed: u64,
    pub refreshes: u64,
    /// Consensus refreshes that failed and were put off (see [`RefreshSchedule`]).
    pub refresh_failures: u64,
}

/// How a consensus refresh fetches its documents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshMode {
    /// Compressed when no tunnel is moving data, [`DEFLATE_FREE`] is free and the
    /// inflater's 43 KB block can be had (closing the spare and idle rendezvous circuits if
    /// that is what it takes), else uncompressed. What every refresh does unless told
    /// otherwise; on the board only the boot refresh finds that much free.
    Auto,
    /// Compressed whenever the block can be had, busy tunnels or not: for testing.
    Deflate,
    /// Uncompressed: four times the bytes, nothing larger than a few kilobytes in memory.
    Identity,
}

impl RefreshMode {
    pub fn name(self) -> &'static str {
        match self {
            RefreshMode::Auto => "auto",
            RefreshMode::Deflate => "deflate",
            RefreshMode::Identity => "identity",
        }
    }
}

/// Whether the consensus is due for its regular refresh: it is past `fresh-until`, the
/// service has published once, and either a publish is due anyway or the consensus in hand
/// was fetched [`REPUBLISH_EVERY`] ago. The second condition matters: a publish whenever the
/// introduction points change resets the publish clock, and on the board they changed 54
/// minutes apart, so a refresh waiting for a due publish could wait for ever while the
/// consensus, and with it the time periods the descriptors are published under, went stale.
fn refresh_due(
    stale: bool,
    published: bool,
    publish_due: bool,
    since_refresh: Option<Duration>,
) -> bool {
    stale && published && (publish_due || since_refresh.is_none_or(|t| t > REPUBLISH_EVERY))
}

/// When the consensus is next refreshed. A failed refresh (no memory, a directory that did
/// not answer) is retried after [`backoff`] (2 s doubling to 120 s), however the publish
/// schedule goes meanwhile; the consensus in hand stays in use and descriptors are still
/// published with it. While tunnels move data the refresh waits for them, looking again
/// every [`REFRESH_BUSY_RETRY`], for [`REFRESH_PATIENCE`] at most. Pure and clock-injected so
/// it can be tested.
#[derive(Debug, Default)]
struct RefreshSchedule {
    failures: u32,
    retry_at: Option<Instant>,
    /// Since when a due refresh has been waiting for busy tunnels.
    busy_since: Option<Instant>,
}

impl RefreshSchedule {
    /// Whether to refresh now. `regular` is the usual trigger (consensus stale and a
    /// publish due); after a failure or while waiting for tunnels only the retry time counts.
    fn due(&self, now: Instant, regular: bool) -> bool {
        match self.retry_at {
            Some(at) => now >= at,
            None => regular,
        }
    }

    /// A due refresh finds tunnels moving data at `now`. Returns true to wait for them (and
    /// look again shortly), false once it has waited [`REFRESH_PATIENCE`] and goes ahead.
    fn wait_for_quiet(&mut self, now: Instant) -> bool {
        let since = *self.busy_since.get_or_insert(now);
        if now.saturating_duration_since(since) >= REFRESH_PATIENCE {
            return false;
        }
        self.retry_at = Some(now + REFRESH_BUSY_RETRY);
        true
    }

    /// Whether a refresh may still wait for tunnels (it has not waited [`REFRESH_PATIENCE`]).
    fn patient(&self, now: Instant) -> bool {
        self.busy_since
            .is_none_or(|since| now.saturating_duration_since(since) < REFRESH_PATIENCE)
    }

    /// Whether a wait for quiet tunnels has just begun (for one log line per wait).
    fn first_wait(&self, now: Instant) -> bool {
        self.busy_since == Some(now)
    }

    /// A refresh failed at `now`: returns how long until the next try.
    fn failed(&mut self, now: Instant) -> Duration {
        let wait = backoff(self.failures);
        self.failures += 1;
        self.retry_at = Some(now + wait);
        self.busy_since = None;
        wait
    }

    fn succeeded(&mut self) {
        self.failures = 0;
        self.retry_at = None;
        self.busy_since = None;
    }
}

/// One rendezvous in progress or joined, as the slot accounting sees it.
struct RendSlot {
    joined: Cell<bool>,
    busy: Cell<bool>,
    idle_since: Cell<Instant>,
    /// Told to close: its slot has already been given to a newer introduction.
    evicted: Cell<bool>,
}

struct State {
    intros: Vec<Option<IntroSlot>>,
    /// The relay each slot has chosen, from the moment it is picked (before the circuit is
    /// up), so two slots building at once never land on the same relay.
    intro_relays: Vec<Option<RelayInfo>>,
    periods: Vec<PeriodKeys>,
    period_length: u64,
    /// The introduction set changed since the last publish.
    dirty: bool,
    last_publish: Option<Instant>,
    incoming: VecDeque<PendingStream>,
    rendezvous: usize,
    rend_slots: Vec<Rc<RendSlot>>,
    seen_cookies: VecDeque<[u8; 20]>,
    stats: ServiceStats,
    /// At least one descriptor upload has succeeded since the last change.
    reachable: bool,
    /// A refresh asked for from outside (the console), not yet started.
    refresh_requested: Option<RefreshMode>,
}

#[derive(Clone)]
pub struct OnionService {
    tor: Tor,
    identity: Rc<EdExpanded>,
    config: Rc<ServiceConfig>,
    state: Rc<RefCell<State>>,
}

/// A stream opened by a client of the service.
pub struct Incoming {
    pub port: u16,
    pending: PendingStream,
}

impl Incoming {
    pub fn accept(self) -> Result<Stream> {
        self.pending.accept()
    }

    pub fn reject(self) {
        self.pending.reject(end_reason::EXITPOLICY);
    }
}

impl OnionService {
    /// `seed` is the service's ed25519 identity seed; the onion address is a function of it.
    pub fn new(tor: Tor, seed: &[u8; 32], config: ServiceConfig) -> Self {
        let slots = config.intro_points;
        Self {
            tor,
            identity: Rc::new(EdExpanded::from_seed(seed)),
            config: Rc::new(config),
            state: Rc::new(RefCell::new(State {
                intros: (0..slots).map(|_| None).collect(),
                intro_relays: (0..slots).map(|_| None).collect(),
                periods: Vec::new(),
                period_length: 1440,
                dirty: true,
                last_publish: None,
                incoming: VecDeque::new(),
                rendezvous: 0,
                rend_slots: Vec::new(),
                seen_cookies: VecDeque::new(),
                stats: ServiceStats::default(),
                reachable: false,
                refresh_requested: None,
            })),
        }
    }

    pub fn tor(&self) -> &Tor {
        &self.tor
    }

    pub fn identity(&self) -> &EdExpanded {
        &self.identity
    }

    pub fn onion(&self) -> String {
        onion_address(&self.identity.public)
    }

    pub fn stats(&self) -> ServiceStats {
        self.state.borrow().stats.clone()
    }

    /// True once a descriptor naming live introduction points has been uploaded.
    pub fn is_published(&self) -> bool {
        self.state.borrow().reachable
    }

    /// Give memory back when the application cannot get what it needs: close the rendezvous
    /// circuits no stream is using and let go of the spare circuit for a while. Returns how
    /// many circuits were told to close; they are gone within a second.
    pub fn shed_idle(&self) -> usize {
        self.tor.release_spare(SPARE_PAUSE);
        let mut s = self.state.borrow_mut();
        let quiet: Vec<Rc<RendSlot>> = s
            .rend_slots
            .iter()
            .filter(|r| r.joined.get() && !r.busy.get() && !r.evicted.get())
            .filter(|r| r.idle_since.get().elapsed() >= Duration::from_secs(1))
            .cloned()
            .collect();
        for slot in &quiet {
            slot.evicted.set(true);
            s.rendezvous -= 1;
            s.stats.rendezvous_evicted += 1;
        }
        quiet.len()
    }

    /// Refresh the consensus as soon as the service's loop comes round (within a second, or
    /// after a refresh or publish already running), whatever the schedule says.
    pub fn request_refresh(&self, mode: RefreshMode) {
        self.state.borrow_mut().refresh_requested = Some(mode);
    }

    pub fn intro_count(&self) -> usize {
        self.state.borrow().intros.iter().flatten().count()
    }

    /// Start the service's tasks. Returns immediately; poll the executor to make progress.
    pub fn start(&self) {
        let svc = self.clone();
        spawn(async move { svc.run().await });
    }

    /// Wait for the next client stream.
    pub async fn accept(&self) -> Incoming {
        poll_fn(|_| match self.state.borrow_mut().incoming.pop_front() {
            Some(pending) => Poll::Ready(Incoming {
                port: pending.port,
                pending,
            }),
            None => Poll::Pending,
        })
        .await
    }

    /// Ring queries for our own descriptors and for every peer we may dial.
    fn ring_queries(&self, meta: &ConsensusMeta) -> Vec<RingQuery> {
        let periods = meta.hs_periods();
        let mut queries = Vec::new();
        let store = usize::from(meta.hsdir_spread_store);
        let fetch = usize::from(meta.hsdir_spread_fetch);
        for (pair, (period, _)) in periods.pairs.iter().enumerate() {
            let Ok(blinded) = ed_blind_public(&self.identity.public, *period, periods.length)
            else {
                continue;
            };
            for replica in 1..=meta.hsdir_n_replicas {
                let target = hs_service_index(&blinded, replica, *period, periods.length);
                queries.push(RingQuery::new(pair, target, store));
            }
        }
        let (period, _) = periods.pairs[periods.fetch];
        for peer in &self.config.peers {
            let Ok(blinded) = ed_blind_public(peer, period, periods.length) else {
                continue;
            };
            for replica in 1..=meta.hsdir_n_replicas {
                let target = hs_service_index(&blinded, replica, period, periods.length);
                queries.push(RingQuery::new(periods.fetch, target, fetch));
            }
        }
        queries
    }

    /// The inflater for a refresh, asked for through the memory policy, or `None` to fetch
    /// uncompressed. First the heavy-job slot, so a proof check (a 32 KB stack) finishes
    /// before the block is looked for and none starts while it is held; then the block,
    /// checked and taken in one step; failing that, the spare circuit and the idle rendezvous
    /// circuits are closed and the block looked for again for a moment. Tunnels are never
    /// paused for it: a pause lasts 6 s at most and the inflater is held for half a minute,
    /// so memory a pause frees would be back in use long before the refresh ended.
    async fn refresh_inflater(&self, mode: RefreshMode) -> Option<Inflater> {
        if mode == RefreshMode::Identity || !crate::rt::limits().dir_compression {
            return None;
        }
        if mode == RefreshMode::Auto {
            if crate::rt::tunnel_traffic_within(REFRESH_QUIET) {
                log::info!("consensus refresh: tunnels are moving data; fetching uncompressed");
                return None;
            }
            let free = crate::rt::free_heap().unwrap_or(usize::MAX);
            if free < DEFLATE_FREE {
                log::info!(
                    "consensus refresh: {free} bytes free, under the {DEFLATE_FREE} a compressed one wants; fetching uncompressed"
                );
                return None;
            }
        }
        let heavy = crate::rt::heavy().await;
        let mut found = Inflater::try_new();
        let mut closed = None;
        if found.is_none() {
            closed = Some(self.shed_idle());
            let until = Instant::now() + REFRESH_SHED_WAIT;
            while found.is_none() && Instant::now() < until {
                sleep(Duration::from_millis(100)).await;
                found = Inflater::try_new();
            }
        }
        match (found, closed) {
            (Some(mut inflater), closed) => {
                if let Some(closed) = closed {
                    log::info!(
                        "consensus refresh: inflater allocated after closing the spare and {closed} idle rendezvous circuits"
                    );
                }
                inflater.hold(heavy);
                Some(inflater)
            }
            (None, closed) => {
                log::info!(
                    "consensus refresh: no {INFLATER_ROOM}-byte block (largest {}) after closing the spare and {} idle rendezvous circuits; fetching uncompressed",
                    crate::rt::largest_free().unwrap_or(0),
                    closed.unwrap_or(0)
                );
                None
            }
        }
    }

    /// Fetch a new consensus. `yield_to_tunnels`: stop for tunnels that start moving data
    /// (see [`TUNNELS_BUSY`]).
    async fn refresh(&self, mode: RefreshMode, yield_to_tunnels: bool) -> Result<()> {
        let background = crate::rt::background().await;
        let started = Instant::now();
        let before = (
            crate::rt::free_heap().unwrap_or(0),
            crate::rt::largest_free().unwrap_or(0),
        );
        crate::rt::heap_low_reset();
        crate::rt::note_heap();
        let mut turn = DirTurn {
            inflater: self.refresh_inflater(mode).await,
            background: Some(background),
            yield_to_tunnels,
        };
        let deflate = turn.inflater.is_some();
        let svc = self.clone();
        let result = self
            .tor
            .refresh_with(&mut move |meta| svc.ring_queries(meta), &mut turn)
            .await;
        let let_go = deflate && turn.inflater.is_none();
        drop(turn);
        crate::rt::note_heap();
        // One line per refresh, with the memory it took.
        log::info!(
            "consensus refresh {}: mode={} {}{} in {} ms; heap before free={} largest={}, lowest free={}, after free={} largest={}",
            match &result {
                Ok(()) => "done".to_string(),
                Err(e) if *e == TUNNELS_BUSY => "stopped (a tunnel started moving data)".to_string(),
                Err(e) => format!("failed ({e})"),
            },
            mode.name(),
            if deflate { "deflate" } else { "uncompressed" },
            if let_go { " then uncompressed" } else { "" },
            started.elapsed().as_millis(),
            before.0,
            before.1,
            crate::rt::heap_low().unwrap_or(0),
            crate::rt::free_heap().unwrap_or(0),
            crate::rt::largest_free().unwrap_or(0),
        );
        result?;
        let netdir = self.tor.netdir()?;
        let periods = netdir.meta.hs_periods();
        let mut state = self.state.borrow_mut();
        state.stats.refreshes += 1;
        state.period_length = periods.length;
        let wanted: Vec<u64> = periods.pairs.iter().map(|p| p.0).collect();
        if state
            .periods
            .iter()
            .map(|p| p.period)
            .ne(wanted.iter().copied())
        {
            state.periods = wanted
                .iter()
                .filter_map(|&period| {
                    let blinded = self.identity.blind(period, periods.length).ok()?;
                    let subcred = subcredential(&self.identity.public, &blinded.public);
                    Some(PeriodKeys {
                        period,
                        blinded,
                        subcred,
                    })
                })
                .collect();
        }
        // New consensus, possibly new directories: publish again.
        state.dirty = true;
        Ok(())
    }

    /// How long the consensus in hand stays valid, for the log of a failed refresh.
    fn consensus_validity(&self) -> String {
        match self.tor.netdir() {
            Ok(netdir) => {
                let left = netdir.meta.valid_until as i64 - now_unix() as i64;
                if left >= 0 {
                    format!("the consensus in hand is valid for another {left} s")
                } else {
                    format!("the consensus in hand expired {} s ago", -left)
                }
            }
            Err(_) => "no consensus yet".into(),
        }
    }

    async fn run(self) {
        let mut attempt = 0;
        while let Err(e) = self.refresh(RefreshMode::Auto, false).await {
            log::warn!("bootstrap failed: {e}");
            sleep(backoff(attempt)).await;
            attempt += 1;
        }
        log::info!("onion service {} starting", self.onion());
        self.tor.keep_spare();
        for slot in 0..self.config.intro_points {
            let svc = self.clone();
            spawn(async move { svc.intro_task(slot).await });
        }
        let started = Instant::now();
        let mut schedule = RefreshSchedule::default();
        loop {
            sleep(Duration::from_millis(500)).await;
            let (stale, fetched) = match self.tor.netdir() {
                Ok(n) => (n.is_stale(), Some(n.fetched)),
                Err(_) => (true, None),
            };
            let (ready, dirty, last, asked) = {
                let mut s = self.state.borrow_mut();
                (
                    s.intros.iter().flatten().count(),
                    s.dirty,
                    s.last_publish,
                    s.refresh_requested.take(),
                )
            };
            let due = last.is_none_or(|t| t.elapsed() > REPUBLISH_EVERY);
            let regular = refresh_due(stale, last.is_some(), due, fetched.map(|t| t.elapsed()));
            let mode = asked.or_else(|| {
                schedule
                    .due(Instant::now(), regular)
                    .then_some(RefreshMode::Auto)
            });
            if let Some(mode) = mode {
                if asked.is_some() {
                    log::info!("consensus refresh asked for (mode {})", mode.name());
                }
                let now = Instant::now();
                if mode == RefreshMode::Auto
                    && crate::rt::tunnel_traffic_within(REFRESH_QUIET)
                    && schedule.wait_for_quiet(now)
                {
                    if schedule.first_wait(now) {
                        log::info!(
                            "consensus refresh postponed: tunnels are moving data; waiting for {} s of quiet, {} min at most",
                            REFRESH_QUIET.as_secs(),
                            REFRESH_PATIENCE.as_secs() / 60
                        );
                    }
                } else {
                    // The hourly refresh stops for tunnels that start moving data, for as long
                    // as it would wait for them before starting.
                    let yields = mode == RefreshMode::Auto && schedule.patient(Instant::now());
                    match self.refresh(mode, yields).await {
                        Ok(()) => schedule.succeeded(),
                        Err(e) if e == TUNNELS_BUSY && schedule.wait_for_quiet(Instant::now()) => {
                            log::info!(
                                "consensus refresh postponed: a tunnel started moving data during the consensus download"
                            );
                        }
                        Err(e) => {
                            let wait = schedule.failed(Instant::now());
                            self.state.borrow_mut().stats.refresh_failures += 1;
                            log::warn!(
                                "consensus refresh failed: {e}; next try in {} s; {}",
                                wait.as_secs(),
                                self.consensus_validity()
                            );
                        }
                    }
                    // Look at the publish state afresh: a refresh marks the set dirty, and a
                    // failed one still lets a due publish go out with the consensus in hand.
                    continue;
                }
            }
            // Publish when every introduction point is up, or after a grace period with at
            // least one, so a single slow relay cannot keep the service dark.
            let enough = ready == self.config.intro_points
                || (ready > 0 && started.elapsed() > Duration::from_secs(45));
            if enough && (dirty || due) {
                // Give a just-changed set a moment to settle so one upload covers it.
                sleep(Duration::from_secs(2)).await;
                self.publish().await;
            }
        }
    }

    async fn intro_task(self, slot: usize) {
        let mut attempt = 0u32;
        loop {
            match self.intro_once(slot).await {
                Ok(()) => attempt = 0,
                Err(e) => {
                    log::info!("introduction point {slot}: {e}");
                    attempt += 1;
                }
            }
            {
                let mut s = self.state.borrow_mut();
                s.intro_relays[slot] = None;
                if s.intros[slot].take().is_some() {
                    s.dirty = true;
                }
            }
            sleep(backoff(attempt.min(5))).await;
        }
    }

    async fn intro_once(&self, slot: usize) -> Result<()> {
        // Avoid relays other slots already use or are building to.
        let used: Vec<RelayInfo> = self
            .state
            .borrow()
            .intro_relays
            .iter()
            .flatten()
            .cloned()
            .collect();
        let exclude: Vec<&RelayInfo> = used.iter().collect();
        let relay_info = self.tor.pick_relay(&exclude)?;
        self.state.borrow_mut().intro_relays[slot] = Some(relay_info.clone());
        let circ = self.tor.circuit_to(&relay_info).await?;

        let auth = EdExpanded::generate();
        let (enc_secret, enc_public) = x25519_keypair();
        // ESTABLISH_INTRO: key type, length, key, no extensions; then a MAC keyed with the
        // circuit's KH and a signature by the authentication key.
        let mut body = Vec::with_capacity(36 + 32 + 2 + 64);
        body.push(2);
        body.extend_from_slice(&[0, 32]);
        body.extend_from_slice(&auth.public);
        body.push(0);
        let kh = circ.kh(circ.hops() - 1)?;
        let mac = hs_mac(&kh, &[&body]);
        body.extend_from_slice(&mac);
        let mut signed = b"Tor establish-intro cell v1".to_vec();
        signed.extend_from_slice(&body);
        let sig = auth.sign(&signed);
        body.extend_from_slice(&[0, 64]);
        body.extend_from_slice(&sig);
        circ.send(relay::ESTABLISH_INTRO, &body)?;
        circ.recv_ctrl(relay::INTRO_ESTABLISHED, "INTRO_ESTABLISHED")
            .await?;
        log::info!(
            "introduction point {slot} established at {}",
            relay_info.addr
        );

        let info = IntroInfo {
            relay: relay_info,
            auth_key: auth.public,
            enc_key: enc_public,
        };
        {
            let mut s = self.state.borrow_mut();
            s.intros[slot] = Some(IntroSlot {
                info: info.clone(),
                established: Instant::now(),
            });
            s.dirty = true;
        }
        let keys = Rc::new((enc_secret, info));
        loop {
            let msg = circ.next_ctrl().await?;
            if msg.cmd != relay::INTRODUCE2 {
                continue;
            }
            log::info!("introduction received at point {slot}");
            let received = Instant::now();
            let svc = self.clone();
            let keys = keys.clone();
            spawn(async move {
                if let Err(e) = svc.rendezvous(&keys.0, &keys.1, msg.data, received).await {
                    log::info!("rendezvous failed: {e}");
                    svc.state.borrow_mut().stats.rendezvous_failed += 1;
                }
            });
        }
    }

    async fn rendezvous(
        &self,
        enc_secret: &StaticSecret,
        intro: &IntroInfo,
        body: Vec<u8>,
        received: Instant,
    ) -> Result<()> {
        // LEGACY_KEY_ID (20) | AUTH_KEY_TYPE (1) | AUTH_KEY_LEN (2) | AUTH_KEY | N_EXT | exts
        let bad = Error::Proto("malformed introduce2");
        if body.len() < 20 + 3 + 32 + 1 || body[20] != 2 || body[21..23] != [0, 32] {
            return Err(bad);
        }
        if body[23..55] != intro.auth_key {
            return Err(Error::Proto("introduce2 for another key"));
        }
        let mut at = 56;
        for _ in 0..body[55] {
            let len = *body.get(at + 1).ok_or(bad.clone())? as usize;
            at += 2 + len;
        }
        let (header, rest) = body.split_at_checked(at).ok_or(bad.clone())?;

        // The client encrypted to whichever period's subcredential its descriptor carried.
        let subcreds: Vec<[u8; 32]> = self
            .state
            .borrow()
            .periods
            .iter()
            .map(|p| p.subcred)
            .collect();
        let opened = hs_service_open_intro_any(
            enc_secret,
            &intro.enc_key,
            &intro.auth_key,
            &subcreds,
            header,
            rest,
        )
        .map_err(|_| Error::Proto("introduce2 did not authenticate"))?;

        // RENDEZVOUS_COOKIE (20) | N_EXT | exts | ONION_KEY_TYPE | LEN (2) | KEY | link specifiers
        let p = &opened.plaintext;
        let cookie: [u8; 20] = p.get(..20).ok_or(bad.clone())?.try_into().unwrap();
        let mut at = 21;
        for _ in 0..*p.get(20).ok_or(bad.clone())? {
            let len = *p.get(at + 1).ok_or(bad.clone())? as usize;
            at += 2 + len;
        }
        let key_header = p.get(at..at + 3).ok_or(bad.clone())?;
        if key_header != [1, 0, 32] {
            return Err(Error::Proto("introduce2 onion key type"));
        }
        let ntor_key: [u8; 32] = p
            .get(at + 3..at + 35)
            .ok_or(bad.clone())?
            .try_into()
            .unwrap();
        let (rend_point, _) =
            RelayInfo::from_link_specifiers(p.get(at + 35..).ok_or(bad)?, ntor_key)?;

        {
            let mut s = self.state.borrow_mut();
            s.stats.introductions += 1;
            if s.seen_cookies.contains(&cookie) {
                return Err(Error::Proto("replayed introduction"));
            }
            if s.seen_cookies.len() == INTRO_REPLAY_WINDOW {
                s.seen_cookies.pop_front();
            }
            s.seen_cookies.push_back(cookie);
            if s.rendezvous >= self.config.max_rendezvous {
                // Full: the circuit that has been quiet longest makes room, if one has been
                // quiet long enough to be a leftover.
                let quiet = s
                    .rend_slots
                    .iter()
                    .filter(|r| r.joined.get() && !r.busy.get() && !r.evicted.get())
                    .filter(|r| r.idle_since.get().elapsed() >= REND_EVICT_AFTER)
                    .min_by_key(|r| r.idle_since.get())
                    .cloned();
                let Some(quiet) = quiet else {
                    return Err(Error::Unavailable("too many rendezvous circuits"));
                };
                quiet.evicted.set(true);
                s.rendezvous -= 1;
                s.stats.rendezvous_evicted += 1;
            }
            s.rendezvous += 1;
        }
        let slot = Rc::new(RendSlot {
            joined: Cell::new(false),
            busy: Cell::new(false),
            idle_since: Cell::new(Instant::now()),
            evicted: Cell::new(false),
        });
        self.state.borrow_mut().rend_slots.push(slot.clone());
        let result = self
            .serve_rendezvous(&opened, intro, cookie, &rend_point, &slot, received)
            .await;
        let mut s = self.state.borrow_mut();
        s.rend_slots.retain(|r| !Rc::ptr_eq(r, &slot));
        if !slot.evicted.get() {
            s.rendezvous -= 1;
        }
        result
    }

    /// A circuit to the rendezvous point: the spare if there is one, else built from
    /// scratch, each try bounded and through a different middle relay.
    async fn rendezvous_circuit(&self, rend_point: &RelayInfo) -> Result<(Circuit, &'static str)> {
        match self.tor.spare_to(rend_point, REND_EXTEND_TIMEOUT).await {
            Some(Ok(circ)) => return Ok((circ, "spare")),
            Some(Err(e)) => log::debug!("spare circuit to the rendezvous point failed ({e})"),
            None => {}
        }
        let mut last = Error::Unavailable("no rendezvous circuit");
        for _ in 0..REND_BUILD_ATTEMPTS {
            match self
                .tor
                .circuit_to_within(rend_point, REND_BUILD_TIMEOUT)
                .await
            {
                Ok(circ) => return Ok((circ, "fresh")),
                Err(e) => {
                    log::debug!("rendezvous circuit failed ({e}); retrying");
                    last = e;
                }
            }
        }
        Err(last)
    }

    async fn serve_rendezvous(
        &self,
        opened: &crate::crypto::IntroOpened,
        intro: &IntroInfo,
        cookie: [u8; 20],
        rend_point: &RelayInfo,
        slot: &RendSlot,
        received: Instant,
    ) -> Result<()> {
        let opened_after = received.elapsed();
        let (reply, keys) = hs_service_rendezvous(opened, &intro.enc_key, &intro.auth_key)?;
        let keyed_after = received.elapsed();
        let (circ, how) = self.rendezvous_circuit(rend_point).await?;
        let mut body = [0u8; 20 + 64];
        body[..20].copy_from_slice(&cookie);
        body[20..].copy_from_slice(&reply);
        circ.send(relay::RENDEZVOUS1, &body)?;
        circ.add_onion_hop(&keys, true)?;
        self.state.borrow_mut().stats.rendezvous_ok += 1;
        log::info!(
            "rendezvous joined at {} in {:?} ({how} circuit; introduction opened in {:?}, keys in {:?})",
            rend_point.addr,
            received.elapsed(),
            opened_after,
            keyed_after - opened_after
        );
        slot.idle_since.set(Instant::now());
        slot.joined.set(true);

        let mut idle_since = Instant::now();
        loop {
            if slot.evicted.get() {
                log::debug!("idle rendezvous circuit closed to make room");
                return Ok(());
            }
            let next = timeout(Duration::from_secs(1), "begin", circ.next_begin()).await;
            match next {
                Ok(pending) => {
                    idle_since = Instant::now();
                    slot.busy.set(true);
                    slot.idle_since.set(idle_since);
                    let mut s = self.state.borrow_mut();
                    s.stats.streams += 1;
                    if s.incoming.len() >= self.config.accept_backlog {
                        drop(s);
                        pending.reject(end_reason::RESOURCELIMIT);
                    } else {
                        s.incoming.push_back(pending);
                    }
                }
                Err(Error::Timeout(_)) => {
                    let busy = circ.stream_count() > 0;
                    slot.busy.set(busy);
                    if busy {
                        idle_since = Instant::now();
                        slot.idle_since.set(idle_since);
                    } else if idle_since.elapsed() > REND_IDLE {
                        return Ok(());
                    }
                }
                // The client closed the circuit: the normal way a session ends.
                Err(Error::Closed(_)) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    }

    /// Upload both descriptors to every responsible directory.
    async fn publish(&self) {
        let _turn = crate::rt::background().await;
        let now = now_unix();
        let (intros, jobs) = {
            let mut s = self.state.borrow_mut();
            s.dirty = false;
            s.last_publish = Some(Instant::now());
            s.stats.publishes += 1;
            let intros: Vec<IntroInfo> =
                s.intros.iter().flatten().map(|i| i.info.clone()).collect();
            let length = s.period_length;
            let jobs: Vec<(u64, EdExpanded, u64)> = s
                .periods
                .iter()
                .map(|p| (p.period, p.blinded.clone(), length))
                .collect();
            (intros, jobs)
        };
        let jobs_by_period = jobs;
        if intros.is_empty() {
            return;
        }
        let netdir = match self.tor.netdir() {
            Ok(n) => n,
            Err(_) => return,
        };
        let replicas = netdir.meta.hsdir_n_replicas;
        let (mut ok, mut failed) = (0u64, 0u64);
        // One period at a time, so only one 14 KB descriptor exists at once.
        for (period, blinded, length) in jobs_by_period {
            // The revision counter only has to increase per blinded key; unix time does.
            let built = {
                let _heavy = crate::rt::heavy().await;
                build_descriptor(&self.identity.public, &blinded, &intros, now, now)
            };
            let descriptor = match built {
                Ok(d) => Rc::new(d),
                Err(e) => {
                    log::warn!("descriptor build failed: {e}");
                    continue;
                }
            };
            let mut targets: VecDeque<RelayInfo> = VecDeque::new();
            for replica in 1..=replicas {
                let index = hs_service_index(&blinded.public, replica, period, length);
                for dir in self.tor.hsdirs_for(&index) {
                    if !targets.iter().any(|t| t.rsa_id == dir.rsa_id) {
                        targets.push_back(dir);
                    }
                }
            }
            // A few uploads at a time: each is its own three-hop circuit, and one after
            // another they dominate the time from boot to reachable.
            let total = targets.len();
            let targets = Rc::new(RefCell::new(targets));
            let tally = Rc::new(RefCell::new((0u64, 0u64)));
            for _ in 0..crate::rt::limits()
                .upload_concurrency
                .clamp(1, total.max(1))
            {
                let (svc, targets, tally, descriptor) = (
                    self.clone(),
                    targets.clone(),
                    tally.clone(),
                    descriptor.clone(),
                );
                spawn(async move {
                    loop {
                        let Some(dir) = targets.borrow_mut().pop_front() else {
                            return;
                        };
                        let result = svc.upload(&dir, &descriptor).await;
                        let mut t = tally.borrow_mut();
                        match result {
                            Ok(()) => t.0 += 1,
                            Err(e) => {
                                t.1 += 1;
                                log::debug!("descriptor upload to {} failed: {e}", dir.addr);
                            }
                        }
                    }
                });
            }
            poll_fn(|_| {
                let t = tally.borrow();
                if (t.0 + t.1) as usize >= total {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            ok += tally.borrow().0;
            failed += tally.borrow().1;
        }
        let mut s = self.state.borrow_mut();
        s.stats.uploads_ok += ok;
        s.stats.uploads_failed += failed;
        if ok > 0 {
            s.reachable = true;
        } else {
            // Nothing landed: try again soon.
            s.dirty = true;
        }
        log::info!(
            "descriptor published to {ok} directories ({failed} failed), {} introduction points",
            intros.len()
        );
    }

    async fn upload(&self, dir: &RelayInfo, descriptor: &Descriptor) -> Result<()> {
        let circ = self.tor.circuit_to(dir).await?;
        timeout(
            Duration::from_secs(45),
            "descriptor upload",
            dir_post(&circ, "/tor/hs/3/publish", descriptor.as_bytes()),
        )
        .await
    }
}

/// A connection to another onion service: the rendezvous circuit and one stream on it.
pub struct OnionConn {
    pub stream: Stream,
    // Declared after the stream so the stream's END goes out before the circuit closes.
    _circ: Circuit,
}

/// Free heap a descriptor fetch waits for: the download buffer, allocated once at its full
/// size ([`DESCRIPTOR_MAX`], so a larger descriptor is refused rather than grown into), and
/// 20 KB to spare, which also covers checking it (839 bytes beyond the buffer for a 14 KB
/// descriptor, measured on a desktop; `tests/descriptor_memory.rs`).
const DESCRIPTOR_ROOM: usize = DESCRIPTOR_MAX + 20 * 1024;

/// The block the download buffer needs, and 2 KB to spare (see [`crate::rt::alloc_if_room`]).
const DESCRIPTOR_BLOCK: usize = DESCRIPTOR_MAX + 2 * 1024;

/// Why a descriptor fetch stopped short, when asking another directory cannot help.
const SHORT_OF_MEMORY: Error = Error::Unavailable("short of memory for a descriptor");

/// Whether a failed fetch from one directory should end the whole fetch. While memory is
/// short, trying the next one built another circuit and waited for the same memory again,
/// holding the background slot all the while; the caller backs off instead. A descriptor
/// too large for this device does not end it: one directory may serve an oversized body
/// that is not the service's descriptor at all, and the next one may serve the real one.
fn ends_the_fetch(e: &Error) -> bool {
    *e == SHORT_OF_MEMORY
}

/// Try `count` directories in turn from `start` until one answers, or one fails in a way
/// the others would too (see [`ends_the_fetch`]).
async fn each_directory<T, F, Fut>(count: usize, start: usize, mut attempt: F) -> Result<T>
where
    F: FnMut(usize) -> Fut,
    Fut: core::future::Future<Output = Result<T>>,
{
    let mut last = Error::Unavailable("descriptor not found");
    for i in 0..count {
        match attempt((start + i) % count).await {
            Ok(found) => return Ok(found),
            Err(e) if ends_the_fetch(&e) => return Err(e),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Wait for the memory a descriptor needs (`room`, normally [`crate::rt::make_room_for`]),
/// then for the heavy-job slot. In that order: a wait for memory can take seconds, and a
/// proof check needs the slot meanwhile; it frees its own memory before giving the slot back.
async fn room_then_heavy(
    room: impl core::future::Future<Output = core::result::Result<(), String>>,
) -> Result<crate::rt::Heavy> {
    room.await.map_err(|e| {
        log::info!("descriptor fetch postponed: {e}");
        SHORT_OF_MEMORY
    })?;
    Ok(crate::rt::heavy().await)
}

/// Fetch and decrypt the descriptor of `identity` from the directories found at the last
/// refresh (the service must have been listed in `ServiceConfig::peers`, or the ring queried
/// some other way).
pub async fn fetch_descriptor(
    tor: &Tor,
    identity: &[u8; 32],
) -> Result<(Vec<IntroInfo>, [u8; 32])> {
    let netdir = tor.netdir()?;
    let periods = netdir.meta.hs_periods();
    let (period, _) = periods.pairs[periods.fetch];
    let blinded = ed_blind_public(identity, period, periods.length)?;
    let mut dirs: Vec<RelayInfo> = Vec::new();
    for replica in 1..=netdir.meta.hsdir_n_replicas {
        let index = hs_service_index(&blinded, replica, period, periods.length);
        for dir in tor.hsdirs_for(&index) {
            if !dirs.iter().any(|d| d.rsa_id == dir.rsa_id) {
                dirs.push(dir);
            }
        }
    }
    if dirs.is_empty() {
        return Err(Error::Unavailable(
            "no directories known for this onion service",
        ));
    }
    // Start at a random directory so load and failures spread.
    let start = rand_u32() as usize % dirs.len();
    let path = format!("/tor/hs/3/{}", b64_encode(&blinded, false));
    let intros = each_directory(dirs.len(), start, |i| {
        let (dir, path, blinded) = (&dirs[i], &path, &blinded);
        async move {
            let attempt = async {
                let circ = tor.circuit_to(dir).await?;
                // Fetching and opening a descriptor takes the download buffer plus a little,
                // at a moment a download may be holding most of the heap; it waits for room
                // like an HTTPS request does, and tunnels pause until it is done.
                let _resume = crate::rt::ResumeTunnels;
                let _heavy = room_then_heavy(crate::rt::make_room_for(
                    DESCRIPTOR_ROOM,
                    "descriptor fetch",
                ))
                .await?;
                // The buffer is one 16 KB block. Free heap says nothing about whether one that
                // large exists on a fragmented heap, so the block is checked for and taken in
                // one step rather than risked.
                let Some(mut text) = crate::rt::alloc_if_room(DESCRIPTOR_BLOCK, descriptor_buffer)
                else {
                    log::info!(
                        "descriptor fetch postponed: no {DESCRIPTOR_BLOCK}-byte block (largest {})",
                        crate::rt::largest_free().unwrap_or(0)
                    );
                    return Err(SHORT_OF_MEMORY);
                };
                dir_get_identity(&circ, path, &mut |chunk| {
                    append_descriptor(&mut text, chunk)
                })
                .await?;
                drop(circ);
                // The downloaded text becomes the outer layer in place (see `parse_outer`).
                let outer = parse_outer(text, blinded, now_unix())?;
                parse_inner(outer, identity, blinded, now_unix())
            };
            attempt.await.inspect_err(|e| {
                log::debug!("descriptor fetch from {} failed: {e}", dir.addr);
            })
        }
    })
    .await?;
    Ok((intros, subcredential(identity, &blinded)))
}

/// Dial `identity` on `port`: descriptor, rendezvous point, introduction, end-to-end keys.
pub async fn connect_onion(tor: &Tor, identity: &[u8; 32], port: u16) -> Result<OnionConn> {
    let (intros, subcred) = fetch_descriptor(tor, identity).await?;
    connect_with(tor, &intros, &subcred, port).await
}

/// Dial through introduction points already known (from an earlier `fetch_descriptor`).
pub async fn connect_with(
    tor: &Tor,
    intros: &[IntroInfo],
    subcred: &[u8; 32],
    port: u16,
) -> Result<OnionConn> {
    if intros.is_empty() {
        return Err(Error::Unavailable("no introduction points"));
    }
    let mut last = Error::Unavailable("no introduction point worked");
    let start = rand_u32() as usize % intros.len();
    for i in 0..intros.len() {
        let intro = &intros[(start + i) % intros.len()];
        match connect_via(tor, intro, subcred, port).await {
            Ok(conn) => return Ok(conn),
            Err(e) => {
                log::debug!("introduction via {} failed: {e}", intro.relay.addr);
                last = e;
            }
        }
    }
    Err(last)
}

async fn connect_via(
    tor: &Tor,
    intro: &IntroInfo,
    subcred: &[u8; 32],
    port: u16,
) -> Result<OnionConn> {
    // Our end of the meeting: a circuit to a relay of our choosing, holding a cookie.
    let rend_point = tor.pick_relay(&[&intro.relay])?;
    let rend_circ = tor.circuit_to(&rend_point).await?;
    let cookie: [u8; 20] = rand_array();
    rend_circ.send(relay::ESTABLISH_RENDEZVOUS, &cookie)?;
    rend_circ
        .recv_ctrl(relay::RENDEZVOUS_ESTABLISHED, "RENDEZVOUS_ESTABLISHED")
        .await?;

    // INTRODUCE1 through the introduction point.
    let (ntor, enc_key, mac_key) = HsNtorClient::start(intro.enc_key, intro.auth_key, subcred)?;
    let mut header = Vec::with_capacity(56);
    header.extend_from_slice(&[0u8; 20]);
    header.extend_from_slice(&[2, 0, 32]);
    header.extend_from_slice(&intro.auth_key);
    header.push(0);
    let mut plaintext = Vec::with_capacity(INTRODUCE1_MIN);
    plaintext.extend_from_slice(&cookie);
    plaintext.push(0);
    plaintext.extend_from_slice(&[1, 0, 32]);
    plaintext.extend_from_slice(&rend_point.ntor_key);
    plaintext.extend_from_slice(&rend_point.link_specifiers());
    let unpadded = header.len() + 32 + plaintext.len() + 32;
    if unpadded < INTRODUCE1_MIN {
        plaintext.resize(plaintext.len() + INTRODUCE1_MIN - unpadded, 0);
    }
    aes256_ctr_apply(&enc_key, &[0u8; 16], &mut plaintext);
    let mac = hs_mac(&mac_key, &[&header, &ntor.public, &plaintext]);
    let mut body = header;
    body.extend_from_slice(&ntor.public);
    body.extend_from_slice(&plaintext);
    body.extend_from_slice(&mac);

    let intro_circ = tor.circuit_to(&intro.relay).await?;
    intro_circ.send(relay::INTRODUCE1, &body)?;
    log::debug!("INTRODUCE1 sent through {}", intro.relay.addr);
    let ack = intro_circ
        .recv_ctrl(relay::INTRODUCE_ACK, "INTRODUCE_ACK")
        .await?;
    if ack.data.len() >= 2 && ack.data[..2] != [0, 0] {
        log::debug!(
            "{} answered INTRODUCE1 with status {:02x}{:02x}",
            intro.relay.addr,
            ack.data[0],
            ack.data[1]
        );
        return Err(Error::Proto("introduction refused"));
    }
    log::debug!("{} acknowledged the introduction", intro.relay.addr);
    drop(intro_circ);

    // The service joins our circuit and proves it holds the introduction keys.
    let joined = timeout(
        Duration::from_secs(60),
        "RENDEZVOUS2",
        rend_circ.next_ctrl(),
    )
    .await?;
    if joined.cmd != relay::RENDEZVOUS2 {
        return Err(Error::Proto("unexpected message instead of RENDEZVOUS2"));
    }
    let keys = ntor.finish(&joined.data)?;
    rend_circ.add_onion_hop(&keys, false)?;
    let stream = rend_circ.begin("", port).await?;
    Ok(OnionConn {
        stream,
        _circ: rend_circ,
    })
}

impl IntroSlot {
    #[allow(dead_code)]
    fn age(&self) -> Duration {
        self.established.elapsed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hsdesc::DESCRIPTOR_TOO_LARGE;
    use crate::rt::{heavy, spawn, yield_now, Executor};

    fn run<T: 'static>(fut: impl core::future::Future<Output = T> + 'static) -> T {
        let out = Rc::new(RefCell::new(None));
        let o = out.clone();
        spawn(async move {
            *o.borrow_mut() = Some(fut.await);
        });
        let mut exec = Executor::new();
        while exec.turn() > 0 {}
        let value = out.borrow_mut().take();
        value.expect("finished")
    }

    /// A fetch that cannot have its memory stops at the first directory instead of building
    /// a circuit to every one and waiting for the same memory again at each. Any other
    /// failure, an oversized descriptor included, moves on to the next directory.
    #[test]
    fn a_fetch_stops_at_the_first_answer_no_directory_can_change() {
        let tried = Rc::new(RefCell::new(Vec::new()));
        let t = tried.clone();
        let result = run(each_directory::<(), _, _>(6, 4, move |i| {
            t.borrow_mut().push(i);
            async move { Err(SHORT_OF_MEMORY) }
        }));
        assert_eq!(result, Err(SHORT_OF_MEMORY));
        assert_eq!(*tried.borrow(), vec![4]);
        // Ordinary failures: every directory, from the random start, then the last error.
        for answer in [Error::Http(404), DESCRIPTOR_TOO_LARGE] {
            let tried = Rc::new(RefCell::new(Vec::new()));
            let (t, a) = (tried.clone(), answer.clone());
            let result = run(each_directory::<(), _, _>(3, 2, move |i| {
                t.borrow_mut().push(i);
                let a = a.clone();
                async move { Err(a) }
            }));
            assert_eq!(result, Err(answer));
            assert_eq!(*tried.borrow(), vec![2, 0, 1]);
        }
        // The first answer ends it.
        let result = run(each_directory(3, 0, |i| async move {
            if i == 1 {
                Ok(i)
            } else {
                Err(Error::Timeout("t"))
            }
        }));
        assert_eq!(result, Ok(1));
    }

    /// A failed refresh is retried on the back-off schedule whatever the regular trigger
    /// says, and a success returns to the regular trigger.
    #[test]
    fn a_failed_refresh_is_retried_with_back_off() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut schedule = RefreshSchedule::default();
        assert!(!schedule.due(t0, false));
        assert!(schedule.due(t0, true), "stale and a publish due");

        // Failures: 2, 4, 8, ... seconds, capped at two minutes.
        let mut now = t0;
        let mut waits = Vec::new();
        for _ in 0..9 {
            let wait = schedule.failed(now);
            waits.push(wait.as_secs());
            // Not before the wait is over, even if the regular trigger fires...
            assert!(!schedule.due(now + wait - Duration::from_millis(1), true));
            // ...and at its end even if it does not (a publish went out meanwhile).
            now += wait;
            assert!(schedule.due(now, false));
        }
        assert_eq!(waits, vec![2, 4, 8, 16, 32, 64, 120, 120, 120]);

        schedule.succeeded();
        assert!(!schedule.due(at(10_000), false));
        assert!(schedule.due(at(10_000), true));
        assert_eq!(schedule.failed(at(10_000)), Duration::from_secs(2));
    }

    /// The regular refresh comes round once the consensus is stale and either a publish is
    /// due or the consensus is 75 minutes old, however often descriptors were published in
    /// between (each change of introduction points publishes and resets the publish clock).
    #[test]
    fn the_regular_refresh_does_not_wait_for_a_due_publish_for_ever() {
        let old = Some(REPUBLISH_EVERY + Duration::from_secs(1));
        let recent = Some(Duration::from_secs(30 * 60));
        // Not stale, or never published: never.
        assert!(!refresh_due(false, true, true, old));
        assert!(!refresh_due(true, false, true, old));
        // Stale and a publish due: as before.
        assert!(refresh_due(true, true, true, recent));
        // Stale, publishes keep happening, but the consensus is 75 minutes old: due anyway.
        assert!(refresh_due(true, true, false, old));
        // Stale, a recent consensus and a recent publish: not yet.
        assert!(!refresh_due(true, true, false, recent));
    }

    /// While tunnels move data a due refresh waits, looking again every few seconds without
    /// counting failures, for half an hour at most; then it goes ahead.
    #[test]
    fn a_refresh_waits_for_quiet_tunnels_but_not_forever() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut schedule = RefreshSchedule::default();
        assert!(schedule.wait_for_quiet(at(0)));
        assert!(schedule.first_wait(at(0)));
        assert!(!schedule.due(at(4), true), "looks again after 5 s");
        assert!(
            schedule.due(at(5), false),
            "even if the regular trigger is gone"
        );
        assert!(schedule.wait_for_quiet(at(5)));
        assert!(!schedule.first_wait(at(5)), "one log line per wait");
        assert!(schedule.wait_for_quiet(at(1799)));
        assert!(schedule.patient(at(1799)), "still stops for tunnels");
        assert!(
            !schedule.wait_for_quiet(at(1800)),
            "goes ahead after 30 min"
        );
        assert!(!schedule.patient(at(1800)), "and no longer stops for them");
        // It ran and succeeded: the next wait starts afresh.
        schedule.succeeded();
        assert!(schedule.wait_for_quiet(at(5000)));
        assert!(schedule.wait_for_quiet(at(5000 + 1799)));
        // A failure does not inherit the wait either.
        schedule.failed(at(7000));
        assert!(schedule.wait_for_quiet(at(7002)));
        assert!(schedule.first_wait(at(7002)));
        assert_eq!(schedule.failures, 1, "waiting is not failing");
    }

    fn service() -> OnionService {
        let tor = Tor::new(Box::<crate::netdir::MemScratch>::default(), [3u8; 32]);
        OnionService::new(tor, &[4u8; 32], ServiceConfig::default())
    }

    /// The inflater is allocated only once a proof check running at the time has given the
    /// heavy-job slot back, and the slot stays taken for as long as the inflater lives. An
    /// uncompressed refresh does not wait for the slot at all.
    #[test]
    fn a_refresh_takes_the_heavy_slot_before_its_inflater() {
        let svc = service();
        // A proof check holds the slot for a few turns.
        let checking = Rc::new(Cell::new(true));
        let c = checking.clone();
        spawn(async move {
            let _slot = heavy().await;
            for _ in 0..5 {
                yield_now().await;
            }
            c.set(false);
        });
        let s = svc.clone();
        let check_done_first = checking.clone();
        let (got, slot_free_meanwhile) = run(async move {
            yield_now().await;
            let inflater = s.refresh_inflater(RefreshMode::Deflate).await;
            let allocated_after_check = !check_done_first.get();
            // While it lives, a second heavy job waits.
            let taken = Rc::new(Cell::new(false));
            let t = taken.clone();
            spawn(async move {
                let _slot = heavy().await;
                t.set(true);
            });
            for _ in 0..3 {
                yield_now().await;
            }
            let free_meanwhile = taken.get();
            drop(inflater);
            (allocated_after_check, free_meanwhile)
        });
        assert!(got, "the inflater was allocated during the proof check");
        assert!(
            !slot_free_meanwhile,
            "the slot was free while the inflater lived"
        );

        // Uncompressed: no inflater, and no wait for a slot someone else holds.
        let svc = service();
        let none = run(async move {
            let _held = heavy().await;
            svc.refresh_inflater(RefreshMode::Identity).await.is_none()
        });
        assert!(none);
    }

    /// The heavy-job slot is taken only once the memory is there: a proof check that needs
    /// the slot runs while a descriptor fetch waits for memory, and a fetch refused its
    /// memory never takes the slot at all.
    #[test]
    fn a_descriptor_fetch_takes_the_heavy_slot_only_after_its_memory() {
        let proof_ran_during_wait = Rc::new(Cell::new(false));
        let waiting = Rc::new(Cell::new(true));
        let (ran, w) = (proof_ran_during_wait.clone(), waiting.clone());
        // The proof check arrives while the fetch waits for memory.
        spawn(async move {
            yield_now().await;
            let _slot = heavy().await;
            ran.set(w.get());
        });
        let w = waiting.clone();
        let result = run(room_then_heavy(async move {
            for _ in 0..10 {
                yield_now().await;
            }
            w.set(false);
            Err::<(), _>("short of memory (20000 bytes free)".to_string())
        }));
        assert_eq!(result.err(), Some(SHORT_OF_MEMORY));
        assert!(
            proof_ran_during_wait.get(),
            "the fetch held the slot while waiting"
        );

        // Memory granted: the slot follows.
        let got = run(async { room_then_heavy(async { Ok(()) }).await.map(drop) });
        assert_eq!(got, Ok(()));
    }
}
