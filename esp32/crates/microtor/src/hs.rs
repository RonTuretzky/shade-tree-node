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
use crate::dir::{dir_get_identity, dir_post, ConsensusMeta, Inflater};
use crate::hsdesc::{
    append_descriptor, build_descriptor, descriptor_buffer, onion_address, parse_inner,
    parse_outer, subcredential, Descriptor, IntroInfo, DESCRIPTOR_MAX,
};
use crate::netdir::{
    backoff, hs_service_index, now_unix, DirTurn, RingQuery, CONSENSUS_TOO_LARGE, TUNNELS_BUSY,
};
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
/// A due refresh waits until tunnels have carried no bulk traffic (see
/// [`crate::rt::BULK_BYTES`]) for this long. On the board an uncompressed refresh beside a 10
/// MB download slowed the download to 6 to 8 KB/s.
const REFRESH_QUIET: Duration = Duration::from_secs(10);
/// Tries a refresh lets tunnels stop before the next one does not yield. Tunnels that keep
/// stopping it are not one download that will end (that stops it once, and the refresh then
/// waits for the download), but traffic that comes back every minute or so: one second of
/// bulk data every 37 to 97 s stopped every try, and a refresh that waited out its patience
/// threw away five partial consensuses, about 5.5 MB, each time.
const STOPS_BEFORE_GOING_AHEAD: u32 = 3;
/// While tunnels stay busy, how often a waiting refresh looks again.
const REFRESH_BUSY_RETRY: Duration = Duration::from_secs(5);
/// How long a due refresh gives way to tunnels, waiting before it starts and stopping when
/// they start, before it goes ahead regardless. A refresh drawn late in its window (which
/// closes 15 minutes before the consensus in hand expires) would wait past `valid-until`, so
/// the patience also ends [`PATIENCE_MARGIN`] before that.
const REFRESH_PATIENCE: Duration = Duration::from_secs(30 * 60);
/// The patience ends at the latest this long before the consensus in hand expires.
const PATIENCE_MARGIN: u64 = 10 * 60;
/// Free heap a refresh wants before it fetches the consensus compressed. A compressed refresh
/// took 86 KB at its peak on the board (an uncompressed one about 40 KB); a client that
/// arrives meanwhile needs about 24 KB more (its rendezvous, its envelope, the wait for its
/// proof check), and 16 KB stay spare. With the 108 KB a serving node has free at idle that
/// is never the case, so only the boot refresh is compressed: a client that arrived during a
/// compressed refresh on the board found the heap empty and the node restarted.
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
    /// The introduction circuit: its link and id (see [`OnionService::is_published`]).
    circuit: (usize, u32),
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

/// When a newer consensus can be fetched, as Tor clients do it (dir-spec 5.1, quoted from
/// the specification in this repository's `torspec/dir-spec.txt`): at a time "chosen
/// uniformly at random from the interval between the time 3/4 into the first interval after
/// the consensus is no longer fresh, and 7/8 of the time remaining after that before the
/// consensus is invalid". For the hourly consensuses that is 105 to 170 minutes after
/// `valid-after`; the caches have the next one by then, and the window closes 15 minutes
/// before the consensus in hand expires. Unix seconds, `(earliest, latest)`.
fn refresh_window(valid_after: u64, fresh_until: u64, valid_until: u64) -> (u64, u64) {
    let fresh = fresh_until.saturating_sub(valid_after);
    let earliest = fresh_until + fresh * 3 / 4;
    let latest = earliest + valid_until.saturating_sub(earliest) * 7 / 8;
    (earliest, latest.max(earliest))
}

/// Whether a refresh fetches the consensus compressed, and if not why. Only with the 43 KB
/// inflater (see [`DEFLATE_FREE`]), and never while tunnels carry bulk traffic.
fn compression(
    mode: RefreshMode,
    free: usize,
    bulk: bool,
) -> core::result::Result<(), &'static str> {
    match mode {
        RefreshMode::Identity => Err("asked for uncompressed"),
        RefreshMode::Deflate => Ok(()),
        RefreshMode::Auto if bulk => Err("tunnels are moving data"),
        RefreshMode::Auto if free < DEFLATE_FREE => {
            Err("less free heap than a compressed refresh wants")
        }
        RefreshMode::Auto => Ok(()),
    }
}

/// What the service's loop does about the consensus on one turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Plan {
    Idle,
    /// A refresh is due but tunnels are busy: wait (and log, the first time).
    Wait {
        first: bool,
    },
    /// Refresh now. `yields`: stop for tunnels (see `netdir::TUNNELS_BUSY`). `forced`: asked
    /// for from the console, so a consensus as old as the one in hand is accepted.
    Refresh {
        mode: RefreshMode,
        yields: bool,
        forced: bool,
    },
}

/// How a refresh ended, for [`RefreshSchedule::outcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Done,
    /// It gave way to tunnels part way.
    Stopped,
    Failed,
    /// The consensus was larger than this device takes (see `netdir::CONSENSUS_MAX`). The next
    /// one will not be smaller, so every try would download the cap and fail again.
    TooLarge,
}

/// How a refresh's result counts for the schedule.
fn outcome_of(result: &Result<()>) -> Outcome {
    match result {
        Ok(()) => Outcome::Done,
        Err(e) if *e == TUNNELS_BUSY => Outcome::Stopped,
        Err(e) if *e == CONSENSUS_TOO_LARGE => Outcome::TooLarge,
        Err(_) => Outcome::Failed,
    }
}

/// The wait after a consensus too large for this device: six hours, four tries a day of at
/// most 6 MB each, until the operator sees the warnings and the STATUS line.
const TOO_LARGE_BACKOFF: Duration = Duration::from_secs(6 * 3600);

/// Whether tunnels carried traffic worth giving way to within [`REFRESH_QUIET`], from how long
/// ago they last did (see [`crate::rt::BULK_BYTES`]).
fn tunnels_busy(last_bulk_age: Option<Duration>) -> bool {
    last_bulk_age.is_some_and(|age| age < REFRESH_QUIET)
}

/// The oldest consensus a refresh accepts: newer than the one in hand, or as old when the
/// refresh was asked for from the console. None without a consensus (the bootstrap).
fn consensus_floor(in_hand: Option<u64>, forced: bool) -> Option<(u64, bool)> {
    in_hand.map(|valid_after| (valid_after, forced))
}

/// The wait after the `n`th refresh in a row that stopped for tunnels (counting from 1): one
/// minute, doubling to fifteen. Starting again after every ten quiet seconds discarded a
/// partial consensus each time; on a node with a chatty tunnel that was hundreds a day.
fn stop_backoff(n: u32) -> Duration {
    Duration::from_secs((60u64 << n.saturating_sub(1).min(4)).min(15 * 60))
}

/// The wait after the `n`th failed refresh in a row (counting from 1): one minute, doubling to
/// thirty. A failure after the consensus has arrived (a clock, certificate or flash problem)
/// costs its 3.3 MB again at every try, so the tries are spaced far apart.
fn failure_backoff(n: u32) -> Duration {
    Duration::from_secs((60u64 << n.saturating_sub(1).min(5)).min(30 * 60))
}

/// When the consensus is next refreshed. Pure and clock-injected so it can be tested.
///
/// The regular refresh is due at a random point of the consensus's own window (see
/// [`refresh_window`]), drawn once per consensus. A due refresh waits while tunnels carry bulk
/// traffic, and one that stops part way for them waits [`stop_backoff`] before the next try;
/// neither counts as a failure. After [`STOPS_BEFORE_GOING_AHEAD`] stops, or once it has
/// given way to tunnels for [`REFRESH_PATIENCE`], the next try does not stop, and comes at
/// once if the patience ran out while the last one was running. A failure is
/// retried after [`failure_backoff`], and descriptors are still published meanwhile with the
/// consensus in hand.
#[derive(Debug, Default)]
struct RefreshSchedule {
    /// Unix time the regular refresh is due, and the `valid-after` it was drawn for.
    due_at: Option<(u64, u64)>,
    /// The consensus in hand's `valid-until`: the patience ends before it.
    valid_until: Option<u64>,
    failures: u32,
    stops: u32,
    retry_at: Option<Instant>,
    /// When the refresh now pending first came due: its patience counts from here.
    due_since: Option<Instant>,
    /// The wait for quiet tunnels has been logged.
    wait_logged: bool,
    /// A console `refresh` waiting its turn.
    asked: bool,
}

impl RefreshSchedule {
    /// The consensus in hand has these times; `unit` is a uniform draw in [0, 1).
    fn consensus(&mut self, valid_after: u64, fresh_until: u64, valid_until: u64, unit: f64) {
        if self
            .due_at
            .is_some_and(|(_, drawn_for)| drawn_for == valid_after)
        {
            return;
        }
        self.valid_until = Some(valid_until);
        let (earliest, latest) = refresh_window(valid_after, fresh_until, valid_until);
        let at = earliest + ((latest - earliest) as f64 * unit) as u64;
        self.due_at = Some((at, valid_after));
    }

    /// The unix time the regular refresh is due, if a consensus is in hand.
    fn due_unix(&self) -> Option<u64> {
        self.due_at.map(|(at, _)| at)
    }

    /// Whether it may still give way to tunnels: it came due less than [`REFRESH_PATIENCE`]
    /// ago.
    fn patient(&self, now: Instant, now_unix: u64) -> bool {
        self.patience_left(now, now_unix) > Duration::ZERO
    }

    /// How much of the patience is left: [`REFRESH_PATIENCE`] from when the refresh came due,
    /// and never past [`PATIENCE_MARGIN`] before the consensus in hand expires.
    fn patience_left(&self, now: Instant, now_unix: u64) -> Duration {
        let by_clock = self.due_since.map_or(REFRESH_PATIENCE, |since| {
            (since + REFRESH_PATIENCE).saturating_duration_since(now)
        });
        let by_validity = self.valid_until.map_or(by_clock, |until| {
            Duration::from_secs(
                until
                    .saturating_sub(PATIENCE_MARGIN)
                    .saturating_sub(now_unix),
            )
        });
        by_clock.min(by_validity)
    }

    /// One turn of the service's loop. `asked`: a console refresh just arrived. `published`:
    /// the service has published once (the first refresh is the bootstrap's). `bulk`: tunnels
    /// carried bulk traffic within [`REFRESH_QUIET`].
    fn plan(
        &mut self,
        now: Instant,
        now_unix: u64,
        asked: Option<RefreshMode>,
        published: bool,
        bulk: bool,
    ) -> Plan {
        match asked {
            Some(RefreshMode::Auto) => {
                // As the regular refresh would: now, unless tunnels are busy.
                self.asked = true;
                self.retry_at = Some(now);
            }
            Some(mode) => {
                return Plan::Refresh {
                    mode,
                    yields: false,
                    forced: true,
                }
            }
            None => {}
        }
        let due = match self.retry_at {
            Some(at) => now >= at,
            None => published && self.due_unix().is_some_and(|at| now_unix >= at),
        };
        if !due {
            return Plan::Idle;
        }
        self.due_since.get_or_insert(now);
        if bulk && self.patient(now, now_unix) {
            let first = !core::mem::replace(&mut self.wait_logged, true);
            self.retry_at = Some(now + REFRESH_BUSY_RETRY);
            return Plan::Wait { first };
        }
        Plan::Refresh {
            mode: RefreshMode::Auto,
            yields: self.patient(now, now_unix) && self.stops < STOPS_BEFORE_GOING_AHEAD,
            forced: self.asked,
        }
    }

    /// How the refresh [`RefreshSchedule::plan`] started ended, at `now`. Returns the wait
    /// before the next try, if one is scheduled.
    fn outcome(&mut self, now: Instant, now_unix: u64, outcome: Outcome) -> Option<Duration> {
        match outcome {
            Outcome::Done => {
                *self = Self {
                    due_at: self.due_at,
                    valid_until: self.valid_until,
                    ..Self::default()
                };
                None
            }
            Outcome::TooLarge => {
                self.failures += 1;
                self.retry_at = Some(now + TOO_LARGE_BACKOFF);
                Some(TOO_LARGE_BACKOFF)
            }
            Outcome::Stopped => {
                self.due_since.get_or_insert(now);
                self.stops += 1;
                // Never past the end of the patience: then the next try goes ahead, at once if
                // the patience ran out while this one was running.
                let wait = stop_backoff(self.stops).min(self.patience_left(now, now_unix));
                self.retry_at = Some(now + wait);
                Some(wait)
            }
            Outcome::Failed => {
                self.failures += 1;
                let wait = failure_backoff(self.failures);
                self.retry_at = Some(now + wait);
                Some(wait)
            }
        }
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
    /// The authentication keys of the introduction points named by the last descriptor that
    /// landed somewhere (see [`OnionService::is_published`]).
    /// Room for every slot is taken up front, so noting them never allocates.
    published_keys: Vec<[u8; 32]>,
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
                published_keys: Vec::with_capacity(slots),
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

    /// True while the last descriptor that landed names at least one introduction point that
    /// is still up: a client that fetches it can get through. When its points are all lost,
    /// with the network or one by one, it is false until a descriptor naming live ones has
    /// landed. (It used to stay true through an outage, and an announce could name the
    /// service while its published descriptor listed only dead introduction points.)
    ///
    /// A point counts as up only while its circuit is open, so a transport reset or a lost
    /// link makes this false at once, before the introduction tasks have been polled to
    /// notice: they are not polled while the station is off the network, and on the first
    /// turn back a heartbeat spawned before them would otherwise announce on the stale answer.
    pub fn is_published(&self) -> bool {
        let s = self.state.borrow();
        let core = self.tor.core().borrow();
        s.published_keys.iter().any(|key| {
            s.intros
                .iter()
                .flatten()
                .any(|i| i.info.auth_key == *key && core.circuit_open(i.circuit.0, i.circuit.1))
        })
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

    /// Publish again as soon as the service's loop comes round (a diagnostic: the console's
    /// `publish` in a diagnostics build).
    pub fn request_publish(&self) {
        self.state.borrow_mut().dirty = true;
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

    /// The 43 KB inflater for a refresh, with the background slot it holds, or `None` to
    /// fetch the consensus uncompressed (see [`compression`]). First the background slot, then
    /// the heavy-job slot, so a proof check (a 32 KB stack) finishes before the memory is
    /// taken and none starts while it is held; then the inflater, allocated fallibly; failing
    /// that, the spare circuit and the idle rendezvous circuits are closed and it is tried
    /// again for a moment. Tunnels are never paused for it: a pause lasts 6 s at most and the
    /// inflater is held for a minute.
    async fn refresh_inflater(
        &self,
        mode: RefreshMode,
    ) -> Option<(Inflater, crate::rt::Background)> {
        if !crate::rt::limits().dir_compression {
            return None;
        }
        let free = crate::rt::free_heap().unwrap_or(usize::MAX);
        if let Err(why) = compression(mode, free, crate::rt::tunnels_bulk_within(REFRESH_QUIET)) {
            log::info!("consensus refresh: uncompressed ({why}; {free} bytes free)");
            return None;
        }
        let background = crate::rt::background().await;
        let heavy = crate::rt::heavy().await;
        let mut found = Inflater::try_new().ok();
        let mut closed = None;
        if found.is_none() {
            closed = Some(self.shed_idle());
            let until = Instant::now() + REFRESH_SHED_WAIT;
            while found.is_none() && Instant::now() < until {
                sleep(Duration::from_millis(100)).await;
                found = Inflater::try_new().ok();
            }
        }
        match found {
            Some(mut inflater) => {
                if let Some(closed) = closed {
                    log::info!(
                        "consensus refresh: inflater allocated after closing the spare and {closed} idle rendezvous circuits"
                    );
                }
                inflater.hold(heavy);
                Some((inflater, background))
            }
            None => {
                log::info!(
                    "consensus refresh: no memory for the inflater (largest block {}) after closing the spare and {} idle rendezvous circuits; uncompressed",
                    crate::rt::largest_free().unwrap_or(0),
                    closed.unwrap_or(0)
                );
                None
            }
        }
    }

    /// Fetch a new consensus. `yield_to_tunnels`: stop for tunnels that carry bulk traffic
    /// (see [`TUNNELS_BUSY`]). `forced`: asked for from the console, so a consensus as old as
    /// the one in hand is accepted (an older one never is).
    async fn refresh(&self, mode: RefreshMode, yield_to_tunnels: bool, forced: bool) -> Result<()> {
        let started = Instant::now();
        let before = (
            crate::rt::free_heap().unwrap_or(0),
            crate::rt::largest_free().unwrap_or(0),
        );
        crate::rt::heap_low_reset();
        crate::rt::note_heap();
        let mut turn = DirTurn {
            yield_to_tunnels,
            floor: consensus_floor(self.tor.netdir().ok().map(|n| n.meta.valid_after), forced),
            ..Default::default()
        };
        if let Some((inflater, background)) = self.refresh_inflater(mode).await {
            turn.inflater = Some(inflater);
            turn.background = Some(background);
        }
        let deflate = turn.inflater.is_some();
        let svc = self.clone();
        let result = self
            .tor
            .refresh_with(&mut move |meta| svc.ring_queries(meta), &mut turn)
            .await;
        let let_go = deflate && turn.inflater.is_none();
        drop(turn);
        crate::rt::note_heap();
        // One line per refresh, with what it cost.
        log::info!(
            "consensus refresh {}: mode={} {}{} in {} ms{}; heap before free={} largest={}, lowest free={}, after free={} largest={}",
            match &result {
                Ok(()) => "done".to_string(),
                Err(e) if *e == TUNNELS_BUSY => "stopped (tunnels carried bulk traffic)".to_string(),
                Err(e) => format!("failed ({e})"),
            },
            mode.name(),
            if deflate { "deflate" } else { "uncompressed consensus" },
            if let_go { " then the small inflater" } else { "" },
            started.elapsed().as_millis(),
            match (&result, self.tor.netdir()) {
                (Ok(()), Ok(n)) => format!(", {} KB on the wire", n.wire_bytes / 1024),
                _ => String::new(),
            },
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
        while let Err(e) = self.refresh(RefreshMode::Auto, false, true).await {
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
        let mut grace = PublishGrace::new(Instant::now());
        let mut schedule = RefreshSchedule::default();
        loop {
            sleep(Duration::from_millis(500)).await;
            if let Ok(n) = self.tor.netdir() {
                let before = schedule.due_unix();
                schedule.consensus(
                    n.meta.valid_after,
                    n.meta.fresh_until,
                    n.meta.valid_until,
                    crate::crypto::rand_unit(),
                );
                if schedule.due_unix() != before {
                    if let Some(at) = schedule.due_unix() {
                        log::info!(
                            "next consensus refresh in {} s (the consensus in hand is valid for another {} s)",
                            at.saturating_sub(now_unix()),
                            n.meta.valid_until.saturating_sub(now_unix())
                        );
                    }
                }
            }
            let (ready, dirty, last, asked) = {
                let mut s = self.state.borrow_mut();
                (
                    s.intros.iter().flatten().count(),
                    s.dirty,
                    s.last_publish,
                    s.refresh_requested.take(),
                )
            };
            if let Some(mode) = asked {
                log::info!("consensus refresh asked for (mode {})", mode.name());
            }
            let plan = schedule.plan(
                Instant::now(),
                now_unix(),
                asked,
                last.is_some(),
                tunnels_busy(crate::rt::tunnels_last_bulk()),
            );
            match plan {
                Plan::Idle => {}
                Plan::Wait { first } => {
                    if first {
                        log::info!(
                            "consensus refresh postponed: tunnels are carrying bulk traffic; waiting for {} s without, {} min at most",
                            REFRESH_QUIET.as_secs(),
                            REFRESH_PATIENCE.as_secs() / 60
                        );
                    }
                }
                Plan::Refresh {
                    mode,
                    yields,
                    forced,
                } => {
                    let result = self.refresh(mode, yields, forced).await;
                    let outcome = outcome_of(&result);
                    let wait = schedule.outcome(Instant::now(), now_unix(), outcome);
                    match (result, wait) {
                        (Err(e), Some(wait)) if outcome == Outcome::Stopped => log::info!(
                            "consensus refresh postponed ({e}); next try in {} s{}",
                            wait.as_secs(),
                            if yields { "" } else { ", not giving way" }
                        ),
                        (Err(e), Some(wait)) => {
                            self.state.borrow_mut().stats.refresh_failures += 1;
                            log::warn!(
                                "consensus refresh failed: {e}; next try in {} s; {}",
                                wait.as_secs(),
                                self.consensus_validity()
                            );
                        }
                        _ => {}
                    }
                    // Look at the publish state afresh: a refresh marks the set dirty, and a
                    // failed one still lets a due publish go out with the consensus in hand.
                    continue;
                }
            }
            grace.note(ready, last.is_some(), Instant::now());
            let due = last.is_none_or(|t| t.elapsed() > REPUBLISH_EVERY);
            let enough = grace.enough(ready, self.config.intro_points, Instant::now());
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
            let e = match self.intro_once(slot).await {
                Ok(never) => match never {},
                Err(e) => e,
            };
            log::info!("introduction point {slot}: {e}");
            attempt = self.intro_ended(slot, attempt);
            sleep(backoff(attempt)).await;
        }
    }

    /// An introduction slot's attempt has ended (`attempt` was its count before): clear the
    /// slot, mark the set changed if a point was lost, and return the attempt count for the
    /// backoff before the next try (see [`next_intro_attempt`]).
    fn intro_ended(&self, slot: usize, attempt: u32) -> u32 {
        let held = {
            let mut s = self.state.borrow_mut();
            s.intro_relays[slot] = None;
            let lost = s.intros[slot].take();
            if lost.is_some() {
                s.dirty = true;
            }
            lost.map(|intro| intro.age())
        };
        next_intro_attempt(attempt, held)
    }

    /// Runs until the introduction point is lost, which is the only way it ends.
    async fn intro_once(&self, slot: usize) -> Result<core::convert::Infallible> {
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
        let link = circ
            .link()
            .ok_or(Error::Closed(crate::cell::end_reason::DESTROY))?;
        {
            let mut s = self.state.borrow_mut();
            s.intros[slot] = Some(IntroSlot {
                info: info.clone(),
                established: Instant::now(),
                circuit: (link, circ.id),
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
        self.serve_streams(&circ, slot).await
    }

    /// Hand the client's streams on a joined rendezvous circuit to the application until the
    /// client closes it, it sits idle for [`REND_IDLE`], or its slot is given away.
    async fn serve_streams(&self, circ: &Circuit, slot: &RendSlot) -> Result<()> {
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
                // A second with no new stream on a circuit that is still open. A closed
                // circuit answers at once, and its close reason can itself be a timeout: taken
                // for an idle second, that spun this loop without yielding until REND_IDLE.
                Err(Error::Timeout(_)) if circ.check().is_ok() => {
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
        self.uploads_done(&intros, ok, failed);
        log::info!(
            "descriptor published to {ok} directories ({failed} failed), {} introduction points",
            intros.len()
        );
    }

    /// What a publish of a descriptor naming `intros` achieved: `ok` uploads that landed,
    /// `failed` that did not. The set was taken when the publish began, which can be before
    /// the introduction tasks have seen their circuits close (a publish whose settle ended in
    /// the same turn as a network loss). Such a descriptor does not count: each point
    /// established has a fresh authentication key, so a dead point's key is never live again
    /// and [`OnionService::is_published`] finds none of its keys.
    fn uploads_done(&self, intros: &[IntroInfo], ok: u64, failed: u64) {
        let mut s = self.state.borrow_mut();
        s.stats.uploads_ok += ok;
        s.stats.uploads_failed += failed;
        if ok > 0 {
            let mut keys = std::mem::take(&mut s.published_keys);
            keys.clear();
            for intro in intros {
                if keys.len() < keys.capacity() {
                    keys.push(intro.auth_key);
                }
            }
            s.published_keys = keys;
        } else {
            // Nothing landed: try again soon.
            s.dirty = true;
        }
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
                let mut text = descriptor_buffer().map_err(|e| {
                    log::info!("descriptor fetch postponed: no memory for the buffer ({e})");
                    SHORT_OF_MEMORY
                })?;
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
    fn age(&self) -> Duration {
        self.established.elapsed()
    }
}

/// The longest wait before an introduction point is built again: `backoff(5)`, 64 s.
const INTRO_BACKOFF_MAX: u32 = 5;

/// How long an introduction point must have been up for its loss to start the backoff
/// afresh: as long as the longest wait, so a relay that keeps accepting and then dropping
/// the circuit never has it rebuilt more often than a fully backed-off slot would.
const INTRO_HEALTHY: Duration = Duration::from_secs(2 << INTRO_BACKOFF_MAX);

/// The backoff step after an introduction point is lost or fails to come up. `held`: how long
/// it had been established, `None` if it never was. One that held for [`INTRO_HEALTHY`]
/// counts as the first failure since boot; anything shorter as one more in a row. The reset
/// used to be on an `Ok` that the introduction loop never returns, so after five losses a
/// slot waited 64 s before every rebuild for the rest of the node's life, every recovery
/// from a lost network included.
/// How long after the service starts it publishes with fewer than all its introduction points.
const PUBLISH_GRACE: Duration = Duration::from_secs(45);
/// The same after every point was lost, counted from when they start coming back.
const PUBLISH_GRACE_AFTER_LOSS: Duration = Duration::from_secs(10);

/// The grace for publishing with fewer than every introduction point: when it began, and how
/// long it is.
struct PublishGrace {
    from: Instant,
    length: Duration,
}

impl PublishGrace {
    /// From the service's start, [`PUBLISH_GRACE`] long.
    fn new(now: Instant) -> Self {
        Self {
            from: now,
            length: PUBLISH_GRACE,
        }
    }

    /// The run loop's look at the set: `ready` points up, `published` once already. Every
    /// point lost after a publish (the network went): the grace starts again, shorter, when
    /// they come back, so the first to return is not published on its own and then again
    /// with each of the others.
    fn note(&mut self, ready: usize, published: bool, now: Instant) {
        if ready == 0 && published {
            self.from = now;
            self.length = PUBLISH_GRACE_AFTER_LOSS;
        }
    }

    /// Whether `ready` of `wanted` points are enough to publish now.
    fn enough(&self, ready: usize, wanted: usize, now: Instant) -> bool {
        enough_to_publish(
            ready,
            wanted,
            now.saturating_duration_since(self.from),
            self.length,
        )
    }
}

/// Publish when every introduction point is up, or once the grace is over with at least one,
/// so a single slow relay cannot keep the service dark.
fn enough_to_publish(ready: usize, wanted: usize, in_grace_for: Duration, grace: Duration) -> bool {
    ready == wanted || (ready > 0 && in_grace_for > grace)
}

fn next_intro_attempt(attempt: u32, held: Option<Duration>) -> u32 {
    if held.is_some_and(|h| h >= INTRO_HEALTHY) {
        1
    } else {
        attempt.saturating_add(1).min(INTRO_BACKOFF_MAX)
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

    fn at(t0: Instant, s: u64) -> Instant {
        t0 + Duration::from_secs(s)
    }

    /// dir-spec 5.1's own example: valid from 1:00, fresh until 2:00, valid until 4:00; a
    /// new consensus is fetched between 2:45 and 3:50.
    #[test]
    fn the_refresh_window_is_the_specifications() {
        let h = 3600;
        // 7/8 of the remaining 75 minutes is 65 min 37.5 s; the text rounds it to 3:50.
        assert_eq!(
            refresh_window(h, 2 * h, 4 * h),
            (2 * h + 45 * 60, 3 * h + 50 * 60 + 37)
        );
        // Drawn once per consensus: a second look at the same one keeps the draw.
        let mut s = RefreshSchedule::default();
        s.consensus(h, 2 * h, 4 * h, 0.5);
        let first = s.due_unix();
        s.consensus(h, 2 * h, 4 * h, 0.9);
        assert_eq!(s.due_unix(), first);
        s.consensus(2 * h, 3 * h, 5 * h, 0.0);
        assert_eq!(s.due_unix(), Some(3 * h + 45 * 60));
    }

    /// With a consensus every hour and each refresh fetching the newest one, refreshes come
    /// about every 106 minutes: 13.6 a day, against 19 at a fixed 75 minutes.
    #[test]
    fn refreshes_a_day_on_the_consensus_schedule() {
        let mut r = 0x9e37_79b9_7f4a_7c15u64;
        let mut unit = || {
            r ^= r << 13;
            r ^= r >> 7;
            r ^= r << 17;
            (r >> 11) as f64 / (1u64 << 53) as f64
        };
        let h = 3600;
        let (mut valid_after, mut t, mut count) = (0u64, 0u64, 0u32);
        let days = 200;
        while t < days * 86_400 {
            let (lo, hi) = refresh_window(valid_after, valid_after + h, valid_after + 3 * h);
            t = lo + ((hi - lo) as f64 * unit()) as u64;
            valid_after = t / h * h;
            count += 1;
        }
        let per_day = f64::from(count) / days as f64;
        assert!((13.0..14.5).contains(&per_day), "{per_day}");
    }

    /// Bulk traffic when a refresh comes due: it waits, looking again every 5 s without
    /// counting a failure, logs once, and starts yielding as soon as the tunnels are quiet.
    #[test]
    fn a_due_refresh_waits_for_bulk_traffic_to_end() {
        let t0 = Instant::now();
        let mut s = RefreshSchedule::default();
        s.consensus(0, 3600, 3 * 3600, 0.0);
        let due = 3600 + 45 * 60;
        assert_eq!(s.plan(t0, due - 1, None, true, false), Plan::Idle);
        assert_eq!(
            s.plan(t0, due, None, false, false),
            Plan::Idle,
            "not published yet"
        );
        assert_eq!(
            s.plan(t0, due, None, true, true),
            Plan::Wait { first: true }
        );
        assert_eq!(s.plan(at(t0, 4), due + 4, None, true, true), Plan::Idle);
        assert_eq!(
            s.plan(at(t0, 5), due + 5, None, true, true),
            Plan::Wait { first: false }
        );
        assert_eq!(
            s.plan(at(t0, 10), due + 10, None, true, false),
            Plan::Refresh {
                mode: RefreshMode::Auto,
                yields: true,
                forced: false
            }
        );
        assert_eq!(s.failures, 0);
    }

    /// A refresh stopped for tunnels is not a failure: it backs off a minute, doubling to
    /// fifteen, and the failure count stays where it was.
    #[test]
    fn a_stopped_refresh_backs_off_without_failing() {
        let t0 = Instant::now();
        let mut s = RefreshSchedule::default();
        let mut waits = Vec::new();
        for n in 0..6 {
            waits.push(
                s.outcome(at(t0, n * 60), n * 60, Outcome::Stopped)
                    .unwrap()
                    .as_secs(),
            );
        }
        assert_eq!(waits, [60, 120, 240, 480, 900, 900]);
        assert_eq!(s.failures, 0);
    }

    /// A failure is retried after a minute, doubling to thirty, and until then the loop is
    /// idle about the consensus, so a due publish goes out with the consensus in hand.
    #[test]
    fn a_failed_refresh_backs_off_and_leaves_publishing_alone() {
        let t0 = Instant::now();
        let mut s = RefreshSchedule::default();
        s.consensus(0, 3600, 3 * 3600, 0.0);
        let due = 3600 + 45 * 60;
        let mut waits = Vec::new();
        for n in 0..7 {
            waits.push(
                s.outcome(at(t0, n), due + n, Outcome::Failed)
                    .unwrap()
                    .as_secs(),
            );
        }
        assert_eq!(waits, [60, 120, 240, 480, 960, 1800, 1800]);
        // The regular trigger is due, but the retry time rules: idle, so the loop publishes.
        assert_eq!(s.plan(at(t0, 7), due + 7, None, true, false), Plan::Idle);
        assert!(matches!(
            s.plan(at(t0, 6 + 1800), due + 1806, None, true, false),
            Plan::Refresh { .. }
        ));
        // A success resets the counts and keeps the draw.
        s.outcome(at(t0, 2000), due + 2000, Outcome::Done);
        assert_eq!((s.failures, s.stops, s.retry_at), (0, 0, None));
        assert_eq!(s.due_unix(), Some(due));
    }

    /// Once the refresh has given way for 30 minutes, a try that is stopped leads straight
    /// to one that does not yield; a try planned after that does not yield either.
    #[test]
    fn past_patience_the_next_try_goes_ahead_at_once() {
        let t0 = Instant::now();
        let mut s = RefreshSchedule::default();
        s.consensus(0, 3600, 3 * 3600, 0.0);
        let due = 3600 + 45 * 60;
        assert!(matches!(
            s.plan(t0, due, None, true, true),
            Plan::Wait { .. }
        ));
        // A yielding try that was stopped as the patience ran out.
        let late = at(t0, 30 * 60 + 1);
        assert_eq!(
            s.outcome(late, due + 1801, Outcome::Stopped),
            Some(Duration::ZERO)
        );
        assert_eq!(
            s.plan(late, due + 1801, None, true, true),
            Plan::Refresh {
                mode: RefreshMode::Auto,
                yields: false,
                forced: false
            },
            "busy or not, it goes ahead"
        );
    }

    /// A console refresh: `identity` and `deflate` start at once and accept a consensus as
    /// old as the one in hand; a plain `refresh` waits for busy tunnels like the regular one.
    #[test]
    fn console_refreshes() {
        let t0 = Instant::now();
        let mut s = RefreshSchedule::default();
        s.consensus(0, 3600, 3 * 3600, 0.5);
        assert_eq!(
            s.plan(t0, 100, Some(RefreshMode::Identity), true, true),
            Plan::Refresh {
                mode: RefreshMode::Identity,
                yields: false,
                forced: true
            }
        );
        assert_eq!(
            s.plan(t0, 100, Some(RefreshMode::Auto), true, true),
            Plan::Wait { first: true }
        );
        assert_eq!(
            s.plan(at(t0, 5), 105, None, true, false),
            Plan::Refresh {
                mode: RefreshMode::Auto,
                yields: true,
                forced: true
            }
        );
        s.outcome(at(t0, 200), 200, Outcome::Done);
        assert!(!s.asked);
    }

    /// What a refresh's result counts as: a stop for tunnels is not a failure, and a
    /// consensus too large for the device is a failure of its own.
    #[test]
    fn a_result_counts_as_the_right_outcome() {
        assert_eq!(outcome_of(&Ok(())), Outcome::Done);
        assert_eq!(outcome_of(&Err(TUNNELS_BUSY)), Outcome::Stopped);
        assert_eq!(outcome_of(&Err(CONSENSUS_TOO_LARGE)), Outcome::TooLarge);
        assert_eq!(outcome_of(&Err(Error::Timeout("x"))), Outcome::Failed);
        assert_eq!(
            outcome_of(&Err(crate::dir::NOT_NEWER)),
            Outcome::Failed,
            "a directory without the newer consensus yet: try again in a minute"
        );
    }

    /// Tunnels count as busy for ten seconds after their last bulk traffic, no longer.
    #[test]
    fn the_quiet_window_is_ten_seconds() {
        assert!(!tunnels_busy(None));
        assert!(tunnels_busy(Some(Duration::ZERO)));
        assert!(tunnels_busy(Some(Duration::from_millis(9_999))));
        assert!(!tunnels_busy(Some(Duration::from_secs(10))));
    }

    /// A scheduled refresh wants a newer consensus; one from the console accepts one as old;
    /// the bootstrap has none to compare with.
    #[test]
    fn the_floor_a_refresh_sets() {
        assert_eq!(consensus_floor(Some(7), false), Some((7, false)));
        assert_eq!(consensus_floor(Some(7), true), Some((7, true)));
        assert_eq!(consensus_floor(None, true), None);
    }

    /// A refresh that completes after three stops leaves the stop count at zero: the next one
    /// yields to tunnels again.
    #[test]
    fn a_success_clears_the_stops() {
        let t0 = Instant::now();
        let mut s = RefreshSchedule::default();
        s.consensus(0, 3600, 3 * 3600, 0.0);
        let due = 3600 + 45 * 60;
        for n in 0..3 {
            s.outcome(at(t0, n), due + n, Outcome::Stopped);
        }
        let later = at(t0, 900);
        assert!(matches!(
            s.plan(later, due + 900, None, true, false),
            Plan::Refresh { yields: false, .. }
        ));
        s.outcome(later, due + 900, Outcome::Done);
        assert_eq!(s.stops, 0);
        s.consensus(3600, 7200, 4 * 3600, 0.0);
        assert!(matches!(
            s.plan(at(t0, 5000), 7200 + 45 * 60, None, true, false),
            Plan::Refresh { yields: true, .. }
        ));
    }

    /// A consensus over the cap is tried again after six hours, not every few minutes.
    #[test]
    fn a_consensus_too_large_waits_six_hours() {
        let t0 = Instant::now();
        let mut s = RefreshSchedule::default();
        s.consensus(0, 3600, 3 * 3600, 0.0);
        let due = 3600 + 45 * 60;
        assert_eq!(
            s.outcome(t0, due, Outcome::TooLarge),
            Some(Duration::from_secs(6 * 3600))
        );
        assert_eq!(
            s.plan(at(t0, 6 * 3600 - 1), due, None, true, false),
            Plan::Idle
        );
        assert!(matches!(
            s.plan(at(t0, 6 * 3600), due, None, true, false),
            Plan::Refresh { .. }
        ));
    }

    /// The patience ends ten minutes before the consensus in hand expires, however late in
    /// its window the refresh was drawn: drawn at the very end, it does not wait at all.
    #[test]
    fn patience_ends_before_the_consensus_does() {
        let t0 = Instant::now();
        let (va, fu, vu) = (0, 3600, 3 * 3600);
        let mut s = RefreshSchedule::default();
        s.consensus(va, fu, vu, 1.0);
        let due = s.due_unix().unwrap();
        assert!(due + PATIENCE_MARGIN > vu, "a late draw: {due}");
        assert!(matches!(
            s.plan(t0, due, None, true, true),
            Plan::Refresh { yields: false, .. }
        ));
        // Drawn at 9,000 s: 30 minutes would run to 10,800, so it ends at 10,200.
        let mut s = RefreshSchedule::default();
        s.consensus(va, fu, vu, (9000.0 - 6300.0) / (10237.0 - 6300.0));
        let due = s.due_unix().unwrap();
        assert!((8999..=9001).contains(&due), "{due}");
        assert!(matches!(
            s.plan(t0, due, None, true, true),
            Plan::Wait { .. }
        ));
        let late = vu - PATIENCE_MARGIN;
        assert!(matches!(
            s.plan(at(t0, late - due - 1), late - 1, None, true, true),
            Plan::Wait { .. } | Plan::Idle
        ));
        assert!(matches!(
            s.plan(at(t0, late - due + 5), late + 5, None, true, true),
            Plan::Refresh { yields: false, .. }
        ));
        // And a stop near the end waits no longer than what is left.
        let mut s = RefreshSchedule::default();
        s.consensus(va, fu, vu, 0.0);
        s.plan(t0, 6300, None, true, false);
        assert_eq!(
            s.outcome(at(t0, 100), late - 30, Outcome::Stopped),
            Some(Duration::from_secs(30))
        );
    }

    /// Compressed only with the memory for it and no bulk traffic, unless asked for.
    #[test]
    fn when_the_consensus_comes_compressed() {
        assert!(compression(RefreshMode::Auto, DEFLATE_FREE, false).is_ok());
        assert!(compression(RefreshMode::Auto, DEFLATE_FREE - 1, false).is_err());
        assert!(compression(RefreshMode::Auto, usize::MAX, true).is_err());
        assert!(compression(RefreshMode::Deflate, 0, true).is_ok());
        assert!(compression(RefreshMode::Identity, usize::MAX, false).is_err());
    }

    /// Flash for the wear count in the simulation below.
    struct CountingSectors {
        bytes: Vec<u8>,
        erases: Vec<u32>,
    }

    impl crate::netdir::Sectors for CountingSectors {
        fn size(&self) -> usize {
            self.bytes.len()
        }
        fn erase_sector(&mut self, offset: usize) -> Result<()> {
            self.erases[offset / crate::netdir::SECTOR] += 1;
            Ok(())
        }
        fn write(&mut self, offset: usize, data: &[u8]) -> Result<()> {
            self.bytes[offset..offset + data.len()].copy_from_slice(data);
            Ok(())
        }
        fn read(&self, offset: usize, buf: &mut [u8]) -> Result<()> {
            buf.copy_from_slice(&self.bytes[offset..offset + buf.len()]);
            Ok(())
        }
    }

    /// What six simulated hours of a trickle pattern did.
    struct Trickle {
        /// Seconds from each regular refresh coming due to its completion.
        completions: Vec<u64>,
        stopped: u32,
        discarded_bytes: u64,
        /// The most erases of any one sector, per day.
        worst_sector_erases_a_day: f64,
    }

    /// Six hours of a tunnel that moves one second of bulk data every `gaps` seconds (a
    /// random pick each time), and the refresh schedule driving refreshes against it: a
    /// consensus download takes 110 s (3.3 MB) and is stopped by bulk traffic while the
    /// refresh yields, the microdescriptors 40 s more; records go to a 1.5 MB scratch
    /// partition as the consensus arrives, 4,745 of them in a full one.
    fn trickle(gaps: core::ops::RangeInclusive<u64>, seed: u64) -> Trickle {
        let t0 = Instant::now();
        let mut rng = seed;
        let mut next = |range: &core::ops::RangeInclusive<u64>| {
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            range.start() + (rng >> 33) % (range.end() - range.start() + 1)
        };
        let horizon = 6 * 3600u64;
        let mut bursts = Vec::new();
        let mut b = next(&gaps);
        while b < horizon {
            bursts.push(b);
            b += next(&gaps);
        }
        let bulk_within = |t: u64, window: u64| bursts.iter().any(|&b| b <= t && t - b < window);
        let mut scratch = crate::netdir::SectorScratch::new(CountingSectors {
            bytes: vec![0; 0x170000],
            erases: vec![0; 0x170000 / crate::netdir::SECTOR],
        });
        let mut s = RefreshSchedule::default();
        // A consensus that came out an hour before the simulation; its refresh is due at once.
        let mut valid_after = 1_800_000_000u64 - 105 * 60;
        s.consensus(valid_after, valid_after + 3600, valid_after + 3 * 3600, 0.0);
        let mut due_since = Some(0u64);
        let mut out = Trickle {
            completions: Vec::new(),
            stopped: 0,
            discarded_bytes: 0,
            worst_sector_erases_a_day: 0.0,
        };
        let mut running: Option<(u64, bool)> = None;
        for t in 0..horizon {
            let now = at(t0, t);
            let unix = 1_800_000_000 + t;
            if let Some((start, yields)) = running {
                let elapsed = t - start;
                let records = (4745 * elapsed.min(110) / 110) as usize;
                use crate::netdir::Scratch;
                while scratch.len() / 64 < records {
                    scratch.append(&[0u8; 64]).unwrap();
                }
                if elapsed < 110 && yields && bulk_within(t, 2) {
                    out.stopped += 1;
                    out.discarded_bytes += 3_300_000 * elapsed / 110;
                    s.outcome(now, unix, Outcome::Stopped);
                    running = None;
                } else if elapsed >= 150 {
                    s.outcome(now, unix, Outcome::Done);
                    out.completions.push(t - due_since.take().unwrap());
                    // The newest consensus came out at the last full hour.
                    valid_after = unix / 3600 * 3600;
                    s.consensus(valid_after, valid_after + 3600, valid_after + 3 * 3600, 0.5);
                    running = None;
                }
                continue;
            }
            if due_since.is_none() && s.due_unix().is_some_and(|at| unix >= at) {
                due_since = Some(t);
            }
            if let Plan::Refresh { yields, .. } = s.plan(now, unix, None, true, bulk_within(t, 10))
            {
                use crate::netdir::Scratch;
                scratch.reset().unwrap();
                running = Some((t, yields));
            }
        }
        let worst = scratch
            .flash_mut()
            .erases
            .iter()
            .copied()
            .max()
            .unwrap_or(0);
        out.worst_sector_erases_a_day = f64::from(worst) * 86_400.0 / horizon as f64;
        out
    }

    /// The reviewer's pattern: one second of bulk data every 37 to 97 s. Before, the refresh
    /// never completed in six hours: every download was stopped part way, and the next began
    /// after ten quiet seconds. Now each regular refresh completes within its 30 minutes of
    /// patience plus one try, a few partial downloads are thrown away instead of hundreds,
    /// and no flash sector is erased more than a few times a day.
    #[test]
    fn a_chatty_tunnel_cannot_stop_the_consensus_refreshing() {
        for seed in [1, 2, 3, 4, 5] {
            let r = trickle(37..=97, seed);
            assert!(
                r.completions.len() >= 2,
                "seed {seed}: {} refreshes",
                r.completions.len()
            );
            for &took in &r.completions {
                // Patience, one yielding try stopped as it ran out, one try that goes ahead.
                assert!(took <= 30 * 60 + 110 + 150 + 10, "seed {seed}: {took} s");
            }
            // Three stopped tries, a few minutes apart, then one that goes ahead.
            assert!(
                r.stopped <= 3 * r.completions.len() as u32,
                "seed {seed}: {} stops",
                r.stopped
            );
            for &took in &r.completions {
                assert!(took <= 15 * 60, "seed {seed}: {took} s");
            }
            assert!(
                r.discarded_bytes < 5_000_000 * r.completions.len() as u64,
                "seed {seed}: {} bytes",
                r.discarded_bytes
            );
            assert!(
                r.worst_sector_erases_a_day < 30.0,
                "seed {seed}: {}",
                r.worst_sector_erases_a_day
            );
        }
        // Tunnels busy without a break: the refresh waits out its patience and then goes.
        let r = trickle(1..=1, 9);
        assert!(!r.completions.is_empty());
        for &took in &r.completions {
            assert!((30 * 60..=30 * 60 + 160).contains(&took), "{took} s");
        }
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

        // Uncompressed: no inflater, and no wait for either slot someone else holds; the
        // same when the gauge says the heap is short of what a compressed refresh wants.
        let svc = service();
        let none = run(async move {
            let _held = (crate::rt::background().await, heavy().await);
            let identity = svc.refresh_inflater(RefreshMode::Identity).await.is_none();
            let _gauges = crate::rt::set_test_gauges(DEFLATE_FREE - 1, DEFLATE_FREE);
            identity && svc.refresh_inflater(RefreshMode::Auto).await.is_none()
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

    /// An introduction point as the introduction task records it, with `key` as its
    /// authentication key.
    fn intro_up(svc: &OnionService, slot: usize, key: u8) -> IntroInfo {
        // Its circuit, on a link of its own, held open for the rest of the test.
        let core = svc.tor().core();
        let link = core
            .borrow_mut()
            .add_link(crate::link::loopback_test_link());
        let circ = crate::circuit::Circuit::new_on(core, link);
        let circuit = (link, circ.id);
        HELD_CIRCUITS.with(|held| held.borrow_mut().push(circ));
        let info = IntroInfo {
            relay: RelayInfo {
                rsa_id: [key; 20],
                ed_id: None,
                ntor_key: [0; 32],
                addr: std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 1),
            },
            auth_key: [key; 32],
            enc_key: [0; 32],
        };
        svc.state.borrow_mut().intros[slot] = Some(IntroSlot {
            info: info.clone(),
            established: Instant::now(),
            circuit,
        });
        info
    }

    thread_local! {
        static HELD_CIRCUITS: RefCell<Vec<crate::circuit::Circuit>> = const { RefCell::new(Vec::new()) };
    }

    /// The introduction task's part when its point is lost (the circuit closed, with the
    /// transport or on its own).
    fn intro_lost(svc: &OnionService, slot: usize) {
        svc.state.borrow_mut().intros[slot] = None;
    }

    /// With every point up the service publishes at once; with fewer, once the grace is
    /// over. The grace starts again after a loss, so the run loop, which resets it while no
    /// point is up after a publish, does not publish the first point back alone.
    #[test]
    fn a_partial_set_is_published_only_after_the_grace() {
        let s = Duration::from_secs;
        assert!(enough_to_publish(3, 3, s(0), PUBLISH_GRACE));
        assert!(!enough_to_publish(1, 3, s(44), PUBLISH_GRACE));
        assert!(enough_to_publish(1, 3, s(46), PUBLISH_GRACE));
        assert!(!enough_to_publish(0, 3, s(500), PUBLISH_GRACE));
        // After a loss: the first point back 2 s after the network waits for the others.
        assert!(!enough_to_publish(1, 3, s(2), PUBLISH_GRACE_AFTER_LOSS));
        assert!(enough_to_publish(1, 3, s(11), PUBLISH_GRACE_AFTER_LOSS));
        assert!(enough_to_publish(3, 3, s(4), PUBLISH_GRACE_AFTER_LOSS));
    }

    /// The run loop's grace: from the start at boot, whatever the set does before a publish;
    /// started again, shorter, when every point is lost after one.
    #[test]
    fn the_publish_grace_starts_again_after_every_point_was_lost() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut grace = PublishGrace::new(t0);
        grace.note(0, false, at(5));
        grace.note(1, false, at(6));
        assert!(!grace.enough(1, 3, at(44)), "boot: 45 s from the start");
        assert!(grace.enough(1, 3, at(46)));
        // Published, then every point lost at 600 s; the first back at 602 s.
        grace.note(0, true, at(600));
        grace.note(1, true, at(602));
        assert!(!grace.enough(1, 3, at(602)), "the first back waits");
        assert!(!grace.enough(2, 3, at(609)));
        assert!(grace.enough(3, 3, at(605)));
        assert!(grace.enough(1, 3, at(611)));
    }

    /// What the introduction task does when an attempt ends: a point that held for
    /// [`INTRO_HEALTHY`] starts the backoff afresh, one that held less or never came up
    /// adds to it; a lost point clears its slot and marks the set changed.
    #[test]
    fn an_ended_introduction_attempt_clears_its_slot_and_sets_the_backoff() {
        let svc = service();
        svc.state.borrow_mut().dirty = false;
        // Never came up.
        assert_eq!(svc.intro_ended(0, 3), 4);
        assert!(!svc.state.borrow().dirty);
        // Came up and dropped at once.
        intro_up(&svc, 0, 1);
        assert_eq!(svc.intro_ended(0, 4), 5);
        assert!(svc.state.borrow().intros[0].is_none());
        assert!(svc.state.borrow().dirty);
        // Held long enough.
        intro_up(&svc, 1, 2);
        svc.state.borrow_mut().intros[1]
            .as_mut()
            .unwrap()
            .established = Instant::now() - INTRO_HEALTHY;
        assert_eq!(svc.intro_ended(1, INTRO_BACKOFF_MAX), 1);
        assert!(svc.state.borrow().intros[1].is_none());
        assert!(svc.state.borrow().intro_relays[1].is_none());
    }

    /// A transport reset takes the service off the air at once, until a descriptor naming
    /// live points lands. One built from the points lost with it, or one that landed
    /// nowhere, does not put it back.
    #[test]
    fn a_transport_reset_unpublishes_until_the_next_publish() {
        let svc = service();
        assert!(!svc.is_published());
        let before: Vec<IntroInfo> = (0..3).map(|n| intro_up(&svc, n, n as u8 + 1)).collect();
        svc.uploads_done(&before, 3, 1);
        assert!(svc.is_published());
        // At once, before any introduction task has seen its circuit close.
        svc.tor().reset_transport();
        assert!(!svc.is_published());
        svc.uploads_done(&before, 2, 0);
        assert!(!svc.is_published(), "a descriptor built before the reset");
        let after: Vec<IntroInfo> = (0..3).map(|n| intro_up(&svc, n, n as u8 + 11)).collect();
        assert!(!svc.is_published(), "points up, not yet published");
        svc.uploads_done(&after, 0, 4);
        assert!(!svc.is_published(), "nothing landed");
        svc.uploads_done(&after, 1, 3);
        assert!(svc.is_published());
    }

    /// The introduction points can go without a transport reset (the guard link failed, or
    /// each circuit closed on its own): the service counts as published while one point of
    /// the last landed descriptor is up, and not once none is. A descriptor whose points all
    /// died between the start of its publish and its uploads landing does not count either.
    #[test]
    fn losing_the_published_introduction_points_unpublishes_without_a_reset() {
        let svc = service();
        let published: Vec<IntroInfo> = (0..3).map(|n| intro_up(&svc, n, n as u8 + 1)).collect();
        svc.uploads_done(&published, 2, 0);
        intro_lost(&svc, 0);
        intro_lost(&svc, 1);
        assert!(svc.is_published(), "one published point is still up");
        intro_up(&svc, 0, 21);
        intro_lost(&svc, 2);
        assert!(
            !svc.is_published(),
            "the point that is up is not in the published descriptor"
        );

        // A published point's link drops: unpublished at once, its slot still filled.
        let svc = service();
        let published: Vec<IntroInfo> = (0..2).map(|n| intro_up(&svc, n, n as u8 + 1)).collect();
        svc.uploads_done(&published, 1, 0);
        let link_of = |slot: usize| svc.state.borrow().intros[slot].as_ref().unwrap().circuit.0;
        let dead = Error::Closed(0);
        svc.tor()
            .core()
            .borrow_mut()
            .drop_link(link_of(0), dead.clone());
        assert!(svc.is_published(), "the other point is still up");
        svc.tor().core().borrow_mut().drop_link(link_of(1), dead);
        assert!(!svc.is_published());

        // A publish begun with points that were dead by the time it landed.
        let svc = service();
        let stale: Vec<IntroInfo> = (0..3).map(|n| intro_up(&svc, n, n as u8 + 1)).collect();
        (0..3).for_each(|n| intro_lost(&svc, n));
        intro_up(&svc, 0, 31);
        svc.uploads_done(&stale, 3, 0);
        assert!(!svc.is_published());
    }

    /// Introduction points that fail to come up, or come up and drop at once, back off to
    /// 64 s; one that held for 64 s starts the backoff afresh, so a node that lost its
    /// network rebuilds after 4 s however many losses came before.
    #[test]
    fn the_intro_backoff_resets_after_a_healthy_introduction_point() {
        assert_eq!(INTRO_HEALTHY, backoff(INTRO_BACKOFF_MAX));
        let mut attempt = 0;
        let mut waits = Vec::new();
        for held in [
            None,
            Some(Duration::ZERO),
            None,
            Some(Duration::from_secs(1)),
            None,
            None,
        ] {
            attempt = next_intro_attempt(attempt, held);
            waits.push(backoff(attempt).as_secs());
        }
        assert_eq!(waits, [4, 8, 16, 32, 64, 64]);
        // Just short of healthy: still backing off.
        let short = next_intro_attempt(attempt, Some(INTRO_HEALTHY - Duration::from_millis(1)));
        assert_eq!(backoff(short), Duration::from_secs(64));
        // Held for an hour, then lost with the network: the first wait again.
        let healthy = next_intro_attempt(attempt, Some(Duration::from_secs(3600)));
        assert_eq!(backoff(healthy), Duration::from_secs(4));
        // And a relay that accepts and drops after that backs off from there.
        assert_eq!(
            backoff(next_intro_attempt(healthy, Some(Duration::ZERO))),
            Duration::from_secs(8)
        );
    }

    /// A joined rendezvous circuit closed underneath its wait for streams ends that wait on
    /// the next turn, whatever the close reason. A circuit closed with a timeout as its reason
    /// (the silent-guard drop used one) answered every wait at once with that timeout, which
    /// the loop took for an idle second: one executor turn then spun until `REND_IDLE`, 60 s
    /// with no pump, no Wi-Fi check and no status line.
    #[test]
    fn a_closed_rendezvous_circuit_ends_its_wait_at_once() {
        for reason in [
            Error::Timeout("closed with a timeout"),
            crate::circuit::SILENT_GUARD,
            Error::Closed(end_reason::DESTROY),
        ] {
            let svc = service();
            let core = svc.tor().core().clone();
            let link = core
                .borrow_mut()
                .add_link(crate::link::loopback_test_link());
            let circ = Circuit::new_on(&core, link);
            let slot = Rc::new(RendSlot {
                joined: Cell::new(true),
                busy: Cell::new(false),
                idle_since: Cell::new(Instant::now()),
                evicted: Cell::new(false),
            });
            let out: Rc<RefCell<Option<Result<()>>>> = Rc::default();
            let (o, s) = (out.clone(), slot.clone());
            spawn(async move {
                let result = svc.serve_streams(&circ, &s).await;
                *o.borrow_mut() = Some(result);
            });
            let mut exec = Executor::new();
            // Waiting for a stream on an open circuit.
            for _ in 0..5 {
                exec.turn();
            }
            assert!(out.borrow().is_none());
            core.borrow_mut().drop_link(link, reason.clone());
            let started = Instant::now();
            exec.turn();
            let took = started.elapsed();
            assert!(
                took < Duration::from_millis(500),
                "one turn took {took:?} after a close with {reason:?}"
            );
            let ended = out.borrow_mut().take().expect("the wait did not end");
            match reason {
                Error::Closed(_) => assert_eq!(ended, Ok(())),
                other => assert_eq!(ended, Err(other)),
            }
        }
    }
}
