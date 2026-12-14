//! A single-threaded cooperative runtime with no wakers.
//!
//! Every task is polled once per loop turn. That is wasteful on a server and exactly right
//! here: there are a dozen tasks at most, each poll is a few comparisons, and the alternative
//! (wakers, timers, an I/O driver) costs more code and more RAM than the polling does. Tasks
//! are heap-allocated state machines, so nothing nests on the small device stack.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use std::time::{Duration, Instant};

use crate::Error;

type Task = Pin<Box<dyn Future<Output = ()>>>;

thread_local! {
    static SPAWNED: RefCell<Vec<Task>> = const { RefCell::new(Vec::new()) };
    static PROGRESS: Cell<u64> = const { Cell::new(0) };
}

/// Queue a task; it starts on the next executor turn.
pub fn spawn(fut: impl Future<Output = ()> + 'static) {
    SPAWNED.with(|s| s.borrow_mut().push(Box::pin(fut)));
}

/// Record that something moved (bytes, cells, a state change), so the loop does not sleep.
pub fn note_progress() {
    PROGRESS.with(|p| p.set(p.get().wrapping_add(1)));
}

pub fn progress() -> u64 {
    PROGRESS.with(Cell::get)
}

fn noop_waker() -> Waker {
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    // SAFETY: the vtable functions ignore the data pointer and do nothing.
    unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
}

#[derive(Default)]
pub struct Executor {
    tasks: Vec<Task>,
}

impl Executor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Poll every task once. Returns how many are still running.
    pub fn turn(&mut self) -> usize {
        SPAWNED.with(|s| self.tasks.append(&mut s.borrow_mut()));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let before = self.tasks.len();
        self.tasks
            .retain_mut(|task| task.as_mut().poll(&mut cx).is_pending());
        if self.tasks.len() != before {
            note_progress();
        }
        self.tasks.len() + SPAWNED.with(|s| s.borrow().len())
    }
}

/// Yield once so other tasks and the link get a turn.
pub async fn yield_now() {
    let mut yielded = false;
    std::future::poll_fn(|_| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            Poll::Pending
        }
    })
    .await;
}

pub async fn sleep(duration: Duration) {
    let until = Instant::now() + duration;
    std::future::poll_fn(|_| {
        if Instant::now() >= until {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

/// Run `fut` until it finishes or `duration` passes.
pub async fn timeout<T>(
    duration: Duration,
    what: &'static str,
    fut: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    let until = Instant::now() + duration;
    let mut fut = std::pin::pin!(fut);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(v) = fut.as_mut().poll(cx) {
            return Poll::Ready(v);
        }
        if Instant::now() >= until {
            return Poll::Ready(Err(Error::Timeout(what)));
        }
        Poll::Pending
    })
    .await
}

/// Memory-related limits, adjustable once at start-up for the platform.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Stop reading the link while one stream holds this much undelivered data.
    pub stream_high_water: usize,
    /// Cells handled per link per loop turn.
    pub cells_per_turn: usize,
    /// Ask directory servers for deflate-compressed documents. A quarter of the bytes (1.35
    /// MB instead of 5.5 MB for a refresh in November 2026), for about 43 KB of heap in one
    /// block for the inflater while a refresh runs. A refresh fetches uncompressed anyway
    /// when that much does not fit beside what else is running (`hs::RefreshMode::Auto`).
    pub dir_compression: bool,
    /// Descriptor uploads in flight at once (each is its own three-hop circuit).
    pub upload_concurrency: usize,
}

impl Limits {
    pub const DESKTOP: Limits = Limits {
        stream_high_water: 64 * 1024,
        cells_per_turn: 64,
        dir_compression: true,
        upload_concurrency: 3,
    };
    /// For a device with about 200 KB of heap.
    pub const SMALL: Limits = Limits {
        stream_high_water: 8 * 1024,
        cells_per_turn: 16,
        dir_compression: true,
        upload_concurrency: 2,
    };
}

thread_local! {
    static LIMITS: Cell<Limits> = const { Cell::new(Limits::DESKTOP) };
    static HEAVY: Cell<bool> = const { Cell::new(false) };
    static BACKGROUND: Cell<bool> = const { Cell::new(false) };
    static BACKGROUND_WAITING: Cell<u32> = const { Cell::new(0) };
    static HEAVY_WAITING: Cell<u32> = const { Cell::new(0) };
}

/// Whether a job is waiting for the background slot (see [`give_way`]).
pub fn background_wanted() -> bool {
    BACKGROUND_WAITING.with(Cell::get) > 0
}

/// Whether a job is waiting for the heavy-job slot: a proof check, usually, with a client
/// waiting on it.
pub fn heavy_wanted() -> bool {
    HEAVY_WAITING.with(Cell::get) > 0
}

/// Let a job that is waiting for the background slot have it, then wait for it back. For a
/// job that holds the slot for minutes but can stop between steps (an uncompressed directory
/// refresh between two documents): a chain read that waited that long would let the accepted
/// roots go stale. With nobody waiting the slot is kept.
pub async fn give_way(turn: Background) -> Background {
    if !background_wanted() {
        return turn;
    }
    drop(turn);
    // A waiter takes the slot when the executor next polls it; until then, taking it back
    // here would only win the race against it.
    while background_wanted() && !BACKGROUND.with(Cell::get) {
        yield_now().await;
    }
    background().await
}

pub fn limits() -> Limits {
    LIMITS.with(Cell::get)
}

pub fn set_limits(limits: Limits) {
    LIMITS.with(|l| l.set(limits));
}

/// Held while one memory-hungry job runs (a directory refresh, a descriptor build, a proof
/// verification). On a small device two of them at once do not fit, so they take turns.
pub struct Heavy(());

impl Drop for Heavy {
    fn drop(&mut self) {
        HEAVY.with(|h| h.set(false));
        note_progress();
    }
}

/// Wait for the heavy-job slot.
pub async fn heavy() -> Heavy {
    let _waiting = Waiting::enter(&HEAVY_WAITING);
    std::future::poll_fn(|_| {
        HEAVY.with(|h| {
            if h.get() {
                Poll::Pending
            } else {
                h.set(true);
                Poll::Ready(Heavy(()))
            }
        })
    })
    .await
}

/// Held by the one background job that is running: a directory refresh, a descriptor publish,
/// an announce to an Elder, an HTTPS request. Each of them holds tens of kilobytes for seconds
/// at a time, and on a small device two of them overlapping (a chain poll landing in the
/// middle of the descriptor uploads) can exhaust the heap. Work a client is waiting on (a
/// proof check) does not take this, so it never queues behind a publish.
///
/// Take it before [`heavy`], never after, so the two cannot deadlock.
pub struct Background(());

impl Drop for Background {
    fn drop(&mut self) {
        BACKGROUND.with(|b| b.set(false));
        note_progress();
    }
}

/// Counts a job waiting for a slot while it lives.
struct Waiting(&'static std::thread::LocalKey<Cell<u32>>);

impl Waiting {
    fn enter(count: &'static std::thread::LocalKey<Cell<u32>>) -> Self {
        count.with(|w| w.set(w.get() + 1));
        Waiting(count)
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.with(|w| w.set(w.get() - 1));
    }
}

/// Wait for the background-job slot.
pub async fn background() -> Background {
    let _waiting = Waiting::enter(&BACKGROUND_WAITING);
    std::future::poll_fn(|_| {
        BACKGROUND.with(|b| {
            if b.get() {
                Poll::Pending
            } else {
                b.set(true);
                Poll::Ready(Background(()))
            }
        })
    })
    .await
}

/// The longest tunnels stay paused in one go, however many requests ask meanwhile.
pub const PAUSE_MAX: Duration = Duration::from_secs(6);
/// How long tunnels run between two pauses. With [`PAUSE_MAX`] this keeps every tunnel
/// moving data well inside a `research-v1` book's 15 s idle limit.
pub const PAUSE_GAP: Duration = Duration::from_secs(4);
/// A tunnel that moved data this recently counts as active: once a pause has stopped it, no
/// new pause starts until it has moved data again (see [`Pause::request`]). A tunnel silent
/// for longer than this is stalled for reasons of its own, past a `research-v1` book's 15 s
/// idle limit already, and a pause can no longer be what costs it the book; refusing pauses
/// for its sake would only starve the jobs that asked.
pub const PAUSE_ACTIVE: Duration = Duration::from_secs(15);

/// Whether tunnels are paused, and since when. Pure and clock-injected so it can be tested;
/// the node uses the one behind [`pause_tunnels`] with `Instant::now()`.
#[derive(Debug)]
struct Pause {
    /// End of the current pause (its start plus `max`), if one is running.
    until: Option<Instant>,
    /// When the last pause ended.
    ended: Option<Instant>,
    max: Duration,
    gap: Duration,
    /// Who started the running pause and how many bytes it waits for, for the log.
    owner: (&'static str, usize),
}

impl Pause {
    const fn new(max: Duration, gap: Duration) -> Self {
        Self {
            until: None,
            ended: None,
            max,
            gap,
            owner: ("", 0),
        }
    }

    fn active(&self, now: Instant) -> bool {
        self.until.is_some_and(|until| now < until)
    }

    /// Pause, or stay paused. Returns how much of the pause is left, or `None` while tunnels
    /// are owed their running time after the last one.
    ///
    /// That running time is counted in progress, not only on the clock: after the gap, a new
    /// pause still waits until every open tunnel has moved data since the last one ended.
    /// Otherwise a tunnel that moved nothing during the gap for some other reason (a slow
    /// guard, a stalled destination) went straight into a second pause, silent for 16 s in
    /// all, past a `research-v1` book's 15 s idle limit; and counting any tunnel's movement
    /// let a busy tunnel vouch for a stalled one (15.9 s in a simulation of two). A tunnel
    /// that has not moved data within [`PAUSE_ACTIVE`] is owed nothing, nor is one that has
    /// never moved, so jobs do not starve behind tunnels that are idle anyway; with none
    /// open the gap alone decides.
    ///
    /// `tunnels` holds, for each open tunnel, when it last moved data.
    fn request(&mut self, now: Instant, tunnels: &[Option<Instant>]) -> Option<Duration> {
        if let Some(until) = self.until {
            if now < until {
                return Some(until - now);
            }
            // It ran out without being released.
            self.until = None;
            self.ended = Some(until);
        }
        if let Some(ended) = self.ended {
            if now < ended + self.gap {
                return None;
            }
            let owed = tunnels
                .iter()
                .flatten()
                .any(|&at| at <= ended && now.saturating_duration_since(at) < PAUSE_ACTIVE);
            if owed {
                return None;
            }
        }
        self.until = Some(now + self.max);
        Some(self.max)
    }

    fn release(&mut self, now: Instant) {
        if self.active(now) {
            self.until = None;
            self.ended = Some(now);
        }
    }
}

/// A [`Pause`] shared between threads, with a flag the tunnels read without the lock. The
/// flag only changes with the lock held, so whenever the lock is held a running pause has
/// the flag set; a pause that started a moment ago may be seen one loop turn late, never
/// missed for its whole length.
struct SharedPause {
    state: std::sync::Mutex<Pause>,
    maybe: std::sync::atomic::AtomicBool,
}

impl SharedPause {
    const fn new(max: Duration, gap: Duration) -> Self {
        Self {
            state: std::sync::Mutex::new(Pause::new(max, gap)),
            maybe: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Pause> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn request(
        &self,
        owner: (&'static str, usize),
        tunnels: &[Option<Instant>],
    ) -> Option<Duration> {
        let mut state = self.lock();
        let now = Instant::now();
        let joining = state.active(now);
        let left = state.request(now, tunnels);
        if left.is_some() {
            if !joining {
                state.owner = owner;
            }
            self.maybe.store(true, std::sync::atomic::Ordering::Release);
        }
        left
    }

    /// Who holds the running pause, what it waits for and how long it has left.
    fn status(&self) -> Option<PauseStatus> {
        if !self.maybe.load(std::sync::atomic::Ordering::Acquire) {
            return None;
        }
        let state = self.lock();
        let now = Instant::now();
        let until = state.until.filter(|until| now < *until)?;
        Some(PauseStatus {
            by: state.owner.0,
            need: state.owner.1,
            left: until - now,
        })
    }

    fn release(&self) {
        if self.maybe.load(std::sync::atomic::Ordering::Acquire) {
            let mut state = self.lock();
            state.release(Instant::now());
            self.maybe
                .store(false, std::sync::atomic::Ordering::Release);
        }
    }

    fn paused(&self) -> bool {
        if !self.maybe.load(std::sync::atomic::Ordering::Acquire) {
            return false;
        }
        let state = self.lock();
        let active = state.active(Instant::now());
        if !active {
            self.maybe
                .store(false, std::sync::atomic::Ordering::Release);
        }
        active
    }
}

static PAUSE: SharedPause = SharedPause::new(PAUSE_MAX, PAUSE_GAP);

/// A running pause, for a log line that explains a quiet tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PauseStatus {
    /// What asked for it (see [`make_room_for`]).
    pub by: &'static str,
    /// The free heap it waits for, in bytes.
    pub need: usize,
    pub left: Duration,
}

/// The running pause, if any. Takes a lock while one may be running; for log lines.
pub fn pause_status() -> Option<PauseStatus> {
    PAUSE.status()
}

/// When each open tunnel last moved data. Takes the registry's lock; only pause requests,
/// which are rare, call it.
fn tunnels_now() -> Vec<Option<Instant>> {
    let now = Instant::now();
    let now_ms = clock_ms(now);
    OPEN_TUNNELS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .map(
            |moved| match moved.load(std::sync::atomic::Ordering::Relaxed) {
                NEVER => None,
                at => now.checked_sub(Duration::from_millis(u64::from(now_ms.wrapping_sub(at)))),
            },
        )
        .collect()
}

/// Ask for memory back: tunnels stop taking new data from either side. What they already
/// read still goes out, so the socket send buffers and the radio's buffers drain and return
/// their memory; a bulk transfer holds tens of kilobytes that way. For a job about to need
/// that much at once (a TLS handshake, a descriptor check) while one runs; most callers want
/// [`make_room`] or [`make_room_blocking`], which decide whether a pause is needed at all.
/// Any thread may call it.
///
/// A pause lasts until [`resume_tunnels`] or for [`PAUSE_MAX`], whichever is first; asking
/// again during a pause joins it rather than extending it, and after one ends tunnels run
/// for [`PAUSE_GAP`], and until each of them has moved data, before the next may start (see
/// [`PAUSE_ACTIVE`]). Returns how long the current pause still has, or `None` meanwhile.
/// Only jobs holding the [`background`] slot ask for pauses, so one job at a time owns the
/// pause and ends it.
pub fn pause_tunnels() -> Option<Duration> {
    pause_tunnels_for("a job", 0)
}

/// [`pause_tunnels`], naming who asks and for how many bytes, for the log.
pub fn pause_tunnels_for(by: &'static str, need: usize) -> Option<Duration> {
    PAUSE.request((by, need), &tunnels_now())
}

/// End the pause, if one is running: the job that asked is done.
pub fn resume_tunnels() {
    PAUSE.release();
}

/// Ends the pause, if any, when dropped: for a job that may return early.
pub struct ResumeTunnels;

impl Drop for ResumeTunnels {
    fn drop(&mut self) {
        resume_tunnels();
    }
}

/// Whether tunnels should hold back new data now (see [`pause_tunnels`]).
pub fn tunnels_paused() -> bool {
    PAUSE.paused()
}

static TRAFFIC: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);

/// Each open tunnel's last movement, in [`clock_ms`] units; [`NEVER`] before its first.
/// 32 bits because the device has no 64-bit atomics; the count wraps after 49 days, far
/// longer than a tunnel stays open without moving (its idle timeout is minutes).
type Moved = std::sync::Arc<std::sync::atomic::AtomicU32>;
static OPEN_TUNNELS: std::sync::Mutex<Vec<Moved>> = std::sync::Mutex::new(Vec::new());
const NEVER: u32 = 0;

/// Milliseconds since the first call, truncated to 32 bits, never [`NEVER`].
fn clock_ms(at: Instant) -> u32 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let start = *START.get_or_init(Instant::now);
    match at.saturating_duration_since(start).as_millis() as u32 {
        NEVER => 1,
        ms => ms,
    }
}

/// One open tunnel, registered for as long as it is held (see [`tunnel_opened`]).
pub struct TunnelOpen(Moved);

impl TunnelOpen {
    /// This tunnel moved data at `at`. One atomic store, no lock: call it whenever it moves.
    pub fn moved(&self, at: Instant) {
        self.0
            .store(clock_ms(at), std::sync::atomic::Ordering::Relaxed);
    }
}

impl Drop for TunnelOpen {
    fn drop(&mut self) {
        OPEN_TUNNELS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|t| !std::sync::Arc::ptr_eq(t, &self.0));
    }
}

/// A tunnel starts relaying; it is registered until the guard is dropped, and reports its
/// movement through [`TunnelOpen::moved`] so a pause knows which tunnels it still owes
/// running time (see [`PAUSE_ACTIVE`]). Takes a lock once.
pub fn tunnel_opened() -> TunnelOpen {
    let moved: Moved = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(NEVER));
    OPEN_TUNNELS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(moved.clone());
    TunnelOpen(moved)
}

/// A tunnel moved data just now. Tunnels call it at most a few times a second.
pub fn note_tunnel_traffic() {
    *TRAFFIC
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
}

/// Whether some tunnel moved data within `window`. A busy tunnel's buffers swing by tens of
/// kilobytes, so free heap read at one moment says little about the next while one runs.
pub fn tunnel_traffic_within(window: Duration) -> bool {
    TRAFFIC
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_some_and(|at| at.elapsed() < window)
}

/// Tunnels moving at least this much in [`BULK_SECONDS`] carry traffic a refresh gives way
/// to: 3 KB/s. One rule for waiting before a refresh, waiting between its documents and
/// stopping its consensus download. A directory download beside a transfer held the transfer
/// to about 6 KB/s on the board, so a threshold above that (8 KB/s, the first try) never saw a
/// transfer that started mid-consensus, and the client gave up at 180 s; two thresholds
/// either side of it made a refresh start and stop at once for traffic between them. A
/// keep-alive or a small page (a few kilobytes in all) stays below this.
pub const BULK_BYTES: usize = 12 * 1024;
pub const BULK_SECONDS: u64 = 4;

/// Bytes tunnels moved per second over the last [`BULK_SECONDS`], and when they last added
/// up to [`BULK_BYTES`]. Clock-injected (milliseconds) so it can be tested.
#[derive(Debug, Default)]
struct Meter {
    buckets: [(u64, usize); BULK_SECONDS as usize],
    last_bulk: Option<u64>,
}

impl Meter {
    const fn new() -> Self {
        Self {
            buckets: [(0, 0); BULK_SECONDS as usize],
            last_bulk: None,
        }
    }

    fn add(&mut self, now_ms: u64, n: usize) {
        let second = now_ms / 1000;
        let slot = &mut self.buckets[(second % BULK_SECONDS) as usize];
        if slot.0 != second {
            *slot = (second, 0);
        }
        slot.1 += n;
        if self.total(now_ms) >= BULK_BYTES {
            self.last_bulk = Some(now_ms);
        }
    }

    fn total(&self, now_ms: u64) -> usize {
        let second = now_ms / 1000;
        self.buckets
            .iter()
            .filter(|(s, _)| *s + BULK_SECONDS > second && *s <= second)
            .map(|(_, n)| n)
            .sum()
    }

    fn bulk_within(&self, now_ms: u64, window: Duration) -> bool {
        self.last_bulk
            .is_some_and(|at| now_ms.saturating_sub(at) < window.as_millis() as u64)
    }
}

static METER: std::sync::Mutex<Meter> = std::sync::Mutex::new(Meter::new());

fn mono_ms() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// A tunnel moved `n` bytes (either way). One lock; tunnels call it per chunk they move.
pub fn note_tunnel_bytes(n: usize) {
    METER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .add(mono_ms(), n);
}

/// How long ago tunnels last carried bulk traffic (see [`BULK_BYTES`]), if they have.
pub fn tunnels_last_bulk() -> Option<Duration> {
    #[cfg(test)]
    if let Some(bulk) = TEST_BULK.with(Cell::get) {
        return bulk.then_some(Duration::ZERO);
    }
    let now = mono_ms();
    METER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .last_bulk
        .map(|at| Duration::from_millis(now.saturating_sub(at)))
}

/// Whether tunnels carried bulk traffic (see [`BULK_BYTES`]) within `window`.
pub fn tunnels_bulk_within(window: Duration) -> bool {
    #[cfg(test)]
    if let Some(bulk) = TEST_BULK.with(Cell::get) {
        return bulk;
    }
    METER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .bulk_within(mono_ms(), window)
}

#[cfg(test)]
thread_local! {
    static TEST_BULK: Cell<Option<bool>> = const { Cell::new(None) };
}

/// For tests: [`tunnels_bulk_within`] answers `bulk` on this thread until the guard drops.
#[cfg(test)]
pub(crate) fn set_test_bulk(bulk: bool) -> impl Drop {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_BULK.with(|b| b.set(None));
        }
    }
    TEST_BULK.with(|b| b.set(Some(bulk)));
    Restore
}

/// How many tunnels are open now (relaying or not).
pub fn tunnels_open() -> usize {
    #[cfg(test)]
    if let Some(open) = TEST_OPEN.with(Cell::get) {
        return open;
    }
    OPEN_TUNNELS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .len()
}

#[cfg(test)]
thread_local! {
    static TEST_OPEN: Cell<Option<usize>> = const { Cell::new(None) };
}

/// For tests: [`tunnels_open`] answers `open` on this thread until the guard drops.
#[cfg(test)]
pub(crate) fn set_test_tunnels_open(open: usize) -> impl Drop {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_OPEN.with(|o| o.set(None));
        }
    }
    TEST_OPEN.with(|o| o.set(Some(open)));
    Restore
}

static MEMORY_WANTED: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);

/// A job could not have the memory it needs right now and is trying again (a proof check
/// whose 32 KB stack would not allocate). Any thread may call it.
pub fn note_memory_wanted() {
    *MEMORY_WANTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
}

/// Whether some job said within `window` that it could not have its memory (see
/// [`note_memory_wanted`]). A refresh lets its inflater go and waits while this holds.
pub fn memory_wanted_within(window: Duration) -> bool {
    #[cfg(test)]
    if let Some(wanted) = TEST_MEMORY_WANTED.with(Cell::get) {
        return wanted;
    }
    MEMORY_WANTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_some_and(|at| at.elapsed() < window)
}

#[cfg(test)]
thread_local! {
    static TEST_MEMORY_WANTED: Cell<Option<bool>> = const { Cell::new(None) };
}

/// For tests: [`memory_wanted_within`] answers `wanted` on this thread until the guard drops.
#[cfg(test)]
pub(crate) fn set_test_memory_wanted(wanted: bool) -> impl Drop {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_MEMORY_WANTED.with(|b| b.set(None));
        }
    }
    TEST_MEMORY_WANTED.with(|b| b.set(Some(wanted)));
    Restore
}

static FREE_HEAP: std::sync::OnceLock<fn() -> usize> = std::sync::OnceLock::new();

/// Install the platform's free-heap gauge. Without one (a desktop) memory is never short and
/// [`make_room`] never pauses anything.
pub fn set_free_heap(gauge: fn() -> usize) {
    let _ = FREE_HEAP.set(gauge);
}

static LARGEST_FREE: std::sync::OnceLock<fn() -> usize> = std::sync::OnceLock::new();

/// Install the platform's largest-free-block gauge. The device's heap is several regions and
/// fragments, so the largest block one allocation can get is well below the free total (97 KB
/// free and a 45 KB largest block, measured on the board an hour after boot).
pub fn set_largest_free(gauge: fn() -> usize) {
    let _ = LARGEST_FREE.set(gauge);
}

#[cfg(test)]
thread_local! {
    static TEST_GAUGES: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
}

/// For tests: the gauges read `free` and `largest` on this thread until the guard is
/// dropped. A desktop has no gauges, so without this no refusal path would run in a test.
#[cfg(test)]
pub(crate) fn set_test_gauges(free: usize, largest: usize) -> impl Drop {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_GAUGES.with(|g| g.set(None));
        }
    }
    TEST_GAUGES.with(|g| g.set(Some((free, largest))));
    Restore
}

/// Free heap in bytes, or `None` without a gauge (a desktop).
pub fn free_heap() -> Option<usize> {
    #[cfg(test)]
    if let Some((free, _)) = TEST_GAUGES.with(Cell::get) {
        return Some(free);
    }
    FREE_HEAP.get().map(|gauge| gauge())
}

/// The largest block one allocation can get right now, or `None` without a gauge.
pub fn largest_free() -> Option<usize> {
    #[cfg(test)]
    if let Some((_, largest)) = TEST_GAUGES.with(Cell::get) {
        return Some(largest);
    }
    LARGEST_FREE.get().map(|gauge| gauge())
}

thread_local! {
    static HEAP_LOW: Cell<usize> = const { Cell::new(usize::MAX) };
}

/// Start watching for the lowest free heap (see [`note_heap`]).
pub fn heap_low_reset() {
    HEAP_LOW.with(|l| l.set(usize::MAX));
}

/// Read the free-heap gauge and remember the lowest reading since [`heap_low_reset`]. The
/// platform calls it every loop turn (one gauge read), so a job can report the lowest free
/// heap seen while it ran.
pub fn note_heap() {
    if let Some(free) = free_heap() {
        HEAP_LOW.with(|l| l.set(l.get().min(free)));
    }
}

/// The lowest free heap [`note_heap`] has seen since [`heap_low_reset`], if any.
pub fn heap_low() -> Option<usize> {
    HEAP_LOW.with(|l| Some(l.get()).filter(|&low| low != usize::MAX))
}

/// Tunnels that moved data this recently count as busy.
const ROOM_BUSY: Duration = Duration::from_secs(2);
/// A job only starts inside a pause that has at least this long left: back to back on the
/// board, two HTTPS requests (handshake included) fitted in one 6 s pause, not three.
const ROOM_TIME: Duration = Duration::from_secs(3);
/// How long a job waits, with tunnels paused, for the memory to come back. Paused tunnels
/// gave back 20 to 40 KB within 0.15 s every time it was measured on the board.
const ROOM_WAIT: Duration = Duration::from_millis(1500);

/// One job's wait for memory (see [`make_room`]).
struct RoomWait {
    need: usize,
    by: &'static str,
    started: Instant,
    paused_at: Option<Instant>,
    first: bool,
}

impl RoomWait {
    fn new(need: usize, by: &'static str) -> Self {
        Self {
            need,
            by,
            started: Instant::now(),
            paused_at: None,
            first: true,
        }
    }

    /// `Some` once decided; `None` means look again shortly.
    fn step(&mut self) -> Option<Result<(), String>> {
        let Some(free_heap) = FREE_HEAP.get() else {
            return Some(Ok(()));
        };
        if std::mem::take(&mut self.first)
            && free_heap() >= self.need
            && !tunnel_traffic_within(ROOM_BUSY)
            && !tunnels_paused()
        {
            return Some(Ok(()));
        }
        let paused_at = match self.paused_at {
            Some(at) => at,
            None => match pause_tunnels_for(self.by, self.need) {
                Some(left) if left >= ROOM_TIME => *self.paused_at.insert(Instant::now()),
                _ if self.started.elapsed() >= PAUSE_MAX + PAUSE_GAP + Duration::from_secs(1) => {
                    return Some(Err("short of memory: tunnels cannot pause now".into()));
                }
                _ => return None,
            },
        };
        let free = free_heap();
        if free >= self.need {
            Some(Ok(()))
        } else if paused_at.elapsed() >= ROOM_WAIT {
            Some(Err(format!("short of memory ({free} bytes free)")))
        } else {
            None
        }
    }
}

/// Make sure a job about to take `need` bytes of heap at once can have them.
///
/// While tunnels move data their buffers swing by tens of kilobytes (on the board, free heap
/// at a request's start ranged from 26 to 64 KB during one download), so one reading of
/// free heap says little about the next second. A job that starts while tunnels are busy, or
/// while less than `need` is free, pauses them (see [`pause_tunnels`]) and waits for their
/// buffers to drain; if the memory does not come back the job is refused before it
/// allocates. With tunnels idle and enough free nothing pauses. The caller ends the pause
/// with [`resume_tunnels`] when it is done. For jobs on the event loop; helper threads use
/// [`make_room_blocking`].
pub async fn make_room(need: usize) -> Result<(), String> {
    make_room_for(need, "a job").await
}

/// [`make_room`], naming the job for the log line of a tunnel it pauses.
pub async fn make_room_for(need: usize, by: &'static str) -> Result<(), String> {
    let mut wait = RoomWait::new(need, by);
    loop {
        if let Some(result) = wait.step() {
            return result;
        }
        sleep(Duration::from_millis(50)).await;
    }
}

/// [`make_room`] for a helper thread.
pub fn make_room_blocking(need: usize) -> Result<(), String> {
    // Its one caller is the platform's HTTPS client.
    let mut wait = RoomWait::new(need, "a helper thread");
    loop {
        if let Some(result) = wait.step() {
            return result;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::rc::Rc;

    #[test]
    fn pauses_are_capped_and_spaced() {
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut p = Pause::new(PAUSE_MAX, PAUSE_GAP);
        // Nothing asked: never paused, however much later (no wrapping clock to go stale).
        assert!(!p.active(t0));
        assert!(!p.active(at(30 * 24 * 3600 * 1000)));

        // A pause starts and a second request joins it without extending it.
        assert_eq!(p.request(at(0), &[]), Some(PAUSE_MAX));
        assert!(p.active(at(1)));
        assert_eq!(
            p.request(at(2000), &[]),
            Some(PAUSE_MAX - Duration::from_secs(2))
        );
        assert!(p.active(at(5999)));
        assert!(!p.active(at(6000)), "capped at PAUSE_MAX");

        // Right after it ran out, tunnels are owed their gap.
        assert_eq!(p.request(at(6001), &[]), None);
        assert!(!p.active(at(6001)));
        assert_eq!(p.request(at(9999), &[]), None);
        assert_eq!(p.request(at(10_000), &[]), Some(PAUSE_MAX));

        // Released early, the gap counts from the release.
        p.release(at(11_000));
        assert!(!p.active(at(11_000)));
        assert_eq!(p.request(at(14_999), &[]), None);
        assert_eq!(p.request(at(15_000), &[]), Some(PAUSE_MAX));

        // A stale pause long past never reads as active, and does not block a new one.
        assert!(!p.active(at(30 * 24 * 3600 * 1000)));
        assert_eq!(p.request(at(30 * 24 * 3600 * 1000), &[]), Some(PAUSE_MAX));
    }

    /// Two threads asking for, ending and reading pauses as fast as they can, with no gap
    /// between pauses so new ones start all the time: whenever the lock is held, a running
    /// pause has its flag set (before, 17 in 226,745 pauses ran with the flag clear, so the
    /// tunnels never saw them).
    #[test]
    fn the_pause_flag_never_hides_a_running_pause() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        static SHARED: SharedPause = SharedPause::new(Duration::from_micros(200), Duration::ZERO);
        let stop = Arc::new(AtomicBool::new(false));
        let askers: Vec<_> = (0..2)
            .map(|n| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    let mut i = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        SHARED.request(("test", 0), &[]);
                        if (i + n).is_multiple_of(3) {
                            SHARED.release();
                        }
                        SHARED.paused();
                        i += 1;
                    }
                })
            })
            .collect();
        let started = Instant::now();
        let mut checks = 0u64;
        while started.elapsed() < Duration::from_secs(2) {
            let state = SHARED.lock();
            if state.active(Instant::now()) {
                assert!(
                    SHARED.maybe.load(Ordering::Acquire),
                    "a running pause with its flag clear"
                );
                checks += 1;
            }
            drop(state);
            SHARED.paused();
        }
        stop.store(true, Ordering::Relaxed);
        for a in askers {
            a.join().unwrap();
        }
        assert!(checks > 1000, "only {checks} running pauses seen");
    }

    /// The longest stretch a tunnel can go without moving data while a job keeps asking
    /// back to back is one pause, far under a book's 15 s idle limit.
    #[test]
    fn a_job_that_keeps_asking_cannot_starve_tunnels() {
        let t0 = Instant::now();
        let mut p = Pause::new(PAUSE_MAX, PAUSE_GAP);
        let (mut paused_run, mut longest, mut running_total) =
            (Duration::ZERO, Duration::ZERO, Duration::ZERO);
        let step = Duration::from_millis(100);
        for i in 0..1200u32 {
            let now = t0 + step * i;
            p.request(now, &[]);
            if p.active(now) {
                paused_run += step;
                longest = longest.max(paused_run);
            } else {
                paused_run = Duration::ZERO;
                running_total += step;
            }
        }
        assert!(longest <= PAUSE_MAX, "longest pause {longest:?}");
        // 120 s of asking: tunnels still ran for 4 s out of every 10.
        assert!(
            running_total >= Duration::from_secs(46),
            "{running_total:?}"
        );
    }

    /// After the gap, a pause that stopped a moving tunnel is not followed by another until
    /// that tunnel has moved data again, unless none is open or it has not moved for a while.
    #[test]
    fn a_second_pause_waits_for_tunnels_to_move() {
        let t0 = Instant::now() + Duration::from_secs(1);
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut p = Pause::new(PAUSE_MAX, PAUSE_GAP);
        // A tunnel moved data just before the first pause, and nothing since.
        let before = Some(t0 - Duration::from_millis(500));
        assert_eq!(p.request(at(0), &[before]), Some(PAUSE_MAX));
        assert!(!p.active(at(6000)));
        // The gap has passed on the clock but the tunnel has not moved: refused.
        assert_eq!(p.request(at(10_000), &[before]), None);
        assert_eq!(p.request(at(14_000), &[before]), None);
        // Data moved during the pause does not count; only after it ended.
        assert_eq!(p.request(at(10_000), &[Some(at(5_000))]), None);
        assert_eq!(p.request(at(10_100), &[Some(at(6_000))]), None);
        // It moved again: the next pause may start.
        assert_eq!(p.request(at(10_600), &[Some(at(10_500))]), Some(PAUSE_MAX));

        // With no tunnel open at all, the gap alone decides.
        let mut p = Pause::new(PAUSE_MAX, PAUSE_GAP);
        assert_eq!(p.request(at(0), &[before]), Some(PAUSE_MAX));
        assert_eq!(p.request(at(9_999), &[]), None, "the gap still holds");
        assert_eq!(p.request(at(10_000), &[]), Some(PAUSE_MAX));

        // Tunnels open but idle (never moved, or the last move is long past): nothing is
        // owed, or background jobs would wait for as long as an idle tunnel stays open.
        let mut p = Pause::new(PAUSE_MAX, PAUSE_GAP);
        assert_eq!(p.request(at(0), &[None, None]), Some(PAUSE_MAX));
        assert_eq!(p.request(at(10_000), &[None, None]), Some(PAUSE_MAX));
        p.release(at(11_000));
        let long_ago = Some(at(11_000) - PAUSE_ACTIVE);
        assert_eq!(p.request(at(15_000), &[long_ago, None]), Some(PAUSE_MAX));
    }

    /// Two tunnels: one keeps moving, the other moved just before a pause and has not since.
    /// The busy one does not vouch for the stalled one; the next pause waits until the
    /// stalled one moves or has been silent for [`PAUSE_ACTIVE`].
    #[test]
    fn every_open_tunnel_must_move_before_the_next_pause() {
        let t0 = Instant::now() + Duration::from_secs(1);
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut p = Pause::new(PAUSE_MAX, PAUSE_GAP);
        let stalled = Some(t0 - Duration::from_millis(200));
        assert_eq!(p.request(at(0), &[Some(at(0)), stalled]), Some(PAUSE_MAX));
        // The busy tunnel moved after the pause ended; the stalled one did not.
        assert_eq!(p.request(at(10_000), &[Some(at(9_900)), stalled]), None);
        assert_eq!(p.request(at(14_700), &[Some(at(14_650)), stalled]), None);
        // 15 s since the stalled one last moved: it no longer holds the job back.
        assert_eq!(
            p.request(at(14_800), &[Some(at(14_750)), stalled]),
            Some(PAUSE_MAX)
        );
        // Or both moved: granted at once after the gap.
        let mut p = Pause::new(PAUSE_MAX, PAUSE_GAP);
        assert_eq!(p.request(at(0), &[Some(at(0)), stalled]), Some(PAUSE_MAX));
        assert_eq!(
            p.request(at(10_000), &[Some(at(9_900)), Some(at(9_000))]),
            Some(PAUSE_MAX)
        );
    }

    /// Tunnels that move whenever they may, one of them stalling for reasons of its own just
    /// after a pause, while a job asks for a pause every 100 ms: no tunnel is ever silent for
    /// as long as a book's 15 s idle limit. Counting the gap on the clock alone, the stall
    /// used up the gap and a second pause followed at once (16 s of silence); counting any
    /// tunnel's movement, the busy tunnel let the stalled one be paused again (15.9 s).
    #[test]
    fn a_stall_after_a_pause_does_not_lead_into_another() {
        for tunnels in [1usize, 2, 3] {
            let t0 = Instant::now();
            let mut p = Pause::new(PAUSE_MAX, PAUSE_GAP);
            let step = Duration::from_millis(100);
            // Tunnel 0 stalls from 6 s to 10.5 s; the others never stall.
            let stall = (Duration::from_secs(6), Duration::from_millis(10_500));
            let mut last_moved = vec![t0; tunnels];
            let mut longest = Duration::ZERO;
            let mut pauses = 0;
            for i in 0..600u32 {
                let now = t0 + step * i;
                let seen: Vec<Option<Instant>> = last_moved.iter().map(|&t| Some(t)).collect();
                let was = p.active(now);
                p.request(now, &seen);
                if p.active(now) && !was {
                    pauses += 1;
                }
                for (n, moved) in last_moved.iter_mut().enumerate() {
                    let stalled = n == 0 && (stall.0..stall.1).contains(&(step * i));
                    if !p.active(now) && !stalled {
                        *moved = now;
                    }
                    longest = longest.max(now - *moved);
                }
            }
            assert!(
                longest < Duration::from_secs(15),
                "{tunnels} tunnels: silent for {longest:?}"
            );
            assert!(longest >= Duration::from_secs(10), "{longest:?}");
            // The job still got its pauses: 60 s of asking, more than a handful granted.
            assert!(pauses >= 5, "{tunnels} tunnels: {pauses} pauses");
        }
    }

    /// The registry the pause reads: a tunnel is listed while its guard lives, with its last
    /// movement, and gone once dropped.
    #[test]
    fn open_tunnels_report_their_own_movement() {
        let before = tunnels_now().len();
        let a = tunnel_opened();
        let b = tunnel_opened();
        let moved = Instant::now();
        a.moved(moved);
        let seen = tunnels_now();
        assert_eq!(seen.len(), before + 2);
        // Other tests may run tunnels of their own; ours are the last two.
        let ours = &seen[seen.len() - 2..];
        assert_eq!(ours[1], None, "b never moved");
        let at = ours[0].expect("a moved");
        let error = if at > moved { at - moved } else { moved - at };
        assert!(error < Duration::from_millis(2), "{error:?}");
        drop(a);
        drop(b);
        assert_eq!(tunnels_now().len(), before);
    }

    /// A transfer counts once 12 KB have moved within 4 s, a download held to 6 KB/s by a
    /// consensus beside it included; a keep-alive or a small page fetched once a minute does
    /// not, and neither does traffic long past.
    #[test]
    fn only_traffic_worth_protecting_counts() {
        let mut m = Meter::new();
        let window = Duration::from_secs(10);
        // A small page (6 KB over two seconds) and keep-alives every few seconds: never.
        m.add(1_000, 4_000);
        m.add(2_000, 2_000);
        for t in (3_000..60_000).step_by(5_000) {
            m.add(t, 100);
        }
        assert!(!m.bulk_within(60_000, window));
        // A download held to 6 KB/s: 1.5 KB every quarter second, seen within 3 s.
        let mut t = 61_000;
        while !m.bulk_within(t, window) {
            m.add(t, 1_500);
            t += 250;
            assert!(t < 64_000, "not seen within 3 s");
        }
        // Ten seconds after it stopped, no longer.
        let last = t - 250;
        assert!(m.bulk_within(last + 9_999, window));
        assert!(!m.bulk_within(last + 10_000, window));
        // Old buckets do not add to new ones: 10 KB at 72 s and 10 KB at 77 s.
        let mut m = Meter::new();
        m.add(72_000, 10 * 1024);
        m.add(77_000, 10 * 1024);
        assert!(!m.bulk_within(77_000, window));
        assert_eq!(m.total(77_000), 10 * 1024);
    }

    #[test]
    fn tasks_interleave_and_finish() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut exec = Executor::new();
        for id in 0..3 {
            let log = log.clone();
            spawn(async move {
                for step in 0..2 {
                    log.borrow_mut().push((id, step));
                    yield_now().await;
                }
            });
        }
        while exec.turn() > 0 {}
        assert_eq!(log.borrow().len(), 6);
        assert_eq!(&log.borrow()[..3], &[(0, 0), (1, 0), (2, 0)]);
    }

    #[test]
    fn background_jobs_take_turns_and_leave_the_heavy_slot_alone() {
        let running = Rc::new(Cell::new(0u32));
        let most = Rc::new(Cell::new(0u32));
        let checks = Rc::new(Cell::new(0u32));
        let mut exec = Executor::new();
        for _ in 0..3 {
            let (running, most) = (running.clone(), most.clone());
            spawn(async move {
                let _turn = background().await;
                running.set(running.get() + 1);
                most.set(most.get().max(running.get()));
                for _ in 0..3 {
                    yield_now().await;
                }
                running.set(running.get() - 1);
            });
        }
        // A proof check only needs the heavy slot, so it runs while a background job holds
        // its turn.
        let (running2, checks2) = (running.clone(), checks.clone());
        spawn(async move {
            let _heavy = heavy().await;
            checks2.set(running2.get());
        });
        while exec.turn() > 0 {}
        assert_eq!(most.get(), 1);
        assert_eq!(checks.get(), 1);
        assert_eq!(running.get(), 0);
    }

    /// A job that gives way between its steps lets a waiting job run in between, then
    /// continues; with nobody waiting it keeps the slot without a pause.
    #[test]
    fn a_long_job_gives_way_between_its_steps() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut exec = Executor::new();
        let l = log.clone();
        spawn(async move {
            let mut turn = background().await;
            for step in 0..3 {
                l.borrow_mut().push(format!("refresh {step}"));
                yield_now().await;
                turn = give_way(turn).await;
            }
            drop(turn);
        });
        // A chain read waits for the slot from the start.
        let l = log.clone();
        spawn(async move {
            let _turn = background().await;
            l.borrow_mut().push("chain read".to_string());
        });
        while exec.turn() > 0 {}
        assert_eq!(
            *log.borrow(),
            ["refresh 0", "chain read", "refresh 1", "refresh 2"]
        );
        assert!(!background_wanted());

        // Nobody waiting: the slot is kept, and stays taken.
        let kept = Rc::new(Cell::new(false));
        let k = kept.clone();
        spawn(async move {
            let turn = background().await;
            let turn = give_way(turn).await;
            k.set(BACKGROUND.with(Cell::get));
            drop(turn);
        });
        while exec.turn() > 0 {}
        assert!(kept.get());
    }

    /// A job waiting for the heavy slot is counted while it waits, and not once it has the
    /// slot or has given up waiting.
    #[test]
    fn a_job_waiting_for_the_heavy_slot_is_seen() {
        let mut exec = Executor::new();
        let seen = Rc::new(RefCell::new(Vec::new()));
        let s = seen.clone();
        spawn(async move {
            let slot = heavy().await;
            s.borrow_mut().push(heavy_wanted());
            yield_now().await;
            s.borrow_mut().push(heavy_wanted());
            drop(slot);
            yield_now().await;
            yield_now().await;
            s.borrow_mut().push(heavy_wanted());
        });
        spawn(async move {
            let _slot = heavy().await;
        });
        while exec.turn() > 0 {}
        // Alone, then with the second job waiting, then nobody.
        assert_eq!(*seen.borrow(), [false, true, false]);
        // A wait abandoned half way (a timeout) stops counting too.
        let held = Rc::new(Cell::new(false));
        let h = held.clone();
        spawn(async move {
            let _slot = heavy().await;
            h.set(true);
            for _ in 0..3 {
                yield_now().await;
            }
        });
        spawn(async move {
            yield_now().await;
            let _ = timeout(Duration::ZERO, "slot", async {
                let _slot = heavy().await;
                Ok(())
            })
            .await;
        });
        while exec.turn() > 0 {}
        assert!(held.get());
        assert!(!heavy_wanted());
    }

    #[test]
    fn timeout_fires() {
        let mut exec = Executor::new();
        let out = Rc::new(RefCell::new(None));
        let o = out.clone();
        spawn(async move {
            let r = timeout(Duration::from_millis(5), "test", async {
                sleep(Duration::from_secs(5)).await;
                Ok(())
            })
            .await;
            *o.borrow_mut() = Some(r);
        });
        while exec.turn() > 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(*out.borrow(), Some(Err(Error::Timeout("test"))));
    }
}
