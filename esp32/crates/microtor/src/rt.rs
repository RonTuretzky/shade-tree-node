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
    /// Ask directory servers for deflate-compressed documents. Saves two thirds of the
    /// transfer and costs about 43 KB of heap for the inflater while a fetch runs.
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

/// Wait for the background-job slot.
pub async fn background() -> Background {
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
}

impl Pause {
    const fn new(max: Duration, gap: Duration) -> Self {
        Self {
            until: None,
            ended: None,
            max,
            gap,
        }
    }

    fn active(&self, now: Instant) -> bool {
        self.until.is_some_and(|until| now < until)
    }

    /// Pause, or stay paused. Returns how much of the pause is left, or `None` while tunnels
    /// are owed their running time after the last one.
    fn request(&mut self, now: Instant) -> Option<Duration> {
        if let Some(until) = self.until {
            if now < until {
                return Some(until - now);
            }
            // It ran out without being released.
            self.until = None;
            self.ended = Some(until);
        }
        if self.ended.is_some_and(|ended| now < ended + self.gap) {
            return None;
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

    fn request(&self) -> Option<Duration> {
        let mut state = self.lock();
        let left = state.request(Instant::now());
        if left.is_some() {
            self.maybe.store(true, std::sync::atomic::Ordering::Release);
        }
        left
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

/// Ask for memory back: tunnels stop taking new data from either side. What they already
/// read still goes out, so the socket send buffers and the radio's buffers drain and return
/// their memory; a bulk transfer holds tens of kilobytes that way. For a job about to need
/// that much at once (a TLS handshake, a descriptor check) while one runs; most callers want
/// [`make_room`] or [`make_room_blocking`], which decide whether a pause is needed at all.
/// Any thread may call it.
///
/// A pause lasts until [`resume_tunnels`] or for [`PAUSE_MAX`], whichever is first; asking
/// again during a pause joins it rather than extending it, and after one ends tunnels run
/// for [`PAUSE_GAP`] before the next may start. Returns how long the current pause still
/// has, or `None` during that gap. Only jobs holding the [`background`] slot ask for pauses,
/// so one job at a time owns the pause and ends it.
pub fn pause_tunnels() -> Option<Duration> {
    PAUSE.request()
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

static FREE_HEAP: std::sync::OnceLock<fn() -> usize> = std::sync::OnceLock::new();

/// Install the platform's free-heap gauge. Without one (a desktop) memory is never short and
/// [`make_room`] never pauses anything.
pub fn set_free_heap(gauge: fn() -> usize) {
    let _ = FREE_HEAP.set(gauge);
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
    started: Instant,
    paused_at: Option<Instant>,
    first: bool,
}

impl RoomWait {
    fn new(need: usize) -> Self {
        Self {
            need,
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
            None => match pause_tunnels() {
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
    let mut wait = RoomWait::new(need);
    loop {
        if let Some(result) = wait.step() {
            return result;
        }
        sleep(Duration::from_millis(50)).await;
    }
}

/// [`make_room`] for a helper thread.
pub fn make_room_blocking(need: usize) -> Result<(), String> {
    let mut wait = RoomWait::new(need);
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
        assert_eq!(p.request(at(0)), Some(PAUSE_MAX));
        assert!(p.active(at(1)));
        assert_eq!(
            p.request(at(2000)),
            Some(PAUSE_MAX - Duration::from_secs(2))
        );
        assert!(p.active(at(5999)));
        assert!(!p.active(at(6000)), "capped at PAUSE_MAX");

        // Right after it ran out, tunnels are owed their gap.
        assert_eq!(p.request(at(6001)), None);
        assert!(!p.active(at(6001)));
        assert_eq!(p.request(at(9999)), None);
        assert_eq!(p.request(at(10_000)), Some(PAUSE_MAX));

        // Released early, the gap counts from the release.
        p.release(at(11_000));
        assert!(!p.active(at(11_000)));
        assert_eq!(p.request(at(14_999)), None);
        assert_eq!(p.request(at(15_000)), Some(PAUSE_MAX));

        // A stale pause long past never reads as active, and does not block a new one.
        assert!(!p.active(at(30 * 24 * 3600 * 1000)));
        assert_eq!(p.request(at(30 * 24 * 3600 * 1000)), Some(PAUSE_MAX));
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
                        SHARED.request();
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
            p.request(now);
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
