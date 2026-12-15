//! Helper threads for blocking work.
//!
//! The node needs a thread for three things the event loop cannot do itself: the pairing (it
//! needs more stack than the loop's task has), DNS plus connect, and HTTPS. On a small device
//! these stacks are a large share of the heap, so each exists only while its job runs.
//!
//! How a thread is created is the platform's choice (`Spawn`). A desktop uses `std::thread`;
//! the ESP32 firmware creates FreeRTOS tasks directly.

use std::future::poll_fn;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::task::Poll;
use std::time::{Duration, Instant};

pub type Job = Box<dyn FnOnce() + Send + 'static>;

/// Start a thread with `stack` bytes of stack that runs `job` and exits.
pub type Spawn = fn(name: &'static str, stack: usize, job: Job) -> Result<(), String>;

/// `Spawn` on top of `std::thread`.
pub fn std_spawn(name: &'static str, stack: usize, job: Job) -> Result<(), String> {
    std::thread::Builder::new()
        .name(name.into())
        .stack_size(stack)
        .spawn(job)
        .map(|_| ())
        .map_err(|e| format!("could not start the {name} thread: {e}"))
}

/// The one result of a job, handed from its thread to whoever waits for it.
///
/// Not `std::sync::mpsc`: a channel's state there is made of 64-byte-aligned parts
/// (`CachePadded`), and a function that holds a value aligned past 32 bytes has its stack
/// realigned. For Xtensa, LLVM does that by rounding the stack pointer after `entry` with
/// plain arithmetic instead of `MOVSP` (espressif/llvm-project#140, esp-rs/rust#284). The
/// windowed ABI finds a caller's saved registers through the stack pointer, so if they are
/// spilled between `entry` and that addition (an interrupt there is enough) they are read back
/// from the wrong place and the caller returns to garbage. With a channel made in a future
/// that is polled on every turn of the event loop, the ESP32-S3 reset with
/// `Double exception` within minutes. Nothing here is aligned to more than a word, which
/// [`oneshot`] checks for the target at compile time; `firmware/tools/check_stack_realign.py`
/// checks the built image for the same thing from any other source.
struct Slot<T> {
    state: Mutex<State<T>>,
    changed: Condvar,
}

enum State<T> {
    Waiting,
    Ready(T),
    /// The sender was dropped without sending, or the value was taken.
    Gone,
}

impl<T> Slot<T> {
    fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The sending half of [`oneshot`]: a job's thread sends its result once. Dropped without
/// sending (the job panicked, or never ran), the waiter is told the thread is gone.
pub struct Sender<T> {
    slot: Arc<Slot<T>>,
}

impl<T> Sender<T> {
    pub fn send(self, value: T) {
        *self.slot.lock() = State::Ready(value);
        self.slot.changed.notify_all();
        // `drop` finds the value in place and leaves it.
    }
}

impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        let mut state = self.slot.lock();
        if matches!(*state, State::Waiting) {
            *state = State::Gone;
            drop(state);
            self.slot.changed.notify_all();
        }
    }
}

/// A slot for one result: the [`Sender`] goes to the job, the [`Pending`] stays.
pub fn oneshot<T>() -> (Sender<T>, Pending<T>) {
    // The target's layout, for every `T` this is used with (see [`Slot`]). LLVM realigns
    // above 32; the stack itself is aligned to 16.
    const { assert!(core::mem::align_of::<Slot<T>>() <= 16) };
    let slot = Arc::new(Slot {
        state: Mutex::new(State::Waiting),
        changed: Condvar::new(),
    });
    (Sender { slot: slot.clone() }, Pending { slot })
}

/// The result of a job, to be polled or awaited.
pub struct Pending<T> {
    slot: Arc<Slot<T>>,
}

impl<T> Pending<T> {
    fn take(state: &mut State<T>) -> Option<Result<T, String>> {
        match std::mem::replace(state, State::Gone) {
            State::Ready(value) => Some(Ok(value)),
            State::Gone => Some(Err("worker thread is gone".to_string())),
            State::Waiting => {
                *state = State::Waiting;
                None
            }
        }
    }

    /// `None` while the job is queued or running.
    pub fn poll(&self) -> Option<Result<T, String>> {
        Self::take(&mut self.slot.lock())
    }

    /// Wait from a task without blocking the event loop.
    pub async fn wait(self) -> Result<T, String> {
        poll_fn(|_| match self.poll() {
            Some(result) => Poll::Ready(result),
            None => Poll::Pending,
        })
        .await
    }

    /// Wait on the calling thread (start-up only).
    pub fn wait_blocking(self) -> Result<T, String> {
        let mut state = self.slot.lock();
        loop {
            if let Some(result) = Self::take(&mut state) {
                return result;
            }
            state = self
                .slot
                .changed
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

/// Run `work` on a thread of its own and wait for the result.
///
/// The thread's stack is one large allocation, and on a fragmented heap it can fail while
/// plenty of memory is free in smaller pieces. Other jobs finish and free memory all the
/// time, so a failed start is retried for up to `patience` before it is reported. `relieve`
/// is called after each failed start, to let the caller give memory back.
pub async fn run_on_thread<T: Send + 'static>(
    spawn: Spawn,
    name: &'static str,
    stack: usize,
    patience: Duration,
    relieve: &dyn Fn(),
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    // The work survives a failed start: the thread takes it out of the slot only when it
    // actually runs.
    let slot = Arc::new(Mutex::new(Some(work)));
    let deadline = Instant::now() + patience;
    loop {
        let (tx, result) = oneshot();
        let job_slot = slot.clone();
        let started = spawn(
            name,
            stack,
            Box::new(move || {
                let work = job_slot.lock().ok().and_then(|mut slot| slot.take());
                if let Some(work) = work {
                    tx.send(work());
                }
            }),
        );
        match started {
            Ok(()) => return result.wait().await,
            Err(e) if Instant::now() >= deadline => return Err(e),
            Err(_) => {
                // Most likely the stack could not be allocated: ask for memory back, then
                // give whatever is being torn down a moment to go.
                relieve();
                microtor::rt::sleep(Duration::from_millis(250)).await
            }
        }
    }
}

/// Start `work` on a thread of its own, without retrying. The result arrives on the returned
/// handle.
pub fn spawn_once<T: Send + 'static>(
    spawn: Spawn,
    name: &'static str,
    stack: usize,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<Pending<T>, String> {
    let (tx, result) = oneshot();
    spawn(name, stack, Box::new(move || tx.send(work())))?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_oneshot_hands_over_one_value_or_says_its_sender_is_gone() {
        let (tx, rx) = oneshot::<u32>();
        assert!(rx.poll().is_none());
        tx.send(7);
        assert_eq!(rx.poll(), Some(Ok(7)));

        let (tx, rx) = oneshot::<u32>();
        drop(tx);
        assert_eq!(rx.poll(), Some(Err("worker thread is gone".to_string())));

        // Waiting on another thread wakes for the value, and for a sender that went away.
        let (tx, rx) = oneshot::<u32>();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            tx.send(9);
        });
        assert_eq!(rx.wait_blocking(), Ok(9));
        sender.join().unwrap();
        let (tx, rx) = oneshot::<u32>();
        let dropper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            drop(tx);
        });
        assert!(rx.wait_blocking().is_err());
        dropper.join().unwrap();
    }

    #[test]
    fn spawn_once_returns_the_result() {
        let pending = spawn_once(std_spawn, "test", 64 * 1024, || 1 + 1).unwrap();
        assert_eq!(pending.wait_blocking().unwrap(), 2);
    }

    #[test]
    fn a_failed_start_is_retried_until_it_works() {
        use std::sync::atomic::{AtomicU32, Ordering};
        static ATTEMPTS: AtomicU32 = AtomicU32::new(0);
        fn flaky(name: &'static str, stack: usize, job: Job) -> Result<(), String> {
            if ATTEMPTS.fetch_add(1, Ordering::SeqCst) < 2 {
                return Err("no memory for the stack".into());
            }
            std_spawn(name, stack, job)
        }
        let out = std::rc::Rc::new(std::cell::RefCell::new(None));
        let o = out.clone();
        let asked = std::rc::Rc::new(std::cell::Cell::new(0u32));
        let a = asked.clone();
        microtor::rt::spawn(async move {
            let relieve = move || a.set(a.get() + 1);
            let patience = Duration::from_secs(5);
            let r = run_on_thread(flaky, "test", 64 * 1024, patience, &relieve, || 7).await;
            *o.borrow_mut() = Some(r);
        });
        let mut exec = microtor::rt::Executor::new();
        while exec.turn() > 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(*out.borrow(), Some(Ok(7)));
        assert_eq!(ATTEMPTS.load(Ordering::SeqCst), 3);
        // Memory was asked back once per failed start.
        assert_eq!(asked.get(), 2);

        // With no patience the first failure is the answer, and the work never runs.
        fn never(_: &'static str, _: usize, _: Job) -> Result<(), String> {
            Err("no".into())
        }
        let out = std::rc::Rc::new(std::cell::RefCell::new(None));
        let o = out.clone();
        microtor::rt::spawn(async move {
            *o.borrow_mut() =
                Some(run_on_thread(never, "test", 1, Duration::ZERO, &|| {}, || 1).await);
        });
        while exec.turn() > 0 {}
        assert_eq!(*out.borrow(), Some(Err("no".to_string())));
    }
}
