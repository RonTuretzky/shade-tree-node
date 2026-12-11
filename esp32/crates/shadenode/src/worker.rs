//! Blocking jobs run outside the Tor event loop. The ESP32 reuses one worker:
//! even an empty short-lived Rust thread costs this target heap at teardown.

use std::future::poll_fn;
use std::io;
use std::sync::mpsc::{sync_channel, Receiver, TryRecvError};
use std::task::Poll;
#[cfg(any(not(target_os = "espidf"), test))]
use std::thread;

#[cfg(any(target_os = "espidf", test))]
mod shared {
    use std::cell::RefCell;
    use std::io;
    use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
    use std::thread;

    pub(super) type Task = Box<dyn FnOnce() + Send>;

    pub(super) fn spawn(stack: usize) -> io::Result<SyncSender<Task>> {
        // Zero buffered jobs. A waiting caller retains ownership of its task until the
        // worker is free, so dropping that caller cancels a job that has not started.
        let (sender, receiver) = sync_channel::<Task>(0);
        thread::Builder::new()
            .name("node-worker".into())
            .stack_size(stack)
            .spawn(move || {
                while let Ok(task) = receiver.recv() {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(task));
                }
            })?;
        Ok(sender)
    }

    #[cfg(target_os = "espidf")]
    pub(super) fn on_device(stack: usize) -> io::Result<SyncSender<Task>> {
        use std::sync::Mutex;
        // Includes the pairing and slash stacks used by the device profile.
        const STACK: usize = 32 * 1024;
        static WORKER: Mutex<Option<SyncSender<Task>>> = Mutex::new(None);
        if stack > STACK {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "job needs a larger worker stack",
            ));
        }
        let mut worker = WORKER.lock().unwrap();
        if let Some(sender) = &*worker {
            return Ok(sender.clone());
        }
        let sender = spawn(STACK)?;
        *worker = Some(sender.clone());
        Ok(sender)
    }

    pub(super) struct Pending {
        sender: SyncSender<Task>,
        task: RefCell<Option<Task>>,
    }

    impl Pending {
        pub(super) fn new(sender: SyncSender<Task>, task: Task) -> Self {
            Self {
                sender,
                task: RefCell::new(Some(task)),
            }
        }

        pub(super) fn submit_blocking(&self) {
            if let Some(task) = self.task.borrow_mut().take() {
                let _ = self.sender.send(task);
            }
        }

        pub(super) fn submit(&self) {
            let mut pending = self.task.borrow_mut();
            if let Some(task) = pending.take() {
                if let Err(TrySendError::Full(task)) = self.sender.try_send(task) {
                    *pending = Some(task);
                }
                // If the worker has gone, dropping the task also closes its reply.
            }
        }
    }
}

pub(crate) struct Job<T> {
    reply: Receiver<T>,
    #[cfg(any(target_os = "espidf", test))]
    pending: Option<shared::Pending>,
}

impl<T: Send + 'static> Job<T> {
    pub(crate) fn start(
        name: &str,
        stack: usize,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> io::Result<Self> {
        #[cfg(target_os = "espidf")]
        {
            let _ = name;
            Ok(Self::shared(shared::on_device(stack)?, work))
        }
        #[cfg(not(target_os = "espidf"))]
        {
            let (sender, reply) = sync_channel(1);
            thread::Builder::new()
                .name(name.into())
                .stack_size(stack)
                .spawn(move || {
                    let _ = sender.send(work());
                })?;
            Ok(Self {
                reply,
                #[cfg(test)]
                pending: None,
            })
        }
    }

    #[cfg(any(target_os = "espidf", test))]
    fn shared(
        worker: std::sync::mpsc::SyncSender<shared::Task>,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Self {
        let (sender, reply) = sync_channel(1);
        let pending = shared::Pending::new(
            worker,
            Box::new(move || {
                let _ = sender.send(work());
            }),
        );
        pending.submit();
        Self {
            reply,
            pending: Some(pending),
        }
    }

    pub(crate) fn try_recv(&self) -> Result<T, TryRecvError> {
        #[cfg(any(target_os = "espidf", test))]
        if let Some(pending) = &self.pending {
            pending.submit();
        }
        self.reply.try_recv()
    }

    /// For one-time setup before the cooperative event loop starts.
    pub(crate) fn wait_blocking(self) -> Result<T, std::sync::mpsc::RecvError> {
        #[cfg(any(target_os = "espidf", test))]
        if let Some(pending) = &self.pending {
            pending.submit_blocking();
        }
        self.reply.recv()
    }

    pub(crate) async fn wait(self) -> Result<T, TryRecvError> {
        poll_fn(|_| match self.try_recv() {
            Err(TryRecvError::Empty) => Poll::Pending,
            result => Poll::Ready(result),
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn wait<T: Send + 'static>(job: &Job<T>) -> T {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            match job.try_recv() {
                Ok(value) => return value,
                Err(TryRecvError::Empty) if Instant::now() < until => thread::yield_now(),
                other => panic!(
                    "worker failed to reply (disconnected={})",
                    matches!(other, Err(TryRecvError::Disconnected))
                ),
            }
        }
    }

    #[test]
    fn single_worker_reuses_stack_and_cancels_jobs_waiting_for_it() {
        let worker = shared::spawn(128 * 1024).unwrap();
        let initial_id = Job::shared(worker.clone(), || thread::current().id())
            .wait_blocking()
            .unwrap();
        let (entered, running) = sync_channel(1);
        let (release, stop) = sync_channel(1);
        let first = Job::shared(worker.clone(), move || {
            entered.send(()).unwrap();
            stop.recv().unwrap();
            thread::current().id()
        });
        let until = Instant::now() + Duration::from_secs(5);
        while running.try_recv().is_err() {
            assert!(Instant::now() < until);
            assert!(matches!(first.try_recv(), Err(TryRecvError::Empty)));
            thread::yield_now();
        }
        let ran = Arc::new(AtomicUsize::new(0));
        let count = ran.clone();
        let cancelled = Job::shared(worker.clone(), move || {
            count.fetch_add(1, Ordering::Relaxed);
        });
        assert!(matches!(cancelled.try_recv(), Err(TryRecvError::Empty)));
        drop(cancelled);
        let next = Job::shared(worker.clone(), || thread::current().id());
        assert!(matches!(next.try_recv(), Err(TryRecvError::Empty)));
        release.send(()).unwrap();
        assert_eq!(wait(&first), initial_id);
        assert_eq!(wait(&next), initial_id);
        assert_eq!(ran.load(Ordering::Relaxed), 0);
        for i in 0..32 {
            let job = Job::shared(worker.clone(), move || i);
            assert_eq!(wait(&job), i);
        }
    }
}
