//! microtor: a minimal Tor client and v3 onion-service host, sized for a microcontroller.
//!
//! One TLS link to a guard, a handful of circuits, a single-threaded cooperative runtime, and
//! streaming parsers so no directory document is ever held in memory. It speaks enough of the
//! Tor protocol to bootstrap from the public network, host an onion service, and dial one.

pub mod bootstrap_data;
pub mod cell;
pub mod circuit;
pub mod crypto;
pub mod dir;
pub mod hs;
pub mod hsdesc;
pub mod link;
pub mod net;
pub mod netdir;
pub mod rt;
pub mod tor;
pub mod util;

/// Everything that can go wrong, kept small: most failures are "tear the circuit down and
/// try again", so the variants say which layer gave up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The transport failed or closed.
    Io(std::io::ErrorKind),
    /// TLS to the relay failed.
    Tls,
    /// The peer broke the protocol or a cryptographic check failed.
    Proto(&'static str),
    /// A document or field did not parse.
    Parse(&'static str),
    /// Nothing happened before the deadline.
    Timeout(&'static str),
    /// The circuit or stream was closed by the other side (with Tor's reason code).
    Closed(u8),
    /// The network view cannot satisfy the request (no usable relay, no consensus).
    Unavailable(&'static str),
    /// A directory server answered with a non-200 status.
    Http(u16),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Io(kind) => write!(f, "io: {kind:?}"),
            Error::Tls => write!(f, "tls failure"),
            Error::Proto(what) => write!(f, "protocol: {what}"),
            Error::Parse(what) => write!(f, "parse: {what}"),
            Error::Timeout(what) => write!(f, "timeout: {what}"),
            Error::Closed(reason) => write!(f, "closed (reason {reason})"),
            Error::Unavailable(what) => write!(f, "unavailable: {what}"),
            Error::Http(status) => write!(f, "directory answered {status}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.kind())
    }
}

pub type Result<T> = core::result::Result<T, Error>;

/// The unit tests' allocator: the system's, which on the requesting test thread can also
/// report the largest single allocation made in a stretch of code, or refuse one allocation
/// of a given size. (`util::fail_allocations_above` refuses only through `util`'s fallible
/// helpers; this sees every allocation.) From hudsonhrh's b0b2830 and 4e95b75.
#[cfg(test)]
mod test_alloc {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    struct ObservedAllocator;

    thread_local! {
        static LARGEST_ALLOCATION: Cell<Option<usize>> = const { Cell::new(None) };
        static FAIL_NEXT_SIZE: Cell<Option<usize>> = const { Cell::new(None) };
    }

    fn reject_allocation(bytes: usize) -> bool {
        let _ = LARGEST_ALLOCATION.try_with(|peak| {
            if let Some(previous) = peak.get() {
                peak.set(Some(previous.max(bytes)));
            }
        });
        FAIL_NEXT_SIZE
            .try_with(|target| {
                if target.get() == Some(bytes) {
                    target.set(None);
                    return true;
                }
                false
            })
            .unwrap_or(false)
    }

    #[global_allocator]
    static ALLOCATOR: ObservedAllocator = ObservedAllocator;

    unsafe impl GlobalAlloc for ObservedAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if reject_allocation(layout.size()) {
                return std::ptr::null_mut();
            }
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) }
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            if reject_allocation(size) {
                return std::ptr::null_mut();
            }
            unsafe { System.realloc(ptr, layout, size) }
        }
    }

    /// Run `f` with the next allocation of exactly `bytes` on this thread refused; the test
    /// fails if none was made.
    pub(crate) fn fail_one_allocation_of<R>(bytes: usize, f: impl FnOnce() -> R) -> R {
        FAIL_NEXT_SIZE.with(|target| {
            assert_eq!(target.replace(Some(bytes)), None);
            let result = f();
            assert!(target.take().is_none(), "no matching allocation");
            result
        })
    }

    /// Run `f` and return the largest single allocation it made on this thread.
    pub(crate) fn largest_allocation<R>(f: impl FnOnce() -> R) -> (R, usize) {
        LARGEST_ALLOCATION.with(|peak| peak.set(Some(0)));
        let result = f();
        let peak = LARGEST_ALLOCATION.with(|peak| peak.take().unwrap());
        (result, peak)
    }
}
