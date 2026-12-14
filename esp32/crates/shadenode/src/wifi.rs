//! The parts of the firmware's Wi-Fi recovery that do not need the radio: which recovery a
//! station needs, and a wait that keeps to its deadline. They live here so they can be tested
//! on the host; the firmware crate has no host tests.

use std::time::{Duration, Instant};

/// How long a station may stay associated without an address before it leaves and joins
/// again: DHCP that has not answered in this long is not going to.
pub const ADDRESS_PATIENCE: Duration = Duration::from_secs(30);

/// What to do about a station that is not up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    /// Still associated, only the address missing (DHCP pending): wait for it, bounded, and
    /// leave the association alone.
    WaitForAddress,
    /// Not associated, or associated without an address for [`ADDRESS_PATIENCE`]: leave and
    /// join again.
    Reassociate,
}

/// Which [`Recovery`] a station needs. `address_missing_for`: how long it has been associated
/// without an address. Tearing down an association whose DHCP was merely slow restarted
/// DHCP each time, so a lease that took longer than one wait never arrived.
pub fn recovery(associated: bool, address_missing_for: Duration) -> Recovery {
    if associated && address_missing_for < ADDRESS_PATIENCE {
        Recovery::WaitForAddress
    } else {
        Recovery::Reassociate
    }
}

/// Where a waited-for thing stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Not yet; keep waiting. Also what [`wait_until`] returns when its deadline passed.
    Pending,
    /// It happened.
    Done,
    /// It will not happen (the driver reported the attempt failed): stop waiting.
    Failed,
}

/// Look at `check` every `slice` until it is done or failed, or until `deadline`, and return
/// the last answer ([`Check::Pending`] when the deadline passed). It returns by the deadline
/// whatever happens meanwhile. The event-driven wait of esp-idf-svc 0.54.2
/// (`wait_timeout_while`) starts its whole timeout again on every event it is woken by, so
/// its bounds were not bounds while the driver kept posting events.
pub fn wait_until(deadline: Instant, slice: Duration, mut check: impl FnMut() -> Check) -> Check {
    loop {
        let now = check();
        if now != Check::Pending {
            return now;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Check::Pending;
        }
        std::thread::sleep(slice.min(left));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_station_waiting_for_dhcp_keeps_its_association_for_a_while() {
        let s = Duration::from_secs;
        assert_eq!(recovery(true, s(0)), Recovery::WaitForAddress);
        assert_eq!(recovery(true, s(29)), Recovery::WaitForAddress);
        assert_eq!(recovery(true, ADDRESS_PATIENCE), Recovery::Reassociate);
        assert_eq!(recovery(false, s(0)), Recovery::Reassociate);
        assert_eq!(recovery(false, s(100)), Recovery::Reassociate);
    }

    #[test]
    fn a_wait_keeps_to_its_deadline_and_ends_early_on_an_answer() {
        let ms = Duration::from_millis;
        // Never answered: returns at the deadline, not a slice after it, however many
        // times it looked meanwhile.
        let started = Instant::now();
        let mut looks = 0;
        let got = wait_until(started + ms(120), ms(50), || {
            looks += 1;
            Check::Pending
        });
        let took = started.elapsed();
        assert_eq!(got, Check::Pending);
        assert!(took >= ms(120) && took < ms(170), "{took:?}");
        assert!(looks >= 3);

        // A slice longer than what is left: the wait still ends at the deadline.
        let started = Instant::now();
        let got = wait_until(started + ms(100), Duration::from_secs(2), || Check::Pending);
        let took = started.elapsed();
        assert_eq!(got, Check::Pending);
        assert!(took >= ms(100) && took < ms(600), "{took:?}");

        // Failed on the third look: no waiting for the rest.
        let started = Instant::now();
        let mut looks = 0;
        let got = wait_until(started + Duration::from_secs(10), ms(10), || {
            looks += 1;
            if looks == 3 {
                Check::Failed
            } else {
                Check::Pending
            }
        });
        assert_eq!(got, Check::Failed);
        assert!(started.elapsed() < Duration::from_secs(1));

        // Already done: no sleep at all; a deadline already past still looks once.
        let started = Instant::now();
        assert_eq!(wait_until(started, ms(100), || Check::Done), Check::Done);
        assert_eq!(
            wait_until(started, ms(100), || Check::Pending),
            Check::Pending
        );
        assert!(started.elapsed() < ms(50));
    }
}
