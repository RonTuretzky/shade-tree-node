//! A lane's link, sampled from its PPP netif (address present or not), and what each sample
//! changed. The lane's node acts on the events: it starts on the first `Up`, logs a loss, and
//! rebuilds its guard link when the address changed (every socket it had is bound to the old
//! one and dead). A down lane's node is never moved anywhere: its sockets fail until its own
//! modem is back.

use std::net::Ipv4Addr;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// Never had an address since boot.
    Never,
    Up(Ipv4Addr),
    Down,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkEvent {
    /// Nothing changed.
    Steady,
    /// The first address since boot.
    FirstUp(Ipv4Addr),
    /// The address went away.
    Lost,
    /// An address again after a loss, or a new one without a loss seen in between.
    Back { addr: Ipv4Addr, changed: bool },
}

#[derive(Clone, Debug)]
pub struct LinkWatch {
    link: Link,
    /// The last address the lane had, kept across a loss to tell whether it came back the same.
    last: Option<Ipv4Addr>,
    since: Duration,
    pub losses: u32,
    pub changes: u32,
}

impl Default for LinkWatch {
    fn default() -> Self {
        Self::new()
    }
}

impl LinkWatch {
    pub fn new() -> Self {
        Self {
            link: Link::Never,
            last: None,
            since: Duration::ZERO,
            losses: 0,
            changes: 0,
        }
    }

    pub fn link(&self) -> Link {
        self.link
    }

    pub fn is_up(&self) -> bool {
        matches!(self.link, Link::Up(_))
    }

    /// How long the link has been as it is now.
    pub fn for_how_long(&self, now: Duration) -> Duration {
        now.saturating_sub(self.since)
    }

    /// One sample: the lane's IPv4 address now (`None`: down). `now` is monotonic.
    pub fn sample(&mut self, addr: Option<Ipv4Addr>, now: Duration) -> LinkEvent {
        let addr = addr.filter(|a| !a.is_unspecified());
        let event = match (self.link, addr) {
            (Link::Never, None) => LinkEvent::Steady,
            (Link::Never, Some(a)) => LinkEvent::FirstUp(a),
            (Link::Up(_), None) => {
                self.losses += 1;
                LinkEvent::Lost
            }
            (Link::Up(old), Some(a)) if old == a => LinkEvent::Steady,
            (Link::Up(_), Some(a)) => LinkEvent::Back {
                addr: a,
                changed: true,
            },
            (Link::Down, None) => LinkEvent::Steady,
            (Link::Down, Some(a)) => LinkEvent::Back {
                addr: a,
                changed: self.last != Some(a),
            },
        };
        if let LinkEvent::Back { changed: true, .. } = event {
            self.changes += 1;
        }
        let next = match addr {
            Some(a) => Link::Up(a),
            None if self.link == Link::Never => Link::Never,
            None => Link::Down,
        };
        if next != self.link {
            self.since = now;
        }
        if let Some(a) = addr {
            self.last = Some(a);
        }
        self.link = next;
        event
    }
}

/// No build of the multicell firmware is older than this (2026-12-01T00:00:00Z): an earlier
/// clock is unset, not a date. Pinned to the date by a test.
pub const CLOCK_FLOOR: u64 = 1_796_083_200;

/// A wall clock plausible enough for Tor: not before `floor` (the build's own time) and not
/// absurdly far after it. Consensus checks tolerate minutes, not years.
pub fn clock_plausible(unix: u64, floor: u64) -> bool {
    const THIRTY_YEARS: u64 = 30 * 365 * 24 * 3600;
    unix >= floor && unix < floor.saturating_add(THIRTY_YEARS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    const A: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 1);
    const B: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 2);

    #[test]
    fn first_up_then_steady() {
        let mut w = LinkWatch::new();
        assert_eq!(w.sample(None, s(0)), LinkEvent::Steady);
        assert_eq!(w.link(), Link::Never);
        assert_eq!(w.sample(Some(A), s(5)), LinkEvent::FirstUp(A));
        assert!(w.is_up());
        assert_eq!(w.sample(Some(A), s(6)), LinkEvent::Steady);
        assert_eq!(w.for_how_long(s(10)), s(5));
    }

    #[test]
    fn unspecified_is_down() {
        let mut w = LinkWatch::new();
        assert_eq!(w.sample(Some(Ipv4Addr::UNSPECIFIED), s(0)), LinkEvent::Steady);
        assert_eq!(w.link(), Link::Never);
        w.sample(Some(A), s(1));
        assert_eq!(w.sample(Some(Ipv4Addr::UNSPECIFIED), s(2)), LinkEvent::Lost);
    }

    #[test]
    fn loss_and_return_same_address() {
        let mut w = LinkWatch::new();
        w.sample(Some(A), s(0));
        assert_eq!(w.sample(None, s(10)), LinkEvent::Lost);
        assert_eq!(w.link(), Link::Down);
        assert_eq!(w.sample(None, s(20)), LinkEvent::Steady);
        assert_eq!(w.for_how_long(s(30)), s(20));
        assert_eq!(
            w.sample(Some(A), s(40)),
            LinkEvent::Back {
                addr: A,
                changed: false
            }
        );
        assert_eq!((w.losses, w.changes), (1, 0));
    }

    #[test]
    fn loss_and_return_new_address() {
        let mut w = LinkWatch::new();
        w.sample(Some(A), s(0));
        w.sample(None, s(1));
        assert_eq!(
            w.sample(Some(B), s(2)),
            LinkEvent::Back {
                addr: B,
                changed: true
            }
        );
        assert_eq!((w.losses, w.changes), (1, 1));
    }

    #[test]
    fn address_change_without_a_down_sample() {
        let mut w = LinkWatch::new();
        w.sample(Some(A), s(0));
        assert_eq!(
            w.sample(Some(B), s(1)),
            LinkEvent::Back {
                addr: B,
                changed: true
            }
        );
        assert_eq!(w.losses, 0);
        assert_eq!(w.sample(Some(B), s(2)), LinkEvent::Steady);
    }

    #[test]
    fn flapping_counts_every_loss() {
        let mut w = LinkWatch::new();
        for i in 0..5 {
            w.sample(Some(A), s(2 * i));
            w.sample(None, s(2 * i + 1));
        }
        assert_eq!(w.losses, 5);
        assert_eq!(w.changes, 0);
    }

    /// Days from 1970-01-01 to a proleptic Gregorian date (H. Hinnant's days_from_civil).
    fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = (m + 9) % 12;
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    #[test]
    fn clock_floor_is_2026_12_01() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1) * 86_400, 951_868_800);
        assert_eq!(CLOCK_FLOOR, days_from_civil(2026, 12, 1) as u64 * 86_400);
        assert!(!clock_plausible(CLOCK_FLOOR - 1, CLOCK_FLOOR));
        assert!(clock_plausible(CLOCK_FLOOR, CLOCK_FLOOR));
    }

    #[test]
    fn clock() {
        let floor = 1_765_000_000;
        assert!(!clock_plausible(0, floor));
        assert!(!clock_plausible(floor - 1, floor));
        assert!(clock_plausible(floor, floor));
        assert!(clock_plausible(floor + 86_400 * 365, floor));
        assert!(!clock_plausible(floor + 86_400 * 365 * 31, floor));
    }
}
