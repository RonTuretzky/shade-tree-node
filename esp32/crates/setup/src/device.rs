//! Decisions the firmware makes around setup mode that need no hardware, kept here so they are
//! tested on a desktop: which mode a boot is (and when a crash loop gives up on setup mode),
//! what the BOOT button's samples mean, which interface names the sockets may bind to, how a
//! join's association attempts end, and when an unreachable network sends a node to setup
//! mode. The firmware (`firmware/src/mode.rs`, `firmware/src/setup.rs`,
//! `firmware/src/node.rs`) feeds them what the hardware says and acts on the answers.

use std::time::Duration;

use crate::platform::{JoinFailure, SetupReason};
use crate::setup::SetupNeeded;

// ---------------------------------------------------------------------------------------------
// Which mode a boot is

/// NVS key (namespace `shadenet`) of why the next boot is setup mode. Written just before a
/// restart into setup mode, removed when setup mode restarts the board as a node
/// ([`crate::Platform::restart`]), so a reset in the middle of setup mode comes back to it.
pub const KEY_SETUP_BOOT: &str = "setup_boot";

/// How long the saved network may be unreachable in node mode before the board restarts into
/// setup mode. Long enough that a router restart or a short outage does not do it.
pub const UNREACHABLE: Duration = Duration::from_secs(600);

/// Setup-mode boots of a set-up board that may end in a crash (panic, watchdog, brownout) in a
/// row before the next boot is node mode instead.
pub const CRASH_LIMIT: u32 = 3;

/// NVS key (namespace `shadenet`) counting setup-mode boots of a set-up board that started
/// and never reached "serving". Written once when setup mode starts and removed once it
/// serves, so it also sees what the crash count cannot: a reset that reads as power-on (a
/// supply collapse, the EN pin on the ESP32), after which RTC memory is not trusted.
pub const KEY_SETUP_TRY: &str = "setup_try";
/// Setup-mode starts that never reached "serving", in a row, before a set-up board boots as a
/// node instead.
pub const START_LIMIT: u32 = 3;

/// How long one `Setup::poll` may take before the worker counts as hung. The longest a poll
/// blocks is one HTTPS request (15 s timeout), one scan (about 4 s) or starting a join (1 s).
pub const POLL_STALL: Duration = Duration::from_secs(180);

/// Why the next boot is setup mode, as stored in [`KEY_SETUP_BOOT`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// BOOT was held for [`HOLD`]. Counts as a press for the backup key.
    Button,
    /// The serial console's `setup` command. No proof that someone is at the board, so it
    /// does not count as a press.
    Console,
    /// The saved network did not answer for [`UNREACHABLE`] (or the console's
    /// `setup unreachable`). Also what an unreadable or unknown marker counts as.
    Unreachable,
}

impl Entry {
    /// The stored value.
    pub fn value(self) -> &'static str {
        match self {
            Entry::Button => "button",
            Entry::Console => "console",
            Entry::Unreachable => "network",
        }
    }

    /// A stored value. Anything unknown counts as the unreachable network: setup mode that a
    /// set-up board leaves by itself, and no press.
    pub fn parse(value: &str) -> Entry {
        match value.trim() {
            "button" => Entry::Button,
            "console" => Entry::Console,
            _ => Entry::Unreachable,
        }
    }

    pub fn reason(self) -> SetupReason {
        match self {
            Entry::Button => SetupReason::Button,
            Entry::Console => SetupReason::Console,
            Entry::Unreachable => SetupReason::NetworkUnreachable,
        }
    }
}

/// What a boot runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootMode {
    /// The node. If a setup marker is stored, remove it (setup mode gave up on itself).
    Node,
    Setup {
        reason: SetupReason,
        /// The hold that asked for this boot counts as a BOOT press for the backup key.
        pressed: bool,
    },
}

/// The mode of this boot from the stored marker (`Err`: it could not be read),
/// [`crate::setup_needed_by`]'s answer, how many setup-mode boots in a row have ended in a
/// crash ([`setup_crashes`]), and how many started and never served ([`KEY_SETUP_TRY`]). A
/// marker wins over complete settings, except after [`CRASH_LIMIT`] crashes or
/// [`START_LIMIT`] starts that never served: a set-up board then runs as a node. A board that
/// is not set up cannot run as a node, so it stays in setup mode whatever happens.
pub fn boot_mode(
    marker: Result<Option<&str>, String>,
    needed: Option<SetupNeeded>,
    crashes: u32,
    unserved: u32,
) -> BootMode {
    let entry = match marker {
        Ok(Some(value)) => Some(Entry::parse(value)),
        Ok(None) => None,
        Err(_) => Some(Entry::Unreachable),
    };
    match needed {
        None if entry.is_none() || crashes >= CRASH_LIMIT || unserved >= START_LIMIT => {
            BootMode::Node
        }
        None => {
            let entry = entry.unwrap_or(Entry::Unreachable);
            BootMode::Setup {
                reason: entry.reason(),
                pressed: entry == Entry::Button,
            }
        }
        Some(needed) => BootMode::Setup {
            reason: match needed {
                SetupNeeded::NoWifi => SetupReason::NoCredentials,
                _ => SetupReason::NotConfigured,
            },
            pressed: entry == Some(Entry::Button),
        },
    }
}

/// Why the chip last reset, in the terms the crash count needs (from `esp_reset_reason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetKind {
    /// Power-on: RTC memory, where the count lives, is not kept.
    PowerOn,
    /// `esp_restart`, the EN pin, a deep-sleep wake: nothing went wrong.
    Clean,
    /// A panic or abort, a watchdog, a brownout, a CPU lock-up.
    Crash,
}

/// Setup-mode boots in a row that ended in a crash, counting this reset: one more than
/// `previous` if the last boot was setup mode and crashed, otherwise none. A setup mode that
/// ends cleanly ([`crate::Platform::restart`], or the owner resetting the board) starts the
/// count again, and so does any node-mode boot.
pub fn setup_crashes(previous: u32, last_was_setup: bool, reset: ResetKind) -> u32 {
    match reset {
        ResetKind::Crash if last_was_setup => previous.saturating_add(1),
        _ => 0,
    }
}

/// Whether the setup worker counts as hung: its last `poll` returned at `last_return` (since
/// boot) and none has returned since. Checked from outside the worker, which restarts the
/// board (by a panic, so [`setup_crashes`] counts it) when this says so.
pub fn worker_stalled(last_return: Duration, now: Duration) -> bool {
    now.saturating_sub(last_return) > POLL_STALL
}

// ---------------------------------------------------------------------------------------------
// The interfaces the sockets bind to

/// Check lwIP's names of the hotspot (`ap<n>`) and station (`st<n>`) interfaces before any
/// socket is bound to them with `SO_BINDTODEVICE`. ESP-IDF only adds an interface to lwIP when
/// it starts, and until then a name lookup returns another interface's name (the loopback's,
/// `lo0`) or nothing, and an empty name *unbinds* a socket. Setup mode must not serve on
/// anything else, so `Err` (with what was found) means: do not serve.
pub fn check_interface_names(ap: &str, sta: &str) -> Result<(), String> {
    // lwIP's `ifr_name` holds 5 characters and a NUL: two letters and a number up to 255.
    let ok = |name: &str, prefix: &str| {
        name.len() <= 5
            && name
                .strip_prefix(prefix)
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    if ok(ap, "ap") && ok(sta, "st") && ap != sta {
        Ok(())
    } else {
        Err(format!(
            "the interfaces are not up as expected (hotspot {ap:?}, station {sta:?}; want ap<n> and st<n>)"
        ))
    }
}

// ---------------------------------------------------------------------------------------------
// The BOOT button

/// How long BOOT must be held in node mode to ask for setup mode.
pub const HOLD: Duration = Duration::from_secs(3);
/// A hold longer than this is not a hand on the button: a serial adapter that pulls GPIO0 low
/// through DTR while a monitor holds the port open, for example. Releasing it does nothing.
pub const MAX_HOLD: Duration = Duration::from_secs(10);

/// What one sample of the BOOT button means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonEvent {
    Nothing,
    /// Setup mode: a new press (record it for [`crate::Platform::button_pressed_at`]).
    Pressed,
    /// Node mode: held for [`HOLD`]; release it to restart into setup mode.
    Held,
    /// Node mode: held past [`MAX_HOLD`]; the hold no longer counts.
    TooLong,
    /// Node mode: released between [`HOLD`] and [`MAX_HOLD`]: store [`Entry::Button`] and
    /// restart. Only on release, because GPIO0 held low during a reset starts the ROM
    /// bootloader instead of the firmware.
    Restart,
}

/// The BOOT button, from periodic samples of its level. Its whole state is one `u32`
/// ([`Button::bits`]), so the firmware can keep it in an atomic and sample from a timer
/// callback without a lock or an allocation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Button {
    /// When the current hold started, in tenths of a second since boot plus one (0: up).
    held_since: u32,
    armed: bool,
    /// Held past [`MAX_HOLD`]: nothing until it is released.
    spent: bool,
}

const ARMED: u32 = 1 << 31;
const SPENT: u32 = 1 << 30;
const SINCE: u32 = SPENT - 1;

impl Button {
    pub const fn new() -> Self {
        Self {
            held_since: 0,
            armed: false,
            spent: false,
        }
    }

    pub const fn bits(self) -> u32 {
        (self.held_since & SINCE)
            | if self.armed { ARMED } else { 0 }
            | if self.spent { SPENT } else { 0 }
    }

    pub const fn from_bits(bits: u32) -> Self {
        Self {
            held_since: bits & SINCE,
            armed: bits & ARMED != 0,
            spent: bits & SPENT != 0,
        }
    }

    /// One sample: `down` (GPIO0 low) at `now` (since boot).
    pub fn sample(&mut self, down: bool, now: Duration, setup_mode: bool) -> ButtonEvent {
        // Tenths of a second, plus one so that zero means "up"; the 30 bits last 3.4 years.
        let tenths = (now.as_millis() / 100) as u32 % SINCE + 1;
        if !down {
            let fire = self.armed && !self.spent;
            *self = Button::new();
            return if fire {
                ButtonEvent::Restart
            } else {
                ButtonEvent::Nothing
            };
        }
        if self.held_since == 0 {
            self.held_since = tenths;
            return if setup_mode {
                ButtonEvent::Pressed
            } else {
                ButtonEvent::Nothing
            };
        }
        if setup_mode || self.spent {
            return ButtonEvent::Nothing;
        }
        let held = Duration::from_millis(u64::from(tenths.saturating_sub(self.held_since)) * 100);
        if held > MAX_HOLD {
            self.spent = true;
            self.armed = false;
            return ButtonEvent::TooLong;
        }
        if !self.armed && held >= HOLD {
            self.armed = true;
            return ButtonEvent::Held;
        }
        ButtonEvent::Nothing
    }
}

// ---------------------------------------------------------------------------------------------
// Joining a network

/// Association attempts per join (see [`JoinFailure::WrongPassword`]).
pub const ATTEMPTS: u8 = 3;
/// Associated but no DHCP lease for this long: [`JoinFailure::NoAddress`].
pub const DHCP_WAIT: Duration = Duration::from_secs(20);

// ESP-IDF's `wifi_err_reason_t` values the page's explanations depend on.
const REASON_AUTH_EXPIRE: u16 = 2;
/// Our own disconnect.
const REASON_ASSOC_LEAVE: u16 = 8;
const REASON_MIC_FAILURE: u16 = 14;
const REASON_4WAY_HANDSHAKE_TIMEOUT: u16 = 15;
const REASON_NO_AP_FOUND: u16 = 201;
const REASON_AUTH_FAIL: u16 = 202;
const REASON_HANDSHAKE_TIMEOUT: u16 = 204;
const REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY: u16 = 210;
const REASON_NO_AP_FOUND_IN_AUTHMODE_THRESHOLD: u16 = 211;
const REASON_NO_AP_FOUND_IN_RSSI_THRESHOLD: u16 = 212;

/// A Wi-Fi password the station can be given, as node mode and WPA2 take it: empty (an open
/// network), a passphrase of 8 to 63 printable ASCII characters, or the 256-bit key itself as
/// 64 hex digits (which the console's `wifi` command can store).
pub fn station_password_ok(password: &str) -> bool {
    password.is_empty()
        || crate::valid_wpa_password(password)
        || password.len() == 64 && password.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Where the station's join is, as the Wi-Fi events have moved it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    Idle,
    /// An association attempt is under way; `reasons` holds why the earlier ones ended.
    Associating {
        attempt: u8,
        reasons: Vec<u16>,
    },
    /// Associated at `since`, waiting for DHCP.
    Associated {
        since: Duration,
        attempt: u8,
        reasons: Vec<u16>,
    },
    Connected,
    Failed(JoinFailure),
}

impl Phase {
    /// A join was started (its first attempt).
    pub fn joining() -> Phase {
        Phase::Associating {
            attempt: 1,
            reasons: Vec::new(),
        }
    }

    /// The station associated (`StaConnected`) at `now`.
    pub fn associated(&mut self, now: Duration) {
        if let Phase::Associating { attempt, reasons } = self {
            *self = Phase::Associated {
                since: now,
                attempt: *attempt,
                reasons: std::mem::take(reasons),
            };
        }
    }

    /// The station was disconnected (`StaDisconnected`) for `reason`. Returns true when the
    /// caller must start the next attempt (`esp_wifi_connect`).
    pub fn disconnected(&mut self, reason: u16) -> bool {
        let (attempt, mut reasons) = match self {
            // Our own `leave` arriving after a new join started is no answer from the network.
            Phase::Associating { .. } | Phase::Associated { .. }
                if reason == REASON_ASSOC_LEAVE =>
            {
                return false
            }
            Phase::Associating { attempt, reasons }
            | Phase::Associated {
                attempt, reasons, ..
            } => (*attempt, std::mem::take(reasons)),
            Phase::Connected => {
                // The core notices and rejoins the saved network itself.
                *self = Phase::Idle;
                return false;
            }
            Phase::Idle | Phase::Failed(_) => return false,
        };
        reasons.push(reason);
        if attempt < ATTEMPTS {
            *self = Phase::Associating {
                attempt: attempt + 1,
                reasons,
            };
            true
        } else {
            *self = Phase::Failed(classify_failure(&reasons));
            false
        }
    }

    /// Move on by the clock and the address: associated with a lease is connected; associated
    /// for [`DHCP_WAIT`] without one has failed.
    pub fn check(&mut self, has_address: bool, now: Duration) {
        if let Phase::Associated { since, .. } = self {
            if has_address {
                *self = Phase::Connected;
            } else if now.saturating_sub(*since) > DHCP_WAIT {
                *self = Phase::Failed(JoinFailure::NoAddress);
            }
        }
    }
}

/// What the reason codes of all the attempts of one join mean ([`JoinFailure`]'s rules).
pub fn classify_failure(reasons: &[u16]) -> JoinFailure {
    let password = |r: &u16| {
        matches!(
            *r,
            REASON_AUTH_EXPIRE
                | REASON_4WAY_HANDSHAKE_TIMEOUT
                | REASON_HANDSHAKE_TIMEOUT
                | REASON_AUTH_FAIL
                | REASON_MIC_FAILURE
        )
    };
    let missing = |r: &u16| {
        matches!(
            *r,
            REASON_NO_AP_FOUND | REASON_NO_AP_FOUND_IN_RSSI_THRESHOLD
        )
    };
    let old_security = |r: &u16| {
        matches!(
            *r,
            REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY | REASON_NO_AP_FOUND_IN_AUTHMODE_THRESHOLD
        )
    };
    if !reasons.is_empty() && reasons.iter().all(password) {
        JoinFailure::WrongPassword
    } else if !reasons.is_empty() && reasons.iter().all(missing) {
        JoinFailure::NotFound
    } else if reasons.iter().any(old_security) {
        JoinFailure::Other(
            "the network uses an older kind of security (WEP or WPA1) that the board refuses; WPA2 or WPA3 is needed".into(),
        )
    } else {
        let list: Vec<String> = reasons.iter().map(u16::to_string).collect();
        JoinFailure::Other(format!(
            "the network ended each attempt (Wi-Fi reason codes {})",
            list.join(", ")
        ))
    }
}

// ---------------------------------------------------------------------------------------------
// Node mode: an unreachable network

/// Node mode: since when the saved network has not answered.
#[derive(Debug, Default)]
pub struct Offline {
    since: Option<Duration>,
}

impl Offline {
    /// One check at `now`. True when the board has been off its network for
    /// [`UNREACHABLE`] (10 minutes) and must restart into setup mode ([`Entry::Unreachable`]).
    pub fn check(&mut self, connected: bool, now: Duration) -> bool {
        if connected {
            self.since = None;
            return false;
        }
        let since = *self.since.get_or_insert(now);
        now.saturating_sub(since) >= UNREACHABLE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn which_mode_a_boot_is() {
        let setup = |reason, pressed| BootMode::Setup { reason, pressed };
        let complete = || None;
        let boot_mode = |marker, needed| boot_mode(marker, needed, 0, 0);
        assert_eq!(boot_mode(Ok(None), complete()), BootMode::Node);
        assert_eq!(
            boot_mode(Ok(None), Some(SetupNeeded::NoWifi)),
            setup(SetupReason::NoCredentials, false)
        );
        for needed in [
            SetupNeeded::NotConfigured,
            SetupNeeded::Unfinished,
            SetupNeeded::Unreadable("x".into()),
        ] {
            assert_eq!(
                boot_mode(Ok(None), Some(needed)),
                setup(SetupReason::NotConfigured, false)
            );
        }
        // On a set-up board the marker decides.
        assert_eq!(
            boot_mode(Ok(Some("button")), complete()),
            setup(SetupReason::Button, true)
        );
        assert_eq!(
            boot_mode(Ok(Some("console")), complete()),
            setup(SetupReason::Console, false),
            "the console has a reason of its own and is no proof of presence"
        );
        assert_eq!(
            boot_mode(Ok(Some("network")), complete()),
            setup(SetupReason::NetworkUnreachable, false)
        );
        // Unknown or unreadable: the unreachable path, which a set-up board leaves by itself.
        for marker in [Ok(Some("garbage")), Ok(Some("")), Err("nvs".to_string())] {
            assert_eq!(
                boot_mode(marker, complete()),
                setup(SetupReason::NetworkUnreachable, false)
            );
        }
        // A board that is not set up keeps its settings' reason; a button marker still counts
        // as a press there.
        assert_eq!(
            boot_mode(Ok(Some("button")), Some(SetupNeeded::NotConfigured)),
            setup(SetupReason::NotConfigured, true)
        );
        for entry in [Entry::Button, Entry::Console, Entry::Unreachable] {
            assert_eq!(Entry::parse(entry.value()), entry);
            assert!(entry.value().len() <= 15 && KEY_SETUP_BOOT.len() <= 15);
        }
    }

    #[test]
    fn a_crash_loop_in_setup_mode_ends_in_node_mode() {
        let is_setup = |mode| matches!(mode, BootMode::Setup { .. });
        // Three setup boots in a row ending in a crash: the fourth boot of a set-up board is
        // the node, whatever the marker says. One or two crashes are not enough.
        let mut count = 0;
        for expected in [1, 2, 3] {
            assert!(is_setup(boot_mode(Ok(Some("button")), None, count, 0)));
            count = setup_crashes(count, true, ResetKind::Crash);
            assert_eq!(count, expected);
        }
        assert_eq!(boot_mode(Ok(Some("button")), None, 3, 0), BootMode::Node);
        assert_eq!(boot_mode(Err("x".into()), None, 3, 0), BootMode::Node);
        // The same for starts that never served (a reset that reads as power-on).
        assert!(is_setup(boot_mode(Ok(Some("console")), None, 0, 1)));
        assert!(is_setup(boot_mode(Ok(Some("console")), None, 0, 2)));
        assert_eq!(boot_mode(Ok(Some("console")), None, 0, 3), BootMode::Node);
        // A board that cannot be a node stays in setup mode.
        assert!(is_setup(boot_mode(
            Ok(Some("button")),
            Some(SetupNeeded::NoWifi),
            99,
            99
        )));
        // A clean end, a power cut, or a crash in node mode starts the count again.
        assert_eq!(setup_crashes(2, true, ResetKind::Clean), 0);
        assert_eq!(setup_crashes(2, true, ResetKind::PowerOn), 0);
        assert_eq!(setup_crashes(2, false, ResetKind::Crash), 0);
        assert_eq!(setup_crashes(u32::MAX, true, ResetKind::Crash), u32::MAX);
    }

    #[test]
    fn sockets_bind_only_to_the_two_wifi_interfaces() {
        assert!(check_interface_names("ap1", "st1").is_ok());
        // Each name on its own: the loopback's name is refused for either side.
        assert!(check_interface_names("ap1", "lo0").is_err());
        assert!(check_interface_names("lo0", "st1").is_err());
        assert!(check_interface_names("ap2", "st13").is_ok());
        for (ap, sta) in [
            ("lo0", "lo0"), // read before the interfaces were up
            ("", ""),       // an empty name would unbind
            ("ap1", ""),
            ("", "st1"),
            ("st1", "ap1"), // swapped
            ("ap1", "ap1"),
            ("ap", "st1"),
            ("apx", "st1"),
            ("ap1", "st1234"), // longer than ifr_name holds
            ("ap 1", "st1"),
        ] {
            assert!(check_interface_names(ap, sta).is_err(), "{ap:?} {sta:?}");
        }
    }

    /// Hold from 0 ms for `hold` ms, sampled every 50 ms, then release.
    fn hold(hold: u64, setup_mode: bool) -> Vec<ButtonEvent> {
        let mut b = Button::new();
        let mut events = Vec::new();
        for t in (0..=hold).step_by(50) {
            // Through the bits, as the firmware keeps it.
            let mut fresh = Button::from_bits(b.bits());
            events.push(fresh.sample(true, ms(t), setup_mode));
            assert_eq!(Button::from_bits(fresh.bits()), fresh);
            b = fresh;
        }
        events.push(b.sample(false, ms(hold + 50), setup_mode));
        events.retain(|e| *e != ButtonEvent::Nothing);
        events
    }

    #[test]
    fn a_hold_of_three_to_ten_seconds_restarts_on_release() {
        assert_eq!(hold(2900, false), vec![]);
        assert_eq!(
            hold(3000, false),
            vec![ButtonEvent::Held, ButtonEvent::Restart]
        );
        assert_eq!(
            hold(9900, false),
            vec![ButtonEvent::Held, ButtonEvent::Restart]
        );
        // A serial monitor holding GPIO0 low for minutes, then closing: nothing.
        assert_eq!(
            hold(180_000, false),
            vec![ButtonEvent::Held, ButtonEvent::TooLong]
        );
        // Never a restart while it is held.
        let mut b = Button::new();
        for t in (0..20_000).step_by(50) {
            assert_ne!(b.sample(true, ms(t), false), ButtonEvent::Restart);
        }
        // A hold that was cut short starts counting again from the next press.
        let mut b = Button::new();
        b.sample(true, ms(0), false);
        b.sample(true, ms(2900), false);
        b.sample(false, ms(2950), false);
        assert_eq!(b.sample(true, ms(3000), false), ButtonEvent::Nothing);
        assert_eq!(b.sample(true, ms(5950), false), ButtonEvent::Nothing);
        assert_eq!(b.sample(true, ms(6000), false), ButtonEvent::Held);
    }

    #[test]
    fn a_release_forgets_the_hold() {
        let mut b = Button::new();
        b.sample(true, ms(0), false);
        assert_eq!(b.sample(true, ms(3500), false), ButtonEvent::Held);
        assert_eq!(b.sample(false, ms(3550), false), ButtonEvent::Restart);
        assert_eq!(b, Button::new());
        // A short press later is just a short press...
        assert_eq!(b.sample(true, ms(20_000), false), ButtonEvent::Nothing);
        assert_eq!(b.sample(true, ms(22_000), false), ButtonEvent::Nothing);
        assert_eq!(b.sample(false, ms(22_050), false), ButtonEvent::Nothing);
        // ... and so is one after a hold that went on too long.
        b.sample(true, ms(30_000), false);
        assert_eq!(b.sample(true, ms(40_100), false), ButtonEvent::TooLong);
        b.sample(false, ms(40_150), false);
        assert_eq!(b, Button::new());
        assert_eq!(b.sample(true, ms(41_000), false), ButtonEvent::Nothing);
        assert_eq!(b.sample(true, ms(44_000), false), ButtonEvent::Held);
    }

    #[test]
    fn a_hung_worker_is_noticed_after_three_minutes() {
        assert!(!worker_stalled(s(100), s(100)));
        assert!(!worker_stalled(s(100), s(280)));
        assert!(worker_stalled(s(100), s(281)));
        // A clock that reads earlier than the last return (it cannot, but) is no stall.
        assert!(!worker_stalled(s(100), s(50)));
    }

    #[test]
    fn the_station_takes_what_wpa2_takes() {
        assert!(station_password_ok(""));
        assert!(station_password_ok("12345678"));
        assert!(station_password_ok(&"x".repeat(63)));
        assert!(station_password_ok(&"aB3f".repeat(16)), "a raw key in hex");
        assert!(!station_password_ok("1234567"));
        assert!(
            !station_password_ok(&"x".repeat(64)),
            "64 characters that are not hex"
        );
        assert!(!station_password_ok(&"a".repeat(65)));
        assert!(!station_password_ok("pass\tword"));
    }

    #[test]
    fn presses_in_setup_mode_are_recorded_once_each() {
        assert_eq!(hold(20_000, true), vec![ButtonEvent::Pressed]);
        let mut b = Button::new();
        assert_eq!(b.sample(true, ms(0), true), ButtonEvent::Pressed);
        assert_eq!(b.sample(false, ms(50), true), ButtonEvent::Nothing);
        assert_eq!(b.sample(true, ms(100), true), ButtonEvent::Pressed);
    }

    #[test]
    fn three_attempts_then_a_reason_for_the_page() {
        let run = |codes: &[u16]| {
            let mut p = Phase::joining();
            let mut retries = 0;
            for code in codes {
                retries += p.disconnected(*code) as u32;
            }
            (p, retries)
        };
        assert_eq!(
            run(&[15, 202, 2]),
            (Phase::Failed(JoinFailure::WrongPassword), 2)
        );
        assert_eq!(
            run(&[201, 201, 212]),
            (Phase::Failed(JoinFailure::NotFound), 2)
        );
        // One weak-signal handshake timeout among others is not "wrong password".
        let (p, _) = run(&[15, 201, 201]);
        assert!(matches!(p, Phase::Failed(JoinFailure::Other(r)) if r.contains("15, 201, 201")));
        let (p, _) = run(&[211, 211, 211]);
        assert!(matches!(p, Phase::Failed(JoinFailure::Other(r)) if r.contains("WEP")));
        // Two failures are not yet a verdict.
        let (p, retries) = run(&[15, 15]);
        assert_eq!(retries, 2);
        assert!(matches!(p, Phase::Associating { attempt: 3, .. }));
    }

    /// Replays what a two-access-point mesh did on 2026-12-07 with a wrong password: every
    /// attempt associates, then the 4-way handshake times out (reason 15, once logged by the
    /// driver as a variant, here 204) about 3.5 s later, on the access points of channels 1
    /// and 6 in turn. The firmware joins with a fast scan, so each attempt is one access point
    /// and ends in one disconnect event (no `StaConnected`: the handshake never completed).
    /// Three of them must give the wrong-password verdict, in about 10 s, well inside the
    /// page's 45 s join timeout.
    #[test]
    fn a_wrong_password_on_a_two_ap_mesh_is_named_within_three_attempts() {
        const HANDSHAKE_S: f64 = 3.5; // association to handshake timeout, as logged
        for codes in [[15u16, 15, 15], [15, 204, 15]] {
            let mut p = Phase::joining();
            let mut elapsed = 0.0;
            let channels = [1u8, 6];
            for (attempt, code) in codes.iter().enumerate() {
                let _channel = channels[attempt % 2]; // the hotspot follows; nothing to model
                elapsed += HANDSHAKE_S;
                let retry = p.disconnected(*code);
                assert_eq!(
                    retry,
                    attempt + 1 < ATTEMPTS as usize,
                    "attempt {}",
                    attempt + 1
                );
            }
            assert_eq!(p, Phase::Failed(JoinFailure::WrongPassword), "{codes:?}");
            assert!(
                elapsed < 15.0,
                "{elapsed} s, against the page's 45 s join timeout"
            );
        }
        // The genuine "no answer" case is unchanged: nothing associates.
        let mut p = Phase::joining();
        for _ in 0..ATTEMPTS {
            p.disconnected(201);
        }
        assert_eq!(p, Phase::Failed(JoinFailure::NotFound));
    }

    #[test]
    fn our_own_leave_and_a_lost_connection() {
        let mut p = Phase::joining();
        assert!(!p.disconnected(8), "our own disconnect is not an attempt");
        assert_eq!(p, Phase::joining());
        p.associated(s(1));
        p.check(true, s(2));
        assert_eq!(p, Phase::Connected);
        assert!(!p.disconnected(200));
        assert_eq!(p, Phase::Idle);
        // Events for no join change nothing.
        assert!(!p.disconnected(15));
        p.associated(s(3));
        assert_eq!(p, Phase::Idle);
    }

    #[test]
    fn no_lease_within_twenty_seconds() {
        let mut p = Phase::joining();
        p.associated(s(10));
        p.check(false, s(29));
        assert!(matches!(p, Phase::Associated { .. }));
        p.check(false, s(31));
        assert_eq!(p, Phase::Failed(JoinFailure::NoAddress));

        // Losing the association before the lease counts as an attempt.
        let mut p = Phase::joining();
        p.associated(s(1));
        assert!(p.disconnected(15));
        assert!(matches!(p, Phase::Associating { attempt: 2, .. }));
    }

    #[test]
    fn ten_minutes_off_the_network_is_setup_mode() {
        let mut o = Offline::default();
        assert!(!o.check(true, s(0)));
        assert!(!o.check(false, s(10)));
        // A router restart (a few minutes) is not enough.
        assert!(!o.check(false, s(250)));
        assert!(!o.check(false, s(609)));
        assert!(o.check(false, s(610)));
        // Back for a moment: the count starts again.
        assert!(!o.check(true, s(620)));
        assert!(!o.check(false, s(625)));
        assert!(!o.check(false, s(1224)));
        assert!(o.check(false, s(1225)));
    }
}
