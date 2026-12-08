//! The setup flow: its state, the HTTP routes that show and change it, and the worker step
//! that moves it on (the chain part is in `bond.rs`).
//!
//! Handlers ([`Setup::handle`]) only read and update the state under a short lock. The worker
//! ([`Setup::poll`]) does everything that blocks, one thing per call, never holding the lock
//! while it waits.

use std::net::Ipv4Addr;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use microtor::util::{hex_encode, hex_fixed};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shadenode::chain::Wallet;

use crate::bond::{revert_reason, Chain, MAX_BOND_TRIES};
use crate::http::{Body, Form, Method, Request, Response, Via};
use crate::network;
use crate::platform::{
    JoinFailure, JoinStatus, Network, Platform, SetupReason, KEY_BENCH, KEY_BOND_FAILS,
    KEY_BOND_TX, KEY_CONSENT, KEY_DEFERRED, KEY_FIELD_BOOTS, KEY_HOTSPOT_PASS, KEY_IN_PROGRESS,
    KEY_PASS, KEY_SLASH, KEY_SSID, KEY_WALLET_ADDR, KEY_WIFI_WIP,
};

/// The page, and the same bytes gzipped (made by the `page_gzip_is_current` test): the
/// neutral page, or with the `brand-decentralpark` feature the same page with that brand's
/// style, logo and footer line put in at its `@brand` markers.
#[cfg(not(feature = "brand-decentralpark"))]
pub(crate) static PAGE: &[u8] = include_bytes!("../page/setup.html");
#[cfg(not(feature = "brand-decentralpark"))]
pub(crate) static PAGE_GZ: &[u8] = include_bytes!("../page/setup.html.gz");
#[cfg(feature = "brand-decentralpark")]
pub(crate) static PAGE: &[u8] = include_bytes!("../page/setup-decentralpark.html");
#[cfg(feature = "brand-decentralpark")]
pub(crate) static PAGE_GZ: &[u8] = include_bytes!("../page/setup-decentralpark.html.gz");

/// Prefix of the hotspot's name; see [`hotspot_ssid`].
pub const HOTSPOT_PREFIX: &str = "ShadeNode-";
/// The value `/api/backup` wants in its `confirm` field.
pub const BACKUP_CONFIRM: &str = "show-backup-key";
/// What the login proof is keyed over, before the nonce.
pub const LOGIN_CONTEXT: &str = "shadenode-setup-login\n";

const MAX_NETWORKS: usize = 20;
const MAX_SESSIONS: usize = 4;
/// Login nonces used in the last [`CHALLENGE_LIFE`], so none works twice.
const MAX_USED_NONCES: usize = 64;
const SESSION_IDLE: Duration = Duration::from_secs(30 * 60);
const CHALLENGE_LIFE: Duration = Duration::from_secs(120);
/// Login attempts in hand; one comes back every [`LOGIN_REFILL`], so a lock decays by itself.
const LOGIN_ATTEMPTS: u32 = 5;
const LOGIN_REFILL: Duration = Duration::from_secs(120);
const JOIN_TIMEOUT: Duration = Duration::from_secs(45);
const REJOIN_AFTER: Duration = Duration::from_secs(5);
/// How often an unreachable saved network is tried again.
const SAVED_RETRY: Duration = Duration::from_secs(60);
const CHECK_EVERY: Duration = Duration::from_secs(2);
/// Once the page has been handed the finished state, the board restarts this much later
/// (time for the page to draw it; the page asks every 2 s).
const FINISH_SHOWN: Duration = Duration::from_secs(5);
/// A finished board restarts this long after it finished even if no page fetched the state
/// (the phone dropped off the hotspot during the join, say).
/// Longest contact line the page shows (`SHADENET_SETUP_CONTACT`), in characters.
const CONTACT_MAX: usize = 120;

/// Who a recipient should tell when something needs the person who gave them the device: set
/// when the firmware is built (`SHADENET_SETUP_CONTACT="Ana, ana@example.org"`), absent by
/// default. Shown with `textContent` wherever the page says "whoever gave you this device".
pub(crate) fn contact() -> Option<String> {
    clean_contact(option_env!("SHADENET_SETUP_CONTACT"))
}

/// The contact line as the page may show it: control characters dropped, at most
/// [`CONTACT_MAX`] characters, surrounding spaces trimmed; nothing left is `None`.
pub(crate) fn clean_contact(raw: Option<&str>) -> Option<String> {
    let text: String = raw?
        .chars()
        .filter(|c| !c.is_control())
        .take(CONTACT_MAX)
        .collect();
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

const FINISH_CAP: Duration = Duration::from_secs(90);
/// In the field (no `bench` mark), how long after the board is first on a network in this
/// session a registration that is not going anywhere (unfunded, fees above the ceiling, a
/// bond that cannot be prepared) may keep it in setup mode before it is deferred to the
/// bench and the board runs as an unlisted node: long enough for a board that went out
/// funded but unbonded to bond (minutes), short enough that a recipient is not left with a
/// board in setup mode. It runs from the first connection of each boot, so a power cycle
/// in someone's home starts it again rather than losing it: every boot of a field board
/// ends within it, and the deferral is stored, so the next boot is a node.
const FIELD_REGISTRATION_DEADLINE: Duration = Duration::from_secs(20 * 60);
/// A registration that can still finish by itself (the wallet can pay now, or a bond is on
/// the chain) wins over [`FIELD_REGISTRATION_DEADLINE`], but only up to this: a bond is
/// normally prepared, mined and authorized within minutes, and replaced at higher fees
/// every 5 minutes if stuck; an hour lets that run several times over and still bounds
/// how long a home waits.
const FIELD_HARD_DEADLINE: Duration = Duration::from_secs(60 * 60);

/// Setup-mode boots a bench mark survives. A bench run reboots a board a few times (consent,
/// a flash, a retry); ten is ample for that, and a board left with the mark in a home that
/// power-cycles it still leaves after ten boots (sooner with [`BENCH_UPTIME`]).
pub const BENCH_BOOTS: u32 = 10;
/// How long the bench mark lasts in one setup-mode session after it was newly seen (at boot)
/// or set again over the console: a bench registration takes minutes to an hour; twelve hours
/// without the bench setting it again means the mark was forgotten.
pub const BENCH_UPTIME: Duration = Duration::from_secs(12 * 60 * 60);
/// Field sessions with registration unfinished that are let run their deadlines; the next
/// one defers at once. Three sessions are three chances at the 20 / 60 minute bounds; a board
/// power-cycled every 15 minutes (which never reaches them) defers on its fourth boot.
pub const FIELD_BOOTS: u32 = 3;
/// After a page join, a failed round of the internet check (every endpoint once) is tried
/// again this much later (a captive portal or a slow upstream may clear).
const NET_RETRY: Duration = Duration::from_secs(30);
/// How often a board without consent looks whether the bench has stored it (over the serial
/// console) meanwhile, so setup mode need not be restarted for it.
const CONSENT_RECHECK: Duration = Duration::from_secs(5);
/// Retry interval for a settings write that failed (the Wi-Fi-only settings, or dropping
/// the consent at the field deadline).
const WRITE_RETRY: Duration = Duration::from_secs(10);
/// How recent a BOOT press must be for the backup key.
pub const PRESENCE: Duration = Duration::from_secs(180);
/// A board that was already set up when its network went away restarts as a node after the
/// page has been unused this long, once it is back on its network.
const IDLE_RESTART: Duration = Duration::from_secs(120);
/// Any other set-up board restarts as a node after the page has been unused this long: long
/// enough to take the backup after a first-time setup (Finish restarts it at once), short
/// enough that a setup mode nobody uses, or one that misbehaves, ends.
const SETUP_IDLE: Duration = Duration::from_secs(15 * 60);

/// Where the server listens.
#[derive(Clone, Debug)]
pub struct Config {
    /// The hotspot's address, default 10.231.83.1. Home routers default to 192.168.0.x,
    /// 192.168.1.x, 192.168.4.x (mesh systems use 192.168.4.0/22 with the router at .4.1),
    /// 10.0.0.x, 10.0.1.x, 10.1.x and 172.16.x; 100.64.0.0/10 is carrier NAT and Tailscale.
    /// A /24 in the middle of 10/8 with no round numbers in it collides with none of those.
    /// A network that overlaps it anyway is refused with a plain message.
    pub hotspot_ip: Ipv4Addr,
    /// The hotspot subnet's prefix length.
    pub hotspot_prefix: u8,
    pub http_port: u16,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            hotspot_ip: Ipv4Addr::new(10, 231, 83, 1),
            hotspot_prefix: 24,
            http_port: 80,
        }
    }
}

/// The setup hotspot's name and password. No `Debug`: it holds the password.
#[derive(Clone)]
pub struct HotspotCredentials {
    pub ssid: String,
    pub password: String,
}

/// The hotspot's name for a password: `ShadeNode-` and the first two bytes of
/// SHA-256(`"ShadeNode hotspot name\n"` + password) in upper-case hex, for example
/// `ShadeNode-3F0A`. Derived from the password so the sticker, made from the password alone,
/// always names the network the board opens.
///
/// What this gives away: anyone who sees the network name can test password guesses
/// offline against those 16 bits without capturing a WPA2 handshake (with a handshake they
/// could test them fully anyway). That only matters for a guessable password, which is why
/// `sticker.py` refuses passwords under 16 characters that it did not generate; its own are
/// 20 random characters (about 99 bits).
pub fn hotspot_ssid(password: &str) -> String {
    let digest = Sha256::digest(format!("ShadeNode hotspot name\n{password}").as_bytes());
    format!(
        "{HOTSPOT_PREFIX}{}",
        hex_encode(&digest[..2]).to_ascii_uppercase()
    )
}

/// The name the board may advertise over mDNS on the home network: the hotspot name in
/// lower case, `.local` (`shadenode-3f0a.local`).
pub fn local_name(password: &str) -> String {
    format!("{}.local", hotspot_ssid(password).to_ascii_lowercase())
}

/// A valid WPA2 passphrase: 8 to 63 printable ASCII characters.
pub fn valid_wpa_password(password: &str) -> bool {
    (8..=63).contains(&password.len()) && password.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// The address with its EIP-55 checksum (mixed case), for people and QR codes. Settings and
/// the signed authorization message use lower case.
/// Anything that is not `0x` and 40 hex digits comes back unchanged.
pub fn checksum_address(address: &str) -> String {
    let lower = address.trim_start_matches("0x").to_ascii_lowercase();
    if lower.len() != 40 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return address.to_string();
    }
    let hash = shadenode::chain::keccak256(lower.as_bytes());
    let mixed: String = lower
        .chars()
        .enumerate()
        .map(|(i, c)| {
            let nibble = (hash[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0xf;
            if c.is_ascii_alphabetic() && nibble >= 8 {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect();
    format!("0x{mixed}")
}

fn hotspot_credentials(platform: &impl Platform) -> Result<HotspotCredentials, String> {
    let password = match platform.get(KEY_HOTSPOT_PASS)? {
        Some(password) if valid_wpa_password(&password) => password,
        Some(_) => {
            return Err(format!(
                "{KEY_HOTSPOT_PASS} is not 8 to 63 printable ASCII characters"
            ))
        }
        None => {
            let password = random_password(platform);
            platform.set(KEY_HOTSPOT_PASS, &password)?;
            password
        }
    };
    Ok(HotspotCredentials {
        ssid: hotspot_ssid(&password),
        password,
    })
}

/// 20 characters from an alphabet without look-alikes (no 0/o, 1/l/i), in groups of five
/// (`sticker.py` makes the same form).
fn random_password(platform: &impl Platform) -> String {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut out = String::with_capacity(23);
    while out.len() < 23 {
        if out.len() % 6 == 5 {
            out.push('-');
            continue;
        }
        let mut byte = [0u8; 1];
        platform.fill_random(&mut byte);
        if (byte[0] as usize) < 256 / ALPHABET.len() * ALPHABET.len() {
            out.push(ALPHABET[byte[0] as usize % ALPHABET.len()] as char);
        }
    }
    out
}

/// Why the firmware must boot into setup mode rather than as a node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetupNeeded {
    /// No Wi-Fi credentials.
    NoWifi,
    /// Nothing for a node to admit or announce: no operator signature, no staking contract,
    /// no invited members.
    NotConfigured,
    /// The owner agreed to bond and it has not finished, or the node settings were being
    /// written when the power went: the settings may be half-written.
    Unfinished,
    /// A setting could not be read. Setup mode shows why; the node must not start on a
    /// guess.
    Unreadable(String),
}

/// Whether the node may start. The firmware boots into setup mode on `Some`, besides when
/// the saved network does not answer and when the BOOT button is held.
pub fn setup_needed(platform: &impl Platform) -> Option<SetupNeeded> {
    setup_needed_by(|key| platform.get(key))
}

/// [`setup_needed`] with only the settings reader ([`Platform::get`]'s contract), for the
/// firmware, which decides how to boot before it has started the radio a whole [`Platform`]
/// needs.
pub fn setup_needed_by(
    get: impl Fn(&str) -> Result<Option<String>, String>,
) -> Option<SetupNeeded> {
    let present = |key| get(key).map(|v| v.is_some());
    let check = || -> Result<Option<SetupNeeded>, String> {
        // A Wi-Fi pair whose write was cut short counts as no Wi-Fi.
        if !present(KEY_SSID)? || present(KEY_WIFI_WIP)? {
            return Ok(Some(SetupNeeded::NoWifi));
        }
        // Registration deferred to the bench by a field session: run as a node meanwhile,
        // unless the bench has marked the board as being worked on.
        let deferred = present(KEY_DEFERRED)? && !present(KEY_BENCH)?;
        if !deferred
            && (present(KEY_IN_PROGRESS)? || present(KEY_CONSENT)? || present(KEY_BOND_TX)?)
        {
            return Ok(Some(SetupNeeded::Unfinished));
        }
        if !present("operator_sig")? && !present("contract")? && !present("members")? {
            return Ok(Some(SetupNeeded::NotConfigured));
        }
        Ok(None)
    };
    check().unwrap_or_else(|e| Some(SetupNeeded::Unreadable(e)))
}

// ---------------------------------------------------------------------------------------------
// State

pub(crate) struct Credentials {
    ssid: String,
    password: String,
    /// From the page (save on success) rather than the saved settings.
    new: bool,
}

pub(crate) enum Wifi {
    Idle,
    Joining {
        ssid: String,
        since: Duration,
        new: bool,
    },
    Connected {
        ssid: String,
        ip: Ipv4Addr,
    },
}

pub(crate) enum WalletState {
    Loading,
    /// No key stored; one is made when the owner agrees to bond.
    NotCreated,
    Ready {
        secret: [u8; 32],
        /// Lower case, as settings and the signed message use it.
        address: String,
    },
    Broken(String),
}

/// The settings that decide what setup may do, as read at start and updated as setup writes
/// them.
#[derive(Default)]
pub(crate) struct Saved {
    pub ssid: Option<String>,
    pub operator: Option<String>,
    pub operator_sig: Option<String>,
    pub contract: Option<String>,
    pub epoch: Option<String>,
    pub members: bool,
    pub consent: bool,
    pub in_progress: bool,
    pub bond_tx: Option<String>,
    /// Reverted bonds since consent (`bond_fails`; unparsable counts as the maximum).
    pub bond_fails: u32,
    /// The bench is working on the board (`bench`): no field deadline.
    pub bench: bool,
    /// A field session deferred registration to the bench (`reg_deferred`, and no `bench`
    /// mark): no chain work, nothing signed, set up for node mode.
    pub deferred: bool,
    /// Field sessions that began with registration unfinished reached [`FIELD_BOOTS`]
    /// before this one: it defers at once.
    pub field_boots_spent: bool,
}

impl Saved {
    fn read(platform: &impl Platform) -> Result<Saved, String> {
        let get = |key: &str| {
            platform
                .get(key)
                .map_err(|e| format!("the {key} setting could not be read ({e})"))
        };
        let bench = get(KEY_BENCH)?.is_some();
        Ok(Saved {
            ssid: if get(KEY_WIFI_WIP)?.is_some() {
                None
            } else {
                get(KEY_SSID)?
            },
            operator: get("operator")?,
            operator_sig: get("operator_sig")?,
            contract: get("contract")?,
            epoch: get("epoch")?,
            members: get("members")?.is_some(),
            consent: get(KEY_CONSENT)?.is_some(),
            in_progress: get(KEY_IN_PROGRESS)?.is_some(),
            bond_tx: get(KEY_BOND_TX)?,
            bond_fails: get(KEY_BOND_FAILS)?
                .map_or(0, |n| n.trim().parse().unwrap_or(MAX_BOND_TRIES)),
            bench,
            deferred: get(KEY_DEFERRED)?.is_some() && !bench,
            field_boots_spent: false,
        })
    }

    /// Already an operator: nothing to bond.
    pub fn operator_done(&self) -> bool {
        // A bond record always wins: it is followed to its end first.
        self.operator.is_some()
            && self.operator_sig.is_some()
            && !self.in_progress
            && self.bond_tx.is_none()
    }

    /// The owner agreed to bond (writing the settings implies it), and registration has not
    /// been deferred to the bench.
    pub fn consented(&self) -> bool {
        (self.consent || self.in_progress) && !self.deferred
    }

    /// What [`setup_needed`] would say: the node may start.
    pub fn complete(&self) -> bool {
        self.ssid.is_some()
            && (self.deferred || !self.in_progress && !self.consent && self.bond_tx.is_none())
            && (self.operator_sig.is_some() || self.contract.is_some() || self.members)
    }
}

pub(crate) struct Session {
    token: String,
    expires: Duration,
}

pub(crate) struct State {
    pub started: bool,
    /// A setting could not be read: nothing that depends on settings goes ahead.
    pub fault: Option<String>,
    pub saved: Saved,
    pub wifi: Wifi,
    pub was_connected: bool,
    pub failure: Option<(String, String)>,
    pub join_request: Option<Credentials>,
    pub joining: Option<Credentials>,
    pub rejoin_at: Option<Duration>,
    pub checked_at: Duration,
    pub networks: Vec<Network>,
    pub scan_requested: bool,
    pub scanning: bool,
    pub scan_error: Option<String>,
    pub wallet: WalletState,
    pub chain: Chain,
    pub authorized: Option<String>,
    /// The node settings could not be written (blocks Finish until a write succeeds).
    pub settings_error: Option<String>,
    /// The Wi-Fi settings could not be saved (blocks Finish until a save succeeds).
    pub wifi_save_error: Option<String>,
    pub sessions: Vec<Session>,
    pub used_nonces: Vec<(String, Duration)>,
    pub login_attempts: u32,
    pub login_refill_at: Duration,
    pub finish_at: Option<Duration>,
    pub finishing: bool,
    /// The last authenticated request from the page: any over the hotspot, or one with a
    /// valid session over the home network. Connectivity checks and the login form do not
    /// count. Starts at boot, so an idle timer runs from then.
    pub page_seen: Duration,
    /// The settings were complete when setup mode was entered (so the board fell into setup
    /// mode, rather than being set up for the first time).
    pub entered_complete: bool,
    /// The last bond status line logged ([`bond_log_line`]), so each change is logged once.
    pub bond_logged: String,
    /// When a join asked for on the page succeeded and its network was saved. The field
    /// deadline and the finish run from here; a board on its saved network (the bench) has
    /// neither.
    pub page_joined: Option<Duration>,
    /// When the board was first seen finished ([`Setup::finished`]), and when a page was
    /// first handed that state.
    pub done_at: Option<Duration>,
    pub finish_shown: Option<Duration>,
    /// When to look for consent stored over the console next.
    pub reread_at: Duration,
    /// When a failed write (Wi-Fi-only settings, the deferral) may be tried again.
    pub write_at: Duration,
    /// When the board was first on a network in this session: the field deadline runs from
    /// here.
    pub online_since: Option<Duration>,
    /// This session deferred registration to the bench (it then finishes by itself).
    pub gave_up: bool,
    /// When the bench mark was last newly seen (at boot) or set again over the console: its
    /// uptime bound ([`BENCH_UPTIME`]) runs from here, never from boot.
    pub bench_since: Duration,
    /// This session has been counted in `field_boots` (once it got online in the field with
    /// registration unfinished).
    pub field_counted: bool,
    /// The internet check after a page join: under way, reached, failed rounds, next try,
    /// and the owner's choice to keep a network that seems to have no internet.
    pub net_checking: bool,
    pub net_reached: bool,
    pub net_failures: u32,
    pub net_at: Duration,
    pub net_kept: bool,
    /// Whether the stored operator authorization is this board's (`operator_sig=` in
    /// `status`): worked out on the worker at start and after the authorize step.
    pub operator_check: crate::operator::SigCheck,
}

/// One board's setup. Share it (`Arc`) between the HTTP servers and the worker.
pub struct Setup<P: Platform> {
    pub(crate) platform: P,
    pub(crate) config: Config,
    hotspot: HotspotCredentials,
    reason: SetupReason,
    /// Keys the login nonces, so they need no state to be issued (made per boot).
    login_secret: Mutex<[u8; 32]>,
    /// Counts nonces, so two asked for in the same millisecond differ.
    nonces: std::sync::atomic::AtomicU32,
    pub(crate) state: Mutex<State>,
}

enum Work {
    Restart,
    LapseBench,
    /// The first time this field session is online with registration unfinished: count it.
    CountField,
    LoadWallet,
    CreateWallet,
    Cleanup,
    /// Look whether consent was stored over the console.
    Reread,
    /// The field deadline passed: defer registration to the bench and run as a node.
    Defer,
    /// A `setup_wip` marker with no consent and no bond record behind it: remove it.
    ClearWip,
    /// After a page join: one request to see whether the network reaches the internet.
    NetCheck(usize),
    /// A Wi-Fi-only board without node settings: write the public ones that are missing.
    NodeSettings,
    Scan,
    Join(Credentials),
    CheckJoin,
    Chain,
    Nothing,
}

impl<P: Platform> Setup<P> {
    /// Read the settings that decide what setup may do, and make the hotspot password if the
    /// board has none (so call this before starting the access point, with the credentials
    /// from [`Setup::hotspot`]). Does not touch the network. `Err` only if the hotspot
    /// password cannot be read, is not a valid WPA2 passphrase, or cannot be stored: there
    /// is then no way to reach the page.
    pub fn new(platform: P, config: Config) -> Result<Self, String> {
        let hotspot = hotspot_credentials(&platform)?;
        let reason = platform.setup_reason();
        let (saved, fault) = match Saved::read(&platform).and_then(|saved| {
            // The bench mark and the field-session count: at most one write each, per boot.
            boot_counts(&platform, saved)
        }) {
            Ok(saved) => (saved, None),
            Err(e) => (
                Saved::default(),
                Some(format!(
                    "The board could not read its saved settings: {e}. Nothing was changed. Restart the board; if this keeps happening, its settings need repair over the serial console."
                )),
            ),
        };
        let now = platform.now();
        let mut login_secret = [0u8; 32];
        platform.fill_random(&mut login_secret);
        let mut chain = Chain::from_record(saved.bond_tx.as_deref(), now);
        if saved.bond_fails >= MAX_BOND_TRIES && chain.sent.is_none() {
            chain.failed = Some((revert_reason(saved.bond_fails, true), None));
        }
        let entered_complete = fault.is_none() && saved.complete();
        let operator_check = operator_check(&platform);
        let state = State {
            started: false,
            fault,
            saved,
            wifi: Wifi::Idle,
            was_connected: false,
            failure: None,
            join_request: None,
            joining: None,
            rejoin_at: None,
            checked_at: Duration::ZERO,
            networks: Vec::new(),
            scan_requested: false,
            scanning: false,
            scan_error: None,
            wallet: WalletState::Loading,
            chain,
            authorized: None,
            settings_error: None,
            wifi_save_error: None,
            sessions: Vec::new(),
            used_nonces: Vec::new(),
            login_attempts: LOGIN_ATTEMPTS,
            login_refill_at: now,
            finish_at: None,
            finishing: false,
            page_seen: now,
            entered_complete,
            bond_logged: String::new(),
            page_joined: None,
            done_at: None,
            finish_shown: None,
            reread_at: now + CONSENT_RECHECK,
            write_at: Duration::ZERO,
            online_since: None,
            gave_up: false,
            bench_since: now,
            field_counted: false,
            net_checking: false,
            net_reached: false,
            net_failures: 0,
            net_at: Duration::ZERO,
            net_kept: false,
            operator_check,
        };
        Ok(Self {
            platform,
            config,
            hotspot,
            reason,
            login_secret: Mutex::new(login_secret),
            nonces: std::sync::atomic::AtomicU32::new(0),
            state: Mutex::new(state),
        })
    }

    /// The hotspot to open: name and WPA2 password.
    pub fn hotspot(&self) -> &HotspotCredentials {
        &self.hotspot
    }

    /// The mDNS name to advertise on the home network (without a trailing dot).
    pub fn local_name(&self) -> String {
        local_name(&self.hotspot.password)
    }

    pub fn platform(&self) -> &P {
        &self.platform
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    // -----------------------------------------------------------------------------------------
    // Worker

    /// Advance whatever is in progress by one step: at most one network operation (one
    /// JSON-RPC request to one endpoint, one scan, or starting a join), plus flash writes.
    /// A Wi-Fi change from the page always goes before chain work. Returns how long to wait
    /// before calling again (never more than a second).
    pub fn poll(&self) -> Duration {
        let now = self.platform.now();
        let work = self.next_work(now);
        let bond_related = matches!(
            work,
            Work::Chain
                | Work::Reread
                | Work::Defer
                | Work::ClearWip
                | Work::CreateWallet
                | Work::LoadWallet
                | Work::Cleanup
        );
        match work {
            Work::Restart => {
                log::info!("setup: restarting as a node");
                self.platform.restart();
            }
            Work::LoadWallet => self.load_wallet(),
            Work::CreateWallet => {
                let wallet = self.create_wallet();
                self.lock().wallet = wallet;
            }
            Work::Cleanup => {
                // An authorize step that stopped just before its last write.
                let _ = self.platform.remove(KEY_BOND_FAILS);
                let _ = self.platform.remove(KEY_DEFERRED);
                if self.platform.remove(KEY_CONSENT).is_ok() {
                    self.lock().saved.consent = false;
                }
            }
            Work::Reread => self.reread_consent(),
            Work::Defer => self.defer(now),
            Work::LapseBench => self.lapse_bench(),
            Work::CountField => self.count_field_session(),
            Work::ClearWip => self.clear_wip(),
            Work::NetCheck(endpoint) => self.net_check(endpoint, now),
            Work::NodeSettings => self.write_node_settings(now),
            Work::Scan => self.scan(),
            Work::Join(credentials) => self.join(credentials, now),
            Work::CheckJoin => self.check_join(now),
            Work::Chain => self.chain_step(now),
            Work::Nothing => {}
        }
        let mut s = self.lock();
        if bond_related {
            let mut line = bond_log_line(&self.chain_json(&s, now), s.saved.consented());
            // A registration that cannot go on, with its technical reason: the page only says
            // it failed; the reason is for the serial log and the console's `status`.
            if let ("failed", Some(why)) = registration(&s) {
                line.push_str(&format!(" registration=failed why=\"{why}\""));
            }
            if line != s.bond_logged {
                log::info!("{line}");
                s.bond_logged = line;
            }
        }
        if s.join_request.is_some() || s.scan_requested || s.finish_at.is_some() {
            Duration::from_millis(200)
        } else {
            Duration::from_millis(500)
        }
    }

    fn next_work(&self, now: Duration) -> Work {
        let mut s = self.lock();
        if !s.started {
            s.started = true;
            s.scan_requested = true;
            match self.platform.join_status() {
                JoinStatus::Connected {
                    ip,
                    netmask,
                    gateway,
                } => {
                    if self.overlaps(ip, netmask, gateway) {
                        let ssid = s.saved.ssid.clone().unwrap_or_default();
                        s.failure = Some((ssid, self.overlap_reason(ip, netmask)));
                        drop(s);
                        self.platform.leave();
                        return Work::Nothing;
                    }
                    let ssid = s.saved.ssid.clone().unwrap_or_default();
                    s.wifi = Wifi::Connected { ssid, ip };
                    s.was_connected = true;
                }
                _ => {
                    // Unless the page already asked for a network.
                    if s.saved.ssid.is_some() && s.join_request.is_none() {
                        s.rejoin_at = Some(now);
                    }
                }
            }
        }
        if s.online_since.is_none() && matches!(s.wifi, Wifi::Connected { .. }) {
            s.online_since = Some(now);
        }
        if s.finish_at.is_some_and(|at| now >= at) {
            s.finish_at = None;
            return Work::Restart;
        }
        if matches!(s.wallet, WalletState::Loading) {
            return Work::LoadWallet;
        }
        if s.fault.is_none() && s.saved.operator_done() && s.saved.consent {
            s.saved.consent = false;
            return Work::Cleanup;
        }
        // Agreed, but the key is missing (a power cut between the two writes of an older
        // version): make it now; agreeing again would change nothing.
        if s.fault.is_none()
            && s.saved.consent
            && !s.saved.deferred
            && matches!(s.wallet, WalletState::NotCreated)
            && !s.chain.in_flight()
            && start_refusal(&s).is_none()
        {
            s.wallet = WalletState::Loading;
            return Work::CreateWallet;
        }
        if !s.finishing && now >= s.reread_at {
            s.reread_at = now + CONSENT_RECHECK;
            return Work::Reread;
        }
        if s.fault.is_none()
            && s.saved.in_progress
            && !s.saved.consent
            && s.saved.bond_tx.is_none()
            && now >= s.write_at
        {
            s.write_at = now + WRITE_RETRY;
            return Work::ClearWip;
        }
        if s.saved.bench && now.saturating_sub(s.bench_since) >= BENCH_UPTIME && now >= s.write_at {
            s.write_at = now + WRITE_RETRY;
            return Work::LapseBench;
        }
        if !s.field_counted
            && s.online_since.is_some()
            && !s.saved.bench
            && s.fault.is_none()
            && field_pending(&s.saved)
            && now >= s.write_at
        {
            s.write_at = now + WRITE_RETRY;
            return Work::CountField;
        }
        if self.field_gives_up(&s, now) && now >= s.write_at {
            s.write_at = now + WRITE_RETRY;
            return Work::Defer;
        }
        if s.net_checking && matches!(s.wifi, Wifi::Connected { .. }) && now >= s.net_at {
            return Work::NetCheck(s.net_failures as usize % network::RPC_URLS.len());
        }
        if (s.page_joined.is_some() || s.gave_up || s.saved.deferred && !s.entered_complete)
            && matches!(s.wifi, Wifi::Connected { .. })
            && matches!(registration(&s).0, "none" | "deferred")
            && !s.saved.complete()
            && s.fault.is_none()
            && s.wifi_save_error.is_none()
            && now >= s.write_at
        {
            s.write_at = now + WRITE_RETRY;
            return Work::NodeSettings;
        }
        self.schedule_finish(&mut s, now);
        let joining = matches!(s.wifi, Wifi::Joining { .. });
        if s.scan_requested && !joining {
            s.scan_requested = false;
            s.scanning = true;
            return Work::Scan;
        }
        if s.rejoin_at.is_some_and(|at| now >= at) && s.join_request.is_none() && !joining {
            s.rejoin_at = None;
            drop(s);
            let saved = self.saved_credentials();
            s = self.lock();
            match saved {
                Ok(Some(credentials)) => s.join_request = Some(credentials),
                Ok(None) => {}
                Err(e) => s.wifi_save_error = Some(e),
            }
        }
        if let Some(credentials) = s.join_request.take() {
            return Work::Join(credentials);
        }
        let connected = matches!(s.wifi, Wifi::Connected { .. });
        if joining || connected && now.saturating_sub(s.checked_at) >= CHECK_EVERY {
            s.checked_at = now;
            return Work::CheckJoin;
        }
        if self.restart_in(&s, now) == Some(Duration::ZERO) {
            log::info!("setup: set up and back on its network; restarting as a node");
            s.finishing = true;
            s.finish_at = Some(now);
            return Work::Nothing;
        }
        if connected && !s.saved.deferred && self.chain_due(&s, now) {
            return Work::Chain;
        }
        Work::Nothing
    }

    /// How long until a set-up board restarts as a node by itself: 2 minutes without
    /// authenticated use for a board whose network went away, once it is back on it; 15
    /// minutes for every other set-up board, whatever brought it here and whether or not it
    /// is on a network (so the owner can take the backup after a first-time setup, and a
    /// setup mode nobody uses ends). Never for a board that is not set up, or while a bond or
    /// the settings write is unfinished (`complete` says so), or once it is restarting.
    fn restart_in(&self, s: &State, now: Duration) -> Option<Duration> {
        if !s.saved.complete() || s.fault.is_some() || s.finishing {
            return None;
        }
        let back_home = self.reason == SetupReason::NetworkUnreachable
            && s.entered_complete
            && s.authorized.is_none()
            && can_finish(s);
        let idle = if back_home { IDLE_RESTART } else { SETUP_IDLE };
        Some(idle.saturating_sub(now.saturating_sub(s.page_seen)))
    }

    fn saved_credentials(&self) -> Result<Option<Credentials>, String> {
        let read = |key| {
            self.platform
                .get(key)
                .map_err(|e| format!("The saved Wi-Fi settings could not be read ({e})."))
        };
        if read(KEY_WIFI_WIP)?.is_some() {
            return Ok(None);
        }
        let Some(ssid) = read(KEY_SSID)? else {
            return Ok(None);
        };
        Ok(Some(Credentials {
            ssid,
            password: read(KEY_PASS)?.unwrap_or_default(),
            new: false,
        }))
    }

    fn load_wallet(&self) {
        let wallet = match self.platform.get(KEY_SLASH) {
                Err(e) => WalletState::Broken(format!(
                    "The board could not read its wallet key, the slash_key setting ({e}). Nothing was changed. Restart the board; if this keeps happening, do not send it ETH."
                )),
                Ok(None) => WalletState::NotCreated,
                Ok(Some(text)) => match hex_fixed::<32>(text.trim().trim_start_matches("0x"))
                    .ok()
                    .and_then(|secret| Wallet::from_secret(&secret).ok().map(|w| (secret, w)))
                {
                    Some((secret, wallet)) => {
                        log::info!(
                            "setup: wallet loaded address={}",
                            checksum_address(&wallet.address_hex())
                        );
                        self.store_address(&wallet.address_hex());
                        WalletState::Ready {
                            secret,
                            address: wallet.address_hex(),
                        }
                    }
                    // Never replaced: it may be the only copy of a key that holds ETH.
                    None => WalletState::Broken(
                        "The slash_key setting does not hold a valid wallet key. It has been left as it is, since it may be the only copy of a key that holds ETH. Check it over the serial console (get slash_key shows only its length) and correct or unset it there.".into(),
                    ),
                },
        };
        self.lock().wallet = wallet;
    }

    /// Keep the wallet's checksummed ADDRESS (public) in `wallet_addr` for the console, so it
    /// never derives it from the key. Written only if it differs; a failure is logged and
    /// tried again at the next load.
    fn store_address(&self, address: &str) {
        let address = checksum_address(address);
        if self.platform.get(KEY_WALLET_ADDR).ok().flatten().as_deref() != Some(&address) {
            if let Err(e) = self.platform.set(KEY_WALLET_ADDR, &address) {
                log::warn!("setup: could not store wallet_addr ({e})");
            }
        }
    }

    /// Make the wallet key, if there still is none: the store is read again right before the
    /// write (a key may have been set over the console since boot), and an existing one is
    /// used instead.
    fn create_wallet(&self) -> WalletState {
        match self.platform.get(KEY_SLASH) {
            Ok(None) => {}
            Ok(Some(_)) => {
                self.load_wallet();
                return std::mem::replace(&mut self.lock().wallet, WalletState::Loading);
            }
            Err(e) => {
                return WalletState::Broken(format!(
                    "The board could not read its wallet key, the slash_key setting ({e}). Nothing was written."
                ))
            }
        }
        let mut secret = [0u8; 32];
        let wallet = loop {
            self.platform.fill_random(&mut secret);
            // Fails only for zero or a value above the curve order: about 2^-128.
            if let Ok(wallet) = Wallet::from_secret(&secret) {
                break wallet;
            }
        };
        let text = hex_encode(&secret);
        let stored = self.platform.set(KEY_SLASH, &text).and_then(|_| {
            match self.platform.get(KEY_SLASH)? {
                Some(back) if back == text => Ok(()),
                _ => Err("it read back differently".to_string()),
            }
        });
        match stored {
            Ok(()) => {
                log::info!(
                    "setup: wallet created address={}",
                    checksum_address(&wallet.address_hex())
                );
                self.store_address(&wallet.address_hex());
                WalletState::Ready {
                    secret,
                    address: wallet.address_hex(),
                }
            }
            Err(e) => WalletState::Broken(format!(
                "The board could not save its new wallet key ({e}). Do not send it ETH; restart it and try again."
            )),
        }
    }

    /// The bench mark lapses after [`BENCH_UPTIME`] in one session: remove it and treat the
    /// board as in the field from here.
    fn lapse_bench(&self) {
        let removed = self.platform.remove(KEY_BENCH);
        let mut s = self.lock();
        match removed {
            Ok(()) => {
                log::warn!(
                    "setup: bench mark lapsed after {} hours in setup mode; the board is in the field now",
                    BENCH_UPTIME.as_secs() / 3600
                );
                s.saved.bench = false;
            }
            Err(e) => s.settings_error = Some(format!("The board could not save a setting ({e}).")),
        }
    }

    /// Count this field session in `field_boots`, once: it got online with registration
    /// unfinished. A session that never got online does not count, so a board powered up
    /// offline a few times keeps its chances. A write that fails is a fault (no chain work)
    /// rather than a miscount.
    fn count_field_session(&self) {
        let count = match self.platform.get(KEY_FIELD_BOOTS) {
            Ok(None) => 0,
            Ok(Some(v)) => v.trim().parse::<u32>().unwrap_or(FIELD_BOOTS),
            Err(e) => {
                self.lock().fault = Some(format!("The board could not read a setting ({e})."));
                return;
            }
        };
        let written = self
            .platform
            .set(KEY_FIELD_BOOTS, &(count.saturating_add(1)).to_string());
        let mut s = self.lock();
        match written {
            Ok(()) => {
                s.field_counted = true;
                log::info!(
                    "setup: field session {} of {FIELD_BOOTS} online with registration unfinished",
                    count.saturating_add(1)
                );
            }
            Err(e) => {
                s.fault = Some(format!(
                    "The board could not save a setting ({e}). Nothing was changed."
                ))
            }
        }
    }

    /// Look whether the bench changed consent, the bench mark or the deferral over the
    /// console since the last look; if so, read every setting again, as at boot. Consent that
    /// disappears is not followed here (the engine re-reads it at every signature).
    fn reread_consent(&self) {
        let has = |key| matches!(self.platform.get(key), Ok(Some(_)));
        let (consent, bench, deferred) = (has(KEY_CONSENT), has(KEY_BENCH), has(KEY_DEFERRED));
        // `set bench 1` over the console while running: the boot count never leaves "1" behind
        // (a boot writes 2 or more), so "1" is a mark set (again) since. Its twelve hours start
        // now, the field count starts again, and it is acknowledged as "2" so a later `set
        // bench 1` is seen too.
        let set_again = bench
            && self
                .platform
                .get(KEY_BENCH)
                .ok()
                .flatten()
                .is_some_and(|v| v.trim() == "1");
        if set_again {
            let acked = self.platform.set(KEY_BENCH, "2").is_ok();
            let cleared = self.platform.remove(KEY_FIELD_BOOTS).is_ok();
            let now = self.platform.now();
            let mut s = self.lock();
            s.bench_since = now;
            if !(acked && cleared) {
                s.settings_error = Some("The board could not save a setting.".into());
            }
            log::info!("setup: bench mark set; it lasts 12 hours from now");
        }
        {
            let s = self.lock();
            let consent_new = consent && !s.saved.consent;
            if !consent_new && bench == s.saved.bench && (deferred && !bench) == s.saved.deferred {
                return;
            }
        }
        let fresh = Saved::read(&self.platform);
        let mut s = self.lock();
        match fresh {
            Err(e) => {
                s.fault = Some(format!(
                    "The board could not read its saved settings: {e}. Nothing was changed."
                ))
            }
            Ok(saved) => {
                log::info!(
                    "setup: settings changed over the console: consent={} bench={} deferred={}",
                    saved.consent as u8,
                    saved.bench as u8,
                    saved.deferred as u8
                );
                let bench_new = saved.bench && !s.saved.bench;
                let field_counted = s.field_counted;
                s.saved = saved;
                if bench_new {
                    s.bench_since = self.platform.now();
                }
                // A session already counted stays counted (the field may resume).
                s.field_counted = field_counted;
                s.chain.next_at = Duration::ZERO;
                if bench_new {
                    // On the bench the field count starts again.
                    drop(s);
                    let _ = self.platform.remove(KEY_FIELD_BOOTS);
                    s = self.lock();
                }
                if s.saved.bond_fails >= MAX_BOND_TRIES && s.chain.sent.is_none() {
                    s.chain.failed = Some((revert_reason(s.saved.bond_fails, true), None));
                }
            }
        }
    }

    /// Whether a field session should give up on registering now: never on the bench, never
    /// once deferred or done; at once when registration cannot go on without the bench;
    /// after [`FIELD_REGISTRATION_DEADLINE`] online unless the wallet can pay now or a bond
    /// is on its way, and after [`FIELD_HARD_DEADLINE`] in any case.
    fn field_gives_up(&self, s: &State, now: Duration) -> bool {
        if s.saved.bench || s.saved.deferred || s.fault.is_some() || s.finishing {
            return false;
        }
        if !s.saved.consented() && !bond_in_flight(s) {
            return false;
        }
        let status = registration(s).0;
        if s.saved.field_boots_spent && !matches!(status, "done" | "none" | "deferred") {
            return true;
        }
        let Some(since) = s.online_since else {
            return false;
        };
        let online = now.saturating_sub(since);
        match status {
            "done" | "none" | "deferred" => false,
            "failed" => true,
            _ => {
                online >= FIELD_HARD_DEADLINE
                    || online >= FIELD_REGISTRATION_DEADLINE
                        && !(s.chain.can_pay() || bond_in_flight(s))
            }
        }
    }

    /// Defer registration to the bench: store `reg_deferred`. Consent, the bond record, the
    /// revert count and the wallet key stay as they are; nothing chain-related runs while it
    /// is set, so nothing is signed or sent; the board finishes and runs as an unlisted node.
    /// The bench (`bench` mark) resumes from the stored record.
    fn defer(&self, now: Duration) {
        let status = {
            let s = self.lock();
            if !self.field_gives_up(&s, now) {
                return;
            }
            let (reg, why) = registration(&s);
            format!(
                "registration={reg}{} {}",
                why.map(|w| format!(" why=\"{w}\"")).unwrap_or_default(),
                bond_log_line(&self.chain_json(&s, now), true)
            )
        };
        let stored = self.platform.set(KEY_DEFERRED, "1");
        let mut s = self.lock();
        match stored {
            Ok(()) => {
                log::warn!("setup: field registration deferred to the bench ({status}); running as an unlisted node (consent, bond record and wallet key kept)");
                s.saved.deferred = true;
                s.gave_up = true;
                s.chain.retry_at = None;
                s.settings_error = None;
            }
            Err(e) => s.settings_error = Some(format!("The board could not save a setting ({e}).")),
        }
    }

    /// A `setup_wip` marker with no consent and no bond record: the authorize step removes it
    /// before consent, so this one was not left by it. Remove it (the settings it guarded are
    /// either complete or simply missing), rather than prepare a bond for it forever.
    fn clear_wip(&self) {
        let fresh = (
            self.platform.get(KEY_CONSENT),
            self.platform.get(KEY_BOND_TX),
        );
        if !matches!(fresh, (Ok(None), Ok(None))) {
            return;
        }
        let removed = self.platform.remove(KEY_IN_PROGRESS);
        let mut s = self.lock();
        match removed {
            Ok(()) => {
                log::warn!("setup: setup_wip without consent or a bond record removed");
                s.saved.in_progress = false;
            }
            Err(e) => s.settings_error = Some(format!("The board could not save a setting ({e}).")),
        }
    }

    /// One `eth_chainId` request to one endpoint: does the joined network reach the internet?
    fn net_check(&self, endpoint: usize, now: Duration) {
        let url = network::RPC_URLS[endpoint % network::RPC_URLS.len()];
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#;
        // Only a reply that is Sepolia's own answer counts: a captive portal's page, an error
        // or another chain's id is not the internet this board needs.
        let reached = self
            .platform
            .http()
            .post_json(url, body)
            .is_ok_and(|reply| chain_id_is_sepolia(&reply));
        let mut s = self.lock();
        if reached {
            log::info!("setup: the joined network reaches the internet");
            s.net_checking = false;
            s.net_reached = true;
            return;
        }
        s.net_failures += 1;
        let round = network::RPC_URLS.len() as u32;
        if s.net_failures.is_multiple_of(round) {
            log::warn!("setup: the joined network does not seem to reach the internet (no endpoint answered)");
            s.net_at = now + NET_RETRY;
        } else {
            s.net_at = now;
        }
    }

    /// A Wi-Fi-only board that has no node settings at all: write the public network's,
    /// each only if missing, the contract last (it is what makes the settings complete, so a
    /// power cut before it leaves the board in setup mode to write them again).
    fn write_node_settings(&self, _now: Duration) {
        let mut wanted = network::node_settings();
        wanted.sort_by_key(|(key, _)| *key == "contract");
        let result = (|| -> Result<(), String> {
            for (key, value) in &wanted {
                if self.platform.get(key)?.is_none() {
                    self.platform.set(key, value)?;
                }
            }
            Ok(())
        })();
        let mut s = self.lock();
        match result {
            Ok(()) => {
                log::info!(
                    "setup: no registration; public node settings written for an unlisted node"
                );
                s.saved
                    .contract
                    .get_or_insert(network::STAKING_CONTRACT.into());
                s.saved
                    .epoch
                    .get_or_insert(network::EPOCH_SECONDS.to_string());
                s.settings_error = None;
            }
            Err(e) => {
                s.settings_error = Some(format!(
                    "The board could not save its node settings ({e}). It will try again."
                ))
            }
        }
    }

    /// Whether the board is done with setup: its Wi-Fi was set on the page and works, and
    /// registration is not wanted or is complete.
    pub(crate) fn finished(&self, s: &State) -> bool {
        // Set on the page and the network reaches the internet (or the owner kept it), or
        // this board gave up registering in the field (now or in an earlier session).
        let from_page = s.page_joined.is_some() && (s.net_reached || s.net_kept);
        let deferred = s.gave_up || s.saved.deferred && !s.entered_complete;
        (from_page || deferred)
            && matches!(s.wifi, Wifi::Connected { .. })
            && (s.saved.complete() || s.authorized.is_some() && !s.saved.in_progress)
            && s.settings_error.is_none()
            && s.wifi_save_error.is_none()
            && s.fault.is_none()
            && matches!(registration(s).0, "none" | "done" | "deferred")
    }

    /// Restart a finished board: [`FINISH_SHOWN`] after a page was handed the finished
    /// state, or [`FINISH_CAP`] after it finished if none was.
    fn schedule_finish(&self, s: &mut State, now: Duration) {
        if s.finishing {
            return;
        }
        if !self.finished(s) {
            s.done_at = None;
            s.finish_shown = None;
            return;
        }
        let done_at = *s.done_at.get_or_insert_with(|| {
            log::info!("setup: finished; restarting as a node once the page has shown it");
            now
        });
        let at = match s.finish_shown {
            Some(shown) => shown + FINISH_SHOWN,
            None => done_at + FINISH_CAP,
        };
        if now >= at {
            if s.finish_shown.is_none() {
                log::info!("setup: no page fetched the finished state in 90 s; restarting anyway");
            }
            s.finishing = true;
            s.finish_at = Some(now);
        }
    }

    /// One line for the serial console: the wallet's address (public) and the registration
    /// state. Never a key.
    pub fn status_line(&self) -> String {
        let now = self.platform.now();
        let s = self.lock();
        let wallet = match &s.wallet {
            WalletState::Ready { address, .. } => checksum_address(address),
            WalletState::NotCreated => "none".into(),
            WalletState::Loading => "loading".into(),
            WalletState::Broken(_) => "broken".into(),
        };
        let (status, reason) = registration(&s);
        let mut line = format!(
            "wallet={wallet} registration={status} consent={} bench={} deferred={} bond_fails={} finished={}",
            s.saved.consent as u8,
            s.saved.bench as u8,
            s.saved.deferred as u8,
            s.saved.bond_fails,
            self.finished(&s) as u8
        );
        let operator = s
            .authorized
            .as_ref()
            .or(s.saved.operator.as_ref())
            .map_or("none".to_string(), |o| checksum_address(o));
        line.push_str(&format!(
            " operator={operator} operator_sig={}",
            s.operator_check.as_str()
        ));
        // Why registration is not moving, when it is not waiting for funds: `blocked` (it
        // will not go on by itself; the bench must act) or `waiting` (it goes on by itself).
        let chain = self.chain_json(&s, now);
        let unfinished = s.saved.consented() && status != "done" && status != "deferred";
        if unfinished {
            let blocked = start_refusal(&s).or_else(|| s.chain.gas_refused.clone());
            if let Some(why) = blocked {
                line.push_str(&format!(" blocked=\"{}\"", why.replace('"', "'")));
            } else if chain.get("status").and_then(Value::as_str) == Some("fees_high") {
                line.push_str(" waiting=\"fees high\"");
            }
        }
        line.push(' ');
        line.push_str(&bond_log_line(&chain, s.saved.consented()));
        if let Some(reason) = reason {
            line.push_str(&format!(" why=\"{reason}\""));
        }
        line
    }

    fn scan(&self) {
        let result = self.platform.scan();
        let mut s = self.lock();
        s.scanning = false;
        match result {
            Ok(found) => {
                let mut networks: Vec<Network> = Vec::new();
                for network in found {
                    if network.ssid.is_empty() || network.ssid.len() > 32 {
                        continue;
                    }
                    match networks.iter_mut().find(|n| n.ssid == network.ssid) {
                        Some(known) if known.rssi < network.rssi => *known = network,
                        Some(_) => {}
                        None => networks.push(network),
                    }
                }
                networks.sort_by_key(|n| std::cmp::Reverse(n.rssi));
                networks.truncate(MAX_NETWORKS);
                s.networks = networks;
                s.scan_error = None;
            }
            Err(e) => s.scan_error = Some(e),
        }
    }

    fn join(&self, credentials: Credentials, now: Duration) {
        self.platform.leave();
        let started = self
            .platform
            .join_start(&credentials.ssid, &credentials.password);
        let mut s = self.lock();
        match started {
            Ok(()) => {
                s.wifi = Wifi::Joining {
                    ssid: credentials.ssid.clone(),
                    since: now,
                    new: credentials.new,
                };
                s.joining = Some(credentials);
            }
            Err(e) => {
                s.wifi = Wifi::Idle;
                s.failure = Some((
                    credentials.ssid,
                    format!("The device's Wi-Fi failed ({e}). Try again."),
                ));
                if s.saved.ssid.is_some() {
                    s.rejoin_at = Some(now + SAVED_RETRY);
                }
            }
        }
    }

    fn in_hotspot_subnet(&self, ip: Ipv4Addr) -> bool {
        let mask = prefix_mask(self.config.hotspot_prefix);
        u32::from(ip) & mask == u32::from(self.config.hotspot_ip) & mask
    }

    /// Whether a joined network collides with the hotspot: the station's address or its
    /// gateway inside the hotspot's subnet. A wider home network that merely contains that
    /// subnet (a 10.0.0.0/8 LAN) is fine: the hotspot's /24 is the more specific route, and
    /// which side a client is on is decided by the listener ([`Setup::classify`]).
    fn overlaps(&self, ip: Ipv4Addr, _netmask: Ipv4Addr, gateway: Ipv4Addr) -> bool {
        self.in_hotspot_subnet(ip) || self.in_hotspot_subnet(gateway)
    }

    fn overlap_reason(&self, ip: Ipv4Addr, netmask: Ipv4Addr) -> String {
        let prefix = u32::from(netmask).leading_ones();
        format!(
            "This device cannot use this network (its addresses, {ip}/{prefix}, clash with the device's own network {}/{}). Choose another network.",
            self.config.hotspot_ip, self.config.hotspot_prefix
        )
    }

    fn check_join(&self, now: Duration) {
        let status = self.platform.join_status();
        let mut s = self.lock();
        let joining = match &s.wifi {
            Wifi::Joining { ssid, since, new } => Some((ssid.clone(), *since, *new)),
            _ => None,
        };
        let Some((ssid, since, new)) = joining else {
            if let Wifi::Connected { ip: known, .. } = &mut s.wifi {
                match status {
                    JoinStatus::Connected { ip, .. } => *known = ip,
                    _ => {
                        log::info!("setup: lost the network, rejoining");
                        s.wifi = Wifi::Idle;
                        s.rejoin_at = Some(now + REJOIN_AFTER);
                    }
                }
            }
            return;
        };
        let failure = match status {
            JoinStatus::Connected {
                ip,
                netmask,
                gateway,
            } if self.overlaps(ip, netmask, gateway) => self.overlap_reason(ip, netmask),
            JoinStatus::Connected { ip, .. } => {
                if let Some(c) = s.joining.take().filter(|c| c.new) {
                    drop(s);
                    // As a protected pair: a power cut anywhere leaves either the old pair or
                    // the marker (no Wi-Fi), never a name with another network's password.
                    let p = &self.platform;
                    let saved = p
                        .set(KEY_WIFI_WIP, "1")
                        .and_then(|_| p.set(KEY_PASS, &c.password))
                        .and_then(|_| p.set(KEY_SSID, &c.ssid))
                        .and_then(|_| p.remove(KEY_WIFI_WIP));
                    s = self.lock();
                    match saved {
                        Ok(()) => {
                            s.saved.ssid = Some(c.ssid);
                            s.wifi_save_error = None;
                        }
                        Err(e) => {
                            s.wifi_save_error = Some(format!(
                                "The board could not save the Wi-Fi settings ({e})."
                            ))
                        }
                    }
                }
                log::info!("setup: joined a network, address {ip}");
                if new && s.wifi_save_error.is_none() {
                    s.page_joined = Some(now);
                    s.net_checking = true;
                    s.net_reached = false;
                    s.net_failures = 0;
                    s.net_at = now;
                    s.net_kept = false;
                }
                s.rejoin_at = None;
                s.wifi = Wifi::Connected { ssid, ip };
                s.was_connected = true;
                s.failure = None;
                s.chain.next_at = now;
                return;
            }
            JoinStatus::Failed(f) => describe(&f),
            JoinStatus::Idle => "The network dropped the connection. Try again.".to_string(),
            JoinStatus::Joining if now.saturating_sub(since) > JOIN_TIMEOUT => {
                "The network did not answer within 45 seconds. Move the device closer to the router, then try again.".to_string()
            }
            JoinStatus::Joining => return,
        };
        s.joining = None;
        s.wifi = Wifi::Idle;
        // Back to the saved network: at once after a new one failed (even one with the same
        // name and a mistyped password), and every minute while the saved one is away.
        if s.saved.ssid.is_some() {
            s.rejoin_at = Some(now + if new { REJOIN_AFTER } else { SAVED_RETRY });
        }
        s.failure = Some((ssid, failure));
        drop(s);
        self.platform.leave();
    }

    // -----------------------------------------------------------------------------------------
    // HTTP

    /// Which side a connection came from. `listener` decides: the listener that accepted it,
    /// each bound to its own interface's address. `peer` is the client's address, and a
    /// hotspot connection must come from the hotspot's subnet (lwIP also delivers packets for
    /// the hotspot address that arrive over the home network). `None`: drop the connection.
    /// A home-network connection always needs the login, whatever its address.
    pub fn classify(&self, listener: Via, peer: Ipv4Addr) -> Option<Via> {
        match listener {
            Via::Hotspot => (self.in_hotspot_subnet(peer) && peer != self.config.hotspot_ip)
                .then_some(Via::Hotspot),
            Via::Lan => matches!(self.lock().wifi, Wifi::Connected { .. }).then_some(Via::Lan),
        }
    }

    /// Answer one request. Never blocks on the network.
    pub fn handle(&self, request: &Request) -> Response {
        let now = self.platform.now();
        let mut s = self.lock();
        let via = request.via;
        let path = request.path.as_str();
        if via == Via::Hotspot && is_probe(path) || !self.host_ok(&s, request) {
            return match (via, request.method) {
                // Any other name, and every connectivity check: send the phone to the page.
                (Via::Hotspot, Method::Get | Method::Head) => {
                    Response::redirect(format!("http://{}/", self.host_for(self.config.hotspot_ip)))
                }
                // On the home network a foreign Host is DNS rebinding or a mistake.
                _ => Response::text(421, "Open the setup page by the board's address."),
            };
        }
        match (request.method, path) {
            (Method::Get | Method::Head, "/" | "/index.html") => {
                if via == Via::Hotspot || self.session_valid(&mut s, request, now) {
                    s.page_seen = now;
                }
                return page(request);
            }
            (Method::Get | Method::Head, _) if !path.starts_with("/api/") => {
                return Response::text(404, "not found")
            }
            (Method::Get | Method::Head | Method::Post, _) => {}
            _ => return Response::text(405, "method not allowed"),
        }
        if request.method == Method::Post && !post_allowed(request) {
            return error(403, "This request did not come from the setup page.");
        }
        // The home-network side (`Via::Lan`: login, sessions) is not reachable on the device
        // any more: the firmware serves only the hotspot. Dead code to prune.
        let open = matches!(path, "/api/challenge" | "/api/login");
        let session = via == Via::Lan && self.session_valid(&mut s, request, now);
        if via == Via::Lan && !open && !session {
            return self.login_required(&mut s, now);
        }
        if via == Via::Hotspot || session {
            s.page_seen = now;
        }
        match (request.method, path) {
            (Method::Get | Method::Head, "/api/state") => {
                if via == Via::Hotspot && self.finished(&s) && s.finish_shown.is_none() {
                    log::info!("setup: the page was handed the finished state");
                    s.finish_shown = Some(now);
                }
                Response::json(200, &self.page_json(&s, via))
            }
            (Method::Post, "/api/challenge") => self.challenge(&mut s, request, now),
            (Method::Post, "/api/login") => self.login(&mut s, request, now),
            (Method::Post, "/api/logout") => {
                if let Some(token) = &request.session {
                    s.sessions.retain(|x| !same(&x.token, token));
                }
                let mut r = ok();
                r.set_cookie = Some(format!(
                    "{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0",
                    crate::http::COOKIE
                ));
                r
            }
            (Method::Post, _) if s.finishing => error(409, "The device is restarting."),
            (Method::Post, "/api/scan") => {
                s.scan_requested = true;
                ok()
            }
            (Method::Post, "/api/wifi") => self.request_join(&mut s, request),
            // Keep a joined network that does not seem to reach the internet. Only allows the
            // finish; touches no setting, consent, wallet or chain.
            (Method::Post, "/api/keep") if via == Via::Hotspot => {
                if s.page_joined.is_some() && !s.net_reached && self.net_unreachable(&s) {
                    log::info!("setup: the owner keeps a network without internet");
                    s.net_kept = true;
                    ok()
                } else {
                    error(409, "There is nothing to keep.")
                }
            }
            // A set-up board brought back for a move keeps its saved network and goes back to
            // work: the same restart as a finish, nothing joined, nothing written.
            (Method::Post, "/api/stay") if via == Via::Hotspot => match stay_refusal(&s) {
                Some(why) => error(409, why),
                None => {
                    log::info!("setup: kept the saved network on the page; restarting as a node");
                    s.finishing = true;
                    s.finish_at = Some(now + FINISH_SHOWN);
                    ok()
                }
            },
            (Method::Post, "/api/backup") => self.backup(&s, request, now),
            _ => Response::text(404, "not found"),
        }
    }

    fn host_ok(&self, s: &State, request: &Request) -> bool {
        let Some(host) = request.host.as_deref() else {
            return false;
        };
        let host = host.to_ascii_lowercase();
        let port = self.config.http_port;
        let matches = |name: &str| {
            host == name
                || host == format!("{name}:{port}")
                || port == 80 && host == format!("{name}:80")
        };
        match request.via {
            Via::Hotspot => matches(&self.config.hotspot_ip.to_string()),
            Via::Lan => match &s.wifi {
                Wifi::Connected { ip, .. } => {
                    matches(&ip.to_string()) || matches(&self.local_name())
                }
                _ => false,
            },
        }
    }

    fn host_for(&self, host: impl std::fmt::Display) -> String {
        if self.config.http_port == 80 {
            host.to_string()
        } else {
            format!("{host}:{}", self.config.http_port)
        }
    }

    fn session_valid(&self, s: &mut State, request: &Request, now: Duration) -> bool {
        s.sessions.retain(|x| x.expires > now);
        let Some(token) = &request.session else {
            return false;
        };
        match s.sessions.iter_mut().find(|x| same(&x.token, token)) {
            Some(session) => {
                session.expires = now + SESSION_IDLE;
                true
            }
            None => false,
        }
    }

    /// Give back attempts that have refilled; `Some(seconds)` while none are left.
    fn locked_for(s: &mut State, now: Duration) -> Option<u64> {
        while s.login_attempts < LOGIN_ATTEMPTS && now >= s.login_refill_at + LOGIN_REFILL {
            s.login_attempts += 1;
            s.login_refill_at += LOGIN_REFILL;
        }
        if s.login_attempts == LOGIN_ATTEMPTS {
            s.login_refill_at = now;
        }
        (s.login_attempts == 0).then(|| {
            (s.login_refill_at + LOGIN_REFILL)
                .saturating_sub(now)
                .as_secs()
                .max(1)
        })
    }

    fn login_required(&self, s: &mut State, now: Duration) -> Response {
        let mut body = json!({"login": true, "hotspot": self.hotspot.ssid});
        let mut status = 401;
        if let Some(seconds) = Self::locked_for(s, now) {
            body["error"] = json!(format!(
                "Too many wrong passwords. Try again in {} minute{}, or join the board's own Wi-Fi network ({}) with the sticker password, which still works.",
                seconds.div_ceil(60),
                if seconds > 60 { "s" } else { "" },
                self.hotspot.ssid
            ));
            body["locked_seconds"] = json!(seconds);
            status = 429;
        }
        Response::json(status, &body)
    }

    /// A nonce for the login proof, so the password never crosses the network. Stateless:
    /// the time it was made and a MAC of that time under a per-boot secret, so nobody can
    /// crowd out the owner's by asking for many.
    fn challenge(&self, s: &mut State, request: &Request, now: Duration) -> Response {
        if request.via == Via::Hotspot {
            return error(400, "No login is needed on the board's own Wi-Fi.");
        }
        if Self::locked_for(s, now).is_some() {
            return self.login_required(s, now);
        }
        Response::json(200, &json!({"nonce": self.issue_nonce(now)}))
    }

    /// A nonce: the time, a per-boot counter, and a MAC of both under the nonce secret.
    pub(crate) fn issue_nonce(&self, now: Duration) -> String {
        let mut made = [0u8; 12];
        made[..8].copy_from_slice(&(now.as_millis() as u64).to_be_bytes());
        let count = self
            .nonces
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        made[8..].copy_from_slice(&count.to_be_bytes());
        let tag = hmac_sha256(
            &self.secret(),
            &[b"login nonce\n".as_slice(), &made].concat(),
        );
        format!("{}{}", hex_encode(&made), hex_encode(&tag[..16]))
    }

    fn secret(&self) -> [u8; 32] {
        *self.login_secret.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A new nonce secret: every nonce handed out so far stops working.
    fn rotate_secret(&self, s: &mut State) {
        let mut fresh = [0u8; 32];
        self.platform.fill_random(&mut fresh);
        *self.login_secret.lock().unwrap_or_else(|e| e.into_inner()) = fresh;
        s.used_nonces.clear();
    }

    /// Whether `nonce` is one this boot made in the last [`CHALLENGE_LIFE`].
    fn nonce_valid(&self, nonce: &str, now: Duration) -> bool {
        let (Some(made), Some(tag)) = (nonce.get(..24), nonce.get(24..)) else {
            return false;
        };
        let Ok(made) = hex_fixed::<12>(made) else {
            return false;
        };
        let expected = hmac_sha256(
            &self.secret(),
            &[b"login nonce\n".as_slice(), &made].concat(),
        );
        let mut millis = [0u8; 8];
        millis.copy_from_slice(&made[..8]);
        let at = Duration::from_millis(u64::from_be_bytes(millis));
        same(tag, &hex_encode(&expected[..16])) && at <= now && now - at <= CHALLENGE_LIFE
    }

    /// The login: `proof` is HMAC-SHA256 keyed with the sticker password over
    /// [`LOGIN_CONTEXT`] and the nonce, in hex. Each nonce works once.
    fn login(&self, s: &mut State, request: &Request, now: Duration) -> Response {
        if request.via == Via::Hotspot {
            return error(400, "No login is needed on the board's own Wi-Fi.");
        }
        let form = Form::parse(&request.body).unwrap_or_default();
        let nonce = form.get("nonce").unwrap_or("");
        let proof = form.get("proof").unwrap_or("");
        s.used_nonces.retain(|(_, expires)| *expires > now);
        let fresh = self.nonce_valid(nonce, now)
            && !s.used_nonces.iter().any(|(n, _)| same(n, nonce))
            && s.used_nonces.len() < MAX_USED_NONCES;
        // Spent the moment it is presented, whatever happens next: a proof the board has
        // seen never works again, locked or not.
        if fresh {
            s.used_nonces
                .push((nonce.to_string(), now + CHALLENGE_LIFE));
        }
        if Self::locked_for(s, now).is_some() {
            return self.login_required(s, now);
        }
        if !fresh {
            // The page asks for a fresh nonce and tries once more before showing this.
            return Response::json(
                401,
                &json!({"login": true, "retry": true, "hotspot": self.hotspot.ssid, "error": "The login timed out. Try again."}),
            );
        }
        let expected = hex_encode(&hmac_sha256(
            self.hotspot.password.as_bytes(),
            format!("{LOGIN_CONTEXT}{nonce}").as_bytes(),
        ));
        if !same(proof, &expected) {
            if s.login_attempts == LOGIN_ATTEMPTS {
                s.login_refill_at = now;
            }
            s.login_attempts = s.login_attempts.saturating_sub(1);
            if Self::locked_for(s, now).is_some() {
                // A lock begins: nonces handed out before it are void.
                self.rotate_secret(s);
                return self.login_required(s, now);
            }
            return Response::json(
                401,
                &json!({
                    "login": true,
                    "hotspot": self.hotspot.ssid,
                    "error": format!("That is not the password on the sticker. {} tries left for now.", s.login_attempts),
                }),
            );
        }
        let mut token = [0u8; 16];
        self.platform.fill_random(&mut token);
        let token = hex_encode(&token);
        if s.sessions.len() >= MAX_SESSIONS {
            s.sessions.remove(0);
        }
        s.sessions.push(Session {
            token: token.clone(),
            expires: now + SESSION_IDLE,
        });
        s.page_seen = now;
        let mut r = ok();
        r.set_cookie = Some(format!(
            "{}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
            crate::http::COOKIE,
            SESSION_IDLE.as_secs()
        ));
        r
    }

    fn request_join(&self, s: &mut State, request: &Request) -> Response {
        let form = Form::parse(&request.body).unwrap_or_default();
        let ssid = form.get("ssid").unwrap_or("");
        let password = form.get("password").unwrap_or("");
        if ssid.is_empty() || ssid.len() > 32 || ssid.contains('\0') {
            return error(400, "A network name is 1 to 32 characters.");
        }
        if !password.is_empty() && !valid_wpa_password(password) {
            return error(
                400,
                "A Wi-Fi password is 8 to 63 characters (letters, digits and symbols).",
            );
        }
        // A second tap (or a second phone) while a join from the page is under way must not
        // replace it: the first would be abandoned and the second, often with an empty
        // password field, would fail in its place.
        if page_join_in_flight(s) {
            return error(
                409,
                "The device is already connecting to a network. Wait for the result.",
            );
        }
        s.failure = None;
        s.rejoin_at = None;
        s.join_request = Some(Credentials {
            ssid: ssid.to_string(),
            password: password.to_string(),
            new: true,
        });
        ok()
    }

    fn backup(&self, s: &State, request: &Request, now: Duration) -> Response {
        if request.via != Via::Hotspot {
            return error(
                403,
                "The backup key is only shown on the board's own Wi-Fi network, never over the home network.",
            );
        }
        if Form::parse(&request.body).and_then(|f| f.get("confirm").map(str::to_owned))
            != Some(BACKUP_CONFIRM.into())
        {
            return error(400, "Confirm that you want to see the key.");
        }
        if !self.button_recent(now) {
            return error(
                403,
                "Press the BOOT button on the board first, then tap Show backup key within 3 minutes.",
            );
        }
        match &s.wallet {
            WalletState::Ready { secret, .. } => {
                Response::json(200, &json!({"key": format!("0x{}", hex_encode(secret))}))
            }
            _ => error(404, "There is no wallet key on this board."),
        }
    }

    fn net_unreachable(&self, s: &State) -> bool {
        s.net_failures >= network::RPC_URLS.len() as u32
    }

    fn button_recent(&self, now: Duration) -> bool {
        self.platform
            .button_pressed_at()
            .is_some_and(|at| at <= now && now - at <= PRESENCE)
    }

    /// What the hotspot page needs: the Wi-Fi, the registration in words, and whether the
    /// board is finished. No wallet, no figures, nothing secret.
    fn page_json(&self, s: &State, via: Via) -> Value {
        let mut wifi = match &s.wifi {
            Wifi::Idle
                if s.rejoin_at.is_some() && s.saved.ssid.is_some() && s.failure.is_none() =>
            {
                json!({"status": "reconnecting", "ssid": s.saved.ssid})
            }
            Wifi::Idle => json!({"status": if s.failure.is_some() { "failed" } else { "none" }}),
            Wifi::Joining {
                ssid, new: false, ..
            } => json!({"status": "reconnecting", "ssid": ssid}),
            Wifi::Joining { ssid, .. } => json!({"status": "joining", "ssid": ssid}),
            Wifi::Connected { ssid, .. } => json!({"status": "connected", "ssid": ssid}),
        };
        // A join asked for on the page and not yet started by the worker is already "joining"
        // for the page, so a reply that arrives first never shows the old state again.
        if let Some(c) = s.join_request.as_ref().filter(|c| c.new) {
            wifi = json!({"status": "joining", "ssid": c.ssid});
        }
        if let Some((ssid, reason)) = &s.failure {
            wifi["failure"] = json!({"ssid": ssid, "reason": reason});
        }
        wifi["saved"] = json!(s.saved.ssid);
        wifi["save_error"] = json!(s.wifi_save_error);
        let networks: Vec<Value> = s
            .networks
            .iter()
            .map(|n| json!({"ssid": n.ssid, "rssi": n.rssi, "secure": n.secure}))
            .collect();
        // Only the status: the reason is technical (reverted bonds, fees, settings) and goes
        // to the serial log and the console's `status` line (`why=`), not to a recipient.
        let (status, _) = registration(s);
        let internet = if s.page_joined.is_none() {
            Value::Null
        } else if s.net_reached {
            json!("ok")
        } else if s.net_kept {
            json!("kept")
        } else if self.net_unreachable(s) {
            json!("unreachable")
        } else {
            json!("checking")
        };
        json!({
            "internet": internet,
            "via": match via { Via::Hotspot => "hotspot", Via::Lan => "lan" },
            "hotspot": self.hotspot.ssid,
            "fault": s.fault,
            "set_up": s.entered_complete,
            "wifi": wifi,
            "scan": {"running": s.scanning || s.scan_requested, "error": s.scan_error, "networks": networks},
            "registration": {"status": status},
            "settings_error": s.settings_error,
            "finished": self.finished(s),
            "restarting": s.finishing,
            "contact": contact(),
        })
    }

    /// The whole state as the page used to see it (wallet, chain figures, steps): for the
    /// tests, which follow the chain engine through it.
    #[cfg(test)]
    pub(crate) fn state_json(&self, s: &State, via: Via, now: Duration) -> Value {
        let reconnecting = s.saved.ssid.is_some()
            && (s.was_connected || self.reason == SetupReason::NetworkUnreachable);
        let mut wifi = match &s.wifi {
            Wifi::Idle if s.rejoin_at.is_some() && reconnecting && s.failure.is_none() => {
                json!({"status": "reconnecting", "ssid": s.saved.ssid})
            }
            Wifi::Idle => json!({"status": if s.failure.is_some() { "failed" } else { "none" }}),
            Wifi::Joining {
                ssid, new: false, ..
            } if reconnecting => {
                json!({"status": "reconnecting", "ssid": ssid})
            }
            Wifi::Joining { ssid, .. } => json!({"status": "joining", "ssid": ssid}),
            Wifi::Connected { ssid, ip } => json!({
                "status": "connected",
                "ssid": ssid,
                "ip": ip.to_string(),
                "url": format!("http://{}/", self.host_for(ip)),
            }),
        };
        if let Some((ssid, reason)) = &s.failure {
            wifi["failure"] = json!({"ssid": ssid, "reason": reason});
        }
        wifi["saved"] = json!(s.saved.ssid);
        wifi["save_error"] = json!(s.wifi_save_error);
        let networks: Vec<Value> = s
            .networks
            .iter()
            .map(|n| json!({"ssid": n.ssid, "rssi": n.rssi, "secure": n.secure}))
            .collect();
        let wallet = match &s.wallet {
            WalletState::Loading => json!({"status": "loading"}),
            WalletState::NotCreated => json!({"status": "none"}),
            WalletState::Ready { address, .. } => json!({
                "status": "ready",
                "address": checksum_address(address),
                "uri": wallet_uri(address),
            }),
            WalletState::Broken(reason) => json!({"status": "broken", "error": reason}),
        };
        let connected = matches!(s.wifi, Wifi::Connected { .. });
        let chain = self.chain_json(s, now);
        let step = if s.saved.operator_done() && s.authorized.is_none() {
            "configured"
        } else if s.authorized.is_some() {
            "authorized"
        } else if s.chain.in_flight() || s.saved.consented() && s.chain.failed.is_some() {
            "bonding"
        } else if connected || s.saved.consented() {
            "wallet"
        } else {
            "wifi"
        };
        json!({
            "via": match via { Via::Hotspot => "hotspot", Via::Lan => "lan" },
            "hotspot": self.hotspot.ssid,
            "local": format!("http://{}/", self.host_for(self.local_name())),
            "step": step,
            "fault": s.fault,
            "wifi": wifi,
            "scan": {"running": s.scanning || s.scan_requested, "error": s.scan_error, "networks": networks},
            "wallet": wallet,
            "consent": s.saved.consented(),
            "start_refused": start_refusal(s),
            "complete": s.saved.complete(),
            "restart_in": self.restart_in(s, now).map(|d| d.as_secs()),
            "chain": chain,
            "operator": s.authorized.as_ref().or(s.saved.operator.as_ref()).map(|a| checksum_address(a)),
            "settings_error": s.settings_error,
            "can_finish": can_finish(s),
            "registration": registration(s).0,
            "finished": self.finished(s),
            "finishing": s.finishing,
            "backup": via == Via::Hotspot && matches!(s.wallet, WalletState::Ready { .. }),
            "button_recent": self.button_recent(now),
            "chain_id": network::CHAIN_ID,
        })
    }
}

/// A setting that the flow would need to differ from what is stored. Setup stops and says so
/// rather than overwrite it.
pub(crate) fn conflict(s: &State) -> Option<String> {
    let saved = &s.saved;
    if saved.operator_sig.is_some() && saved.operator.is_none() {
        return Some("This board has an operator_sig setting but no operator setting, so it is not clear whose signature it is. Setup will not change it; remove it over the serial console (unset operator_sig) to set the board up here.".into());
    }
    if let Some(contract) = &saved.contract {
        if !contract
            .trim()
            .eq_ignore_ascii_case(network::STAKING_CONTRACT)
        {
            return Some(format!(
                "This board's contract setting is {}, not the public staking contract {} that this setup bonds for. Setup will not change it; remove it over the serial console (unset contract) to set the board up for the public network.",
                contract.trim(),
                network::STAKING_CONTRACT
            ));
        }
    }
    if let Some(epoch) = &saved.epoch {
        if epoch.trim() != network::EPOCH_SECONDS.to_string() {
            return Some(format!(
                "This board's epoch setting is {}, but the public network uses {}. Setup will not change it; remove it over the serial console (unset epoch) to set the board up for the public network.",
                epoch.trim(),
                network::EPOCH_SECONDS
            ));
        }
    }
    if let (Some(operator), WalletState::Ready { address, .. }) = (&saved.operator, &s.wallet) {
        if !operator.trim().eq_ignore_ascii_case(address) {
            return Some(format!(
                "This board's operator setting names {}, not its own wallet {}. Setup will not change it; remove operator and operator_sig over the serial console (unset operator, unset operator_sig) to set the board up with its own wallet.",
                operator.trim(),
                checksum_address(address)
            ));
        }
    }
    None
}

/// One log line for the bond's state as the page sees it ([`Setup::chain_json`]): its status
/// in words, the balance seen, the transaction and the failure reason. Public data only (the
/// wallet's balance and transaction hashes); RPC trouble is left out (the firmware logs each
/// request), so the line changes only when the bond's state or the balance does.
pub(crate) fn bond_log_line(chain: &Value, consented: bool) -> String {
    let field = |key: &str| chain.get(key).and_then(Value::as_str);
    let status = field("status").unwrap_or("?");
    let words = match status {
        "checking" => "checking the registry",
        "ready" if consented => "agreed, reading the wallet",
        "ready" => "not asked to bond",
        "funding" => "waiting for funds",
        "fees_high" => "funded, waiting for lower fees",
        "sending" => "funded, sending the bond",
        "pending" => "sent, waiting for confirmation",
        "confirming" => "confirmed, waiting for the registry",
        "staked" => "staked in the registry",
        "authorized" => "authorized as operator",
        "failed" => "failed",
        "blocked" => "blocked",
        _ => "?",
    };
    let mut line = format!("setup: bond status={status} (\"{words}\")");
    for key in ["balance", "needed", "more", "bond", "tx"] {
        if let Some(value) = field(key) {
            line.push_str(&format!(" {key}={}", value.replace(' ', "")));
        }
    }
    if let Some(reason) = field("reason") {
        line.push_str(&format!(" reason=\"{reason}\""));
    }
    line
}

/// Whether a bond may be on the chain or about to be (sent, being prepared, in the store, the
/// settings being written, or staked and waiting for the authorization).
pub(crate) fn bond_in_flight(s: &State) -> bool {
    s.chain.in_flight()
        || s.saved.bond_tx.is_some()
        || s.saved.in_progress
        || s.chain.prep_started()
        || s.chain.staked()
        || s.authorized.is_some()
}

/// The registration in words for the page and the console: `none` (nothing to register: a
/// Wi-Fi-only board), `running`, `failed` with a plain reason (it cannot go on without
/// someone at the bench), or `done`.
pub(crate) fn registration(s: &State) -> (&'static str, Option<String>) {
    if s.authorized.is_some() || s.saved.operator_done() {
        return ("done", None);
    }
    if let Some(fault) = &s.fault {
        return ("failed", Some(fault.clone()));
    }
    if s.saved.deferred {
        return ("deferred", None);
    }
    if !s.saved.consented() && !bond_in_flight(s) {
        return ("none", None);
    }
    if let Some(reason) = start_refusal(s) {
        return ("failed", Some(reason));
    }
    if s.chain.sent.is_none() && s.chain.retry_at.is_none() {
        if let Some((reason, _)) = &s.chain.failed {
            return ("failed", Some(reason.clone()));
        }
    }
    ("running", None)
}

/// Whether a JSON-RPC reply is `eth_chainId` answered with Sepolia's id.
pub(crate) fn chain_id_is_sepolia(reply: &str) -> bool {
    serde_json::from_str::<Value>(reply).is_ok_and(|v| {
        v.get("result").and_then(Value::as_str).is_some_and(|id| {
            u64::from_str_radix(id.trim_start_matches("0x"), 16).ok() == Some(network::CHAIN_ID)
        })
    })
}

/// Once per setup-mode boot, from [`Setup::new`]: count this boot against the bench mark
/// (lapsing it after [`BENCH_BOOTS`]) and, in the field with registration unfinished, see
/// whether [`FIELD_BOOTS`] online sessions are spent (they are counted when a session gets
/// online). At most one write per counter per boot; none for a board with nothing to register
/// and no mark. A write that fails is an error (the board then shows a fault and
/// does no chain work, rather than count wrongly).
fn boot_counts(platform: &impl Platform, mut saved: Saved) -> Result<Saved, String> {
    let write = |key: &str, value: Option<String>| {
        match value {
            Some(v) => platform.set(key, &v),
            None => platform.remove(key),
        }
        .map_err(|e| format!("the {key} setting could not be written ({e})"))
    };
    if saved.bench {
        let seen = platform
            .get(KEY_BENCH)?
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|n| *n >= 1);
        match seen {
            Some(n) if n < BENCH_BOOTS => {
                write(KEY_BENCH, Some((n + 1).to_string()))?;
                // On the bench the field count starts again.
                if platform.get(KEY_FIELD_BOOTS)?.is_some() {
                    write(KEY_FIELD_BOOTS, None)?;
                }
                return Ok(saved);
            }
            _ => {
                write(KEY_BENCH, None)?;
                log::warn!(
                    "setup: bench mark lapsed after {BENCH_BOOTS} setup-mode boots (or it was not a count); the board is in the field now"
                );
                saved.bench = false;
                saved.deferred = platform.get(KEY_DEFERRED)?.is_some();
            }
        }
    }
    if field_pending(&saved) {
        // Counted once a session gets online (`Setup::count_field_session`); here only read.
        let count = match platform.get(KEY_FIELD_BOOTS)? {
            None => 0,
            // Not a count: as if spent (never "forever").
            Some(v) => v.trim().parse::<u32>().unwrap_or(FIELD_BOOTS),
        };
        if count >= FIELD_BOOTS {
            log::warn!(
                "setup: {count} field sessions got online without finishing registration; deferring it to the bench now"
            );
            saved.field_boots_spent = true;
        }
    }
    Ok(saved)
}

/// Whether the stored operator authorization is this board's, from the settings and the onion
/// (worker only: `Platform::onion` may make the identity seed). Nothing stored: no onion asked.
pub(crate) fn operator_check(platform: &impl Platform) -> crate::operator::SigCheck {
    let operator = platform.get("operator").ok().flatten();
    let signature = platform.get("operator_sig").ok().flatten();
    if operator.is_none() && signature.is_none() {
        return crate::operator::SigCheck::None;
    }
    match platform.onion() {
        Ok(onion) => crate::operator::check(&onion, operator.as_deref(), signature.as_deref()),
        Err(_) => crate::operator::SigCheck::Bad,
    }
}

/// Registration is unfinished in the field (consent or a bond behind it, not deferred, not
/// done, no bench mark): what `field_boots` counts.
fn field_pending(saved: &Saved) -> bool {
    (saved.consent || saved.in_progress || saved.bond_tx.is_some())
        && !saved.bench
        && !saved.deferred
        && !saved.operator_done()
}

/// Why "Set this board up as a node" cannot be tapped now, if it cannot.
fn start_refusal(s: &State) -> Option<String> {
    if let Some(fault) = &s.fault {
        return Some(fault.clone());
    }
    if s.saved.operator_done() {
        return Some("This board is already set up as an operator.".into());
    }
    if let WalletState::Broken(reason) = &s.wallet {
        return Some(reason.clone());
    }
    if let Some(reason) = s.chain.blocked_reason() {
        return Some(reason);
    }
    conflict(s)
}

/// A join asked for on the page that has not ended yet.
fn page_join_in_flight(s: &State) -> bool {
    s.join_request.as_ref().is_some_and(|c| c.new)
        || matches!(s.wifi, Wifi::Joining { new: true, .. })
}

/// Why a set-up board cannot keep its saved network and finish now, if it cannot.
fn stay_refusal(s: &State) -> Option<&'static str> {
    if !s.entered_complete || s.saved.ssid.is_none() {
        return Some("This device is not set up yet. Choose a Wi-Fi network.");
    }
    if page_join_in_flight(s) {
        return Some("The device is connecting to a network. Wait for the result.");
    }
    if !s.saved.complete()
        || s.fault.is_some()
        || s.settings_error.is_some()
        || s.wifi_save_error.is_some()
    {
        return Some("The device cannot finish yet.");
    }
    None
}

fn can_finish(s: &State) -> bool {
    matches!(s.wifi, Wifi::Connected { .. })
        && (s.saved.complete() || s.authorized.is_some() && !s.saved.in_progress)
        && s.settings_error.is_none()
        && s.wifi_save_error.is_none()
        && s.fault.is_none()
        && !s.finishing
}

fn prefix_mask(prefix: u8) -> u32 {
    u32::MAX
        .checked_shl(32 - u32::from(prefix.min(32)))
        .unwrap_or(0)
}

/// An EIP-681 payment link naming Sepolia, with the checksummed address.
#[cfg(test)]
fn wallet_uri(address: &str) -> String {
    format!(
        "ethereum:{}@{}",
        checksum_address(address),
        network::CHAIN_ID
    )
}

fn describe(failure: &JoinFailure) -> String {
    match failure {
        JoinFailure::WrongPassword => "The network did not accept the password. Check it and try again.".into(),
        JoinFailure::NotFound => "The device cannot see that network. Check the name. If it is a 5 GHz network, choose one with \"2.4\" or \"2G\" in its name.".into(),
        JoinFailure::NoAddress => "The network let the device in but did not finish connecting it. Turn your router off and on, wait two minutes, then try again.".into(),
        JoinFailure::Other(reason) => format!("The device could not join ({reason}). Try again."),
    }
}

/// The URLs phones and computers fetch to see whether a network has internet.
fn is_probe(path: &str) -> bool {
    matches!(
        path,
        "/generate_204"
            | "/gen_204"
            | "/hotspot-detect.html"
            | "/library/test/success.html"
            | "/connecttest.txt"
            | "/ncsi.txt"
            | "/redirect"
            | "/canonical.html"
            | "/success.txt"
            | "/check_network_status.txt"
    )
}

fn page(request: &Request) -> Response {
    let mut r = if request.accepts_gzip {
        let mut r = Response::new(200, "text/html; charset=utf-8", Body::Static(PAGE_GZ));
        r.gzip = true;
        r
    } else {
        Response::new(200, "text/html; charset=utf-8", Body::Static(PAGE))
    };
    r.html = true;
    r
}

/// A state-changing request must come from the page itself: the page's own header (which a
/// cross-site page cannot send without a CORS preflight, and none is ever granted), and no
/// foreign `Origin` or `Sec-Fetch-Site`.
fn post_allowed(request: &Request) -> bool {
    if !request.setup_header {
        return false;
    }
    let host = request.host.as_deref().unwrap_or("").to_ascii_lowercase();
    if let Some(origin) = &request.origin {
        let origin = origin.to_ascii_lowercase();
        if origin != format!("http://{host}")
            && origin != format!("http://{}", host.trim_end_matches(":80"))
        {
            return false;
        }
    }
    !request
        .fetch_site
        .as_deref()
        .is_some_and(|site| site != "same-origin" && site != "none")
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = block.map(|b| b ^ 0x36).to_vec();
    inner.extend_from_slice(message);
    let mut outer = block.map(|b| b ^ 0x5c).to_vec();
    outer.extend_from_slice(&sha256(&inner));
    sha256(&outer)
}

/// Compare two secrets in time that does not depend on where they differ.
pub(crate) fn same(a: &str, b: &str) -> bool {
    let (x, y) = (sha256(a.as_bytes()), sha256(b.as_bytes()));
    x.iter()
        .zip(y.iter())
        .fold(0u8, |acc, (p, q)| acc | (p ^ q))
        == 0
}

fn ok() -> Response {
    Response::json(200, &json!({"ok": true}))
}

pub(crate) fn error(status: u16, message: &str) -> Response {
    Response::json(status, &json!({"error": message}))
}
