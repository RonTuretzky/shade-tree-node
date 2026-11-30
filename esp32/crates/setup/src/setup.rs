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

use crate::bond::Chain;
use crate::http::{Body, Form, Method, Request, Response, Via};
use crate::network;
use crate::platform::{
    JoinFailure, JoinStatus, Network, Platform, SetupReason, KEY_BOND_TX, KEY_CONSENT,
    KEY_HOTSPOT_PASS, KEY_IN_PROGRESS, KEY_PASS, KEY_SLASH, KEY_SSID,
};

/// The page, and the same bytes gzipped (made by the `page_gzip_is_current` test).
static PAGE: &[u8] = include_bytes!("../page/setup.html");
static PAGE_GZ: &[u8] = include_bytes!("../page/setup.html.gz");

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
const FINISH_DELAY: Duration = Duration::from_secs(2);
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
        if !present(KEY_SSID)? {
            return Ok(Some(SetupNeeded::NoWifi));
        }
        if present(KEY_IN_PROGRESS)? || present(KEY_CONSENT)? || present(KEY_BOND_TX)? {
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
}

impl Saved {
    fn read(platform: &impl Platform) -> Result<Saved, String> {
        let get = |key: &str| {
            platform
                .get(key)
                .map_err(|e| format!("the {key} setting could not be read ({e})"))
        };
        Ok(Saved {
            ssid: get(KEY_SSID)?,
            operator: get("operator")?,
            operator_sig: get("operator_sig")?,
            contract: get("contract")?,
            epoch: get("epoch")?,
            members: get("members")?.is_some(),
            consent: get(KEY_CONSENT)?.is_some(),
            in_progress: get(KEY_IN_PROGRESS)?.is_some(),
            bond_tx: get(KEY_BOND_TX)?,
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

    /// The owner agreed to bond (writing the settings implies it).
    pub fn consented(&self) -> bool {
        self.consent || self.in_progress
    }

    /// What [`setup_needed`] would say: the node may start.
    pub fn complete(&self) -> bool {
        self.ssid.is_some()
            && !self.in_progress
            && !self.consent
            && self.bond_tx.is_none()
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
    pub consent_requested: bool,
    pub cancel_requested: bool,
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
    LoadWallet,
    CreateWallet,
    Cleanup,
    Consent,
    Cancel,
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
        let (saved, fault) = match Saved::read(&platform) {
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
        let chain = Chain::from_record(saved.bond_tx.as_deref(), now);
        let entered_complete = fault.is_none() && saved.complete();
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
            consent_requested: false,
            cancel_requested: false,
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
        match self.next_work(now) {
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
                if self.platform.remove(KEY_CONSENT).is_ok() {
                    self.lock().saved.consent = false;
                }
            }
            Work::Consent => self.record_consent(),
            Work::Cancel => self.cancel_consent(),
            Work::Scan => self.scan(),
            Work::Join(credentials) => self.join(credentials, now),
            Work::CheckJoin => self.check_join(now),
            Work::Chain => self.chain_step(now),
            Work::Nothing => {}
        }
        let s = self.lock();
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
            && matches!(s.wallet, WalletState::NotCreated)
            && !s.chain.in_flight()
        {
            s.wallet = WalletState::Loading;
            return Work::CreateWallet;
        }
        if s.consent_requested {
            s.consent_requested = false;
            return Work::Consent;
        }
        if s.cancel_requested {
            s.cancel_requested = false;
            return Work::Cancel;
        }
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
        if connected && self.chain_due(&s, now) {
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
                    Some((secret, wallet)) => WalletState::Ready {
                        secret,
                        address: wallet.address_hex(),
                    },
                    // Never replaced: it may be the only copy of a key that holds ETH.
                    None => WalletState::Broken(
                        "The slash_key setting does not hold a valid wallet key. It has been left as it is, since it may be the only copy of a key that holds ETH. Check it over the serial console (get slash_key shows only its length) and correct or unset it there.".into(),
                    ),
                },
        };
        self.lock().wallet = wallet;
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
                log::info!("setup: wallet {}", wallet.address_hex());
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

    /// The owner's tap, re-checked against the settings as they are now (they may have been
    /// changed over the serial console since the page asked). The key is written before the
    /// consent, so a power cut between them leaves a key and no consent: the page shows the
    /// button again, with the address.
    fn record_consent(&self) {
        let fresh = Saved::read(&self.platform);
        {
            let mut s = self.lock();
            match fresh {
                Ok(saved) => s.saved = saved,
                Err(e) => {
                    s.fault = Some(format!(
                        "The board could not read its saved settings: {e}. Nothing was changed."
                    ));
                    return;
                }
            }
            if start_refusal(&s).is_some() || s.saved.consent {
                return;
            }
        }
        if matches!(self.lock().wallet, WalletState::NotCreated) {
            let wallet = self.create_wallet();
            let broken = matches!(wallet, WalletState::Broken(_));
            self.lock().wallet = wallet;
            if broken {
                return;
            }
        }
        if let Err(e) = self.platform.set(KEY_CONSENT, "1") {
            self.lock().settings_error =
                Some(format!("The board could not save your choice ({e})."));
            return;
        }
        let mut s = self.lock();
        s.saved.consent = true;
        s.settings_error = None;
        s.chain.next_at = Duration::ZERO;
    }

    fn cancel_consent(&self) {
        if cancel_refusal(&self.lock()).is_some() {
            return;
        }
        // A bond record in the store, or one that cannot be read, means a bond may be out.
        if !matches!(self.platform.get(KEY_BOND_TX), Ok(None)) {
            return;
        }
        match self.platform.remove(KEY_CONSENT) {
            Ok(()) => self.lock().saved.consent = false,
            Err(e) => {
                self.lock().settings_error =
                    Some(format!("The board could not save your choice ({e})."))
            }
        }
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
                s.failure = Some((credentials.ssid, format!("The board's Wi-Fi failed ({e}).")));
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
            "That network gave the board an address or gateway ({ip}/{prefix}) inside the board's own setup network ({}/{}), so the board cannot use both at once. Setup cannot use this network.",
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
                    let saved = self
                        .platform
                        .set(KEY_SSID, &c.ssid)
                        .and_then(|_| self.platform.set(KEY_PASS, &c.password));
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
                s.rejoin_at = None;
                s.wifi = Wifi::Connected { ssid, ip };
                s.was_connected = true;
                s.failure = None;
                s.chain.next_at = now;
                return;
            }
            JoinStatus::Failed(f) => describe(&f),
            JoinStatus::Idle => "The network dropped the connection.".to_string(),
            JoinStatus::Joining if now.saturating_sub(since) > JOIN_TIMEOUT => {
                "The network did not answer within 45 seconds.".to_string()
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
            (Method::Get | Method::Head, _)
                if !path.starts_with("/api/") && path != "/wallet.svg" =>
            {
                return Response::text(404, "not found")
            }
            (Method::Get | Method::Head | Method::Post, _) => {}
            _ => return Response::text(405, "method not allowed"),
        }
        if request.method == Method::Post && !post_allowed(request) {
            return error(403, "This request did not come from the setup page.");
        }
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
                Response::json(200, &self.state_json(&s, via, now))
            }
            (Method::Get | Method::Head, "/wallet.svg") => match &s.wallet {
                WalletState::Ready { address, .. } => match crate::qr::svg(&wallet_uri(address)) {
                    Some(svg) => Response::new(200, "image/svg+xml", Body::Owned(svg.into_bytes())),
                    None => Response::text(500, "no QR code"),
                },
                _ => Response::text(404, "no wallet yet"),
            },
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
            (Method::Post, _) if s.finishing => error(409, "The board is restarting as a node."),
            (Method::Post, "/api/scan") => {
                s.scan_requested = true;
                ok()
            }
            (Method::Post, "/api/wifi") => self.request_join(&mut s, request),
            (Method::Post, "/api/start") => {
                if let Some(reason) = start_refusal(&s) {
                    return error(409, &reason);
                }
                s.consent_requested = true;
                ok()
            }
            (Method::Post, "/api/cancel") => {
                if let Some(reason) = cancel_refusal(&s) {
                    return error(409, &reason);
                }
                s.cancel_requested = true;
                ok()
            }
            (Method::Post, "/api/retry") => {
                if s.saved.operator_done() {
                    return error(409, "This board is already set up.");
                }
                s.chain.retry = true;
                ok()
            }
            (Method::Post, "/api/finish") => {
                if !can_finish(&s) {
                    return error(409, "The board is not ready to run as a node yet.");
                }
                s.finish_at = Some(now + FINISH_DELAY);
                s.finishing = true;
                ok()
            }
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

    fn button_recent(&self, now: Duration) -> bool {
        self.platform
            .button_pressed_at()
            .is_some_and(|at| at <= now && now - at <= PRESENCE)
    }

    fn state_json(&self, s: &State, via: Via, now: Duration) -> Value {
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
            "can_cancel": s.saved.consent && cancel_refusal(s).is_none(),
            "complete": s.saved.complete(),
            "restart_in": self.restart_in(s, now).map(|d| d.as_secs()),
            "chain": chain,
            "operator": s.authorized.as_ref().or(s.saved.operator.as_ref()).map(|a| checksum_address(a)),
            "settings_error": s.settings_error,
            "can_finish": can_finish(s),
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

/// Why "Do not bond after all" cannot be done now, if it cannot.
fn cancel_refusal(s: &State) -> Option<String> {
    (s.chain.in_flight()
        || s.saved.bond_tx.is_some()
        || s.saved.in_progress
        || s.authorized.is_some())
    .then(|| "A bond transaction is already on its way, so it cannot be called back.".into())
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
fn wallet_uri(address: &str) -> String {
    format!(
        "ethereum:{}@{}",
        checksum_address(address),
        network::CHAIN_ID
    )
}

fn describe(failure: &JoinFailure) -> String {
    match failure {
        JoinFailure::WrongPassword => "The network refused the password (the board tried three times). Check it and try again.".into(),
        JoinFailure::NotFound => "The board cannot see that network. Check the name, and that it is a 2.4 GHz network close enough to the board.".into(),
        JoinFailure::NoAddress => "The board joined the network but did not get an address from it (no DHCP answer). Try again, or restart the router.".into(),
        JoinFailure::Other(reason) => format!("The board could not join: {reason}."),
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
