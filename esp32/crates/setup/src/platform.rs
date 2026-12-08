//! What the setup core needs from the device. This file is the contract between the portable
//! core and the firmware: everything the firmware must do for setup mode is a method here, a
//! key below, or a rule in this comment.
//!
//! # Threads and stacks
//!
//! The firmware runs three things against one [`crate::Setup`]:
//!
//! - **HTTP**: one listener per interface, one request at a time (see "Listeners"), calling
//!   [`crate::read_request`] and [`crate::Setup::handle`]. Handlers call only [`Platform::now`],
//!   [`Platform::fill_random`] and [`Platform::button_pressed_at`], which must not block.
//!   Give the thread 8 KB of stack: request bodies are parsed by a flat parser whose stack
//!   use does not depend on the input, and the deepest path is serialising the state reply
//!   and drawing the wallet QR code (`qrcodegen` keeps its buffers on the heap). This figure
//!   is an estimate from the code, not measured on the board.
//! - **Worker**: calls [`crate::Setup::poll`] in a loop and sleeps for what it returns (at most
//!   a second). Every other method is called only from here, one call at a time. Give it
//!   32 KB, the same as the node's chain jobs (`NodeConfig::verify_stack`): it makes one HTTPS
//!   JSON-RPC request, parses a reply of up to 8 KB with `serde_json`, and signs with k256.
//!   One `poll` blocks for at most one of: one HTTPS request to one endpoint (the HTTP
//!   client's timeout, 15 s on the board), one scan (about 4 s), starting a join (1 s), or a
//!   handful of flash writes. A Wi-Fi change requested on the page is always started before
//!   any chain request, so it waits for at most one of those.
//! - **DNS** on the hotspot: [`crate::dns::reply`] per datagram, no state, 1 KB of stack for
//!   the reply itself (keep the 512-byte buffers on the heap); **mDNS** on the home network
//!   likewise with [`crate::mdns::reply`].
//!
//! So the implementation must be `Send + Sync`, but it never sees two worker calls at once.
//!
//! # Listeners
//!
//! Bind one TCP listener on port 80 to each interface (the hotspot's and, once joined, the
//! station's), never on 0.0.0.0, and pass which listener accepted a connection as
//! [`crate::Via`], together with the client's address, to [`crate::Setup::classify`]; drop
//! the connection when it returns `None`.
//!
//! **Binding each listener to its interface is required.** The hotspot side shows the backup
//! key without a login, and a home network that contains the hotspot's /24 (10.0.0.0/8, say)
//! may be joined, so a host there can give itself an address inside that /24. Binding to the
//! address is not enough: lwIP accepts a packet for any of the board's addresses on any
//! interface. Bind the hotspot listener to the AP netif as well, with `SO_BINDTODEVICE` and
//! the netif's name (check that the ESP-IDF version in use supports it on lwIP sockets).
//! Failing that, drop packets for the hotspot address that did not arrive on the AP netif in
//! an lwIP input hook (`LWIP_HOOK_IP4_INPUT`). Test it on the hardware: from a host on the
//! home network with an address inside the hotspot's subnet and a route to the hotspot
//! address via the board, a connection to the hotspot listener must fail. IPv4 only: do not
//! enable IPv6 listeners in setup mode. Per connection: a read timeout of at most 2 s on the
//! socket, and the deadline passed to [`crate::read_request`] (5 s for the whole request), so a
//! client sending a byte at a time cannot hold the one-at-a-time server.
//!
//! The hotspot is a WPA2 access point named [`crate::Setup::hotspot`]'s `ssid` with its
//! `password`, at [`crate::Config::hotspot_ip`] (default 10.231.83.1/24, see there for why),
//! handing out DHCP leases in that subnet with the board as DNS server. On the home network,
//! advertise the name [`crate::Setup::local_name`] (`shadenode-xxxx.local`, derived like the
//! hotspot name) over mDNS (an A record for the station's address), from the moment the
//! station has an address until setup mode ends. This is required: the sticker prints the
//! name. [`crate::mdns`] has the replies (only this name; ESP-IDF's mDNS component is not
//! needed): one UDP socket on port 5353, bound to the station interface as above and joined
//! to [`crate::mdns::GROUP`]. The page shows the name and the IP address side by side, because some Android
//! versions do not resolve `.local`. The core accepts the name as `Host` on the home network.
//!
//! # Memory
//!
//! Not measured. The figure of about 190 KB free that this was designed against is for
//! station mode only: `sdkconfig.defaults` sets `CONFIG_ESP_WIFI_SOFTAP_SUPPORT=n`, so the
//! access point is compiled out today and AP+STA mode (its buffers, DHCP server, a second
//! netif) has never been built or measured. TLS for JSON-RPC needs about 40 KB at a time.
//!
//! # Settings
//!
//! The store is the firmware's NVS namespace `shadenet` (`platform::NVS_NAMESPACE`), the one
//! `node.rs` reads with `EspNvs::get_str`. Keys are at most 15 bytes, values UTF-8 text. The
//! core reads these keys and writes them as follows. It never overwrites a setting that
//! already has a value, except its own markers.
//!
//! | Key | Written by setup | Meaning |
//! |---|---|---|
//! | [`KEY_SSID`], [`KEY_PASS`] | after a join succeeds | Wi-Fi credentials (`platform::wifi_credentials_store`'s keys) |
//! | [`KEY_HOTSPOT_PASS`] | only if absent | the hotspot's WPA2 password, printed on the sticker |
//! | [`KEY_SLASH`] | once, only if absent | the wallet key (hex); the node signs slashes with it |
//! | [`KEY_CONSENT`] | never (the bench sets it over the serial console); removed when setup completes or the field deadline passes | the owner agreed to bond |
//! | [`KEY_BOND_FAILS`] | when a bond reverts; removed with the consent | reverted bonds since consent was given (at most 3 are tried) |
//! | [`KEY_BOND_TX`] | before each bond transaction is broadcast | its nonce, fee caps and hashes; removed when it settles |
//! | [`KEY_IN_PROGRESS`] | before the first node-setting write, removed after the last | a half-written set of settings |
//! | `epoch`, `contract`, `rpc`, `elders`, `operator`, `operator_sig` | at the authorize step, each only if missing | what the node needs to admit the staked set and announce |
//! | [`KEY_WIFI_WIP`] | around each Wi-Fi pair write | the pair is half-written: no Wi-Fi |
//! | [`KEY_DEFERRED`] | when a field session gives up registering | run as a node; no chain work until the bench |
//! | [`KEY_WALLET_ADDR`] | when the wallet is made or first loaded | its public address, for the console |
//! | [`KEY_BENCH`] | never (the bench tool sets and removes it) | no field deadline |
//!
//! The serial console must accept every key the core owns, so the page's repair instructions
//! (`unset bond_tx` and so on) work. Add to the console's `SETTING_KEYS` in
//! `firmware/src/platform.rs`:
//!
//! | Key | Secret (`get` prints only whether it is set and its length) |
//! |---|---|
//! | `ap_pass` | yes |
//! | `slash_key` | yes (already listed) |
//! | `bond_ok` | no |
//! | `bond_fails` | no |
//! | `bond_tx` | no |
//! | `setup_wip` | no |
//!
//! (`ssid` and `pass` stay with the console's `wifi` and `wifi-clear` commands.)
//! [`crate::setup_needed`] decides whether to boot into setup mode, and the node must not start
//! while it says so. The firmware decides before it has started the radio, so it uses
//! [`crate::setup_needed_by`], which needs only [`Platform::get`].

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use shadenode::chain::Http;

/// Wi-Fi network name (existing key, see `platform::wifi_credentials_store`).
pub const KEY_SSID: &str = "ssid";
/// Wi-Fi password, empty for an open network (existing key).
pub const KEY_PASS: &str = "pass";
/// The setup hotspot's WPA2 password, 8 to 63 printable ASCII characters. Written at flash
/// time from the sticker (`firmware/tools/sticker.py`, which makes 20 random characters and
/// refuses chosen ones under 16); the hotspot name is derived from it with
/// [`crate::hotspot_ssid`]. The board itself accepts any valid WPA2 passphrase here, so one
/// set by hand over the console can be weak: it is both the hotspot key and the home-network
/// login.
pub const KEY_HOTSPOT_PASS: &str = "ap_pass";
/// The wallet key: 64 hex digits, optionally `0x`-prefixed, as `node.rs` parses it.
pub const KEY_SLASH: &str = "slash_key";
/// `1` once the owner has agreed to bond (setup only). Set on the bench over the serial
/// console (`tools/prefund.py`), never over HTTP; the worker notices it within seconds.
pub const KEY_CONSENT: &str = "bond_ok";
/// The bond in flight: `<nonce> <max fee wei> <priority fee wei> <hash> [<hash>...]`, one hash
/// per attempt at that nonce, at most 32 (setup only; at most [`MAX_VALUE_BYTES`]).
pub const KEY_BOND_TX: &str = "bond_tx";
/// How many bonds reverted since consent was given (setup only). At
/// `crate::bond::MAX_BOND_TRIES` no new bond is signed; removed with [`KEY_CONSENT`].
pub const KEY_BOND_FAILS: &str = "bond_fails";
/// `1` while the authorize step writes the node's settings (setup only).
pub const KEY_IN_PROGRESS: &str = "setup_wip";
/// Set to `1` while the bench works on the board (by `tools/prefund.py` over the console,
/// every run, and removed when it finishes). Without it every setup-mode session is "field":
/// registration has a deadline ([`crate::Setup`]'s `FIELD_REGISTRATION_DEADLINE`) and the
/// board then runs as a node. The mark lapses by itself so a forgotten one cannot hold a
/// board in setup mode for good: each setup-mode boot counts itself in the value (`1`, `2`,
/// ...), and after `BENCH_BOOTS` such boots, or `BENCH_UPTIME` in one session, the board
/// removes it (a value that is not a count lapses at once). `set bench 1` starts it again.
pub const KEY_BENCH: &str = "bench";
/// Field setup-mode sessions that began with registration unfinished (consent stored, not
/// deferred, not registered): one write per such boot. After `FIELD_BOOTS` of them the next
/// one defers registration at once, so a board power-cycled before any deadline still ends
/// up running. Removed by registration and by a bench session.
pub const KEY_FIELD_BOOTS: &str = "field_boots";
/// `1` once a field session gave up on registering ("deferred to the bench"). Consent, the
/// bond record and the wallet key stay as they were; while it is set (and [`KEY_BENCH`] is
/// not), nothing chain-related runs and nothing is signed, and the board counts as set up
/// for node mode. Removed by the bench, and by the authorize step.
pub const KEY_DEFERRED: &str = "reg_deferred";
/// The wallet's checksummed ADDRESS (public), written when the key is made or first loaded,
/// so the console can print it without deriving it from the key.
pub const KEY_WALLET_ADDR: &str = "wallet_addr";
/// `1` while the Wi-Fi pair is being written: set, then [`KEY_PASS`], then [`KEY_SSID`], then
/// removed. While it is present the saved Wi-Fi counts as absent (a power cut half-way never
/// leaves a name with the wrong password).
pub const KEY_WIFI_WIP: &str = "wifi_wip";

/// The longest value the core writes, in bytes: the bond record at its cap of 32 attempts
/// (about 2,240 bytes). [`Platform::set`] must store values at least this long; ESP-IDF's NVS
/// holds strings of up to 4,000 bytes.
pub const MAX_VALUE_BYTES: usize = 2304;

/// A network found by a scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    /// 1 to 32 bytes of UTF-8. Leave out hidden networks (empty name) and names that are not
    /// valid UTF-8: they could not be joined by name from the page.
    pub ssid: String,
    /// Signal strength in dBm (typically -30 strong to -90 weak).
    pub rssi: i8,
    /// Whether the network needs a password. `false` only for open networks.
    pub secure: bool,
}

/// Where the station side of the radio is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinStatus {
    /// Not connected and not trying (also after [`Platform::leave`]).
    Idle,
    /// Associating, or waiting for DHCP.
    Joining,
    /// Associated and holding a DHCP lease: the station's address, netmask and gateway.
    Connected {
        ip: Ipv4Addr,
        netmask: Ipv4Addr,
        gateway: Ipv4Addr,
    },
    /// The last [`Platform::join_start`] gave up. Stays until the next `join_start`.
    Failed(JoinFailure),
}

/// Why a join failed, in the terms the page explains to the owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinFailure {
    /// The access point refused the password. A single `AUTH_EXPIRE` (2),
    /// `4WAY_HANDSHAKE_TIMEOUT` (15) or `HANDSHAKE_TIMEOUT` (204) also happens with the right
    /// password on a weak signal, so the platform makes three association attempts within
    /// one join and reports this only if all three end with one of those reasons, or with
    /// `AUTH_FAIL` (202) or `MIC_FAILURE` (14).
    WrongPassword,
    /// No access point with this name answered (`NO_AP_FOUND`, 201) on any attempt, or the
    /// network is 5 GHz only (the ESP32 radio is 2.4 GHz).
    NotFound,
    /// Associated, but no DHCP lease within 20 s.
    NoAddress,
    /// Anything else, as a short reason for the page (no password in it).
    Other(String),
}

/// Why the firmware booted into setup mode instead of starting the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupReason {
    /// No Wi-Fi credentials are stored.
    NoCredentials,
    /// [`crate::setup_needed`] said the settings are not complete.
    NotConfigured,
    /// The saved network could not be joined for 10 minutes (or the reason for setup mode
    /// could not be read). A fully set-up board leaves setup mode by itself 2 minutes after it
    /// is back on that network with the page unused.
    NetworkUnreachable,
    /// The owner held the BOOT button.
    Button,
    /// The serial console asked for setup mode (`setup`).
    Console,
}
// Whatever the reason, a fully set-up board (one [`crate::setup_needed`] passes) restarts as
// a node by itself after 15 minutes without authenticated use of the page, so a setup mode
// nobody asked for, or one that misbehaves, never keeps a node off the network for good. A
// board that is not set up stays in setup mode: it cannot run as a node.

/// The device, as the setup core sees it.
pub trait Platform: Send + Sync + 'static {
    /// Scan all channels and return the networks found, in any order (the core sorts, merges
    /// duplicate names and keeps the 20 strongest). Worker only; blocks for the scan, about 2
    /// to 4 s. The hotspot stays up (its clients may see a short gap). `Err` is a short reason,
    /// shown on the page.
    fn scan(&self) -> Result<Vec<Network>, String>;

    /// Start joining `ssid` with `password` (empty for an open network) while the hotspot
    /// stays up (AP+STA). Leaves any network joined before. Worker only; returns as soon as
    /// the attempt has started (at most a second); the outcome is read with
    /// [`Platform::join_status`]. The SSID is 1 to 32 bytes; the password is empty, 8 to 63
    /// characters (from the page, checked), or whatever the saved settings hold, which may be
    /// a raw key as 64 hex digits ([`crate::device::station_password_ok`] says what WPA2
    /// takes). Does not store anything: the core writes [`KEY_SSID`] and
    /// [`KEY_PASS`] once the join succeeds. `Err` means the attempt could not start (driver
    /// error). Retries within the join are described at [`JoinFailure::WrongPassword`].
    ///
    /// On the ESP32 the hotspot moves to the joined network's channel, so phones on it may
    /// drop off for a moment. The page shows the home-network address and name before the
    /// join starts for that reason.
    fn join_start(&self, ssid: &str, password: &str) -> Result<(), String>;

    /// The station's status. Worker only; must not block. After `Connected`, a lost
    /// connection reports `Idle` or `Failed`; the core rejoins the saved network itself.
    fn join_status(&self) -> JoinStatus;

    /// Stop joining, or disconnect the station; the hotspot stays up. Worker only; at most a
    /// second. Afterwards [`Platform::join_status`] is `Idle`.
    fn leave(&self);

    /// Read a setting. `Ok(None)`: the key is absent (or empty). `Err`: it may exist but could
    /// not be read (NVS error, value too long); the core then changes nothing that depends on
    /// it, never treating an unreadable value as absent. Called from [`crate::Setup::new`]
    /// and the worker; a flash read, no network.
    fn get(&self, key: &str) -> Result<Option<String>, String>;

    /// Write a setting and commit it, so it survives a power cut right after this returns.
    /// Worker (and [`crate::Setup::new`], for a missing hotspot password) only. `Err` is a
    /// short reason (flash full, NVS error).
    fn set(&self, key: &str, value: &str) -> Result<(), String>;

    /// Remove a setting and commit. Removing an absent key is `Ok`. Worker only.
    fn remove(&self, key: &str) -> Result<(), String>;

    /// HTTPS for JSON-RPC (the firmware's `EspHttp`, which verifies certificates). Worker
    /// only. The core makes at most one request per [`crate::Setup::poll`], to one of
    /// [`crate::network::RPC_URLS`], only while the station is connected. The firmware reads
    /// at most 4 KB of a reply and does not read error pages; the largest reply the core
    /// needs is the bond's receipt, about 2.2 KB on Sepolia (see the test
    /// `the_largest_reply_fits_the_firmware_s_cap`). In setup mode no free-heap gauge is set,
    /// so the client's wait for memory (`microtor::rt::make_room_blocking`) passes at once.
    fn http(&self) -> Arc<dyn Http>;

    /// The onion address the node will publish, `<56 letters>.onion`, from the identity seed
    /// `id_seed`, creating the seed if it is absent exactly as `node.rs` does, so the operator
    /// authorization signed here is for the onion the node will run. Worker only; no network.
    fn onion(&self) -> Result<String, String>;

    /// Fill `out` from the hardware generator (`esp_fill_random`, a true random source while
    /// the radio is on, as it is in setup mode). Handlers and worker; must not block or fail.
    fn fill_random(&self, out: &mut [u8]);

    /// Time since boot, monotonic. Handlers and worker; must not block.
    fn now(&self) -> Duration;

    /// Why setup mode was entered. Read once, by [`crate::Setup::new`].
    fn setup_reason(&self) -> SetupReason;

    /// When the BOOT button was last pressed, on the [`Platform::now`] clock (a press held at
    /// boot to enter setup mode counts), or `None`. Proof that someone is at the board: the
    /// backup key is shown only within a few minutes of a press. Handlers; must not block
    /// (read a timestamp set by the GPIO interrupt or a polling task).
    fn button_pressed_at(&self) -> Option<Duration>;

    /// Restart the chip so it boots as a node. Called by the worker after the owner pressed
    /// Finish (or a set-up board found its network again) and every setting is written. On
    /// the device it does not return; a simulator may return and build a new
    /// [`crate::Setup`].
    fn restart(&self);
}
