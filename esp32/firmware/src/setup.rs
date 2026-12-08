//! Setup mode on the device: the portable setup core (`../crates/setup`) on ESP-IDF.
//!
//! The core decides everything; this file is what `crates/setup/src/platform.rs` asks of the
//! firmware, the same shape as `crates/setup/examples/simulator.rs` on a desktop:
//!
//! - the radio in AP+STA mode: the WPA2 hotspot at 10.231.83.1/24, whose DHCP server hands
//!   out the board as DNS server, and the station that scans and joins (three association
//!   attempts per join, failure reasons in the page's terms) while the hotspot stays up;
//! - one HTTP listener on port 80, on the hotspot only: the socket is bound to the hotspot's
//!   address and, with `SO_BINDTODEVICE`, to that interface itself, so lwIP only hands it
//!   packets that arrived on the hotspot (lwIP otherwise accepts a packet for any of the
//!   board's addresses on any interface). One request at a time, a 2 s read timeout and a 5 s
//!   deadline per request. The page is not served on the home network at all (no listener
//!   there, no mDNS name): a recipient's whole setup happens in the captive-portal sheet, and
//!   the bench uses the serial console. The core's login and session code, which only the
//!   home-network side used, is unreachable on the device;
//! - DNS on UDP 53 of the hotspot interface only, every name answered with the board
//!   (`shadenode_setup::dns`), which is what makes phones raise the captive-portal sheet;
//! - the worker, which calls `Setup::poll` on the main task (its 32 KB stack is the 32 KB the
//!   contract asks for, and costs no extra heap).
//!
//! Nothing of the node runs: no Tor, no proof checks. Setup mode ends with a restart.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::FromRawFd;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::modem::Modem;
use esp_idf_svc::hal::task::thread::ThreadSpawnConfiguration;
use esp_idf_svc::handle::RawHandle;
use esp_idf_svc::ipv4;
use esp_idf_svc::netif::{EspNetif, NetifConfiguration, NetifStack};
use esp_idf_svc::nvs::{EspDefaultNvsPartition, EspNvs, NvsDefault};
use esp_idf_svc::sys;
use esp_idf_svc::wifi::{
    AccessPointConfiguration, AuthMethod, ClientConfiguration, Configuration, EspWifi, WifiDriver,
    WifiEvent,
};
use shadenode::chain::Http;
use shadenode_setup::device::Phase;
use shadenode_setup::platform::MAX_VALUE_BYTES;
use shadenode_setup::{
    dns, read_request, Config, JoinFailure, JoinStatus, Method, Network, Platform, Setup,
    SetupReason, Via,
};

use crate::{mode, platform};

/// Stack of each HTTP listener thread (the contract's figure; the high-water mark is logged).
const HTTP_STACK: usize = 8 * 1024;
/// DNS: one datagram at a time, buffers on the heap, no logging.
const UDP_STACK: usize = 3 * 1024;
/// How long the access point and both interfaces may take to come up.
const INTERFACES_WAIT: Duration = Duration::from_secs(10);
/// Per connection: no read waits longer, and the whole request must arrive within this.
const READ_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_DEADLINE: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// The most scan results read from the driver (the core keeps the 20 strongest).
const MAX_SCAN: u16 = 30;
const STATUS_EVERY: Duration = Duration::from_secs(30);
/// The hotspot's channel until the station joins a network (the access point then follows
/// the station's channel: the radio has one).
const HOTSPOT_CHANNEL: u8 = 6;
const HOTSPOT_CLIENTS: u16 = 4;

// Never-touched stack bytes of each thread, lowest seen, for the status line.
static HTTP_AP_STACK: AtomicUsize = AtomicUsize::new(usize::MAX);
static DNS_STACK: AtomicUsize = AtomicUsize::new(usize::MAX);

// Set by the Wi-Fi event handler (which only stores), read by the worker.
static AP_STARTED: AtomicBool = AtomicBool::new(false);
/// The reason the station lost its network, plus one (0: nothing new).
static LOST_REASON: AtomicU32 = AtomicU32::new(0);
static CLIENTS_JOINED: AtomicU32 = AtomicU32::new(0);
/// Station disconnect events so far, and the last one's reason plus one (logged by the worker).
static ATTEMPTS_ENDED: AtomicU32 = AtomicU32::new(0);
static ATTEMPT_REASON: AtomicU32 = AtomicU32::new(0);
static CLIENTS_LEFT: AtomicU32 = AtomicU32::new(0);

/// The running setup, for the console's `status` command (set once setup mode serves).
static RUNNING: std::sync::OnceLock<Arc<Setup<Board>>> = std::sync::OnceLock::new();

/// One line on the wallet and registration, for the console: the wallet's ADDRESS (public),
/// never its key. `None` outside setup mode or before it serves.
pub fn status_line() -> Option<String> {
    RUNNING.get().map(|setup| setup.status_line())
}

fn note_stack(slot: &AtomicUsize) {
    slot.fetch_min(platform::stack_high_water(), Ordering::Relaxed);
}

fn stack_text(slot: &AtomicUsize) -> String {
    match slot.load(Ordering::Relaxed) {
        usize::MAX => "-".into(),
        n => n.to_string(),
    }
}

// ---------------------------------------------------------------------------------------------
// The board, as the setup core sees it

/// [`Platform`] on this board. Cheap to clone: everything is behind one `Arc`.
#[derive(Clone)]
pub struct Board(Arc<Inner>);

struct Inner {
    nvs: EspDefaultNvsPartition,
    store: Mutex<EspNvs<NvsDefault>>,
    phase: Arc<Mutex<Phase>>,
    /// The station's `esp_netif_t`, for address reads (thread-safe C calls).
    sta_netif: usize,
    reason: SetupReason,
    http: Arc<dyn Http>,
    /// The current join's failure has been logged.
    failure_logged: AtomicBool,
    /// From the last scan: each network name with the channel of its strongest access point,
    /// so a join can start its (fast) scan there.
    channels: Mutex<Vec<(String, u8)>>,
}

// SAFETY: `sta_netif` is only passed to ESP-IDF's netif getters, which take their own lock;
// every other field is `Send + Sync`.
unsafe impl Send for Inner {}
unsafe impl Sync for Inner {}

impl Board {
    fn lock_phase(&self) -> std::sync::MutexGuard<'_, Phase> {
        self.0.phase.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The station's address, netmask and gateway, if it holds a lease.
    fn sta_ip_info(&self) -> Option<(Ipv4Addr, Ipv4Addr, Ipv4Addr)> {
        let mut info = sys::esp_netif_ip_info_t::default();
        // SAFETY: the netif lives as long as the Wi-Fi driver, which setup mode never drops.
        let ok = unsafe { sys::esp_netif_get_ip_info(self.0.sta_netif as *mut _, &mut info) };
        let v4 = |a: sys::esp_ip4_addr_t| Ipv4Addr::from(u32::from_be(a.addr));
        let ip = v4(info.ip);
        (ok == 0 && !ip.is_unspecified()).then(|| (ip, v4(info.netmask), v4(info.gw)))
    }

    /// The station's address while it is connected: what the home-network listener and mDNS
    /// bind to. (ESP-IDF keeps a lost lease's address for a while; the phase does not.)
    fn lan_ip(&self) -> Option<Ipv4Addr> {
        let connected = matches!(*self.lock_phase(), Phase::Connected);
        connected.then(|| self.sta_ip_info().map(|i| i.0)).flatten()
    }
}

impl Platform for Board {
    fn scan(&self) -> Result<Vec<Network>, String> {
        let watch = platform::HeapDipWatch::start();
        let started = Instant::now();
        let found = scan_now().map(|(networks, channels)| {
            *self.0.channels.lock().unwrap_or_else(|e| e.into_inner()) = channels;
            networks
        });
        println!(
            "SETUP scan ms={} found={} heap_free={} heap_low={}",
            started.elapsed().as_millis(),
            found.as_ref().map_or(0, Vec::len),
            platform::heap_free(),
            watch.finish_low(),
        );
        found
    }

    fn join_start(&self, ssid: &str, password: &str) -> Result<(), String> {
        // The copies below rely on these. A saved password may be a raw 64-hex-digit key (the
        // console's `wifi` command takes one, as node mode does); the page's never is.
        if ssid.is_empty() || ssid.len() > 32 {
            return Err("the network name is not 1 to 32 bytes".into());
        }
        if !shadenode_setup::device::station_password_ok(password) {
            return Err("the saved Wi-Fi password is not one WPA2 accepts".into());
        }
        self.0.failure_logged.store(false, Ordering::Relaxed);
        // SAFETY: an all-zero `wifi_config_t` is valid (empty, open); the union's `sta` member
        // is the one the STA interface reads.
        let mut config: sys::wifi_config_t = unsafe { core::mem::zeroed() };
        unsafe {
            let sta = &mut config.sta;
            sta.ssid[..ssid.len()].copy_from_slice(ssid.as_bytes());
            sta.password[..password.len()].copy_from_slice(password.as_bytes());
            // A threshold, not an exact match: refuse WEP and WPA1 when a password is set.
            sta.threshold.authmode = if password.is_empty() {
                sys::wifi_auth_mode_t_WIFI_AUTH_OPEN
            } else {
                sys::wifi_auth_mode_t_WIFI_AUTH_WPA2_PSK
            };
            // One access point per attempt. With an all-channel scan the driver tries every
            // access point of the name before it raises one disconnect event (ESP-IDF
            // wifi.rst, WIFI_EVENT_STA_DISCONNECTED), so on a network of several access points
            // three "attempts" were up to a dozen handshakes and outlasted the page's 45 s,
            // and a wrong password read as no answer (seen on a two-AP mesh, 2026-12-07). A
            // fast scan stops at the first match; starting on the channel where the last scan
            // saw the name strongest makes that its best access point in the usual case.
            sta.scan_method = sys::wifi_scan_method_t_WIFI_FAST_SCAN;
            sta.channel = self
                .0
                .channels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .find(|c| c.0 == ssid)
                .map_or(0, |c| c.1);
            sta.pmf_cfg.capable = true;
        }
        *self.lock_phase() = Phase::joining();
        // SAFETY: valid config for the STA interface; the AP's configuration is untouched,
        // so the hotspot and its clients stay.
        let result = unsafe {
            sys::esp!(sys::esp_wifi_set_config(
                sys::wifi_interface_t_WIFI_IF_STA,
                &mut config
            ))
            .and_then(|_| sys::esp!(sys::esp_wifi_connect()))
        };
        if let Err(error) = result {
            *self.lock_phase() = Phase::Idle;
            return Err(error.to_string());
        }
        println!("SETUP wifi=joining ssid_len={}", ssid.len());
        Ok(())
    }

    fn join_status(&self) -> JoinStatus {
        let mut phase = self.lock_phase();
        phase.check(self.sta_ip_info().is_some(), self.now());
        if let Phase::Failed(failure) = &*phase {
            if !self.0.failure_logged.swap(true, Ordering::Relaxed) {
                let words = match failure {
                    JoinFailure::WrongPassword => {
                        "the network did not accept the password (3 attempts)"
                    }
                    JoinFailure::NotFound => "no network with that name answered (2.4 GHz only)",
                    JoinFailure::NoAddress => "joined but got no address from DHCP within 20 s",
                    JoinFailure::Other(_) => "other",
                };
                println!("SETUP wifi=join_failed failure={failure:?} msg=\"{words}\"");
            }
        }
        match &*phase {
            Phase::Idle => JoinStatus::Idle,
            Phase::Associating { .. } | Phase::Associated { .. } => JoinStatus::Joining,
            Phase::Failed(failure) => JoinStatus::Failed(failure.clone()),
            Phase::Connected => match self.sta_ip_info() {
                Some((ip, netmask, gateway)) => JoinStatus::Connected {
                    ip,
                    netmask,
                    gateway,
                },
                None => JoinStatus::Joining,
            },
        }
    }

    fn leave(&self) {
        *self.lock_phase() = Phase::Idle;
        // SAFETY: plain driver call; an error only means there was nothing to leave.
        unsafe { sys::esp_wifi_disconnect() };
    }

    fn get(&self, key: &str) -> Result<Option<String>, String> {
        let store = self.0.store.lock().unwrap_or_else(|e| e.into_inner());
        let Some(len) = store.str_len(key).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        if len > MAX_VALUE_BYTES + 1 {
            return Err(format!("{key} is {len} bytes, longer than any setting"));
        }
        let mut buf = vec![0u8; len + 1];
        let value = store.get_str(key, &mut buf).map_err(|e| e.to_string())?;
        Ok(value.filter(|v| !v.is_empty()).map(str::to_owned))
    }

    fn set(&self, key: &str, value: &str) -> Result<(), String> {
        let store = self.0.store.lock().unwrap_or_else(|e| e.into_inner());
        // `set_str` commits before it returns.
        store.set_str(key, value).map_err(|e| e.to_string())
    }

    fn remove(&self, key: &str) -> Result<(), String> {
        let store = self.0.store.lock().unwrap_or_else(|e| e.into_inner());
        store.remove(key).map(|_| ()).map_err(|e| e.to_string())
    }

    fn http(&self) -> Arc<dyn Http> {
        self.0.http.clone()
    }

    fn onion(&self) -> Result<String, String> {
        crate::node::identity_onion(&self.0.nvs).map_err(|e| format!("{e:#}"))
    }

    fn fill_random(&self, out: &mut [u8]) {
        // SAFETY: writes exactly `out.len()` bytes. The radio is on, so this is the hardware
        // generator's true random output.
        unsafe { sys::esp_fill_random(out.as_mut_ptr().cast(), out.len()) }
    }

    fn now(&self) -> Duration {
        Duration::from_micros(platform::now_us() as u64)
    }

    fn setup_reason(&self) -> SetupReason {
        self.0.reason
    }

    fn button_pressed_at(&self) -> Option<Duration> {
        mode::button_pressed_at()
    }

    fn restart(&self) {
        // The next boot is node mode: the marker that kept this one in setup mode goes.
        if let Err(error) = mode::clear(&self.0.nvs) {
            println!("SETUP warning=\"could not clear the setup marker: {error:#}\"");
        }
        println!("SETUP state=restarting next=node");
        std::thread::sleep(Duration::from_millis(300));
        platform::reboot();
    }
}

/// One blocking scan of all channels (the hotspot stays up; its clients may see a gap).
/// Also returns each name with the channel of its strongest access point.
#[allow(clippy::type_complexity)]
fn scan_now() -> Result<(Vec<Network>, Vec<(String, u8)>), String> {
    // SAFETY: a zeroed scan config means all channels, active scan, default dwell times;
    // the record buffer has room for the count passed.
    unsafe {
        let config: sys::wifi_scan_config_t = core::mem::zeroed();
        sys::esp!(sys::esp_wifi_scan_start(&config, true)).map_err(|e| e.to_string())?;
        let mut count: u16 = 0;
        sys::esp_wifi_scan_get_ap_num(&mut count);
        let mut take = count.min(MAX_SCAN);
        let mut records: Vec<sys::wifi_ap_record_t> = vec![core::mem::zeroed(); take as usize];
        let read = sys::esp!(sys::esp_wifi_scan_get_ap_records(
            &mut take,
            records.as_mut_ptr()
        ));
        // Frees the driver's copy of whatever was not read.
        sys::esp_wifi_clear_ap_list();
        read.map_err(|e| e.to_string())?;
        records.truncate(take as usize);
        let mut channels: Vec<(String, u8, i8)> = Vec::new();
        let networks = records
            .iter()
            .filter_map(|r| {
                let end = r.ssid.iter().position(|b| *b == 0).unwrap_or(r.ssid.len());
                let ssid = std::str::from_utf8(&r.ssid[..end]).ok()?;
                if ssid.is_empty() {
                    return None;
                }
                match channels.iter_mut().find(|c| c.0 == ssid) {
                    Some(c) if c.2 >= r.rssi => {}
                    Some(c) => (c.1, c.2) = (r.primary, r.rssi),
                    None => channels.push((ssid.to_string(), r.primary, r.rssi)),
                }
                Some(Network {
                    ssid: ssid.to_string(),
                    rssi: r.rssi,
                    secure: r.authmode != sys::wifi_auth_mode_t_WIFI_AUTH_OPEN,
                })
            })
            .collect();
        Ok((
            networks,
            channels
                .into_iter()
                .map(|(name, ch, _)| (name, ch))
                .collect(),
        ))
    }
}

/// The node's HTTPS client, with a log line per request (time and the lowest free heap).
struct LoggedHttp(crate::http::EspHttp);

impl Http for LoggedHttp {
    fn post_json(&self, url: &str, body: &str) -> Result<String, String> {
        let watch = platform::HeapDipWatch::start();
        let started = Instant::now();
        let result = self.0.post_json(url, body);
        let host = url.split('/').nth(2).unwrap_or("?");
        println!(
            "SETUP rpc host={host} ok={} ms={} heap_free={} heap_low={}",
            result.is_ok() as u8,
            started.elapsed().as_millis(),
            platform::heap_free(),
            watch.finish_low(),
        );
        result
    }

    fn get_status(&self, url: &str) -> Result<(u16, bool), String> {
        self.0.get_status(url)
    }
}

// ---------------------------------------------------------------------------------------------
// Sockets bound to one interface

fn os_error() -> io::Error {
    io::Error::last_os_error()
}

/// A socket of `kind` (`SOCK_STREAM` / `SOCK_DGRAM`) bound to `ip:port` and to the netif
/// named `netif` (lwIP's name, `ap1`, `st1`), so only packets that arrived on that interface
/// reach it. Returns the raw descriptor, already bound.
fn bound_socket(kind: u32, ip: Ipv4Addr, port: u16, netif: &str) -> io::Result<i32> {
    // SAFETY: lwIP's BSD socket calls with valid pointers and lengths; the descriptor is
    // closed on every error path.
    unsafe {
        let fd = sys::lwip_socket(sys::AF_INET as i32, kind as i32, 0);
        if fd < 0 {
            return Err(os_error());
        }
        let fail = |fd| {
            let e = os_error();
            sys::lwip_close(fd);
            Err(e)
        };
        let mut request: sys::ifreq = core::mem::zeroed();
        for (slot, byte) in request.ifr_name.iter_mut().zip(netif.bytes()) {
            *slot = byte as _;
        }
        if sys::lwip_setsockopt(
            fd,
            sys::SOL_SOCKET as i32,
            sys::SO_BINDTODEVICE as i32,
            (&request as *const sys::ifreq).cast(),
            core::mem::size_of::<sys::ifreq>() as u32,
        ) != 0
        {
            return fail(fd);
        }
        let one: i32 = 1;
        sys::lwip_setsockopt(
            fd,
            sys::SOL_SOCKET as i32,
            sys::SO_REUSEADDR as i32,
            (&one as *const i32).cast(),
            4,
        );
        let address = sys::sockaddr_in {
            sin_len: core::mem::size_of::<sys::sockaddr_in>() as u8,
            sin_family: sys::AF_INET as u8,
            sin_port: port.to_be(),
            sin_addr: sys::in_addr {
                s_addr: u32::from(ip).to_be(),
            },
            sin_zero: [0; 8],
        };
        if sys::lwip_bind(
            fd,
            (&address as *const sys::sockaddr_in).cast(),
            core::mem::size_of::<sys::sockaddr_in>() as u32,
        ) != 0
        {
            return fail(fd);
        }
        Ok(fd)
    }
}

fn bound_listener(ip: Ipv4Addr, port: u16, netif: &str) -> io::Result<TcpListener> {
    let fd = bound_socket(sys::SOCK_STREAM, ip, port, netif)?;
    // SAFETY: `fd` is a bound TCP socket that nothing else owns.
    unsafe {
        if sys::lwip_listen(fd, 2) != 0 {
            let e = os_error();
            sys::lwip_close(fd);
            return Err(e);
        }
        let listener = TcpListener::from_raw_fd(fd);
        listener.set_nonblocking(true)?;
        Ok(listener)
    }
}

fn bound_udp(ip: Ipv4Addr, port: u16, netif: &str) -> io::Result<UdpSocket> {
    let fd = bound_socket(sys::SOCK_DGRAM, ip, port, netif)?;
    // SAFETY: `fd` is a bound UDP socket that nothing else owns.
    Ok(unsafe { UdpSocket::from_raw_fd(fd) })
}

fn spawn(
    name: &'static core::ffi::CStr,
    stack: usize,
    job: impl FnOnce() + Send + 'static,
) -> Result<()> {
    let previous = ThreadSpawnConfiguration::get().unwrap_or_default();
    ThreadSpawnConfiguration {
        name: Some(name),
        stack_size: stack,
        priority: 5,
        ..Default::default()
    }
    .set()?;
    let spawned = std::thread::Builder::new().stack_size(stack).spawn(job);
    previous.set()?;
    spawned.with_context(|| format!("spawn {name:?}"))?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// HTTP

/// Answer one connection: classify it, read one request within the deadline, answer, close.
fn serve_connection(setup: &Setup<Board>, mut stream: TcpStream, peer: SocketAddr, listener: Via) {
    let SocketAddr::V4(peer) = peer else { return };
    let Some(via) = setup.classify(listener, *peer.ip()) else {
        println!(
            "SETUP http=dropped listener={listener:?} peer={}",
            peer.ip()
        );
        return;
    };
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let _ = stream.set_nodelay(true);
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let response = match read_request(&mut stream, via, deadline) {
        Ok(request) => {
            let head_only = request.method == Method::Head;
            let response = setup.handle(&request);
            log_request(via, &request.path, response.status);
            let _ = response.write_to(&mut stream, head_only);
            return;
        }
        Err(e) => match e.response() {
            Some(response) => response,
            None => return,
        },
    };
    log_request(via, "(unreadable)", response.status);
    let _ = response.write_to(&mut stream, false);
}

/// Per side: when `/api/state` was last logged, and how many polls since (the page asks for
/// the state every 2 s; one line per side every 30 s is enough to see it is in use).
static STATE_POLLS: [Mutex<(Option<Instant>, u32)>; 2] =
    [Mutex::new((None, 0)), Mutex::new((None, 0))];
const STATE_POLL_LOG_EVERY: Duration = Duration::from_secs(30);

/// One line per page request: the side it came over, its path and the answer's status. The
/// path comes from the client: only printable ASCII is kept, and at most 48 bytes of it.
fn log_request(via: Via, path: &str, status: u16) {
    let side = match via {
        Via::Hotspot => "hotspot",
        Via::Lan => "lan",
    };
    if path == "/api/state" {
        let mut slot = STATE_POLLS[via as usize]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        slot.1 += 1;
        if slot.0.is_some_and(|at| at.elapsed() < STATE_POLL_LOG_EVERY) {
            return;
        }
        println!(
            "SETUP http=request via={side} path=/api/state status={status} polls={}",
            slot.1
        );
        *slot = (Some(Instant::now()), 0);
        return;
    }
    let shown: String = path
        .chars()
        .take(48)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect();
    println!("SETUP http=request via={side} path={shown} status={status}");
}

fn serve_hotspot(setup: Arc<Setup<Board>>, listener: TcpListener) {
    loop {
        match listener.accept() {
            Ok((stream, peer)) => {
                serve_connection(&setup, stream, peer, Via::Hotspot);
                note_stack(&HTTP_AP_STACK);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// DNS

fn serve_dns(socket: UdpSocket, hotspot_ip: Ipv4Addr) {
    let mut query = vec![0u8; dns::MAX_MESSAGE].into_boxed_slice();
    let mut out = Box::new([0u8; dns::MAX_MESSAGE]);
    loop {
        let Ok((n, peer)) = socket.recv_from(&mut query) else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        if let Some(len) = dns::reply(&query[..n], hotspot_ip.octets(), &mut out) {
            let _ = socket.send_to(&out[..len], peer);
        }
        note_stack(&DNS_STACK);
    }
}

// ---------------------------------------------------------------------------------------------
// Setup mode

/// Run setup mode until it restarts the board. Returns only if it cannot start.
pub fn run(
    modem: Modem<'static>,
    sysloop: EspSystemEventLoop,
    nvs: EspDefaultNvsPartition,
    reason: SetupReason,
) -> Result<()> {
    let config = Config::default();
    let hotspot_ip = config.hotspot_ip;
    platform::log_heap("setup_start");

    // The radio: station and access point. The AP's netif is the router of the hotspot's
    // /24, with a DHCP server that names the board as DNS server.
    let driver = WifiDriver::new(modem, sysloop.clone(), Some(nvs.clone())).context("wifi init")?;
    sys::esp!(unsafe { sys::esp_wifi_set_storage(sys::wifi_storage_t_WIFI_STORAGE_RAM) })?;
    let ap_netif = EspNetif::new_with_conf(&NetifConfiguration {
        ip_configuration: Some(ipv4::Configuration::Router(ipv4::RouterConfiguration {
            subnet: ipv4::Subnet {
                gateway: hotspot_ip,
                mask: ipv4::Mask(config.hotspot_prefix),
            },
            dhcp_enabled: true,
            dns: Some(hotspot_ip),
            secondary_dns: Some(hotspot_ip),
        })),
        ..NetifConfiguration::wifi_default_router()
    })
    .context("hotspot netif")?;
    let mut wifi = EspWifi::wrap_all(driver, EspNetif::new(NetifStack::Sta)?, ap_netif)?;
    let sta_netif = wifi.sta_netif().handle() as usize;
    let ap_netif = wifi.ap_netif().handle() as usize;

    // The event handler runs on the 4 KB system event task: it only moves the join along
    // (and starts the next attempt) and counts; the worker below does the logging.
    let phase = Arc::new(Mutex::new(Phase::Idle));
    let events = phase.clone();
    let _subscription = sysloop.subscribe::<WifiEvent, _>(move |event| match event {
        WifiEvent::StaConnected(_) => events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .associated(Duration::from_micros(platform::now_us() as u64)),
        WifiEvent::StaDisconnected(info) => {
            ATTEMPT_REASON.store(u32::from(info.reason()) + 1, Ordering::Relaxed);
            ATTEMPTS_ENDED.fetch_add(1, Ordering::Relaxed);
            let mut phase = events.lock().unwrap_or_else(|e| e.into_inner());
            let was_connected = *phase == Phase::Connected;
            if phase.disconnected(info.reason()) {
                // SAFETY: plain driver call; the station config is already set.
                unsafe { sys::esp_wifi_connect() };
            } else if was_connected {
                LOST_REASON.store(u32::from(info.reason()) + 1, Ordering::Relaxed);
            }
        }
        WifiEvent::ApStarted => AP_STARTED.store(true, Ordering::Relaxed),
        WifiEvent::ApStopped => AP_STARTED.store(false, Ordering::Relaxed),
        WifiEvent::ApStaConnected(_) => {
            CLIENTS_JOINED.fetch_add(1, Ordering::Relaxed);
        }
        WifiEvent::ApStaDisconnected(_) => {
            CLIENTS_LEFT.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    })?;

    // The radio is on (station only) before any random number is drawn: ESP-IDF promises a
    // true random source on the ESP32 only while Wi-Fi or Bluetooth is enabled (or the
    // bootloader's entropy source is). `Setup::new` draws the login secret, and makes the
    // hotspot password if there is none.
    wifi.set_configuration(&Configuration::Client(ClientConfiguration {
        auth_method: AuthMethod::None,
        ..Default::default()
    }))?;
    wifi.start().context("wifi start")?;
    sys::esp!(unsafe { sys::esp_wifi_set_ps(sys::wifi_ps_type_t_WIFI_PS_NONE) })?;

    let store = EspNvs::new(nvs.clone(), platform::NVS_NAMESPACE, true).context("open NVS")?;
    let board = Board(Arc::new(Inner {
        nvs: nvs.clone(),
        store: Mutex::new(store),
        phase,
        sta_netif,
        reason,
        http: Arc::new(LoggedHttp(crate::http::EspHttp)),
        failure_logged: AtomicBool::new(false),
        channels: Mutex::new(Vec::new()),
    }));
    let setup = Arc::new(Setup::new(board.clone(), config.clone()).map_err(|e| anyhow!(e))?);
    let hotspot = setup.hotspot().clone();
    // Now the hotspot, beside the station. esp-idf-svc sets the mode (AP+STA) before the
    // access point's configuration, so on a running driver the access point would come up for
    // a moment with whatever configuration the driver had (possibly open). With the driver
    // stopped, nothing transmits until `start`, by when WPA2 is in place.
    wifi.stop().context("wifi stop")?;
    AP_STARTED.store(false, Ordering::Relaxed);
    wifi.set_configuration(&Configuration::Mixed(
        ClientConfiguration {
            auth_method: AuthMethod::None,
            ..Default::default()
        },
        AccessPointConfiguration {
            ssid: hotspot
                .ssid
                .as_str()
                .try_into()
                .map_err(|_| anyhow!("hotspot name too long"))?,
            password: hotspot
                .password
                .as_str()
                .try_into()
                .map_err(|_| anyhow!("hotspot password too long"))?,
            auth_method: AuthMethod::WPA2Personal,
            channel: HOTSPOT_CHANNEL,
            max_connections: HOTSPOT_CLIENTS,
            ..Default::default()
        },
    ))?;
    wifi.start().context("wifi start with the hotspot")?;
    sys::esp!(unsafe { sys::esp_wifi_set_ps(sys::wifi_ps_type_t_WIFI_PS_NONE) })?;

    // ESP-IDF adds an interface to lwIP only when it starts (on its START event); until then
    // its name is another interface's (the loopback's) or none, and a socket bound to that
    // would hear nothing. Wait for the access point to start and for both names, and refuse
    // to serve without them.
    let started = Instant::now();
    let (ap_name, sta_name) = loop {
        let names = (netif_name(ap_netif), netif_name(sta_netif));
        let ready = AP_STARTED.load(Ordering::Relaxed)
            && shadenode_setup::device::check_interface_names(&names.0, &names.1).is_ok();
        if ready {
            break names;
        }
        if started.elapsed() > INTERFACES_WAIT {
            let why = shadenode_setup::device::check_interface_names(&names.0, &names.1)
                .err()
                .unwrap_or_else(|| "the access point did not start".into());
            return Err(anyhow!(
                "{why} (access point started: {})",
                AP_STARTED.load(Ordering::Relaxed)
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let sta_name_bound = sta_name.clone();
    match crate::node::identity_onion(&nvs) {
        Ok(onion) => {
            let _ = platform::ONION.set(onion);
        }
        Err(error) => println!("SETUP warning=\"onion unreadable: {error:#}\""),
    }
    let _ = RUNNING.set(setup.clone());
    println!(
        "SETUP state=hotspot ssid={} ip={hotspot_ip} reason={reason:?} ap_netif={ap_name} sta_netif={sta_name} free={}",
        hotspot.ssid,
        platform::heap_free()
    );

    let listener =
        bound_listener(hotspot_ip, config.http_port, &ap_name).context("hotspot HTTP listener")?;
    let dns_socket = bound_udp(hotspot_ip, 53, &ap_name).context("hotspot DNS socket")?;
    {
        let setup = setup.clone();
        spawn(c"http_ap", HTTP_STACK, move || {
            serve_hotspot(setup, listener)
        })?;
    }
    spawn(c"dns", UDP_STACK, move || serve_dns(dns_socket, hotspot_ip))?;
    println!("SETUP state=serving http_port={}", config.http_port);
    // Setup mode got this far: it is not a start that never served (`mode.rs`).
    mode::served(&nvs);

    // The worker, on this (the main) task: 32 KB of stack. The button timer watches that its
    // polls keep returning (`mode::note_poll`).
    mode::note_poll();
    let mut last_status = Instant::now();
    let mut heap_low = usize::MAX;
    let (mut joined, mut left) = (0, 0);
    let mut last_station: Option<(Ipv4Addr, Ipv4Addr, Ipv4Addr)> = None;
    let mut attempts_ended = 0;
    loop {
        let wait = setup.poll();
        heap_low = heap_low.min(platform::heap_free());
        mode::button_service(&nvs);
        // What the event handler noted, logged here where there is stack for it.
        let ended = ATTEMPTS_ENDED.load(Ordering::Relaxed);
        if ended != attempts_ended {
            attempts_ended = ended;
            println!(
                "SETUP wifi=attempt_ended reason={} count={ended}",
                ATTEMPT_REASON.load(Ordering::Relaxed).saturating_sub(1)
            );
        }
        let lost = LOST_REASON.swap(0, Ordering::Relaxed);
        if lost != 0 {
            println!("SETUP wifi=lost reason={}", lost - 1);
        }
        let (j, l) = (
            CLIENTS_JOINED.load(Ordering::Relaxed),
            CLIENTS_LEFT.load(Ordering::Relaxed),
        );
        if (j, l) != (joined, left) {
            for _ in joined..j {
                println!("SETUP hotspot=client_joined");
            }
            for _ in left..l {
                println!("SETUP hotspot=client_left");
            }
            (joined, left) = (j, l);
            println!(
                "SETUP hotspot=clients now={} joined_total={j} left_total={l}",
                j.saturating_sub(l)
            );
        }
        // The station's address, once per change: where the page is on the home network.
        let station = board.sta_ip_info().filter(|_| board.lan_ip().is_some());
        if station != last_station {
            match station {
                Some((ip, netmask, gateway)) => {
                    println!("SETUP wifi=joined ip={ip} netmask={netmask} gateway={gateway}")
                }
                None if last_station.is_some() => println!("SETUP wifi=not_connected"),
                None => {}
            }
            last_station = station;
        }
        mode::note_poll();
        if !AP_STARTED.load(Ordering::Relaxed) {
            return Err(anyhow!("the access point stopped"));
        }
        // The sockets are bound to these interfaces by number; an interface that stopped and
        // started again has a new number, and its sockets would hear nothing.
        let names = (netif_name(ap_netif), netif_name(sta_netif));
        if names != (ap_name.clone(), sta_name_bound.clone()) {
            return Err(anyhow!(
                "an interface changed under its sockets (hotspot {} -> {:?}, station {} -> {:?})",
                ap_name,
                names.0,
                sta_name_bound,
                names.1
            ));
        }
        if last_status.elapsed() >= STATUS_EVERY {
            last_status = Instant::now();
            // One lock at a time: `lan_ip` takes the phase lock too.
            let wifi = match &*board.lock_phase() {
                Phase::Idle => "idle",
                Phase::Associating { .. } | Phase::Associated { .. } => "joining",
                Phase::Connected => "connected",
                Phase::Failed(_) => "failed",
            };
            let lan_ip = board.lan_ip().map_or("-".to_string(), |ip| ip.to_string());
            println!(
                "SETUP_STATUS uptime_s={} wifi={wifi} lan_ip={lan_ip} ap_netif={ap_name} sta_netif={sta_name_bound} heap_free={} heap_largest={} heap_low={} heap_min={} worker_stack_free={} http_ap_stack_free={} dns_stack_free={} event_stack_free={} timer_stack_free={}",
                platform::now_us() / 1_000_000,
                platform::heap_free(),
                platform::heap_largest(),
                heap_low,
                platform::heap_min_free(),
                platform::stack_high_water(),
                stack_text(&HTTP_AP_STACK),
                stack_text(&DNS_STACK),
                task_stack_free(c"sys_evt"),
                task_stack_free(c"esp_timer"),
            );
            heap_low = usize::MAX;
        }
        std::thread::sleep(wait.min(Duration::from_secs(1)));
    }
}

/// lwIP's name of an esp-netif (`ap1`, `st1`), or empty if it cannot be read.
fn netif_name(netif: usize) -> String {
    let mut name = [0u8; 8];
    // SAFETY: the buffer is larger than lwIP's NETIF_NAMESIZE (6); the netif lives as long
    // as the Wi-Fi driver.
    let ok =
        unsafe { sys::esp_netif_get_netif_impl_name(netif as *mut _, name.as_mut_ptr().cast()) }
            == 0;
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    if ok {
        String::from_utf8_lossy(&name[..end]).into_owned()
    } else {
        String::new()
    }
}

/// Never-used stack bytes of the FreeRTOS task with this name, or `-`.
fn task_stack_free(name: &core::ffi::CStr) -> String {
    // SAFETY: a NUL-terminated name; a null handle is checked before use.
    unsafe {
        let task = sys::xTaskGetHandle(name.as_ptr());
        if task.is_null() {
            "-".into()
        } else {
            (sys::uxTaskGetStackHighWaterMark(task) as usize).to_string()
        }
    }
}
