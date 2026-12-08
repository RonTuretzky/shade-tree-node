//! Device platform layer: heap/stack introspection, chip info, Wi-Fi station bring-up with
//! credentials from NVS, SNTP, the UART0 command console, and the raw `scratch` flash partition.
//!
//! Everything here is board plumbing that both the benchmarks and the node proper use. All
//! machine-readable output is a single line that starts with an upper-case marker
//! (`HEAP`, `CHIP`, `WIFI`, `SCRATCH`, `CONSOLE`, ...) followed by `key=value` pairs.

// This is the platform API the node will build on; not every helper has a caller yet.
#![allow(dead_code)]

use std::ffi::CStr;
use std::io::BufRead;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, ensure, Context, Result};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use esp_idf_svc::eventloop::{EspSubscription, EspSystemEventLoop, System};
use esp_idf_svc::hal::modem::Modem;
use esp_idf_svc::hal::task::thread::ThreadSpawnConfiguration;
use esp_idf_svc::nvs::{EspDefaultNvsPartition, EspNvs, NvsDefault};
use esp_idf_svc::sntp::{EspSntp, SyncStatus};
use esp_idf_svc::sys;
use esp_idf_svc::wifi::{
    AuthMethod, BlockingWifi, ClientConfiguration, Configuration, EspWifi, WifiEvent,
};
use shadenode::wifi::{recovery, wait_until, Check, Recovery};

// ---------------------------------------------------------------------------------------------
// Heap / stack / time
// ---------------------------------------------------------------------------------------------

/// Free bytes in the default heap right now.
pub fn heap_free() -> usize {
    unsafe { sys::esp_get_free_heap_size() as usize }
}

/// Largest single allocation the default heap could satisfy right now (fragmentation gauge).
pub fn heap_largest() -> usize {
    unsafe { sys::heap_caps_get_largest_free_block(sys::MALLOC_CAP_DEFAULT) }
}

/// ESP-IDF's low-water mark of the free heap since boot. It is the sum of the per-region
/// minimums, which need not have happened at the same time, so it is a pessimistic bound on
/// the real minimum; use [`HeapDipWatch`] to measure one operation.
pub fn heap_min_free() -> usize {
    unsafe { sys::esp_get_minimum_free_heap_size() as usize }
}

/// Measures how far the free heap dips during one operation, counting every allocation in the
/// system (Rust and C, all tasks).
///
/// `heap_min_free()` cannot do this: it never resets, and it is the sum of the low-water marks
/// of the separate heap regions, each possibly reached at a different moment, so it overstates
/// the real peak. This uses ESP-IDF's local low-water monitoring, which restarts the marks.
pub struct HeapDipWatch {
    free_at_start: usize,
}

impl HeapDipWatch {
    pub fn start() -> Self {
        unsafe { sys::heap_caps_monitor_local_minimum_free_size_start() };
        Self {
            free_at_start: heap_free(),
        }
    }

    /// Bytes by which the free heap dropped below its starting level, at worst, since `start`.
    pub fn finish(self) -> usize {
        let low = heap_min_free();
        unsafe { sys::heap_caps_monitor_local_minimum_free_size_stop() };
        self.free_at_start.saturating_sub(low)
    }

    /// The lowest free heap since `start` (the same upper bound as [`Self::finish`]).
    pub fn finish_low(self) -> usize {
        let low = heap_min_free();
        unsafe { sys::heap_caps_monitor_local_minimum_free_size_stop() };
        low
    }
}

/// Print one `HEAP` line.
pub fn log_heap(tag: &str) {
    println!(
        "HEAP tag={tag} free={} largest={} min_free={}",
        heap_free(),
        heap_largest(),
        heap_min_free()
    );
}

/// Bytes of the calling task's stack that have never been touched (0 means it overflowed).
pub fn stack_high_water() -> usize {
    unsafe { sys::uxTaskGetStackHighWaterMark(core::ptr::null_mut()) as usize }
}

/// Where the calling task's stack starts (its lowest address), the size it was asked to be,
/// and the current stack pointer, for the boot log: with these a crash dump's SP and EXCVADDR
/// say at once whether a fault was on the main stack, how deep, or below its start. ESP-IDF
/// adds a little to the size it is given (512 bytes for the main task here), so the stack
/// ends that much above `start + size`.
pub fn stack_range_text(size: usize) -> String {
    let start = unsafe { sys::pxTaskGetStackStart(core::ptr::null_mut()) } as usize;
    let here = 0u8;
    let sp = core::ptr::addr_of!(here) as usize;
    format!("0x{start:08x}+{size} sp=0x{sp:08x}")
}

/// Never-touched stack bytes of the idle task of `core`.
pub fn idle_stack_high_water(core: i32) -> usize {
    unsafe {
        let idle = sys::xTaskGetIdleTaskHandleForCore(core);
        sys::uxTaskGetStackHighWaterMark(idle) as usize
    }
}

// ---------------------------------------------------------------------------------------------
// AES accelerator
// ---------------------------------------------------------------------------------------------

/// `microtor`'s AES-CTR on the chip's AES accelerator, through ESP-IDF's own driver (the one
/// mbedTLS uses, so the HTTPS client and this take turns on its lock). Measured on a 509-byte
/// cell, ESP32: 101 us, against 525 us (AES-128) and 686 us (AES-256) for the software
/// cipher; the driver holds a spinlock with interrupts off on this core for one call. ESP32-S3:
/// about 40 us through GDMA, against 866 us / 1174 us in software (`--features bench`).
pub fn aes_ctr_hw(
    key: &[u8],
    offset: &mut usize,
    counter: &mut [u8; 16],
    keystream: &mut [u8; 16],
    data: &mut [u8],
) -> bool {
    let mut ctx = sys::esp_aes_context::default();
    let ptr = data.as_mut_ptr();
    // SAFETY: `ctx` is initialised before use and zeroed by `esp_aes_free`. The driver reads
    // each input byte before it writes the same output byte, so encrypting in place is fine;
    // every pointer is valid for the length passed.
    unsafe {
        sys::esp_aes_init(&mut ctx);
        let ok = sys::esp_aes_setkey(&mut ctx, key.as_ptr(), (key.len() * 8) as u32) == 0
            && sys::esp_aes_crypt_ctr(
                &mut ctx,
                data.len(),
                offset,
                counter.as_mut_ptr(),
                keystream.as_mut_ptr(),
                ptr,
                ptr,
            ) == 0;
        sys::esp_aes_free(&mut ctx);
        ok
    }
}

/// Microseconds since boot (64-bit, monotonic, 1 us resolution).
pub fn now_us() -> i64 {
    unsafe { sys::esp_timer_get_time() }
}

/// Restart the chip (does not return).
pub fn reboot() -> ! {
    unsafe { sys::esp_restart() }
}

// ---------------------------------------------------------------------------------------------
// Chip info
// ---------------------------------------------------------------------------------------------

// `esp_chip_info.h` and `esp_private/esp_clk.h` are not part of the generated esp-idf-sys
// bindings, so the few items needed are declared here (ESP-IDF v5.5 layout).
#[repr(C)]
#[derive(Default)]
struct RawChipInfo {
    model: u32,
    features: u32,
    revision: u16,
    cores: u8,
}

extern "C" {
    fn esp_chip_info(out_info: *mut RawChipInfo);
    /// CPU frequency in Hz as tracked by the clock driver.
    fn esp_clk_cpu_freq() -> core::ffi::c_int;
}

const CHIP_FEATURE_EMB_FLASH: u32 = 1 << 0;
const CHIP_FEATURE_WIFI_BGN: u32 = 1 << 1;
const CHIP_FEATURE_BLE: u32 = 1 << 4;
const CHIP_FEATURE_BT: u32 = 1 << 5;

#[derive(Debug, Clone)]
pub struct ChipInfo {
    pub model: &'static str,
    /// Silicon revision as `major * 100 + minor` (301 = v3.1).
    pub revision: u16,
    pub cores: u8,
    /// CPU frequency the clock driver reports as in effect.
    pub cpu_mhz: u32,
    /// CPU frequency measured by counting CPU cycles (CCOUNT) against the 1 MHz system timer,
    /// which runs from the APB clock and is independent of the CPU clock setting.
    pub cpu_mhz_measured: f32,
    /// Size of the main SPI flash as configured in the image header, in bytes.
    pub flash_bytes: u32,
    /// Size of the main SPI flash as reported by the chip's JEDEC ID, in bytes.
    pub flash_physical_bytes: u32,
    pub embedded_flash: bool,
    pub wifi: bool,
    pub bluetooth: bool,
    pub idf_version: String,
}

/// Count CPU cycles over a short busy-wait on the microsecond timer.
fn measure_cpu_mhz() -> f32 {
    const WINDOW_US: i64 = 20_000; // well under the 2^32-cycle wrap (17.9 s at 240 MHz)
    let t0 = now_us();
    let c0 = unsafe { sys::xthal_get_ccount() };
    let mut t1 = now_us();
    while t1 - t0 < WINDOW_US {
        t1 = now_us();
    }
    let c1 = unsafe { sys::xthal_get_ccount() };
    c1.wrapping_sub(c0) as f32 / (t1 - t0) as f32
}

pub fn chip_info() -> ChipInfo {
    let mut raw = RawChipInfo::default();
    unsafe { esp_chip_info(&mut raw) };
    let model = match raw.model {
        1 => "ESP32",
        2 => "ESP32-S2",
        5 => "ESP32-C3",
        9 => "ESP32-S3",
        _ => "unknown",
    };

    let mut flash_bytes = 0u32;
    let mut flash_physical_bytes = 0u32;
    // A null chip pointer means the main (boot) flash chip.
    unsafe {
        sys::esp_flash_get_size(core::ptr::null_mut(), &mut flash_bytes);
        sys::esp_flash_get_physical_size(core::ptr::null_mut(), &mut flash_physical_bytes);
    }

    let idf_version = unsafe { CStr::from_ptr(sys::esp_get_idf_version()) }
        .to_string_lossy()
        .into_owned();

    ChipInfo {
        model,
        revision: raw.revision,
        cores: raw.cores,
        cpu_mhz: (unsafe { esp_clk_cpu_freq() } / 1_000_000) as u32,
        cpu_mhz_measured: measure_cpu_mhz(),
        flash_bytes,
        flash_physical_bytes,
        embedded_flash: raw.features & CHIP_FEATURE_EMB_FLASH != 0,
        wifi: raw.features & CHIP_FEATURE_WIFI_BGN != 0,
        bluetooth: raw.features & (CHIP_FEATURE_BT | CHIP_FEATURE_BLE) != 0,
        idf_version,
    }
}

pub fn log_chip_info() -> ChipInfo {
    let chip = chip_info();
    println!(
        "CHIP model={} rev={}.{} cores={} cpu_mhz={} cpu_mhz_measured={:.1} flash_bytes={} flash_physical_bytes={} emb_flash={} wifi={} bt_capable={} idf={}",
        chip.model,
        chip.revision / 100,
        chip.revision % 100,
        chip.cores,
        chip.cpu_mhz,
        chip.cpu_mhz_measured,
        chip.flash_bytes,
        chip.flash_physical_bytes,
        chip.embedded_flash as u8,
        chip.wifi as u8,
        chip.bluetooth as u8,
        chip.idf_version,
    );
    chip
}

// ---------------------------------------------------------------------------------------------
// Wi-Fi credentials in NVS
// ---------------------------------------------------------------------------------------------

/// NVS namespace of all node settings.
pub const NVS_NAMESPACE: &str = "shadenet";
const KEY_SSID: &str = "ssid";
const KEY_PASS: &str = "pass";

pub struct WifiCredentials {
    pub ssid: String,
    pub pass: String,
}

fn open_nvs(nvs: &EspDefaultNvsPartition) -> Result<EspNvs<NvsDefault>> {
    EspNvs::new(nvs.clone(), NVS_NAMESPACE, true).context("open NVS namespace")
}

/// Read the stored Wi-Fi credentials; `None` if no SSID has been stored.
/// Present while the Wi-Fi pair is being written (shared with the setup core).
const KEY_WIFI_WIP: &str = "wifi_wip";

pub fn wifi_credentials_load(nvs: &EspDefaultNvsPartition) -> Result<Option<WifiCredentials>> {
    let store = open_nvs(nvs)?;
    // A pair whose write was cut short (see `wifi_credentials_store`) is no pair.
    if store.str_len(KEY_WIFI_WIP)?.is_some() {
        return Ok(None);
    }
    let mut ssid = [0u8; 33];
    let mut pass = [0u8; 65];
    let Some(ssid) = store.get_str(KEY_SSID, &mut ssid)? else {
        return Ok(None);
    };
    if ssid.is_empty() {
        return Ok(None);
    }
    let pass = store.get_str(KEY_PASS, &mut pass)?.unwrap_or("");
    Ok(Some(WifiCredentials {
        ssid: ssid.to_owned(),
        pass: pass.to_owned(),
    }))
}

pub fn wifi_credentials_store(nvs: &EspDefaultNvsPartition, ssid: &str, pass: &str) -> Result<()> {
    ensure!(
        !ssid.is_empty() && ssid.len() <= 32,
        "SSID must be 1..=32 bytes"
    );
    ensure!(pass.len() <= 64, "password must be at most 64 bytes");
    let store = open_nvs(nvs)?;
    // The pair is written under a marker, so a power cut between the two writes reads as no
    // credentials (setup mode, hotspot at once) instead of a name with the wrong password:
    // marker, password, name, marker removed. The setup core writes it the same way.
    store.set_str(KEY_WIFI_WIP, "1")?;
    store.set_str(KEY_PASS, pass)?;
    store.set_str(KEY_SSID, ssid)?;
    store.remove(KEY_WIFI_WIP)?;
    Ok(())
}

/// Erase the stored credentials. Returns whether there was anything to erase.
pub fn wifi_credentials_clear(nvs: &EspDefaultNvsPartition) -> Result<bool> {
    let store = open_nvs(nvs)?;
    // The name first: without it there are no credentials, whatever else is left.
    let had_ssid = store.remove(KEY_SSID)?;
    let had_pass = store.remove(KEY_PASS)?;
    store.remove(KEY_WIFI_WIP)?;
    Ok(had_ssid || had_pass)
}

// ---------------------------------------------------------------------------------------------
// Wi-Fi station
// ---------------------------------------------------------------------------------------------

/// The Wi-Fi driver in station mode. Creating it initialises and starts the radio; it stays
/// started (and its buffers stay allocated) for as long as this value lives.
pub struct WifiStation {
    wifi: BlockingWifi<EspWifi<'static>>,
    /// Since when the station has been associated without an address, as the node's Wi-Fi
    /// check saw it (see [`recovery`]).
    address_missing_since: Option<Instant>,
    /// How many times the driver has said the station is not associated (a connect attempt
    /// that failed, or an association lost), counted by `_disconnects`.
    disconnects: Arc<AtomicU32>,
    _disconnects: EspSubscription<'static, System>,
}

/// How long a disconnect may take before reconnecting goes ahead anyway. The blocking
/// `disconnect` waits for the driver's event with no limit.
const DISCONNECT_WAIT: Duration = Duration::from_secs(3);
/// How long one reconnect waits to be associated, and then for its address. The node's loop
/// does nothing else meanwhile (it was 15 s each, plus the disconnect).
const ASSOCIATE_WAIT: Duration = Duration::from_secs(10);
const ADDRESS_WAIT: Duration = Duration::from_secs(10);
/// How often a wait looks at the driver again.
const WAIT_SLICE: Duration = Duration::from_millis(100);

/// Result of one scan. SSIDs are deliberately not kept: the logs get shared.
pub struct ScanSummary {
    pub access_points: usize,
    pub strongest_rssi: Option<i8>,
}

impl WifiStation {
    /// Initialise the driver, select station mode and start it, without connecting.
    pub fn start(
        modem: Modem<'static>,
        sysloop: EspSystemEventLoop,
        nvs: EspDefaultNvsPartition,
    ) -> Result<Self> {
        let esp_wifi = EspWifi::new(modem, sysloop.clone(), Some(nvs)).context("wifi init")?;
        // Keep the driver's own copy of the station config in RAM: credentials live only under
        // our NVS namespace, and reconfiguring does not wear the flash.
        sys::esp!(unsafe { sys::esp_wifi_set_storage(sys::wifi_storage_t_WIFI_STORAGE_RAM) })?;
        let disconnects = Arc::new(AtomicU32::new(0));
        let counted = disconnects.clone();
        let subscription = sysloop.subscribe::<WifiEvent, _>(move |event: WifiEvent| {
            if matches!(event, WifiEvent::StaDisconnected(_)) {
                counted.fetch_add(1, Ordering::Relaxed);
            }
        })?;
        let mut wifi = BlockingWifi::wrap(esp_wifi, sysloop)?;
        // Placeholder station config (no SSID, open) so the driver can start and scan.
        wifi.set_configuration(&Configuration::Client(ClientConfiguration {
            auth_method: AuthMethod::None,
            ..Default::default()
        }))?;
        wifi.start().context("wifi start")?;
        // The default is modem sleep, where the access point holds every packet for the
        // station until its next DTIM beacon (205 ms on the network this was measured on).
        // A node answers requests all day and is not on a battery; each circuit round trip
        // was costing about 330 ms with it on.
        sys::esp!(unsafe { sys::esp_wifi_set_ps(sys::wifi_ps_type_t_WIFI_PS_NONE) })?;
        Ok(Self {
            wifi,
            address_missing_since: None,
            disconnects,
            _disconnects: subscription,
        })
    }

    /// Run one blocking active scan over all channels.
    pub fn scan(&mut self) -> Result<ScanSummary> {
        let found = self.wifi.scan().context("wifi scan")?;
        Ok(ScanSummary {
            access_points: found.len(),
            strongest_rssi: found.iter().map(|ap| ap.signal_strength).max(),
        })
    }

    /// Associate with the given network and wait for DHCP. Returns the station's IPv4 address.
    pub fn connect(&mut self, creds: &WifiCredentials) -> Result<Ipv4Addr> {
        let config = ClientConfiguration {
            ssid: creds
                .ssid
                .as_str()
                .try_into()
                .map_err(|_| anyhow!("SSID longer than 32 bytes"))?,
            password: creds
                .pass
                .as_str()
                .try_into()
                .map_err(|_| anyhow!("password longer than 64 bytes"))?,
            // Threshold, not an exact match: refuse WEP/WPA1 when a password is set.
            auth_method: if creds.pass.is_empty() {
                AuthMethod::None
            } else {
                AuthMethod::WPA2Personal
            },
            ..Default::default()
        };
        self.wifi
            .set_configuration(&Configuration::Client(config))?;
        self.wifi.connect().context("wifi connect")?;
        self.wifi.wait_netif_up().context("wait for DHCP")?;
        let ip = self.wifi.wifi().sta_netif().get_ip_info()?.ip;
        Ok(ip)
    }

    /// Associated and with an address: what the node needs. (Associated alone, which this
    /// used to check, is also true while DHCP has not answered.)
    pub fn is_up(&mut self) -> bool {
        let up = self.wifi.is_up().unwrap_or(false);
        if up {
            self.address_missing_since = None;
        }
        up
    }

    /// Leave the network, as a lost connection would (the diagnostics' `wifi-reconnect`).
    #[cfg(feature = "diag")]
    pub fn disconnect(&mut self) -> Result<()> {
        self.leave()
    }

    /// Leave the network, waiting at most [`DISCONNECT_WAIT`] for the driver to say so.
    fn leave(&mut self) -> Result<()> {
        self.wifi
            .wifi_mut()
            .disconnect()
            .context("wifi disconnect")?;
        let left = wait_until(Instant::now() + DISCONNECT_WAIT, WAIT_SLICE, || match self
            .wifi
            .is_connected()
        {
            Ok(false) => Check::Done,
            _ => Check::Pending,
        });
        ensure!(left == Check::Done, "wifi disconnect: not confirmed");
        Ok(())
    }

    /// Wait until `ready` (`Ok(true)`), for `limit` at most, giving up at once when the driver
    /// reports the station not associated after `disconnects_before` such reports.
    fn wait_for(
        &self,
        what: &str,
        limit: Duration,
        disconnects_before: u32,
        ready: impl Fn(&BlockingWifi<EspWifi<'static>>) -> bool,
    ) -> Result<()> {
        let started = Instant::now();
        let outcome = wait_until(started + limit, WAIT_SLICE, || {
            if ready(&self.wifi) {
                Check::Done
            } else if self.disconnects.load(Ordering::Relaxed) != disconnects_before {
                Check::Failed
            } else {
                Check::Pending
            }
        });
        match outcome {
            Check::Done => Ok(()),
            Check::Failed => bail!(
                "{what}: the driver gave up after {} ms",
                started.elapsed().as_millis()
            ),
            Check::Pending => bail!("{what}: timed out after {} s", limit.as_secs()),
        }
    }

    /// Get the station up again with the network already configured by `connect` (after the
    /// access point dropped it, a first attempt timed out, or DHCP has not answered); see
    /// [`recovery`]. Blocks for at most 3 + 10 + 10 s, and returns as soon as the driver
    /// reports that the attempt failed (an access point it cannot find is reported after
    /// its scan, 2 to 3 s in).
    pub fn reconnect(&mut self) -> Result<Ipv4Addr> {
        let associated = self.wifi.is_connected().unwrap_or(false);
        let missing_for = if associated {
            self.address_missing_since
                .get_or_insert_with(Instant::now)
                .elapsed()
        } else {
            Duration::ZERO
        };
        if recovery(associated, missing_for) == Recovery::Reassociate {
            self.address_missing_since = None;
            // Also ends an attempt the driver may still be making. Bounded, and the
            // reconnect goes ahead whether or not the driver confirms it.
            if let Err(error) = self.leave() {
                log::debug!("{error:#}; reconnecting anyway");
            }
            let before = self.disconnects.load(Ordering::Relaxed);
            self.wifi.wifi_mut().connect().context("wifi connect")?;
            self.wait_for("wifi connect", ASSOCIATE_WAIT, before, |wifi| {
                wifi.is_connected().unwrap_or(false)
            })?;
            // DHCP's patience counts from here.
            self.address_missing_since = Some(Instant::now());
        }
        // An association lost meanwhile ends this wait too.
        let before = self.disconnects.load(Ordering::Relaxed);
        self.wait_for("wait for DHCP", ADDRESS_WAIT, before, |wifi| {
            wifi.is_up().unwrap_or(false)
        })?;
        self.address_missing_since = None;
        Ok(self.wifi.wifi().sta_netif().get_ip_info()?.ip)
    }
}

// ---------------------------------------------------------------------------------------------
// SNTP
// ---------------------------------------------------------------------------------------------

/// Start the SNTP client with the default pool servers. Call once the station has an address.
/// Keep the returned handle alive; dropping it stops the client.
pub fn sntp_start() -> Result<EspSntp<'static>> {
    Ok(EspSntp::new_default()?)
}

/// Wait until the wall clock has been set by SNTP. Returns `false` on timeout.
pub fn sntp_wait_synced(sntp: &EspSntp<'static>, timeout: Duration) -> bool {
    let started = Instant::now();
    while sntp.get_sync_status() != SyncStatus::Completed {
        if started.elapsed() > timeout {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true
}

// ---------------------------------------------------------------------------------------------
// Serial console (UART0)
// ---------------------------------------------------------------------------------------------

const CONSOLE_STACK: usize = 6144;
#[cfg(not(feature = "diag"))]
const CONSOLE_HELP: &str = "commands: wifi <ssid> [password] | wifi-clear | set <key> <value> | get <key> | unset <key> | drain on|off | refresh [deflate|identity] | heap | heap-regions | setup [unreachable] | status | reboot | help";
#[cfg(feature = "diag")]
const CONSOLE_HELP: &str = "commands: wifi <ssid> [password] | wifi-clear | set <key> <value> | get <key> | unset <key> | drain on|off | refresh [deflate|identity] | heap | heap-regions | setup [unreachable] | status | reboot | help | diagnostics: heap-blocks | hog <KB> [<piece KB>] | publish | link-drop | wifi-reconnect | proof-probe | heap-probe";

/// The operator's drain switch (`drain on` / `drain off`), read by the node loop. Not stored:
/// a reboot clears it.
pub static DRAIN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// A consensus refresh the operator asked for (`refresh`), taken by the node loop:
/// [`REFRESH_NONE`] or one of the `REFRESH_*` modes.
pub static REFRESH: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(REFRESH_NONE);
pub const REFRESH_NONE: u8 = 0;
/// As the hourly refresh decides: compressed if the tunnels are quiet and the inflater's
/// block can be had, else uncompressed.
pub const REFRESH_AUTO: u8 = 1;
pub const REFRESH_DEFLATE: u8 = 2;
pub const REFRESH_IDENTITY: u8 = 3;

/// Heap held by `hog`, to see how the node copes when memory is short; `hog 0` gives it back.
#[cfg(feature = "diag")]
static HOG: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

/// Diagnostics for the node loop: publish the descriptor again now (`publish`), drop the
/// link to the guard so it is rebuilt (`link-drop`).
#[cfg(feature = "diag")]
pub static DIAG_PUBLISH: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "diag")]
pub static DIAG_LINK_DROP: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
/// Diagnostics: check the fixture proof with the live verifier (`proof-probe`); run twelve
/// empty jobs on job tasks, then sample the next six RPC calls' heap (`heap-probe`).
#[cfg(feature = "diag")]
pub static DIAG_PROOF_PROBE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "diag")]
pub static DIAG_HEAP_PROBE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
/// Diagnostics: leave the Wi-Fi network once and let the node recover (`wifi-reconnect`).
#[cfg(feature = "diag")]
pub static DIAG_WIFI_DROP: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Node settings the console may store (see `node.rs` for what each means), and the keys of
/// setup mode (`crates/setup/src/platform.rs`), so the setup page's repair instructions
/// (`unset bond_tx` and so on) work. Values take effect at the next boot.
const SETTING_KEYS: [&str; 31] = [
    "members",
    "roots",
    "epoch",
    "allow",
    "deny",
    "bandwidth",
    "intro_points",
    "elders",
    "operator",
    "operator_sig",
    "weight",
    "region",
    "contract",
    "rpc",
    "slash_key",
    "canary",
    "sessions",
    "receipts",
    "conns",
    // Setup mode: the hotspot password (on the sticker), the owner's consent, the bond in
    // flight, a half-written set of settings, why the next boot is setup mode, and how many
    // setup-mode starts never served.
    "ap_pass",
    "bond_ok",
    "bond_tx",
    "setup_wip",
    crate::mode::KEY_SETUP_BOOT,
    crate::mode::KEY_SETUP_TRY,
    // Reverted bonds so far (bounds the unattended retry; the bench may reset it).
    "bond_fails",
    // The bench tool's mark (no field deadline while set), the wallet's public address as
    // stored when it was made, and the Wi-Fi pair's write marker.
    "bench",
    "wallet_addr",
    "wifi_wip",
    // A field session gave registration up for the bench to finish (the board runs as a node).
    "reg_deferred",
    // Field setup-mode boots with registration unfinished (the fourth defers at once).
    "field_boots",
];
/// The onion this board publishes, set by the main task (setup mode at start, node mode when
/// the service is made) for the console's `status`.
pub static ONION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
/// Node mode: `operator=<address|none> operator_sig=<ok|bad|none>`, worked out by the main
/// task at boot (`main.rs`) for the console's `status`.
pub static OPERATOR: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Settings that are secrets: `get` says whether they are set, never what they are.
const SECRET_KEYS: [&str; 2] = ["slash_key", "ap_pass"];

/// Start the line-based command console in its own small thread, on whichever port the
/// sdkconfig made the console: UART0 (the ESP32 board, through its USB bridge) or the USB
/// Serial/JTAG controller (the ESP32-S3 board).
///
/// Commands (one per line):
///   `wifi <ssid> [password]`  store credentials in NVS and reboot (no spaces in either)
///   `wifi-clear`              erase stored credentials
///   `heap`                    print heap statistics
///   `reboot`                  restart the chip
pub fn console_start(nvs: EspDefaultNvsPartition) -> Result<()> {
    console_driver_install()?;

    let previous = ThreadSpawnConfiguration::get().unwrap_or_default();
    ThreadSpawnConfiguration {
        name: Some(c"console"),
        stack_size: CONSOLE_STACK,
        priority: 2,
        ..Default::default()
    }
    .set()?;
    let spawned = std::thread::Builder::new()
        .stack_size(CONSOLE_STACK)
        .spawn(move || console_loop(nvs));
    previous.set()?;
    spawned.context("spawn console thread")?;
    println!("CONSOLE ready {CONSOLE_HELP}");
    Ok(())
}

/// Without a driver, console reads never block (they return 0 bytes immediately) and input is
/// limited to whatever fits the hardware FIFO between polls. Install the driver with a small
/// RX ring buffer and route the VFS through it: reads then block the console thread until a
/// line arrives, at no CPU cost.
#[cfg(esp_idf_esp_console_uart)]
fn console_driver_install() -> Result<()> {
    unsafe {
        sys::esp!(sys::uart_driver_install(
            sys::uart_port_t_UART_NUM_0,
            2048,
            0,
            0,
            core::ptr::null_mut(),
            0
        ))
        .context("install UART0 driver")?;
        sys::uart_vfs_dev_use_driver(sys::uart_port_t_UART_NUM_0 as _);
    }
    Ok(())
}

/// The same for the USB Serial/JTAG controller. Through the driver, a write waits at most
/// once for 50 ms when the host is not reading, then drops output until the host reads again;
/// with no USB host at all (power only), reads and writes return at once. Either way the node
/// never blocks on its console.
#[cfg(esp_idf_esp_console_usb_serial_jtag)]
fn console_driver_install() -> Result<()> {
    let mut config = sys::usb_serial_jtag_driver_config_t {
        tx_buffer_size: 1024,
        rx_buffer_size: 1024,
    };
    unsafe {
        sys::esp!(sys::usb_serial_jtag_driver_install(&mut config))
            .context("install USB Serial/JTAG driver")?;
        // `usb_serial_jtag_vfs_use_driver` under its ESP-IDF 5 name (the bindings include
        // `esp_vfs_usb_serial_jtag.h` before ESP-IDF 6).
        sys::esp_vfs_usb_serial_jtag_use_driver();
    }
    Ok(())
}

fn console_loop(nvs: EspDefaultNvsPartition) {
    let stdin = std::io::stdin();
    let mut line = String::with_capacity(128);
    loop {
        line.clear();
        match stdin.lock().read_line(&mut line) {
            Ok(n) if n > 0 => {}
            // Nothing to read (or a transient error): do not spin.
            _ => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        }
        let command = line.trim();
        if command.is_empty() {
            continue;
        }
        if let Err(error) = console_command(command, &nvs) {
            println!("CONSOLE error msg=\"{error:#}\"");
        }
    }
}

fn console_command(command: &str, nvs: &EspDefaultNvsPartition) -> Result<()> {
    let mut words = command.split_whitespace();
    match words.next().unwrap_or("") {
        "wifi" => {
            // Space-separated for typing by hand; tab-separated (what tools/provision.py
            // sends) when the name or the password contains spaces.
            let (ssid, pass) = if command.contains('\t') {
                let mut fields = command.split('\t').skip(1);
                (fields.next().unwrap_or(""), fields.next().unwrap_or(""))
            } else {
                let ssid = words.next().unwrap_or("");
                let pass = words.next().unwrap_or("");
                ensure!(
                    words.next().is_none(),
                    "usage: wifi <ssid> [password] (use tools/provision.py if either has spaces)"
                );
                (ssid, pass)
            };
            ensure!(!ssid.is_empty(), "usage: wifi <ssid> [password]");
            wifi_credentials_store(nvs, ssid, pass)?;
            // Never echo the password.
            println!(
                "CONSOLE ok cmd=wifi ssid_len={} pass_len={} rebooting=1",
                ssid.len(),
                pass.len()
            );
            std::thread::sleep(Duration::from_millis(200));
            reboot();
        }
        "wifi-clear" => {
            let erased = wifi_credentials_clear(nvs)?;
            println!("CONSOLE ok cmd=wifi-clear erased={}", erased as u8);
        }
        "set" => {
            let key = words
                .next()
                .ok_or_else(|| anyhow!("usage: set <key> <value>"))?;
            ensure!(
                SETTING_KEYS.contains(&key),
                "unknown setting {key:?}; one of {SETTING_KEYS:?}"
            );
            let value = command
                .splitn(3, char::is_whitespace)
                .nth(2)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| anyhow!("usage: set <key> <value>"))?;
            // A hotspot password the access point would refuse would leave setup mode with
            // no way in.
            ensure!(
                key != "ap_pass" || shadenode_setup::valid_wpa_password(value),
                "ap_pass must be 8 to 63 printable ASCII characters"
            );
            open_nvs(nvs)?.set_str(key, value)?;
            println!(
                "CONSOLE ok cmd=set key={key} len={} applies=next_boot",
                value.len()
            );
        }
        "get" => {
            let key = words.next().ok_or_else(|| anyhow!("usage: get <key>"))?;
            ensure!(
                SETTING_KEYS.contains(&key),
                "unknown setting {key:?}; one of {SETTING_KEYS:?}"
            );
            let store = open_nvs(nvs)?;
            match store.str_len(key)? {
                Some(len) => {
                    let mut buf = vec![0u8; len + 1];
                    let value = store.get_str(key, &mut buf)?.unwrap_or("");
                    if SECRET_KEYS.contains(&key) {
                        println!("CONSOLE ok cmd=get key={key} set=1 len={}", value.len());
                    } else {
                        println!("CONSOLE ok cmd=get key={key} value={value}");
                    }
                }
                None => println!("CONSOLE ok cmd=get key={key} unset=1"),
            }
        }
        "unset" => {
            let key = words.next().ok_or_else(|| anyhow!("usage: unset <key>"))?;
            ensure!(
                SETTING_KEYS.contains(&key),
                "unknown setting {key:?}; one of {SETTING_KEYS:?}"
            );
            let removed = open_nvs(nvs)?.remove(key)?;
            println!("CONSOLE ok cmd=unset key={key} removed={}", removed as u8);
        }
        "drain" => {
            let on = match words.next() {
                Some("on") => true,
                Some("off") => false,
                _ => bail!("usage: drain on|off"),
            };
            DRAIN.store(on, core::sync::atomic::Ordering::Relaxed);
            println!("CONSOLE ok cmd=drain on={}", on as u8);
        }
        "refresh" => {
            let (mode, name) = match words.next() {
                None => (REFRESH_AUTO, "auto"),
                Some("deflate") => (REFRESH_DEFLATE, "deflate"),
                Some("identity") => (REFRESH_IDENTITY, "identity"),
                _ => bail!("usage: refresh [deflate|identity]"),
            };
            REFRESH.store(mode, core::sync::atomic::Ordering::Relaxed);
            println!(
                "CONSOLE ok cmd=refresh mode={name} free={} largest={}",
                heap_free(),
                heap_largest()
            );
        }
        "heap" => {
            println!(
                "CONSOLE ok cmd=heap free={} largest={} min_free={} console_stack_hwm={}",
                heap_free(),
                heap_largest(),
                heap_min_free(),
                stack_high_water()
            );
        }
        #[cfg(feature = "diag")]
        "publish" => {
            DIAG_PUBLISH.store(true, core::sync::atomic::Ordering::Relaxed);
            println!(
                "CONSOLE ok cmd=publish free={} largest={}",
                heap_free(),
                heap_largest()
            );
        }
        #[cfg(feature = "diag")]
        "link-drop" => {
            DIAG_LINK_DROP.store(true, core::sync::atomic::Ordering::Relaxed);
            println!(
                "CONSOLE ok cmd=link-drop free={} largest={}",
                heap_free(),
                heap_largest()
            );
        }
        #[cfg(feature = "diag")]
        "proof-probe" => {
            DIAG_PROOF_PROBE.store(true, core::sync::atomic::Ordering::Relaxed);
            println!("CONSOLE ok cmd=proof-probe queued=1");
        }
        #[cfg(feature = "diag")]
        "heap-probe" => {
            DIAG_HEAP_PROBE.store(true, core::sync::atomic::Ordering::Relaxed);
            println!("CONSOLE ok cmd=heap-probe queued=1");
        }
        #[cfg(feature = "diag")]
        "wifi-reconnect" => {
            DIAG_WIFI_DROP.store(true, core::sync::atomic::Ordering::Relaxed);
            println!("CONSOLE ok cmd=wifi-reconnect queued=1");
        }
        #[cfg(feature = "diag")]
        "hog" => {
            let usage = "usage: hog <KB> [<piece KB>] (hog 0 gives it back)";
            let kb: usize = words
                .next()
                .and_then(|w| w.parse().ok())
                .ok_or_else(|| anyhow!(usage))?;
            let piece_kb: usize = match words.next() {
                Some(w) => w.parse().map_err(|_| anyhow!(usage))?,
                None => kb.max(1),
            };
            ensure!(piece_kb > 0, usage);
            let mut hog = HOG
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if kb == 0 {
                hog.clear();
                hog.shrink_to_fit();
            } else {
                // Fallible allocations only: a piece that does not fit is skipped, never fatal.
                let mut left = kb;
                while left > 0 {
                    let size = left.min(piece_kb) * 1024;
                    let mut block: Vec<u8> = Vec::new();
                    if block.try_reserve_exact(size).is_err() || hog.try_reserve(1).is_err() {
                        break;
                    }
                    hog.push(block);
                    left -= size / 1024;
                }
            }
            println!(
                "CONSOLE ok cmd=hog held_kb={} free={} largest={}",
                hog.iter().map(Vec::capacity).sum::<usize>() / 1024,
                heap_free(),
                heap_largest()
            );
        }
        #[cfg(feature = "diag")]
        "heap-blocks" => heap_blocks()?,
        "heap-regions" => {
            // ESP-IDF's own summary: per region, its size, free bytes, largest free block and
            // how many blocks are allocated and free (a fragmentation picture).
            unsafe { sys::heap_caps_print_heap_info(sys::MALLOC_CAP_DEFAULT) };
            println!("CONSOLE ok cmd=heap-regions");
        }
        "setup" => {
            // Setup mode, for the console's own reason (it does not count as a BOOT press for
            // the backup key), or as if the saved network had not answered.
            let entry = match words.next() {
                None => crate::mode::Entry::Console,
                Some("unreachable") => crate::mode::Entry::Unreachable,
                _ => bail!("usage: setup [unreachable]"),
            };
            println!("CONSOLE ok cmd=setup");
            crate::mode::reboot_into_setup(nvs, entry);
        }
        "reboot" => {
            println!("CONSOLE ok cmd=reboot");
            std::thread::sleep(Duration::from_millis(200));
            reboot();
        }
        "help" => println!("CONSOLE ok cmd=help {CONSOLE_HELP}"),
        "status" => {
            // Stored values only: nothing is derived on this thread (6 KB of stack; deriving
            // the wallet address from the key took 8.6 KB on a desktop). The onion is the one
            // the main task worked out at boot; the address is the one stored when the wallet
            // was made. Never the key.
            let onion = ONION.get().map_or("unknown", String::as_str);
            match crate::setup::status_line() {
                Some(line) => println!("CONSOLE ok cmd=status mode=setup onion={onion} {line}"),
                None => {
                    let store = open_nvs(nvs)?;
                    let mut buf = [0u8; 48];
                    let wallet = store
                        .get_str("wallet_addr", &mut buf)
                        .ok()
                        .flatten()
                        .unwrap_or("none")
                        .to_owned();
                    let set = |k: &str| store.str_len(k).ok().flatten().is_some() as u8;
                    println!(
                        "CONSOLE ok cmd=status mode=node onion={onion} wallet={wallet} consent={} bench={} deferred={} bond_tx={} {}",
                        set("bond_ok"),
                        set("bench"),
                        set("reg_deferred"),
                        set("bond_tx"),
                        OPERATOR
                            .get()
                            .map_or("operator=unknown operator_sig=unknown", String::as_str)
                    );
                }
            }
        }
        other => bail!("unknown command {other:?}; {CONSOLE_HELP}"),
    }
    Ok(())
}

/// One heap block as `heap-blocks` records it (blocks come in address order).
#[cfg(feature = "diag")]
#[derive(Clone, Copy)]
struct Block {
    region: isize,
    size: usize,
    used: bool,
}

/// Print the block layout of every region that has a free block of 2 KB or more: each block
/// of 1 KB or more as `u<size>` (in use) or `f<size>` (free), each run of smaller ones as
/// `u<count>:<bytes>` / `f<count>:<bytes>`, in address order. Shows which allocations split
/// the free space. The walk holds the heap lock, so it only writes into a buffer reserved
/// before it starts.
#[cfg(feature = "diag")]
fn heap_blocks() -> Result<()> {
    unsafe extern "C" fn record(
        heap: sys::walker_heap_into_t,
        block: sys::walker_block_info_t,
        user: *mut core::ffi::c_void,
    ) -> bool {
        let blocks = unsafe { &mut *(user as *mut Vec<Block>) };
        if blocks.len() < blocks.capacity() {
            blocks.push(Block {
                region: heap.start,
                size: block.size,
                used: block.used,
            });
        }
        true
    }
    let mut blocks: Vec<Block> = Vec::new();
    blocks
        .try_reserve_exact(800)
        .map_err(|_| anyhow!("no memory for the block list"))?;
    unsafe {
        sys::heap_caps_walk(
            sys::MALLOC_CAP_DEFAULT,
            Some(record),
            &mut blocks as *mut Vec<Block> as *mut core::ffi::c_void,
        )
    };
    let mut regions: Vec<isize> = blocks.iter().map(|b| b.region).collect();
    regions.dedup();
    for region in regions {
        let these: Vec<&Block> = blocks.iter().filter(|b| b.region == region).collect();
        if !these.iter().any(|b| !b.used && b.size >= 2048) {
            continue;
        }
        let mut line = format!("HEAPMAP region=0x{region:x} blocks={}", these.len());
        let mut run: Option<(bool, usize, usize)> = None;
        let flush = |line: &mut String, run: &mut Option<(bool, usize, usize)>| {
            if let Some((used, count, bytes)) = run.take() {
                line.push_str(&format!(" {}{count}:{bytes}", if used { 'u' } else { 'f' }));
            }
        };
        for b in these {
            if b.size >= 1024 {
                flush(&mut line, &mut run);
                line.push_str(&format!(" {}{}", if b.used { 'u' } else { 'f' }, b.size));
            } else {
                match run.as_mut() {
                    Some((used, count, bytes)) if *used == b.used => {
                        *count += 1;
                        *bytes += b.size;
                    }
                    _ => {
                        flush(&mut line, &mut run);
                        run = Some((b.used, 1, b.size));
                    }
                }
            }
        }
        flush(&mut line, &mut run);
        println!("{line}");
    }
    println!("CONSOLE ok cmd=heap-blocks recorded={}", blocks.len());
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Scratch partition
// ---------------------------------------------------------------------------------------------

/// The raw `scratch` data partition (see `partitions.csv`): plain NOR flash with no filesystem
/// and no wear levelling. A byte can only be written after its 4 KB sector has been erased.
pub struct Scratch {
    partition: *const sys::esp_partition_t,
}

// The partition record is a static, immutable table entry owned by ESP-IDF, and the partition
// API takes the flash driver's own lock.
unsafe impl Send for Scratch {}

pub struct ScratchSelfTest {
    pub bytes: usize,
    pub erase_ms: f32,
    pub write_ms: f32,
    pub read_ms: f32,
}

impl Scratch {
    pub const LABEL: &'static CStr = c"scratch";
    /// Erase granularity of the flash chip.
    pub const SECTOR: usize = 4096;

    /// Find the partition by name.
    pub fn open() -> Result<Self> {
        let partition = unsafe {
            sys::esp_partition_find_first(
                sys::esp_partition_type_t_ESP_PARTITION_TYPE_DATA,
                sys::esp_partition_subtype_t_ESP_PARTITION_SUBTYPE_ANY,
                Self::LABEL.as_ptr(),
            )
        };
        ensure!(
            !partition.is_null(),
            "no data partition named \"scratch\" in the partition table"
        );
        Ok(Self { partition })
    }

    /// Size of the partition in bytes.
    pub fn len(&self) -> usize {
        unsafe { (*self.partition).size as usize }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Flash offset of the partition (informational).
    pub fn address(&self) -> usize {
        unsafe { (*self.partition).address as usize }
    }

    fn check_range(&self, offset: usize, len: usize) -> Result<()> {
        let end = offset
            .checked_add(len)
            .ok_or_else(|| anyhow!("range overflows"))?;
        ensure!(
            end <= self.len(),
            "range {offset:#x}+{len:#x} is outside the scratch partition"
        );
        Ok(())
    }

    /// Erase the whole partition (every byte becomes 0xFF).
    pub fn erase_all(&mut self) -> Result<()> {
        self.erase_range(0, self.len())
    }

    /// Erase `len` bytes at `offset`; both must be multiples of [`Self::SECTOR`].
    pub fn erase_range(&mut self, offset: usize, len: usize) -> Result<()> {
        self.check_range(offset, len)?;
        ensure!(
            offset % Self::SECTOR == 0 && len % Self::SECTOR == 0,
            "erase range must be aligned to {} bytes",
            Self::SECTOR
        );
        sys::esp!(unsafe { sys::esp_partition_erase_range(self.partition, offset, len) })?;
        Ok(())
    }

    /// Program `data` at `offset`. The target bytes must be erased (NOR flash can only clear bits).
    pub fn write(&mut self, offset: usize, data: &[u8]) -> Result<()> {
        self.check_range(offset, data.len())?;
        sys::esp!(unsafe {
            sys::esp_partition_write(self.partition, offset, data.as_ptr().cast(), data.len())
        })?;
        Ok(())
    }

    pub fn read(&self, offset: usize, buf: &mut [u8]) -> Result<()> {
        self.check_range(offset, buf.len())?;
        sys::esp!(unsafe {
            sys::esp_partition_read(self.partition, offset, buf.as_mut_ptr().cast(), buf.len())
        })?;
        Ok(())
    }

    /// Erase the first 64 KB, check it reads back blank, write a pattern, read it back and
    /// compare. Leaves the pattern in place. Timings are wall-clock.
    pub fn self_test(&mut self) -> Result<ScratchSelfTest> {
        const BYTES: usize = 64 * 1024;
        const CHUNK: usize = Scratch::SECTOR;
        ensure!(
            self.len() >= BYTES,
            "scratch partition is smaller than 64 KB"
        );
        // Heap, not stack: this may run on a small thread.
        let mut expected = vec![0u8; CHUNK];
        let mut actual = vec![0u8; CHUNK];
        let pattern = |offset: usize, out: &mut [u8]| {
            for (i, byte) in out.iter_mut().enumerate() {
                let n = (offset + i) as u32;
                *byte = (n.wrapping_mul(2654435761) >> 24) as u8;
            }
        };

        let t0 = now_us();
        self.erase_range(0, BYTES)?;
        let t1 = now_us();
        for offset in (0..BYTES).step_by(CHUNK) {
            self.read(offset, &mut actual)?;
            ensure!(
                actual.iter().all(|b| *b == 0xFF),
                "sector at {offset:#x} is not blank after erase"
            );
        }

        let t2 = now_us();
        for offset in (0..BYTES).step_by(CHUNK) {
            pattern(offset, &mut expected);
            self.write(offset, &expected)?;
        }
        let t3 = now_us();
        for offset in (0..BYTES).step_by(CHUNK) {
            self.read(offset, &mut actual)?;
            pattern(offset, &mut expected);
            ensure!(
                actual == expected,
                "read-back mismatch in the sector at {offset:#x}"
            );
        }
        let t4 = now_us();

        Ok(ScratchSelfTest {
            bytes: BYTES,
            erase_ms: (t1 - t0) as f32 / 1000.0,
            write_ms: (t3 - t2) as f32 / 1000.0,
            read_ms: (t4 - t3) as f32 / 1000.0,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Rust heap accounting (benchmarks only)
// ---------------------------------------------------------------------------------------------

/// A `#[global_allocator]` wrapper that counts live Rust heap bytes and their peak. ESP-IDF's
/// own low-water mark cannot be reset, so it cannot attribute a peak to one operation; this can.
/// It counts requested sizes (allocator bookkeeping is not included) for Rust allocations only.
#[cfg(feature = "bench")]
pub mod alloc_track {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    static LIVE: AtomicUsize = AtomicUsize::new(0);
    static PEAK: AtomicUsize = AtomicUsize::new(0);

    pub struct TrackingAllocator;

    fn grow(bytes: usize) {
        let live = LIVE.fetch_add(bytes, Relaxed) + bytes;
        PEAK.fetch_max(live, Relaxed);
    }

    unsafe impl GlobalAlloc for TrackingAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let ptr = System.alloc(layout);
            if !ptr.is_null() {
                grow(layout.size());
            }
            ptr
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            let ptr = System.alloc_zeroed(layout);
            if !ptr.is_null() {
                grow(layout.size());
            }
            ptr
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            System.dealloc(ptr, layout);
            LIVE.fetch_sub(layout.size(), Relaxed);
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let new_ptr = System.realloc(ptr, layout, new_size);
            if !new_ptr.is_null() {
                LIVE.fetch_sub(layout.size(), Relaxed);
                grow(new_size);
            }
            new_ptr
        }
    }

    /// Rust heap bytes currently allocated.
    pub fn live() -> usize {
        LIVE.load(Relaxed)
    }

    /// Highest value of [`live`] since the last [`reset_peak`].
    pub fn peak() -> usize {
        PEAK.load(Relaxed)
    }

    /// Restart peak tracking from the current live size.
    pub fn reset_peak() {
        PEAK.store(LIVE.load(Relaxed), Relaxed);
    }
}

// ---------------------------------------------------------------------------------------------
// Helper threads
// ---------------------------------------------------------------------------------------------

/// FreeRTOS's `tskNO_AFFINITY`: the task may run on either core.
const NO_AFFINITY: i32 = 0x7FFF_FFFF;

struct TaskStart {
    name: &'static str,
    stack: usize,
    job: Box<dyn FnOnce() + Send + 'static>,
}

/// The deepest each kind of helper task (by name) has gone into its stack, so each size can
/// be checked against what its jobs really need. One entry per name; there are a handful.
static DEEPEST_STACK_USE: std::sync::Mutex<Vec<(&'static str, usize)>> =
    std::sync::Mutex::new(Vec::new());

/// Record a finished task's stack use. True when it is the deepest yet for that name.
fn note_stack_use(name: &'static str, used: usize) -> bool {
    let mut deepest = DEEPEST_STACK_USE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match deepest.iter_mut().find(|(n, _)| *n == name) {
        Some((_, most)) if used <= *most => false,
        Some((_, most)) => {
            *most = used;
            true
        }
        None => {
            deepest.push((name, used));
            true
        }
    }
}

/// Start a FreeRTOS task that runs `job` and deletes itself: the node's `Spawn` on this
/// platform. It bypasses `std::thread`, because every finished `std::thread` leaves about
/// 177 bytes of heap behind here (measured by `thread_leak_report`), and the node starts one
/// helper per proof, per dial and per chain read.
pub fn rtos_spawn(
    name: &'static str,
    stack: usize,
    job: Box<dyn FnOnce() + Send + 'static>,
) -> core::result::Result<(), String> {
    unsafe extern "C" fn trampoline(arg: *mut core::ffi::c_void) {
        // SAFETY: `arg` is the pointer made by `Box::into_raw` below, handed to exactly one
        // task. Moving the contents out frees the box now: nothing after `vTaskDelete` runs,
        // so nothing may be left for the end of this scope to drop.
        let TaskStart { name, stack, job } = *unsafe { Box::from_raw(arg as *mut TaskStart) };
        job();
        // SAFETY: a null handle means the calling task.
        let unused = unsafe { sys::uxTaskGetStackHighWaterMark(core::ptr::null_mut()) } as usize;
        let used = stack.saturating_sub(unused);
        if note_stack_use(name, used) {
            println!("TASK name={name} stack={stack} used={used}");
        }
        // SAFETY: a null handle deletes the calling task; this call does not return.
        unsafe { sys::vTaskDelete(core::ptr::null_mut()) };
    }
    let mut label = [0u8; 16];
    let bytes = name.as_bytes();
    let n = bytes.len().min(15);
    label[..n].copy_from_slice(&bytes[..n]);
    let arg = Box::into_raw(Box::new(TaskStart { name, stack, job })) as *mut core::ffi::c_void;
    // SAFETY: the trampoline matches the task signature, the name is NUL-terminated and copied
    // by FreeRTOS, and `arg` stays valid until the task takes ownership of it.
    let created = unsafe {
        sys::xTaskCreatePinnedToCore(
            Some(trampoline),
            label.as_ptr().cast(),
            stack as u32,
            arg,
            5,
            core::ptr::null_mut(),
            NO_AFFINITY,
        )
    };
    if created == 1 {
        Ok(())
    } else {
        // The task was not created, so the job is still ours to free.
        // SAFETY: same pointer as above, never handed to a task.
        drop(unsafe { Box::from_raw(arg as *mut TaskStart) });
        Err(format!(
            "no memory for the {name} task ({stack} byte stack)"
        ))
    }
}

/// Measure what a finished helper thread leaves behind on the heap, for both ways of making
/// one, with and without the thread writing to the log. Prints one `THREADLEAK` line each.
/// The `std::thread` rounds really do leak, so this runs only in the benchmark build.
#[cfg(feature = "bench")]
pub fn thread_leak_report() {
    const ROUNDS: usize = 40;
    fn batch(
        label: &str,
        logs: bool,
        spawn: fn(
            &'static str,
            usize,
            Box<dyn FnOnce() + Send>,
        ) -> core::result::Result<(), String>,
    ) {
        // One warm-up thread first, so one-time allocations are not counted.
        for round in 0..=ROUNDS {
            if round == 1 {
                std::thread::sleep(Duration::from_millis(300));
                LEAK_BASE.store(heap_free(), core::sync::atomic::Ordering::Relaxed);
            }
            // Not `std::sync::mpsc` (see `shadenode::worker::oneshot`).
            let (tx, rx) = shadenode::worker::oneshot();
            let started = spawn(
                "leaktest",
                4096,
                Box::new(move || {
                    if logs {
                        log::info!("leak test thread");
                    }
                    tx.send(());
                }),
            );
            if started.is_ok() {
                let _ = rx.wait_blocking();
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        std::thread::sleep(Duration::from_millis(300));
        let before = LEAK_BASE.load(core::sync::atomic::Ordering::Relaxed);
        let lost = before.saturating_sub(heap_free());
        println!(
            "THREADLEAK kind={label} logs={} threads={ROUNDS} bytes_lost={lost} per_thread={}",
            logs as u8,
            lost / ROUNDS
        );
    }
    fn std_spawn(
        name: &'static str,
        stack: usize,
        job: Box<dyn FnOnce() + Send>,
    ) -> core::result::Result<(), String> {
        std::thread::Builder::new()
            .name(name.into())
            .stack_size(stack)
            .spawn(job)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
    batch("std", false, std_spawn);
    batch("std", true, std_spawn);
    batch("rtos", false, rtos_spawn);
    batch("rtos", true, rtos_spawn);
}

#[cfg(feature = "bench")]
static LEAK_BASE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
