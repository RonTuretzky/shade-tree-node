//! Which mode the board boots in, and the ways from node mode into setup mode. The decisions
//! are `shadenode_setup::device` (tested on a desktop); this file reads and writes the marker,
//! keeps the crash count, and samples the button.
//!
//! The two modes are separate boots: setup mode never starts Tor or the node, and node mode
//! never starts the access point, its DHCP and DNS servers, the web server or mDNS. A boot is
//! setup mode when the `setup_boot` marker is in NVS (written just before a restart into setup
//! mode: BOOT held for 3 to 10 s, the console's `setup` command, or the saved network not
//! answering for 10 minutes; removed when setup mode restarts the board as a node), or when
//! `shadenode_setup::setup_needed_by` says the settings are not complete. A set-up board whose
//! setup mode crashed three boots in a row boots as a node and drops the marker.
//!
//! The BOOT button (GPIO0, active low) is a strapping pin: held while the chip resets, it
//! starts the ROM's serial bootloader instead of the firmware. So it is only sampled once the
//! firmware runs (every 50 ms, by an `esp_timer`), and the restart it asks for comes after the
//! release. The timer callback only updates atomics; the main loop of either mode acts.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use esp_idf_svc::nvs::{EspDefaultNvsPartition, EspNvs};
use esp_idf_svc::sys;
use shadenode_setup::device::{setup_crashes, worker_stalled, Button, ButtonEvent, ResetKind};
pub use shadenode_setup::device::{BootMode, Entry, KEY_SETUP_BOOT, KEY_SETUP_TRY};

use crate::platform;

const SAMPLE_US: u64 = 50_000;

/// The stored marker: `Ok(None)` when there is none, `Err` when it cannot be read.
pub fn marker(nvs: &EspDefaultNvsPartition) -> Result<Option<String>, String> {
    let store =
        EspNvs::new(nvs.clone(), platform::NVS_NAMESPACE, true).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 16];
    store
        .get_str(KEY_SETUP_BOOT, &mut buf)
        .map(|v| v.map(str::to_owned))
        .map_err(|e| e.to_string())
}

/// Remove the marker and the count of starts that never served: the next boot is node mode
/// (if the settings are complete). Removing an absent key writes nothing.
pub fn clear(nvs: &EspDefaultNvsPartition) -> Result<()> {
    let store = EspNvs::new(nvs.clone(), platform::NVS_NAMESPACE, true).context("open NVS")?;
    store.remove(KEY_SETUP_BOOT)?;
    store.remove(KEY_SETUP_TRY)?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Setup-mode starts that never served, in NVS

/// Setup-mode starts of a set-up board in a row that never reached "serving"
/// ([`KEY_SETUP_TRY`]; 0 if absent or unreadable).
pub fn unserved(nvs: &EspDefaultNvsPartition) -> u32 {
    let Ok(store) = EspNvs::new(nvs.clone(), platform::NVS_NAMESPACE, true) else {
        return 0;
    };
    let mut buf = [0u8; 12];
    store
        .get_str(KEY_SETUP_TRY, &mut buf)
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
}

/// A set-up board starts setup mode: count it as not yet served (one NVS write per setup-mode
/// boot). A start that dies before serving, by a crash or by a reset that reads as power-on
/// (which the RTC count cannot see), leaves the count up.
pub fn starting(nvs: &EspDefaultNvsPartition, unserved: u32) {
    let stored = EspNvs::new(nvs.clone(), platform::NVS_NAMESPACE, true)
        .map_err(anyhow::Error::from)
        .and_then(|store| Ok(store.set_str(KEY_SETUP_TRY, &(unserved + 1).to_string())?));
    if let Err(error) = stored {
        println!("MODE warning=\"start not recorded: {error:#}\"");
    }
}

/// Setup mode is serving: this start counts as a good one (one NVS write, only if a count is
/// stored).
pub fn served(nvs: &EspDefaultNvsPartition) {
    if let Ok(store) = EspNvs::new(nvs.clone(), platform::NVS_NAMESPACE, true) {
        let _ = store.remove(KEY_SETUP_TRY);
    }
}

/// Defer an automatic restart during a local countdown or release. Explicit
/// BOOT and serial requests keep their normal behavior.
pub fn reserve_offline_restart() -> bool {
    #[cfg(all(feature = "ksj-timer", not(feature = "multicell")))]
    return crate::ksj::reserve_auto_restart();
    #[cfg(any(not(feature = "ksj-timer"), feature = "multicell"))]
    true
}

/// Store the marker and restart into setup mode.
pub fn reboot_into_setup(nvs: &EspDefaultNvsPartition, entry: Entry) -> ! {
    let stored = EspNvs::new(nvs.clone(), platform::NVS_NAMESPACE, true)
        .map_err(anyhow::Error::from)
        .and_then(|store| Ok(store.set_str(KEY_SETUP_BOOT, entry.value())?));
    match stored {
        Ok(()) => println!("MODE next=setup reason={} rebooting=1", entry.value()),
        // Restart anyway: a node that cannot write its settings is better off restarting.
        Err(error) => println!(
            "MODE next=setup reason={} store_failed=\"{error:#}\"",
            entry.value()
        ),
    }
    std::thread::sleep(Duration::from_millis(200));
    platform::reboot()
}

// ---------------------------------------------------------------------------------------------
// Crash count, in RTC memory

/// Kept across resets other than power-on, in RTC slow memory that the startup code does not
/// clear (`.rtc_noinit`): a magic word, whether the boot that wrote it was setup mode, and the
/// setup-mode boots in a row that ended in a crash. Written once per boot, never to flash.
#[link_section = ".rtc_noinit.shadenet_boot"]
static mut RTC_BOOT: [u32; 3] = [0; 3];
const RTC_MAGIC: u32 = 0x5e7a_b007;

fn reset_kind() -> (ResetKind, &'static str) {
    // SAFETY: no preconditions.
    let reason = unsafe { sys::esp_reset_reason() };
    match reason {
        sys::esp_reset_reason_t_ESP_RST_POWERON => (ResetKind::PowerOn, "poweron"),
        sys::esp_reset_reason_t_ESP_RST_PANIC => (ResetKind::Crash, "panic"),
        sys::esp_reset_reason_t_ESP_RST_INT_WDT => (ResetKind::Crash, "int_wdt"),
        sys::esp_reset_reason_t_ESP_RST_TASK_WDT => (ResetKind::Crash, "task_wdt"),
        sys::esp_reset_reason_t_ESP_RST_WDT => (ResetKind::Crash, "wdt"),
        sys::esp_reset_reason_t_ESP_RST_BROWNOUT => (ResetKind::Crash, "brownout"),
        sys::esp_reset_reason_t_ESP_RST_CPU_LOCKUP => (ResetKind::Crash, "cpu_lockup"),
        sys::esp_reset_reason_t_ESP_RST_PWR_GLITCH => (ResetKind::Crash, "power_glitch"),
        sys::esp_reset_reason_t_ESP_RST_SW => (ResetKind::Clean, "software"),
        sys::esp_reset_reason_t_ESP_RST_EXT => (ResetKind::Clean, "external"),
        sys::esp_reset_reason_t_ESP_RST_DEEPSLEEP => (ResetKind::Clean, "deepsleep"),
        _ => (ResetKind::Clean, "other"),
    }
}

/// Setup-mode boots in a row that ended in a crash, up to and including the reset that
/// started this boot. Call once, early.
pub fn setup_crash_count() -> u32 {
    let (kind, name) = reset_kind();
    // SAFETY: read once at boot on the main task, before any other task touches it; volatile
    // because the compiler cannot know the memory outlives a reset.
    let [magic, last_mode, previous] =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!(RTC_BOOT)) };
    let valid = magic == RTC_MAGIC && kind != ResetKind::PowerOn;
    let count = if valid {
        setup_crashes(previous, last_mode == 1, kind)
    } else {
        0
    };
    println!("MODE reset={name} setup_crashes={count}");
    count
}

/// Remember this boot's mode and the count, for the next boot.
pub fn note_boot(setup_mode: bool, crashes: u32) {
    // SAFETY: as in `setup_crash_count`.
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(RTC_BOOT),
            [RTC_MAGIC, setup_mode as u32, crashes],
        )
    };
}

// ---------------------------------------------------------------------------------------------
// BOOT button

/// The button's state (`Button::bits`), touched only by the timer callback.
static BUTTON: AtomicU32 = AtomicU32::new(0);
/// Last press in setup mode, in tenths of a second since boot plus one (0: none). 32 bits (the
/// ESP32 has no 64-bit atomics) last 13 years at that resolution.
static PRESSED_AT: AtomicU32 = AtomicU32::new(0);
static SETUP_MODE: AtomicBool = AtomicBool::new(false);
/// Raised by the callback, taken by the main loop.
static PRESS_SEEN: AtomicBool = AtomicBool::new(false);
static HELD: AtomicBool = AtomicBool::new(false);
static TOO_LONG: AtomicBool = AtomicBool::new(false);
static RESTART: AtomicBool = AtomicBool::new(false);
/// When the setup worker's last `poll` returned, in tenths of a second since boot plus one
/// (0: not polling yet). Checked by the timer callback, outside the worker.
static POLL_AT: AtomicU32 = AtomicU32::new(0);

const BOOT_PIN: sys::gpio_num_t = sys::gpio_num_t_GPIO_NUM_0;

fn now() -> Duration {
    Duration::from_micros(platform::now_us() as u64)
}

/// When the button was last pressed in setup mode (the hold that led to this boot counts, see
/// [`note_press_now`]).
pub fn button_pressed_at() -> Option<Duration> {
    match PRESSED_AT.load(Ordering::Relaxed) {
        0 => None,
        at => Some(Duration::from_millis(u64::from(at - 1) * 100)),
    }
}

/// The setup worker's `poll` returned now.
pub fn note_poll() {
    POLL_AT.store((now().as_millis() / 100) as u32 + 1, Ordering::Relaxed);
}

/// Count a press now.
pub fn note_press_now() {
    let tenths = (now().as_millis() / 100) as u32;
    PRESSED_AT.store(tenths + 1, Ordering::Relaxed);
}

/// What the button asked for since the last call, logged here (on the caller's stack). In node
/// mode, a completed hold restarts into setup mode and this does not return. Call it from the
/// main loop of either mode, every few seconds at most.
pub fn button_service(nvs: &EspDefaultNvsPartition) {
    if PRESS_SEEN.swap(false, Ordering::Relaxed) {
        println!("MODE button=pressed");
    }
    if HELD.swap(false, Ordering::Relaxed) {
        println!("MODE button=held action=\"release it within 10 s to restart into setup mode\"");
    }
    if TOO_LONG.swap(false, Ordering::Relaxed) {
        println!("MODE button=held_too_long action=none");
    }
    if RESTART.swap(false, Ordering::Relaxed) {
        reboot_into_setup(nvs, Entry::Button);
    }
}

/// Start watching the button. In node mode a 3 to 10 s hold asks for setup mode (acted on by
/// [`button_service`] after the release); in setup mode each press is recorded for
/// [`button_pressed_at`], and the setup worker is watched for a hang ([`note_poll`]). Costs
/// one `esp_timer` (no task, no stack of its own); its callback runs on ESP-IDF's timer task
/// and only reads the pin and updates atomics: no lock, no allocation, no printing.
pub fn watch_button(setup_mode: bool) -> Result<()> {
    SETUP_MODE.store(setup_mode, Ordering::Relaxed);
    unsafe extern "C" fn sample(_arg: *mut core::ffi::c_void) {
        // SAFETY: reading an input level has no preconditions.
        let down = unsafe { sys::gpio_get_level(BOOT_PIN) } == 0;
        let setup_mode = SETUP_MODE.load(Ordering::Relaxed);
        // A setup worker that stopped returning from `poll` trips neither the crash count nor
        // the idle return (which it performs itself): restart by abort, which the crash count
        // sees as a panic.
        let polled = POLL_AT.load(Ordering::Relaxed);
        if setup_mode
            && polled != 0
            && worker_stalled(Duration::from_millis(u64::from(polled - 1) * 100), now())
        {
            // SAFETY: a NUL-terminated message; does not return.
            unsafe { sys::esp_system_abort(c"setup worker stopped returning from poll".as_ptr()) };
        }
        let mut button = Button::from_bits(BUTTON.load(Ordering::Relaxed));
        let event = button.sample(down, now(), setup_mode);
        BUTTON.store(button.bits(), Ordering::Relaxed);
        match event {
            ButtonEvent::Nothing => {}
            ButtonEvent::Pressed => {
                note_press_now();
                PRESS_SEEN.store(true, Ordering::Relaxed);
            }
            ButtonEvent::Held => HELD.store(true, Ordering::Relaxed),
            ButtonEvent::TooLong => TOO_LONG.store(true, Ordering::Relaxed),
            ButtonEvent::Restart => RESTART.store(true, Ordering::Relaxed),
        }
    }
    // SAFETY: GPIO0 exists on this chip; the timer arguments live for the call, the callback
    // has the required signature and the handle is never deleted.
    unsafe {
        sys::esp!(sys::gpio_set_direction(
            BOOT_PIN,
            sys::gpio_mode_t_GPIO_MODE_INPUT
        ))?;
        sys::esp!(sys::gpio_set_pull_mode(
            BOOT_PIN,
            sys::gpio_pull_mode_t_GPIO_PULLUP_ONLY
        ))?;
        let args = sys::esp_timer_create_args_t {
            callback: Some(sample),
            arg: core::ptr::null_mut(),
            dispatch_method: sys::esp_timer_dispatch_t_ESP_TIMER_TASK,
            name: c"boot_button".as_ptr(),
            skip_unhandled_events: true,
        };
        let mut timer: sys::esp_timer_handle_t = core::ptr::null_mut();
        sys::esp!(sys::esp_timer_create(&args, &mut timer))?;
        sys::esp!(sys::esp_timer_start_periodic(timer, SAMPLE_US))?;
    }
    Ok(())
}
