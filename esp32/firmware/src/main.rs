//! ShadeNet Shade Tree node firmware for the ESP32 (ESP-IDF, Rust `std`).
//!
//! Boot sequence:
//!   1. chip + heap report, NVS, serial console, the BOOT button watch;
//!   2. setup mode instead of the rest, when asked for or when the settings are not complete
//!      (`mode.rs`; `setup::run`, which ends with a restart);
//!   3. `bench` feature: scratch-partition self-test, verifier benchmark without the radio;
//!   4. Wi-Fi driver up in station mode (not connected);
//!   5. `bench` feature: one scan, verifier benchmark beside the running radio;
//!   6. connect with the credentials stored in NVS and start SNTP (setup mode after
//!      `mode::UNREACHABLE` without a connection);
//!   7. `DONE` marker, then the node (`node::run`), which runs until power-off.
//!
//! Every machine-readable line starts with an upper-case marker followed by `key=value`
//! pairs; see README.md for the list.
//!
//! With the `multicell` feature (LILYGO T-SIM7670G-S3, see MULTICELL.md) `main` runs
//! `multicell::run` instead: no Wi-Fi and no setup mode, one node per cellular modem.

// The single-node boot path is not called in a multicell build.
#![cfg_attr(feature = "multicell", allow(dead_code, unused_imports))]

mod http;
#[cfg(feature = "ksj-timer")]
mod ksj;
mod mode;
mod node;
mod platform;
mod setup;

#[cfg(feature = "multicell")]
mod multicell;
#[cfg(all(feature = "multicell", not(esp_idf_comp_shadenet_multicell_enabled)))]
compile_error!("the multicell feature needs the modem component: build with tools/build-multicell.sh");
#[cfg(all(
    feature = "multicell",
    any(
        not(esp_idf_spiram),
        not(esp_idf_lwip_ppp_support),
        not(esp_idf_esp_netif_set_dns_per_default_netif),
        not(esp_idf_esp_console_uart)
    )
))]
compile_error!("the multicell feature needs sdkconfig.defaults.multicell: build with tools/build-multicell.sh");

#[cfg(feature = "bench")]
mod bench;
#[cfg(feature = "bench")]
mod rln_verify;

use std::time::Duration;

use anyhow::Result;
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::nvs::EspDefaultNvsPartition;

use platform::WifiStation;

// Counts Rust heap bytes so the benchmarks can attribute a peak to one operation.
#[cfg(feature = "bench")]
#[global_allocator]
static ALLOCATOR: platform::alloc_track::TrackingAllocator =
    platform::alloc_track::TrackingAllocator;

fn main() {
    // Required once: keeps esp-idf-sys runtime patches from being discarded by the linker.
    esp_idf_svc::sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();

    #[cfg(feature = "multicell")]
    let result = multicell::run();
    #[cfg(not(feature = "multicell"))]
    let result = run();
    if let Err(error) = result {
        println!("FATAL msg=\"{error:#}\"");
    }
    // Returning from `main` would end the main task; stay up so the console keeps working.
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

fn run() -> Result<()> {
    println!(
        "BOOT firmware={} version={} profile={} opt_level={} bench={}",
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        env!("FW_PROFILE"),
        env!("FW_OPT_LEVEL"),
        cfg!(feature = "bench") as u8,
    );
    platform::log_chip_info();
    platform::log_heap("boot");
    let crashes = mode::setup_crash_count();

    let peripherals = Peripherals::take()?;
    let sysloop = EspSystemEventLoop::take()?;
    platform::log_heap("after_event_loop");
    let nvs = EspDefaultNvsPartition::take()?;
    platform::log_heap("after_nvs");
    platform::console_start(nvs.clone())?;
    platform::log_heap("after_console");

    let unserved = mode::unserved(&nvs);
    let (marker, set_up, boot) = boot_mode(&nvs, crashes, unserved);
    if let mode::BootMode::Setup { reason, pressed } = boot {
        mode::note_boot(true, crashes);
        if set_up {
            // Only a set-up board can give up on setup mode, so only its starts are counted.
            mode::starting(&nvs, unserved);
        }
        if pressed {
            // The hold that asked for this boot is proof of presence, like a press now.
            mode::note_press_now();
        }
        if let Err(error) = mode::watch_button(true) {
            println!("MODE warning=\"BOOT button not watched: {error:#}\"");
        }
        println!("MODE mode=setup reason={reason:?}");
        // Does not return unless setup mode cannot serve.
        let result = setup::run(peripherals.modem, sysloop, nvs.clone(), reason);
        println!(
            "FATAL msg=\"setup mode cannot serve: {:#}\"",
            result.err().unwrap_or_else(|| anyhow::anyhow!("?"))
        );
        if shadenode_setup::setup_needed_by(|key| setting(&nvs, key)).is_none() {
            // Set up already: run as a node rather than sit deaf.
            let _ = mode::clear(&nvs);
            println!("MODE next=node reason=setup_failed rebooting=1");
            std::thread::sleep(Duration::from_secs(5));
            platform::reboot();
        }
        // Not set up: it cannot be a node. Try again in a minute (the console works
        // meanwhile, for repair).
        println!("MODE next=setup reason=retry rebooting_in_s=60");
        std::thread::sleep(Duration::from_secs(60));
        platform::reboot();
    }
    mode::note_boot(false, 0);
    if marker || unserved > 0 {
        // Setup mode gave up on itself (crashes, or starts that never served), or was left
        // by hand: run as a node from now on.
        match mode::clear(&nvs) {
            Ok(()) if marker => println!(
                "MODE setup_marker=cleared setup_crashes={crashes} setup_unserved={unserved}"
            ),
            Ok(()) => {}
            Err(error) => println!("MODE warning=\"setup marker not cleared: {error:#}\""),
        }
    }
    // The node must not depend on the button.
    if let Err(error) = mode::watch_button(false) {
        println!("MODE warning=\"BOOT button not watched: {error:#}\"");
    }
    println!("MODE mode=node");
    operator_check(&nvs);
    // Setup mode can restart independently. Only offer timers in node mode.
    #[cfg(feature = "ksj-timer")]
    ksj::start();

    #[cfg(feature = "bench")]
    {
        thread_exit_exercise();
        scratch_self_test();
        report("bench pre_wifi", bench::run("pre_wifi"));
        platform::log_heap("after_bench_pre_wifi");
    }

    // The heap the node lives in: Wi-Fi driver initialised and started, station mode.
    let before_wifi = platform::heap_free();
    let mut wifi = WifiStation::start(peripherals.modem, sysloop, nvs.clone())?;
    println!(
        "WIFI state=started mode=sta connected=0 heap_cost={} free={} largest={} min_free={}",
        before_wifi.saturating_sub(platform::heap_free()),
        platform::heap_free(),
        platform::heap_largest(),
        platform::heap_min_free(),
    );

    #[cfg(feature = "bench")]
    {
        match wifi.scan() {
            Ok(scan) => println!(
                "WIFI state=scanned aps={} strongest_rssi={} free={} largest={} min_free={}",
                scan.access_points,
                scan.strongest_rssi
                    .map_or("none".to_string(), |rssi| rssi.to_string()),
                platform::heap_free(),
                platform::heap_largest(),
                platform::heap_min_free(),
            ),
            Err(error) => println!("WIFI state=scan_failed msg=\"{error:#}\""),
        }
        report("bench wifi_started", bench::run("wifi_started"));
        platform::log_heap("after_bench_wifi_started");
    }

    // Kept alive for as long as the node runs; dropping it stops SNTP.
    let mut _sntp = None;
    let credentials = platform::wifi_credentials_load(&nvs)?;
    let provisioned = credentials.is_some();
    match credentials {
        None => println!(
            "WIFI state=no_credentials action=skipping_connect hint=\"send: wifi <ssid> <password>\""
        ),
        Some(credentials) => {
            // An association attempt can time out for no better reason than a busy channel;
            // a node with credentials keeps trying instead of sitting dark.
            let mut attempt = 0u32;
            let mut offline = shadenode_setup::device::Offline::default();
            let mut result = wifi.connect(&credentials);
            while let Err(error) = &result {
                attempt += 1;
                println!("WIFI state=connect_failed attempt={attempt} msg=\"{error:#}\"");
                let now = Duration::from_micros(platform::now_us() as u64);
                if offline.check(false, now) && mode::reserve_offline_restart() {
                    mode::reboot_into_setup(&nvs, mode::Entry::Unreachable);
                }
                mode::button_service(&nvs);
                std::thread::sleep(Duration::from_secs(u64::from(attempt.min(6)) * 5));
                result = wifi.reconnect();
            }
            if let Ok(ip) = result {
                println!("WIFI state=connected ip={ip} free={}", platform::heap_free());
                let sntp = platform::sntp_start()?;
                let synced = platform::sntp_wait_synced(&sntp, Duration::from_secs(15));
                println!("SNTP synced={} free={}", synced as u8, platform::heap_free());
                _sntp = Some(sntp);
            }
        }
    }

    println!(
        "STACK main_free_min={} idle0_free_min={} idle1_free_min={}",
        platform::stack_high_water(),
        platform::idle_stack_high_water(0),
        platform::idle_stack_high_water(1),
    );
    platform::log_heap("done");
    println!("DONE connected={}", wifi.is_up() as u8);

    #[cfg(feature = "bench")]
    platform::thread_leak_report();
    // Only a board with no credentials waits here. One whose network went away again during
    // the SNTP wait starts the node, whose loop reconnects (it used to wait here for good).
    if !provisioned {
        println!("NODE state=waiting reason=no_network hint=\"send: wifi <ssid> <password>\"");
        idle_forever(wifi, &nvs);
    }
    // Does not return while the node is up: `wifi` and `_sntp` stop when dropped.
    node::run(node::Platform {
        wifi,
        nvs,
        scratch: platform::Scratch::open()?,
    })
}

/// This boot's mode: a stored request for setup mode (`mode.rs`), settings that are not
/// complete enough for a node (`shadenode_setup::setup_needed_by`), and setup-mode crashes in a
/// row and setup-mode starts that never served; the decision itself is
/// `shadenode_setup::device::boot_mode`. Also says whether a marker is stored and whether the
/// board is set up.
fn boot_mode(
    nvs: &EspDefaultNvsPartition,
    crashes: u32,
    unserved: u32,
) -> (bool, bool, mode::BootMode) {
    let marker = mode::marker(nvs);
    if let Err(error) = &marker {
        println!("MODE warning=\"setup marker unreadable: {error}\"");
    }
    let needed = shadenode_setup::setup_needed_by(|key| setting(nvs, key));
    if let Some(needed) = &needed {
        println!("MODE setup_needed={needed:?}");
    }
    let stored = !matches!(marker, Ok(None));
    let set_up = needed.is_none();
    let marker = marker.as_ref().map(|m| m.as_deref()).map_err(Clone::clone);
    let mode = shadenode_setup::device::boot_mode(marker, needed, crashes, unserved);
    (stored, set_up, mode)
}

/// One setting as `Platform::get` reads it: absent and empty are both `None`.
fn setting(nvs: &EspDefaultNvsPartition, key: &str) -> Result<Option<String>, String> {
    let store = esp_idf_svc::nvs::EspNvs::new(nvs.clone(), platform::NVS_NAMESPACE, true)
        .map_err(|e| e.to_string())?;
    let Some(len) = store.str_len(key).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let mut buf = vec![0u8; len + 1];
    Ok(store
        .get_str(key, &mut buf)
        .map_err(|e| e.to_string())?
        .filter(|v| !v.is_empty())
        .map(str::to_owned))
}

/// Whether the stored operator authorization is this board's: the stored `operator_sig` must
/// recover the stored `operator` for this board's onion. Worked out once here, on the main
/// task (the console thread's stack is too small for it), for the console's `status`. A bad
/// one is said loudly; what the node announces does not change.
fn operator_check(nvs: &EspDefaultNvsPartition) {
    use shadenode_setup::operator::{check, SigCheck};
    let onion = match node::identity_onion(nvs) {
        Ok(onion) => onion,
        Err(error) => {
            println!("NODE warning=\"onion unreadable: {error:#}\"");
            return;
        }
    };
    let _ = platform::ONION.set(onion.clone());
    let operator = setting(nvs, "operator").ok().flatten();
    let signature = setting(nvs, "operator_sig").ok().flatten();
    let result = check(&onion, operator.as_deref(), signature.as_deref());
    let shown = operator.as_deref().map_or("none".to_string(), |o| {
        shadenode_setup::checksum_address(o.trim())
    });
    let line = format!("operator={shown} operator_sig={}", result.as_str());
    println!("NODE {line}");
    if result == SigCheck::Bad {
        println!(
            "NODE warning=\"operator_sig does not match operator for this onion; Elders that admit by stake will not count this node as that operator\""
        );
    }
    let _ = platform::OPERATOR.set(line);
}

/// No network: keep the radio and the console alive so credentials can be entered.
fn idle_forever(_wifi: WifiStation, nvs: &EspDefaultNvsPartition) -> ! {
    loop {
        mode::button_service(nvs);
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(feature = "bench")]
fn report(what: &str, result: Result<()>) {
    if let Err(error) = result {
        println!("FAIL what=\"{what}\" msg=\"{error:#}\"");
    }
}

#[cfg(feature = "bench")]
fn scratch_self_test() {
    let result = platform::Scratch::open().and_then(|mut scratch| {
        let test = scratch.self_test()?;
        println!(
            "SCRATCH ok=1 address={:#x} len={} test_bytes={} erase_ms={:.1} write_ms={:.1} read_ms={:.1}",
            scratch.address(),
            scratch.len(),
            test.bytes,
            test.erase_ms,
            test.write_ms,
            test.read_ms,
        );
        Ok(())
    });
    report("scratch self-test", result);
}

/// Spawn and join one `std::thread` that uses a thread-local with a destructor, so the stack
/// high-water marks printed at the end include whatever thread teardown costs (on ESP-IDF part
/// of it can run on the idle task).
#[cfg(feature = "bench")]
fn thread_exit_exercise() {
    use std::cell::RefCell;
    thread_local!(static SCRATCHPAD: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) });

    let before = platform::heap_free();
    let spawned = std::thread::Builder::new().stack_size(4096).spawn(|| {
        SCRATCHPAD.with(|pad| pad.borrow_mut().extend_from_slice(&[0xA5; 64]));
        platform::stack_high_water()
    });
    let joined = spawned.map_err(anyhow::Error::from).and_then(|handle| {
        handle
            .join()
            .map_err(|_| anyhow::anyhow!("thread panicked"))
    });
    // Give the idle task a moment to reclaim the finished thread's stack.
    std::thread::sleep(Duration::from_millis(50));
    match joined {
        Ok(stack_free_min) => println!(
            "THREAD ok=1 stack_size=4096 stack_free_min={stack_free_min} heap_not_returned={}",
            before.saturating_sub(platform::heap_free())
        ),
        Err(error) => println!("FAIL what=\"thread exercise\" msg=\"{error:#}\""),
    }
}
