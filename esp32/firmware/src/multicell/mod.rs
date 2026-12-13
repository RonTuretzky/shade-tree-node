//! The multicell firmware (`--features multicell`, LILYGO T-SIM7670G-S3): one ShadeNet node
//! per cellular modem, each node's traffic through its own modem only. See MULTICELL.md.
//!
//! Boot:
//!   1. chip, heap (internal and PSRAM), the default event loop, NVS, the console (UART0);
//!   2. per lane, its settings (`shadenet_lanes::settings`): start its modem if `cell=on` and
//!      the parameters are valid (C component, returns at once);
//!   3. per started lane, a thread of its own (32 KB stack) that waits for its link, sets the
//!      clock through that link if no lane has yet, then runs the lane's node
//!      (`node::run`), which does not return;
//!   4. the main task idles (the console runs on its own thread).
//!
//! Lanes share nothing that carries traffic: each has its own netif, its own bound sockets and
//! resolver, its own Tor (identity, guard seed, directory scratch half) and its own node
//! (spent set, sessions, settings namespace). A lane whose modem is down has a node that
//! fails every dial until its own modem is back; nothing falls back to the other modem and no
//! lane restarts the board.

mod cell;
mod console;
mod http;
mod node;
mod sntp;
mod store;

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use anyhow::Result;
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::task::thread::ThreadSpawnConfiguration;
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use esp_idf_svc::sys;
use microtor::net::Lane;
use shadenet_lanes::link::{LinkEvent, LinkWatch};
use shadenet_lanes::settings::{cell_plan, mode, CellPlan, Mode, LANES, MODEMS, NAMESPACES};

use crate::platform;
use store::{update, Store};

/// A lane thread's stack: the single-node firmware ran its loop on the 32 KB main task.
const LANE_STACK: usize = 32 * 1024;
const CLOCK_RETRY: Duration = Duration::from_secs(30);

pub fn internal_free() -> usize {
    // SAFETY: no preconditions.
    unsafe { sys::heap_caps_get_free_size(sys::MALLOC_CAP_INTERNAL) }
}

pub fn internal_largest() -> usize {
    // SAFETY: no preconditions.
    unsafe { sys::heap_caps_get_largest_free_block(sys::MALLOC_CAP_INTERNAL) }
}

pub fn psram_free() -> usize {
    // SAFETY: no preconditions.
    unsafe { sys::heap_caps_get_free_size(sys::MALLOC_CAP_SPIRAM) }
}

/// Called when lane `index`'s link comes up or back with `addr`. When a netif's address goes
/// away, lwIP aborts every TCP connection whose local address is that address, whichever netif
/// it is bound to (`tcp_netif_ip_addr_changed`). Two carriers can hand out the same private
/// address, and then one lane's link drop also resets the other lane's connections. Nothing
/// here can prevent it; say so once per link-up.
pub fn warn_if_address_shared(index: usize, addr: Ipv4Addr) {
    for other in (0..LANES).filter(|&other| other != index) {
        if cell::via(MODEMS[other]).is_ok_and(|via| via.addr == addr) {
            println!(
                "LANE lane={index} warning=\"address {addr} is also lane {other}'s: a link drop on either lane resets both lanes' TCP connections\""
            );
        }
    }
}

fn log_memory(tag: &str) {
    println!(
        "HEAP tag={tag} free={} internal_free={} internal_largest={} psram_free={} largest={} min_free={}",
        platform::heap_free(),
        internal_free(),
        internal_largest(),
        psram_free(),
        platform::heap_largest(),
        platform::heap_min_free()
    );
}

pub fn run() -> Result<()> {
    println!(
        "BOOT firmware={} version={} profile={} opt_level={} multicell=1 board=lilygo-t-sim7670g-s3 wifi=off lanes={LANES}",
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        env!("FW_PROFILE"),
        env!("FW_OPT_LEVEL"),
    );
    platform::log_chip_info();
    log_memory("boot");
    // The default event loop: the modem drivers and esp_netif post to it for the life of the
    // firmware. Leaked on purpose: `run` returns once the lane threads are spawned, and
    // dropping the last handle (esp-idf-svc 0.54) calls esp_event_loop_delete_default(), after
    // which iot_eth_start's event post fails (the USB lane never comes up) and the PPP and IP
    // events esp_modem and esp_netif rely on are lost.
    std::mem::forget(EspSystemEventLoop::take()?);
    // Not leaked: the console thread and each lane's `Store` hold clones, and NvsDefault's
    // drop does not deinitialise NVS anyway.
    let nvs = EspDefaultNvsPartition::take()?;
    #[cfg(feature = "ksj-timer")]
    crate::ksj::start();
    console::start(nvs.clone())?;
    log_memory("after_console");

    // Process-wide settings both nodes share (microtor keeps these in statics).
    if microtor::crypto::aes_ctr_backend_works(platform::aes_ctr_hw) {
        #[cfg(esp_idf_soc_aes_support_dma)]
        microtor::crypto::set_aes_ctr_backend_restoring(platform::aes_ctr_hw);
        #[cfg(not(esp_idf_soc_aes_support_dma))]
        microtor::crypto::set_aes_ctr_backend(platform::aes_ctr_hw);
    } else {
        log::error!("AES accelerator failed its self-test; relay cells use software AES");
    }
    // No heap gauges (`microtor::rt::set_free_heap`/`set_largest_free`) on purpose. With a
    // gauge, a job's wait for memory (`make_room*`) pauses every tunnel in the process, i.e.
    // both lanes', for up to 6 s whenever any tunnel moved data in the last 2 s; without one
    // microtor treats memory as plentiful, as on a desktop, and never pauses. malloc()'s view
    // (internal + PSRAM, megabytes free) would say nothing about the internal RAM that can
    // actually run short here anyway. HEAP and LANE_STATUS lines report internal RAM and
    // PSRAM through the platform functions directly.

    let started_at = Instant::now();
    let mut running = Vec::new();
    for lane in 0..LANES {
        let modem = MODEMS[lane];
        let store = match Store::open(&nvs, lane) {
            Ok(s) => s,
            Err(error) => {
                println!("LANE lane={lane} state=refused reason=\"{error:#}\"");
                continue;
            }
        };
        let get = |k: &str| store.text(k);
        let decision = mode(&get);
        match cell_plan(lane, &get) {
            CellPlan::Off => {
                println!(
                    "LANE lane={lane} modem={} namespace={} state=off hint=\"lane {lane} set cell on; lane {lane} set apn <apn>\"",
                    modem.name(),
                    NAMESPACES[lane]
                );
                update(lane, |v| v.phase = "off");
            }
            CellPlan::Refused(reason) => {
                println!("LANE lane={lane} modem={} state=refused reason=\"{reason}\"", modem.name());
                update(lane, |v| {
                    v.phase = "refused";
                    v.note = Some(reason);
                });
            }
            CellPlan::Start(config) => match cell::start(&config) {
                Ok(()) => {
                    println!(
                        "LANE lane={lane} modem={} namespace={} state=modem_starting mode={}",
                        modem.name(),
                        NAMESPACES[lane],
                        decision.mode.name()
                    );
                    update(lane, |v| {
                        v.phase = "waiting_link";
                        v.mode = decision.mode.name();
                    });
                    running.push((lane, store, decision));
                }
                Err(error) => {
                    println!("LANE lane={lane} modem={} state=start_failed msg=\"{error:#}\"", modem.name());
                    update(lane, |v| {
                        v.phase = "refused";
                        v.note = Some(format!("{error:#}"));
                    });
                }
            },
        }
    }
    log_memory("modems_started");

    for (lane, store, decision) in running {
        let previous = ThreadSpawnConfiguration::get().unwrap_or_default();
        ThreadSpawnConfiguration {
            name: Some(if lane == 0 { c"lane0" } else { c"lane1" }),
            stack_size: LANE_STACK,
            priority: 5,
            ..Default::default()
        }
        .set()?;
        let spawned = std::thread::Builder::new()
            .stack_size(LANE_STACK)
            .spawn(move || lane_main(lane, store, decision, started_at));
        previous.set()?;
        if let Err(error) = spawned {
            // One lane that cannot start its thread does not stop the other.
            println!("LANE lane={lane} state=thread_failed msg=\"{error}\"");
            update(lane, |v| v.phase = "stopped");
        }
    }
    log_memory("lanes_started");
    println!("DONE multicell=1");
    Ok(())
}

/// One lane, start to end, on its own thread.
fn lane_main(index: usize, store: Store, decision: shadenet_lanes::settings::ModeDecision, started_at: Instant) {
    // The small-device limits are per thread in microtor, as are the heavy-job and
    // background-job slots: this lane's jobs take turns with each other only, never with the
    // other lane's.
    microtor::rt::set_limits(microtor::rt::Limits::SMALL);
    let modem = MODEMS[index];
    let lane = Lane::bound(&format!("lane{index}-{}", modem.name()), move || cell::via(modem));
    let mut watch = LinkWatch::new();

    // 1. The lane's own link. Nothing of this lane happens before it.
    let mut waited = Instant::now();
    loop {
        let addr = cell::via(modem).ok().map(|v| v.addr);
        if let LinkEvent::FirstUp(addr) = watch.sample(addr, started_at.elapsed()) {
            let via = cell::via(modem);
            println!(
                "LANE lane={index} link=up ip={addr} iface={} dns={}",
                via.as_ref().map_or("?".into(), |v| v.ifname.clone()),
                via.as_ref().map_or("?".into(), |v| format!("{:?}", v.dns)),
            );
            warn_if_address_shared(index, addr);
            break;
        }
        if waited.elapsed() >= Duration::from_secs(60) {
            waited = Instant::now();
            println!("LANE lane={index} state=waiting_link cell={}", cell::state(modem));
        }
        std::thread::sleep(Duration::from_secs(1));
    }

    // 2. The clock, through this lane, unless another lane already set it.
    update(index, |v| v.phase = "waiting_clock");
    while !sntp::clock_ok() {
        match sntp::sync(&lane) {
            Ok((server, step)) => {
                println!("LANE lane={index} clock=set server={server} step_s={step} unix={}", sntp::now_unix());
            }
            Err(error) => {
                println!("LANE lane={index} clock=failed msg=\"{error}\" retry_s={}", CLOCK_RETRY.as_secs());
                std::thread::sleep(CLOCK_RETRY);
            }
        }
    }

    // 3. The node, unless this lane is set to stop at its modem (`node=off`, first power-on).
    if !shadenet_lanes::settings::node_enabled(&|k: &str| store.text(k)) {
        println!("LANE lane={index} node=off (modem and clock only; lane {index} unset node to run it)");
        update(index, |v| v.phase = "modem_only");
        loop {
            std::thread::sleep(Duration::from_secs(1));
            let addr = cell::via(modem).ok().map(|v| v.addr);
            match watch.sample(addr, started_at.elapsed()) {
                LinkEvent::Steady | LinkEvent::FirstUp(_) => {}
                LinkEvent::Lost => {
                    println!("LANE lane={index} link=lost cell={}", cell::state(modem));
                }
                LinkEvent::Back { addr, changed } => {
                    println!("LANE lane={index} link=back ip={addr} changed={changed}");
                    warn_if_address_shared(index, addr);
                }
            }
            update(index, |v| {
                v.link_losses = watch.losses;
                v.address_changes = watch.changes;
            });
        }
    }
    if decision.mode == Mode::Public {
        println!("LANE lane={index} mode=public (its own operator, Elders and chain settings)");
    }
    let result = node::HalfSectors::new_for(index).and_then(|scratch| {
        node::run(
            node::LaneNode {
                index,
                modem,
                lane,
                store,
                mode: decision,
                scratch,
            },
            watch,
            started_at,
        )
    });
    if let Err(error) = result {
        println!("LANE lane={index} state=stopped msg=\"{error:#}\"");
    }
    update(index, |v| v.phase = "stopped");
    // Park: this lane stays down, the other runs on.
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
