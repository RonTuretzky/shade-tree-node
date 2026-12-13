//! The multicell console on UART0 (115200): per-lane settings and a status line per lane.
//!
//! Commands (one per line):
//!   lane <n> set <key> <value>   store a lane setting (applies at the next boot)
//!   lane <n> get <key>           secrets (`slash_key`) print only their length
//!   lane <n> unset <key>
//!   lane <n> drain on|off        ask clients to prefer other nodes (not stored)
//!   lane <n> refresh [deflate|identity]
//!   status                       one line per lane: modem, link, interface, address, onion,
//!                                mode, published, tunnels
//!   heap | heap-regions | reboot | help
//!
//! Its own module rather than `platform::console_start`, so that the single-node console (Wi-Fi
//! and setup commands, one namespace) stays exactly as it is in the other builds.

use std::io::BufRead;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use esp_idf_svc::hal::task::thread::ThreadSpawnConfiguration;
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use esp_idf_svc::sys;
use shadenet_lanes::console::words_then_rest;
use shadenet_lanes::settings::{
    cell_plan, mode, parse_lane, settable, CellPlan, LANES, MODEMS, NAMESPACES, SECRET_KEYS,
};

use super::store::{view, Store};
use super::{cell, node};
use crate::platform;

const STACK: usize = 6144;
const HELP: &str = "commands: lane <n> set <key> <value> | lane <n> get <key> | lane <n> unset <key> | lane <n> drain on|off | lane <n> refresh [deflate|identity] | status | heap | heap-regions | reboot | help (lanes 0=uart 1=usb; settings apply at the next boot)";

pub fn start(nvs: EspDefaultNvsPartition) -> Result<()> {
    // As platform.rs does for UART0: without the driver reads never block.
    // SAFETY: plain driver installation on the console UART.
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
    let previous = ThreadSpawnConfiguration::get().unwrap_or_default();
    ThreadSpawnConfiguration {
        name: Some(c"console"),
        stack_size: STACK,
        priority: 2,
        ..Default::default()
    }
    .set()?;
    let spawned = std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(move || run(nvs));
    previous.set()?;
    spawned.context("spawn console thread")?;
    println!("CONSOLE ready {HELP}");
    Ok(())
}

fn run(nvs: EspDefaultNvsPartition) {
    let stdin = std::io::stdin();
    let mut line = String::with_capacity(128);
    loop {
        line.clear();
        match stdin.lock().read_line(&mut line) {
            Ok(n) if n > 0 => {}
            _ => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        }
        let command = line.trim();
        if command.is_empty() {
            continue;
        }
        if let Err(error) = command_line(command, &nvs) {
            println!("CONSOLE error msg=\"{error:#}\"");
        }
    }
}

fn command_line(command: &str, nvs: &EspDefaultNvsPartition) -> Result<()> {
    #[cfg(feature = "ksj-timer")]
    if command == "KEY" {
        crate::ksj::key();
        return Ok(());
    }
    let mut words = command.split_whitespace();
    match words.next().unwrap_or("") {
        "lane" => {
            let n = words
                .next()
                .and_then(parse_lane)
                .ok_or_else(|| anyhow!("usage: lane <0..{}> ...", LANES - 1))?;
            lane_command(n, command, words, nvs)
        }
        "set" | "get" | "unset" => bail!("settings are per lane: lane <n> {command}"),
        "status" => {
            for n in 0..LANES {
                println!("CONSOLE ok cmd=status {}", status_line(n, nvs));
            }
            Ok(())
        }
        "heap" => {
            println!(
                "CONSOLE ok cmd=heap free={} internal_free={} psram_free={} largest={} internal_largest={} min_free={} console_stack_hwm={}",
                platform::heap_free(),
                super::internal_free(),
                super::psram_free(),
                platform::heap_largest(),
                super::internal_largest(),
                platform::heap_min_free(),
                platform::stack_high_water()
            );
            Ok(())
        }
        "heap-regions" => {
            // SAFETY: prints ESP-IDF's per-region summary.
            unsafe { sys::heap_caps_print_heap_info(sys::MALLOC_CAP_DEFAULT) };
            println!("CONSOLE ok cmd=heap-regions");
            Ok(())
        }
        "reboot" => {
            println!("CONSOLE ok cmd=reboot");
            std::thread::sleep(Duration::from_millis(200));
            platform::reboot();
        }
        "help" => {
            println!("CONSOLE ok cmd=help {HELP}");
            Ok(())
        }
        other => bail!("unknown command {other:?}; {HELP}"),
    }
}

fn lane_command<'a>(
    n: usize,
    command: &str,
    mut words: impl Iterator<Item = &'a str>,
    nvs: &EspDefaultNvsPartition,
) -> Result<()> {
    let verb = words.next().unwrap_or("");
    match verb {
        "set" => {
            // `lane <n> set <key>`, then everything after the key as typed (a list may contain
            // spaces after commas); any run of whitespace between the fixed words is one gap.
            let ([.., key], value) = words_then_rest::<4>(command)
                .filter(|(_, value)| !value.is_empty())
                .ok_or_else(|| anyhow!("usage: lane <n> set <key> <value>"))?;
            ensure!(settable(key), "unknown setting {key:?}");
            Store::open(nvs, n)?.set(key, value)?;
            println!(
                "CONSOLE ok cmd=set lane={n} namespace={} key={key} len={} applies=next_boot",
                NAMESPACES[n],
                value.len()
            );
        }
        "get" => {
            let key = words.next().ok_or_else(|| anyhow!("usage: lane <n> get <key>"))?;
            ensure!(settable(key), "unknown setting {key:?}");
            match Store::open(nvs, n)?.text(key) {
                Some(v) if SECRET_KEYS.contains(&key) => {
                    println!("CONSOLE ok cmd=get lane={n} key={key} set=1 len={}", v.len())
                }
                Some(v) => println!("CONSOLE ok cmd=get lane={n} key={key} value={v}"),
                None => println!("CONSOLE ok cmd=get lane={n} key={key} unset=1"),
            }
        }
        "unset" => {
            let key = words.next().ok_or_else(|| anyhow!("usage: lane <n> unset <key>"))?;
            ensure!(settable(key), "unknown setting {key:?}");
            let removed = Store::open(nvs, n)?.remove(key)?;
            println!("CONSOLE ok cmd=unset lane={n} key={key} removed={}", removed as u8);
        }
        "drain" => {
            let on = match words.next() {
                Some("on") => true,
                Some("off") => false,
                _ => bail!("usage: lane <n> drain on|off"),
            };
            node::DRAIN[n].store(on, Relaxed);
            println!("CONSOLE ok cmd=drain lane={n} on={}", on as u8);
        }
        "refresh" => {
            let (m, name) = match words.next() {
                None => (platform::REFRESH_AUTO, "auto"),
                Some("deflate") => (platform::REFRESH_DEFLATE, "deflate"),
                Some("identity") => (platform::REFRESH_IDENTITY, "identity"),
                _ => bail!("usage: lane <n> refresh [deflate|identity]"),
            };
            node::REFRESH[n].store(m, Relaxed);
            println!("CONSOLE ok cmd=refresh lane={n} mode={name}");
        }
        _ => bail!("usage: lane <n> set|get|unset|drain|refresh ..."),
    }
    Ok(())
}

/// Stored and live values only; nothing heavy on this 6 KB thread.
fn status_line(n: usize, nvs: &EspDefaultNvsPartition) -> String {
    let modem = MODEMS[n];
    let v = view(n);
    let (iface, ip, dns) = match cell::via(modem) {
        Ok(via) => (
            via.ifname,
            via.addr.to_string(),
            via.dns
                .iter()
                .map(|d| d.to_string())
                .collect::<Vec<_>>()
                .join(","),
        ),
        Err(_) => ("none".into(), "none".into(), "none".into()),
    };
    let (cell_setting, mode_setting) = match Store::open(nvs, n) {
        Ok(store) => {
            let get = |k: &str| store.text(k);
            let plan = match cell_plan(n, &get) {
                CellPlan::Off => "off",
                CellPlan::Start(_) => "on",
                CellPlan::Refused(_) => "refused",
            };
            (plan, mode(&get).mode.name())
        }
        Err(_) => ("unreadable", "unknown"),
    };
    format!(
        "lane={n} modem={} cell_setting={cell_setting} cell={} redials={} iface={iface} ip={ip} dns={dns} phase={} mode={} next_boot_mode={mode_setting} onion={} published={} tunnels={} link_losses={} address_changes={} {}{}",
        modem.name(),
        cell::state(modem),
        cell::redials(modem),
        v.phase,
        v.mode,
        v.onion.as_deref().unwrap_or("none"),
        v.published as u8,
        v.tunnels,
        v.link_losses,
        v.address_changes,
        v.operator.as_deref().unwrap_or("operator=none"),
        v.note.as_deref().map_or(String::new(), |n| format!(" note=\"{n}\"")),
    )
}
