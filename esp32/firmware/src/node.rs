//! The node on the device: the portable `microtor` + `shadenode` stack on ESP-IDF.
//!
//! Everything protocol-related lives in the portable crates and runs unchanged on a desktop
//! (`../crates/host`). This file supplies what a desktop gets for free: persistent keys in
//! NVS, the raw flash partition as scratch storage for directory refreshes, settings from the
//! serial console, and a status line with the numbers that matter on a device this small.

use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use esp_idf_svc::nvs::{EspDefaultNvsPartition, EspNvs, NvsDefault};
use microtor::circuit::turn;
use microtor::hs::{OnionService, RefreshMode, ServiceConfig};
use microtor::hsdesc::parse_onion;
use microtor::netdir::now_unix;
use microtor::rt::{set_limits, Executor, Limits};
use microtor::tor::Tor;
use shadenode::canary::{CanaryConfig, DEFAULT_URLS};
use shadenode::chain::{ChainConfig, Http};
use shadenode::heartbeat::HeartbeatConfig;
use shadenode::node::{Node, NodeConfig};

use crate::platform;

/// How often the staking contract's root is read. The `finalized` tag only moves once per
/// beacon epoch (6.4 minutes), so this is frequent enough and keeps TLS handshakes rare.
const ROOT_POLL: Duration = Duration::from_secs(120);

const STATUS_EVERY: Duration = Duration::from_secs(30);

/// The `scratch` partition as raw sectors for [`microtor::netdir::SectorScratch`], which
/// erases a sector only as it reaches it and starts each refresh where the last one stopped,
/// so the writes spread round the whole partition.
struct FlashSectors(platform::Scratch);

fn flash_error<E>(_: E) -> microtor::Error {
    microtor::Error::Io(std::io::ErrorKind::Other)
}

impl microtor::netdir::Sectors for FlashSectors {
    fn size(&self) -> usize {
        self.0.len()
    }

    fn erase_sector(&mut self, offset: usize) -> microtor::Result<()> {
        self.0
            .erase_range(offset, microtor::netdir::SECTOR)
            .map_err(flash_error)
    }

    fn write(&mut self, offset: usize, data: &[u8]) -> microtor::Result<()> {
        self.0.write(offset, data).map_err(flash_error)
    }

    fn read(&self, offset: usize, buf: &mut [u8]) -> microtor::Result<()> {
        self.0.read(offset, buf).map_err(flash_error)
    }
}

/// Settings and keys in the `shadenet` NVS namespace.
struct Store(EspNvs<NvsDefault>);

impl Store {
    fn open(nvs: &EspDefaultNvsPartition) -> Result<Self> {
        Ok(Self(
            EspNvs::new(nvs.clone(), platform::NVS_NAMESPACE, true)
                .context("open NVS namespace")?,
        ))
    }

    /// A 32-byte secret, created from the hardware RNG on first use.
    fn seed(&self, key: &str) -> Result<[u8; 32]> {
        let mut buf = [0u8; 32];
        if let Some(found) = self.0.get_blob(key, &mut buf)? {
            if found.len() == 32 {
                return Ok(buf);
            }
        }
        let seed: [u8; 32] = microtor::crypto::rand_array();
        self.0.set_blob(key, &seed)?;
        Ok(seed)
    }

    fn text(&self, key: &str) -> Option<String> {
        let len = self.0.str_len(key).ok().flatten()?;
        let mut buf = vec![0u8; len + 1];
        self.0
            .get_str(key, &mut buf)
            .ok()
            .flatten()
            .map(str::to_owned)
            .filter(|s| !s.is_empty())
    }

    fn list(&self, key: &str) -> Vec<String> {
        self.text(key)
            .map(|text| {
                text.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn number(&self, key: &str) -> Option<u64> {
        self.text(key)?.trim().parse().ok()
    }
}

/// The onion address this node publishes, from its identity seed (made now if there is none,
/// exactly as [`run`] would make it). Setup mode signs the operator authorization for it.
pub fn identity_onion(nvs: &EspDefaultNvsPartition) -> Result<String> {
    let seed = Store::open(nvs)?.seed("id_seed")?;
    Ok(microtor::hsdesc::onion_address(
        &microtor::crypto::EdExpanded::from_seed(&seed).public,
    ))
}

pub struct Platform {
    pub wifi: platform::WifiStation,
    pub nvs: EspDefaultNvsPartition,
    pub scratch: platform::Scratch,
}

/// Run the node. Only returns on a configuration error; the caller keeps the radio alive.
pub fn run(mut platform: Platform) -> Result<()> {
    // Relay-cell AES on the accelerator: first, before any circuit exists, and only if it
    // reproduces the NIST examples. A wrong keystream would break every circuit with
    // nothing in the log to say why.
    if microtor::crypto::aes_ctr_backend_works(platform::aes_ctr_hw) {
        // A DMA AES driver (the S3's, GDMA) can fail after it has changed the cell: see
        // `microtor::crypto::AesCtrBackend`. The ESP32's fails only before touching it.
        #[cfg(esp_idf_soc_aes_support_dma)]
        microtor::crypto::set_aes_ctr_backend_restoring(platform::aes_ctr_hw);
        #[cfg(not(esp_idf_soc_aes_support_dma))]
        microtor::crypto::set_aes_ctr_backend(platform::aes_ctr_hw);
    } else {
        log::error!("AES accelerator failed its self-test; relay cells use software AES");
    }
    // Jobs that need a lot of heap at once wait for it (`microtor::rt::make_room`).
    microtor::rt::set_free_heap(platform::heap_free);
    // Allocations too large to risk (a refresh's inflater) check for a block that large first.
    microtor::rt::set_largest_free(platform::heap_largest);
    let store = Store::open(&platform.nvs)?;
    set_limits(Limits::SMALL);

    let mut config = NodeConfig::for_small_device();
    config.spawn = platform::rtos_spawn;
    if let Some(epoch) = store.number("epoch") {
        config.epoch_seconds = epoch.max(1);
    }
    config.members = store.list("members");
    config.extra_roots = store.list("roots");
    if let Some(allow) = store.text("allow") {
        config.allow = allow;
    }
    if let Some(deny) = store.text("deny") {
        config.deny = deny;
    }
    if let Some(bandwidth) = store.number("bandwidth") {
        config.bandwidth = (bandwidth > 0).then_some(bandwidth);
    }
    if let Some(conns) = store.number("conns") {
        config.max_conns = conns.clamp(1, 8) as usize;
    }
    let off = |key: &str| {
        store
            .text(key)
            .is_some_and(|v| matches!(v.trim(), "0" | "off" | "false"))
    };
    let on = |key: &str| {
        store
            .text(key)
            .is_some_and(|v| matches!(v.trim(), "1" | "on" | "true"))
    };
    config.session_tickets = !off("sessions");
    config.receipts = on("receipts");
    let contract = store
        .text("contract")
        .map(|c| c.trim().to_ascii_lowercase());
    let rpc_urls = store.list("rpc");
    let slash_key = store
        .text("slash_key")
        .and_then(|k| microtor::util::hex_fixed::<32>(k.trim().trim_start_matches("0x")).ok());

    let elders: Vec<[u8; 32]> = store
        .list("elders")
        .iter()
        .filter_map(|onion| parse_onion(onion).ok())
        .collect();

    let identity_seed = store.seed("id_seed")?;
    let guard_seed = store.seed("guard_seed")?;

    let tor = Tor::new(
        Box::new(microtor::netdir::SectorScratch::new(FlashSectors(
            platform.scratch,
        ))),
        guard_seed,
    );
    let service = OnionService::new(
        tor.clone(),
        &identity_seed,
        ServiceConfig {
            intro_points: store
                .number("intro_points")
                .map_or(3, |n| n.clamp(1, 6) as usize),
            max_rendezvous: 4,
            accept_backlog: 4,
            peers: elders.clone(),
        },
    );
    let started = Instant::now();
    let node =
        Node::new(service.clone(), config).map_err(|e| anyhow!("node configuration: {e}"))?;
    let _ = crate::platform::ONION.set(service.onion().to_string());
    let (keygen, shared) = microtor::crypto::x25519_timing(4);
    println!(
        "NODE x25519_keygen_us={} x25519_shared_us={} hop_state_bytes={}",
        keygen.as_micros(),
        shared.as_micros(),
        microtor::cell::HOP_STATE_BYTES
    );
    println!(
        "NODE onion={} epoch_seconds={} roots={} members={} artifact={} key_prepare_ms={}",
        service.onion(),
        node.config().epoch_seconds,
        node.roots().len(),
        node.config().members.len(),
        node.artifact_ids().join(","),
        started.elapsed().as_millis(),
    );
    if node.roots().is_empty() && contract.is_none() {
        println!("NODE warning=\"no accepted roots: every proof will be refused; send: set members <leaf>[,<leaf>...] or set contract/rpc\"");
    }
    platform::log_heap("node_ready");
    node.start();

    let http: std::sync::Arc<dyn Http> = std::sync::Arc::new(crate::http::EspHttp);
    if let Some(contract) = &contract {
        if rpc_urls.is_empty() {
            println!("NODE warning=\"contract is set but rpc is not: on-chain roots are off\"");
        } else {
            println!(
                "NODE chain contract={contract} rpc_endpoints={} slash={}",
                rpc_urls.len(),
                if slash_key.is_some() {
                    "armed"
                } else {
                    "dry-run"
                }
            );
            node.start_chain(ChainConfig {
                http: http.clone(),
                rpc_urls: rpc_urls.clone(),
                contract: contract.clone(),
                block_tag: "finalized".into(),
                poll: ROOT_POLL,
                freshness: Duration::from_secs(node.config().epoch_seconds),
                slash_key,
                tiers: vec![8],
                exclusive: true,
            });
        }
    }
    if on("canary") {
        node.start_canary(CanaryConfig {
            http: http.clone(),
            urls: DEFAULT_URLS.iter().map(|u| u.to_string()).collect(),
            interval: Duration::from_secs(600),
            exclusive: true,
        });
    }

    if !elders.is_empty() {
        let operator = match (store.text("operator"), store.text("operator_sig")) {
            (Some(address), Some(signature)) => Some((address, signature)),
            _ => None,
        };
        let staked = contract.is_some() && !rpc_urls.is_empty();
        let mut admits = Vec::new();
        if !node.config().members.is_empty() {
            admits.push("invited".to_string());
        }
        if staked {
            admits.push("staked".to_string());
        }
        println!(
            "NODE heartbeat elders={} operator={} admits={}",
            elders.len(),
            operator.as_ref().map_or("none", |(a, _)| a.as_str()),
            admits.join("+")
        );
        node.start_heartbeat(HeartbeatConfig {
            elders,
            interval: Duration::from_secs(300),
            weight: store.number("weight").unwrap_or(10),
            operator,
            region: store.text("region"),
            admits,
            sets: if staked {
                contract.iter().cloned().collect()
            } else {
                Vec::new()
            },
            root_freshness_seconds: node.config().epoch_seconds,
        });
    }

    #[cfg(feature = "diag")]
    start_probes(node.clone());

    let mut exec = Executor::new();
    let mut last_status = Instant::now();
    let mut last_wifi_check = Instant::now();
    let mut wifi_up = true;
    let mut announced = false;
    // Since when the saved network has not answered; after 10 minutes, setup mode.
    let mut offline = shadenode_setup::device::Offline::default();
    // Lowest free heap the loop has seen since the last STATUS line. `heap_min` is the
    // low-water mark since boot, which boot itself usually sets.
    let mut heap_low = usize::MAX;
    loop {
        if wifi_up {
            turn(tor.core(), &mut exec);
        } else {
            // Nothing to send or receive; a guard connect would only fail.
            std::thread::sleep(Duration::from_millis(100));
        }
        heap_low = heap_low.min(platform::heap_free());
        // The same low-water reading for the job reports (a refresh logs the lowest it saw).
        microtor::rt::note_heap();
        #[cfg(feature = "diag")]
        {
            use core::sync::atomic::Ordering::Relaxed;
            if platform::DIAG_PUBLISH.swap(false, Relaxed) {
                service.request_publish();
            }
            if platform::DIAG_LINK_DROP.swap(false, Relaxed) {
                tor.drop_guard_link();
            }
        }
        let asked = platform::REFRESH.swap(
            platform::REFRESH_NONE,
            core::sync::atomic::Ordering::Relaxed,
        );
        if asked != platform::REFRESH_NONE {
            service.request_refresh(match asked {
                platform::REFRESH_DEFLATE => RefreshMode::Deflate,
                platform::REFRESH_IDENTITY => RefreshMode::Identity,
                _ => RefreshMode::Auto,
            });
        }
        if last_wifi_check.elapsed() >= Duration::from_secs(5) {
            node.set_draining(platform::DRAIN.load(core::sync::atomic::Ordering::Relaxed));
            // A BOOT hold, released: restart into setup mode.
            crate::mode::button_service(&platform.nvs);
            #[cfg(feature = "diag")]
            if platform::DIAG_WIFI_DROP.swap(false, core::sync::atomic::Ordering::Relaxed) {
                if let Err(error) = platform.wifi.disconnect() {
                    println!("WIFI state=disconnect_failed msg=\"{error:#}\"");
                }
            }
            let up = platform.wifi.is_up();
            // Off the network for 10 minutes in a row (see `Offline`), the reconnects below
            // having failed all that time: setup mode, credentials kept.
            if offline.check(up, started.elapsed()) {
                crate::mode::reboot_into_setup(&platform.nvs, crate::mode::Entry::Unreachable);
            }
            if up {
                wifi_up = true;
            } else {
                // The links are dead already: when the station leaves the network ESP-IDF
                // takes its address away (esp_netif_down clears it), and lwIP aborts
                // every TCP connection bound to the old address then, as it does when the
                // address changes (tcp_netif_ip_addr_changed), so each link fails at its next
                // read or write. Dropping them here only makes that happen now rather than at
                // the first pump after reconnecting, and forgets the spare, the observed
                // address and a guard search put off on the old network. What matters is
                // above and below: `is_up` (associated and with an address), and not turning
                // the loop while the network is down.
                // The introduction points are rebuilt once it is back and the descriptor is
                // published again, under the same onion address.
                if wifi_up {
                    tor.reset_transport();
                    println!("WIFI state=lost tor_transport=reset");
                }
                wifi_up = match platform.wifi.reconnect() {
                    Ok(ip) => {
                        println!("WIFI state=reconnected ip={ip}");
                        true
                    }
                    Err(error) => {
                        println!("WIFI state=reconnect_failed msg=\"{error:#}\"");
                        false
                    }
                };
            }
            // From the end of the check: a reconnect that took its full 23 s is followed by
            // 5 s of the loop's own work, not by another check at once.
            last_wifi_check = Instant::now();
        }
        // Published again after the network came back: say so again.
        if announced && !service.is_published() {
            announced = false;
        }
        if !announced && service.is_published() {
            announced = true;
            println!(
                "NODE state=published onion={} uptime_s={}",
                service.onion(),
                started.elapsed().as_secs()
            );
        }
        if last_status.elapsed() >= STATUS_EVERY {
            last_status = Instant::now();
            let stats = node.stats();
            let svc = service.stats();
            println!(
                "STATUS uptime_s={} unix={} wifi={} intro_points={} circuits={} tunnels={} admitted={} refused={} bytes_up={} bytes_down={} verify_ms={} rendezvous={} publishes={} refreshes={} refresh_failed={} consensus_left_s={} consensus_bytes={} roots={} sessions={} tickets={} draining={} heap_free={} heap_largest={} heap_low={} heap_min={} stack_free_min={}",
                started.elapsed().as_secs(),
                now_unix(),
                platform.wifi.is_up() as u8,
                service.intro_count(),
                tor.core().borrow().circuit_count(),
                stats.tunnels_open,
                stats.admitted,
                stats.refused,
                stats.bytes_up,
                stats.bytes_down,
                stats.verify_ms_last,
                svc.rendezvous_ok,
                svc.publishes,
                svc.refreshes,
                svc.refresh_failures,
                tor.netdir()
                    .map_or(0, |n| n.meta.valid_until as i64 - now_unix() as i64),
                tor.netdir().map_or(0, |n| n.consensus_bytes),
                node.roots().len(),
                stats.sessions_opened,
                stats.tickets_spent,
                node.is_draining() as u8,
                platform::heap_free(),
                platform::heap_largest(),
                heap_low,
                platform::heap_min_free(),
                platform::stack_high_water(),
            );
            heap_low = usize::MAX;
        }
    }
}

/// The diagnostics' `proof-probe` and `heap-probe`, from hudsonhrh's 7ef647f and 20adc7b.
/// `proof-probe` checks the fixture proof with the live verifier while the node serves.
/// `heap-probe` runs twelve empty jobs on job tasks with an HTTPS job's stack, one at a
/// time, logging the free heap after each (a task that leaked, as every finished
/// `std::thread` did, would show as a steady fall), then samples the next six RPC calls.
#[cfg(feature = "diag")]
fn start_probes(node: Node) {
    use core::sync::atomic::Ordering::Relaxed;
    microtor::rt::spawn(async move {
        loop {
            microtor::rt::sleep(Duration::from_secs(1)).await;
            if platform::DIAG_PROOF_PROBE.swap(false, Relaxed) {
                let started = Instant::now();
                match node.reference_proof_self_test().await {
                    Ok(valid) => println!(
                        "PROOF_PROBE valid={} elapsed_ms={}",
                        valid as u8,
                        started.elapsed().as_millis()
                    ),
                    Err(error) => println!("PROOF_PROBE error=\"{error}\""),
                }
            }
            if !platform::DIAG_HEAP_PROBE.swap(false, Relaxed) {
                continue;
            }
            // Holding the heavy slot keeps proof checks and background jobs out of it.
            let _heavy = microtor::rt::heavy().await;
            println!(
                "HEAP_PROBE baseline free={} largest={}",
                platform::heap_free(),
                platform::heap_largest()
            );
            for index in 1..=12 {
                let job = shadenode::worker::spawn_once(
                    platform::rtos_spawn,
                    "probe",
                    node.config().http_stack,
                    platform::stack_high_water,
                );
                let stack_free = match job {
                    Ok(pending) => pending.wait().await,
                    Err(error) => Err(error),
                };
                let stack_free = match stack_free {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        println!("HEAP_PROBE task_error=\"{error}\"");
                        break;
                    }
                };
                // Give the idle task the moment it needs to free the finished task.
                microtor::rt::sleep(Duration::from_millis(200)).await;
                println!(
                    "HEAP_PROBE task={index} free={} largest={} task_stack_free_min={stack_free}",
                    platform::heap_free(),
                    platform::heap_largest()
                );
            }
            crate::http::sample_next_rpc_calls();
        }
    });
}
