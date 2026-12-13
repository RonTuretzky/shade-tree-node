//! One lane's node: the single-node `src/node.rs` run with a lane, on the lane's own thread.
//!
//! What differs from `src/node.rs` (which is unchanged and still what the ESP32 and Heltec
//! builds run):
//!
//! * settings and keys from the lane's own NVS namespace (`shadenet` for lane 0, `shadenet1`
//!   for lane 1), filtered by the lane's mode: a private lane never sees `elders`, `contract`,
//!   `rpc`, `canary`, `slash_key` or the operator keys;
//! * `Tor::with_lane` and `NodeConfig::lane`: every Tor link, directory fetch, egress dial and
//!   name lookup of this node is bound to the lane's PPP netif; while it is down they fail;
//! * chain reads and the canary through `LaneHttp` (bound, resolved through the lane);
//! * its own half of the `scratch` partition for directory refreshes;
//! * no Wi-Fi and no setup mode: a lane whose link is down waits for its modem (the modem
//!   component dials again), and never restarts the board, which would take the other lane down;
//! * the console's `drain` and `refresh` per lane; a `LANE_STATUS` line every 30 s.
//!
//! The configuration code is a copy of `src/node.rs`'s rather than a shared function so that
//! the single-node build compiles exactly the sources it compiled before; keep the two in step.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use microtor::circuit::turn;
use microtor::hs::{OnionService, RefreshMode, ServiceConfig};
use microtor::hsdesc::parse_onion;
use microtor::net::Lane;
use microtor::netdir::now_unix;
use microtor::rt::{set_limits, Executor, Limits};
use microtor::tor::Tor;
use shadenet_lanes::link::{LinkEvent, LinkWatch};
use shadenet_lanes::settings::{effective, Mode, ModeDecision, Modem, LANES};
use shadenode::canary::{CanaryConfig, DEFAULT_URLS};
use shadenode::chain::{ChainConfig, Http};
use shadenode::heartbeat::HeartbeatConfig;
use shadenode::node::{Node, NodeConfig};

use super::store::{update, Store};
use super::{cell, http::LaneHttp};
use crate::platform;

const ROOT_POLL: Duration = Duration::from_secs(120);
const STATUS_EVERY: Duration = Duration::from_secs(30);
const LINK_EVERY: Duration = Duration::from_secs(1);

/// Console requests per lane, taken by that lane's loop (`platform::REFRESH_*` values).
pub static REFRESH: [AtomicU8; LANES] = [const { AtomicU8::new(platform::REFRESH_NONE) }; LANES];
pub static DRAIN: [AtomicBool; LANES] = [const { AtomicBool::new(false) }; LANES];

/// One lane's share of the `scratch` partition: `[base, base + len)`. Each Tor of a lane
/// writes its directory scratch round its own half only.
pub struct HalfSectors {
    scratch: platform::Scratch,
    base: usize,
    len: usize,
}

impl HalfSectors {
    /// Lane `lane`'s part of the `scratch` partition.
    pub fn new_for(lane: usize) -> Result<Self> {
        Self::new(platform::Scratch::open()?, lane, LANES)
    }

    /// Lane `lane` of `lanes`: equal parts, each a whole number of sectors.
    pub fn new(scratch: platform::Scratch, lane: usize, lanes: usize) -> Result<Self> {
        let sector = microtor::netdir::SECTOR;
        let len = scratch.len() / lanes / sector * sector;
        if len < 64 * sector {
            return Err(anyhow!("scratch partition too small for {lanes} lanes"));
        }
        Ok(Self {
            scratch,
            base: lane * len,
            len,
        })
    }
}

fn flash_error<E>(_: E) -> microtor::Error {
    microtor::Error::Io(std::io::ErrorKind::Other)
}

impl microtor::netdir::Sectors for HalfSectors {
    fn size(&self) -> usize {
        self.len
    }

    fn erase_sector(&mut self, offset: usize) -> microtor::Result<()> {
        if offset + microtor::netdir::SECTOR > self.len {
            return Err(flash_error(()));
        }
        self.scratch
            .erase_range(self.base + offset, microtor::netdir::SECTOR)
            .map_err(flash_error)
    }

    fn write(&mut self, offset: usize, data: &[u8]) -> microtor::Result<()> {
        if offset + data.len() > self.len {
            return Err(flash_error(()));
        }
        self.scratch.write(self.base + offset, data).map_err(flash_error)
    }

    fn read(&self, offset: usize, buf: &mut [u8]) -> microtor::Result<()> {
        if offset + buf.len() > self.len {
            return Err(flash_error(()));
        }
        self.scratch.read(self.base + offset, buf).map_err(flash_error)
    }
}

pub struct LaneNode {
    pub index: usize,
    pub modem: Modem,
    pub lane: Lane,
    pub store: Store,
    pub mode: ModeDecision,
    pub scratch: HalfSectors,
}

/// Run the lane's node. Returns only on a configuration error; never restarts the board.
pub fn run(lane_node: LaneNode, mut watch: LinkWatch, started_at: Instant) -> Result<()> {
    let LaneNode {
        index,
        modem,
        lane,
        store,
        mode,
        scratch,
    } = lane_node;
    let tag = format!("lane={index} modem={}", modem.name());
    // Thread-local in microtor: each lane thread sets its own.
    set_limits(Limits::SMALL);

    let raw = |key: &str| store.text(key);
    let get = effective(mode.mode, &raw);
    let number = |key: &str| get(key).and_then(|v| v.trim().parse::<u64>().ok());
    let list = |key: &str| -> Vec<String> {
        get(key)
            .map(|text| {
                text.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    let off = |key: &str| get(key).is_some_and(|v| matches!(v.trim(), "0" | "off" | "false"));
    let on = |key: &str| get(key).is_some_and(|v| matches!(v.trim(), "1" | "on" | "true"));

    let mut config = NodeConfig::for_small_device();
    config.spawn = platform::rtos_spawn;
    config.lane = lane.clone();
    if let Some(epoch) = number("epoch") {
        config.epoch_seconds = epoch.max(1);
    }
    config.members = list("members");
    config.extra_roots = list("roots");
    if let Some(allow) = get("allow") {
        config.allow = allow;
    }
    if let Some(deny) = get("deny") {
        config.deny = deny;
    }
    if let Some(bandwidth) = number("bandwidth") {
        config.bandwidth = (bandwidth > 0).then_some(bandwidth);
    }
    if let Some(conns) = number("conns") {
        config.max_conns = conns.clamp(1, 8) as usize;
    }
    config.session_tickets = !off("sessions");
    config.receipts = on("receipts");
    let contract = get("contract").map(|c| c.trim().to_ascii_lowercase());
    let rpc_urls = list("rpc");
    let slash_key = get("slash_key")
        .and_then(|k| microtor::util::hex_fixed::<32>(k.trim().trim_start_matches("0x")).ok());
    let elders: Vec<[u8; 32]> = list("elders")
        .iter()
        .filter_map(|onion| parse_onion(onion).ok())
        .collect();

    let identity_seed = store.seed("id_seed")?;
    let guard_seed = store.seed("guard_seed")?;
    let tor = Tor::with_lane(
        Box::new(microtor::netdir::SectorScratch::new(scratch)),
        guard_seed,
        lane.clone(),
    );
    let service = OnionService::new(
        tor.clone(),
        &identity_seed,
        ServiceConfig {
            intro_points: number("intro_points").map_or(3, |n| n.clamp(1, 6) as usize),
            max_rendezvous: 4,
            accept_backlog: 4,
            peers: elders.clone(),
        },
    );
    let node = Node::new(service.clone(), config).map_err(|e| anyhow!("node configuration: {e}"))?;
    let onion = service.onion().to_string();
    update(index, |v| {
        v.onion = Some(onion.clone());
        v.mode = mode.mode.name();
    });
    println!(
        "LANE {tag} onion={onion} mode={} epoch_seconds={} roots={} members={} artifact={}",
        mode.mode.name(),
        node.config().epoch_seconds,
        node.roots().len(),
        node.config().members.len(),
        node.artifact_ids().join(","),
    );
    if mode.asked && mode.mode == Mode::Private {
        println!(
            "LANE {tag} warning=\"public=1 but missing {}: running private\"",
            mode.missing.join(",")
        );
    }
    if node.roots().is_empty() && contract.is_none() {
        println!("LANE {tag} warning=\"no accepted roots: every proof will be refused; send: lane {index} set members <leaf>[,<leaf>...]\"");
    }
    node.start();

    let http: Arc<dyn Http> = Arc::new(LaneHttp::new(lane.clone()));
    if mode.mode == Mode::Public {
        // Only a public lane gets here with chain, canary and Elder settings; each lane signs
        // with its own operator authorization, checked against its own onion.
        use shadenode_setup::operator::{check, SigCheck};
        let operator = get("operator");
        let signature = get("operator_sig");
        let result = check(&onion, operator.as_deref(), signature.as_deref());
        let line = format!(
            "operator={} operator_sig={}",
            operator.as_deref().map_or("none".to_string(), |o| shadenode_setup::checksum_address(o.trim())),
            result.as_str()
        );
        println!("LANE {tag} {line}");
        if result == SigCheck::Bad {
            println!("LANE {tag} warning=\"operator_sig does not match operator for this lane's onion\"");
        }
        update(index, |v| v.operator = Some(line));
        if let (Some(contract), false) = (&contract, rpc_urls.is_empty()) {
            println!(
                "LANE {tag} chain contract={contract} rpc_endpoints={} slash={}",
                rpc_urls.len(),
                if slash_key.is_some() { "armed" } else { "dry-run" }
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
        if on("canary") {
            node.start_canary(CanaryConfig {
                http: http.clone(),
                urls: DEFAULT_URLS.iter().map(|u| u.to_string()).collect(),
                interval: Duration::from_secs(600),
                exclusive: true,
            });
        }
        if !elders.is_empty() {
            let operator = match (get("operator"), get("operator_sig")) {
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
                "LANE {tag} heartbeat elders={} admits={}",
                elders.len(),
                admits.join("+")
            );
            node.start_heartbeat(HeartbeatConfig {
                elders,
                interval: Duration::from_secs(300),
                weight: number("weight").unwrap_or(10),
                operator,
                region: get("region"),
                admits,
                sets: if staked {
                    contract.iter().cloned().collect()
                } else {
                    Vec::new()
                },
                root_freshness_seconds: node.config().epoch_seconds,
            });
        }
    }
    update(index, |v| v.phase = "running");

    let mut exec = Executor::new();
    let mut last_status = Instant::now();
    let mut last_link = Instant::now();
    let mut announced = false;
    let mut heap_low = usize::MAX;
    loop {
        turn(tor.core(), &mut exec);
        heap_low = heap_low.min(platform::heap_free());
        let asked = REFRESH[index].swap(platform::REFRESH_NONE, Relaxed);
        if asked != platform::REFRESH_NONE {
            service.request_refresh(match asked {
                platform::REFRESH_DEFLATE => RefreshMode::Deflate,
                platform::REFRESH_IDENTITY => RefreshMode::Identity,
                _ => RefreshMode::Auto,
            });
        }
        if last_link.elapsed() >= LINK_EVERY {
            last_link = Instant::now();
            node.set_draining(DRAIN[index].load(Relaxed));
            let addr = cell::via(modem).ok().map(|via| via.addr);
            match watch.sample(addr, started_at.elapsed()) {
                LinkEvent::Steady | LinkEvent::FirstUp(_) => {}
                LinkEvent::Lost => {
                    // Nothing moves to the other modem: Tor drops this lane's guard link by
                    // itself and every dial and lookup of this node fails until it is back.
                    println!("LANE {tag} link=lost losses={}", watch.losses);
                    // Say so again once it is reachable again.
                    announced = false;
                }
                LinkEvent::Back { addr, changed } => {
                    println!("LANE {tag} link=back ip={addr} address_changed={}", changed as u8);
                    super::warn_if_address_shared(index, addr);
                    if changed {
                        // Every socket was bound to the old address: rebuild now rather than
                        // wait for the link's own timeouts.
                        tor.drop_guard_link();
                    }
                }
            }
            update(index, |v| {
                v.link_losses = watch.losses;
                v.address_changes = watch.changes;
            });
        }
        let published = service.is_published() && watch.is_up();
        if !announced && published {
            announced = true;
            println!(
                "LANE {tag} state=published onion={} uptime_s={}",
                service.onion(),
                started_at.elapsed().as_secs()
            );
        }
        if last_status.elapsed() >= STATUS_EVERY {
            last_status = Instant::now();
            let stats = node.stats();
            let svc = service.stats();
            update(index, |v| {
                v.published = published;
                v.tunnels = stats.tunnels_open;
            });
            println!(
                "LANE_STATUS lane={index} uptime_s={} unix={} cell={} link={} intro_points={} circuits={} tunnels={} admitted={} refused={} bytes_up={} bytes_down={} rendezvous={} publishes={} refreshes={} refresh_failed={} consensus_left_s={} roots={} draining={} heap_free={} internal_free={} internal_largest={} psram_free={} heap_largest={} heap_low={} stack_free_min={}",
                started_at.elapsed().as_secs(),
                now_unix(),
                cell::state(modem),
                watch.is_up() as u8,
                service.intro_count(),
                tor.core().borrow().circuit_count(),
                stats.tunnels_open,
                stats.admitted,
                stats.refused,
                stats.bytes_up,
                stats.bytes_down,
                svc.rendezvous_ok,
                svc.publishes,
                svc.refreshes,
                svc.refresh_failures,
                tor.netdir()
                    .map_or(0, |n| n.meta.valid_until as i64 - now_unix() as i64),
                node.roots().len(),
                node.is_draining() as u8,
                platform::heap_free(),
                super::internal_free(),
                super::internal_largest(),
                super::psram_free(),
                platform::heap_largest(),
                heap_low,
                platform::stack_high_water(),
            );
            heap_low = usize::MAX;
        }
    }
}
