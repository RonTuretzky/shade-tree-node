//! shadenode-host: the device firmware's protocol stack as a desktop process.
//!
//! Same crates, same event loop, same limits if asked (`--small`). Only the platform differs:
//! std sockets and files instead of lwIP and flash.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use std::sync::Arc;

use microtor::circuit::turn;
use microtor::hs::{OnionService, ServiceConfig};
use microtor::hsdesc::parse_onion;
use microtor::net::{Lane, Via};
use microtor::netdir::MemScratch;
use microtor::rt::Executor;
use microtor::tor::Tor;
use microtor::util::{hex_encode, hex_fixed};
use shadenode::canary::{CanaryConfig, DEFAULT_URLS};
use shadenode::chain::{ChainConfig, Http};
use shadenode::heartbeat::HeartbeatConfig;
use shadenode::node::{Node, NodeConfig};

mod lane_http;

struct Stderr(Instant);

impl log::Log for Stderr {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        // Several nodes in one process each run on a thread named after its lane.
        let thread = std::thread::current();
        let lane = match thread.name() {
            Some(name) if name != "main" => format!("[{name}] "),
            _ => String::new(),
        };
        eprintln!(
            "[{:>9.3}] {:<5} {lane}{}",
            self.0.elapsed().as_secs_f64(),
            record.level(),
            record.args()
        );
    }
    fn flush(&self) {}
}

/// HTTPS through ureq (rustls, system-independent root store).
struct UreqHttp;

impl Http for UreqHttp {
    fn post_json(&self, url: &str, body: &str) -> Result<String, String> {
        match ureq::post(url)
            .timeout(Duration::from_secs(15))
            .set("Content-Type", "application/json")
            .send_string(body)
        {
            Ok(response) => response.into_string().map_err(|e| e.to_string()),
            Err(ureq::Error::Status(code, _)) => Err(format!("HTTP {code}")),
            Err(e) => Err(e.to_string()),
        }
    }

    fn get_status(&self, url: &str) -> Result<(u16, bool), String> {
        match ureq::get(url).timeout(Duration::from_secs(20)).call() {
            Ok(response) => Ok((response.status(), response.header("cf-mitigated").is_some())),
            Err(ureq::Error::Status(code, response)) => {
                Ok((code, response.header("cf-mitigated").is_some()))
            }
            Err(e) => Err(e.to_string()),
        }
    }
}

const USAGE: &str = "\
shadenode-host: run the ShadeNet ESP32 node's protocol stack on this machine

USAGE:
  shadenode-host --state DIR [options]

OPTIONS:
  --state DIR            where the onion identity seed and guard seed live (created if absent)
  --members FILE         invited member set: JSON {\"members\": [\"<leaf>\", ...]}
  --root DECIMAL         an additional accepted root (repeatable)
  --epoch-seconds N      RLN epoch length (default 60; clients pinned with --members use 120)
  --allow LIST           egress allow list (default *:443)
  --deny LIST            egress deny list
  --allow-private        permit private and loopback targets (testing only)
  --small                use the ESP32's limits (4 tunnels, 8 KiB envelopes, small stacks)
  --intro-points N       introduction points (default 3)
  --contract ADDRESS     staking contract whose root is admitted (with --rpc)
  --rpc URL[,URL]        JSON-RPC endpoints for the contract
  --slash-key-file FILE  hex secp256k1 key that signs slashes (default: dry run)
  --elder ONION          Elder Tree to announce to (repeatable)
  --operator ADDRESS     bonded operator address, with --operator-sig
  --operator-sig HEX     its signature over the authorization message
  --weight N             selection weight to announce (default 10)
  --bandwidth BYTES      bytes per second across all tunnels
  --canary               run the reputation canary
  --receipts             attach signed receipts to acknowledgements
  --no-sessions          do not serve session tickets
  --lane NAME:IFNAME     run a node whose sockets and DNS all go through interface IFNAME, and
                         fail while it is down (never by another route). Repeatable: one node
                         per lane in this process, each on its own thread with its own onion
                         identity and guard seed under DIR/NAME. Without it: one node on the
                         default route, as before.
  --lane-dns NAME:IP[,IP]  DNS servers for a lane (default: the IPv4 nameservers in
                         /etc/resolv.conf)
  --lane-down-file NAME:PATH  testing: the lane counts as down while PATH exists
  -v                     debug logging
";

/// Everything a node is run with, apart from its state directory and lane.
#[derive(Clone)]
struct Options {
    config: NodeConfig,
    small: bool,
    intro_points: usize,
    contract: Option<String>,
    rpc_urls: Vec<String>,
    slash_key: Option<[u8; 32]>,
    elders: Vec<[u8; 32]>,
    operator: Option<String>,
    operator_sig: Option<String>,
    weight: u64,
    canary: bool,
}

struct LaneArgs {
    name: String,
    ifname: String,
    dns: Option<Vec<std::net::Ipv4Addr>>,
    down_file: Option<PathBuf>,
}

/// The IPv4 address of interface `ifname`, if it is up and has one.
#[cfg(unix)]
fn interface_ipv4(ifname: &str) -> Result<std::net::Ipv4Addr, String> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list`, freed below; entries are read while it lives.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(format!("getifaddrs: {}", std::io::Error::last_os_error()));
    }
    let mut seen = false;
    let mut up = false;
    let mut found = None;
    let mut cursor = list;
    while !cursor.is_null() {
        // SAFETY: a node of the list getifaddrs returned.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        // SAFETY: ifa_name is a C string for every entry.
        let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) };
        if name.to_bytes() != ifname.as_bytes() {
            continue;
        }
        seen = true;
        let flags = entry.ifa_flags as libc::c_int;
        if flags & libc::IFF_UP == 0 || flags & libc::IFF_RUNNING == 0 {
            continue;
        }
        up = true;
        if entry.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: a non-null sockaddr; its family says how to read it.
        if unsafe { (*entry.ifa_addr).sa_family } as libc::c_int == libc::AF_INET {
            // SAFETY: an AF_INET sockaddr is a sockaddr_in.
            let sin = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in) };
            found = Some(std::net::Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()));
            break;
        }
    }
    // SAFETY: the list from getifaddrs, freed once.
    unsafe { libc::freeifaddrs(list) };
    match found {
        Some(addr) => Ok(addr),
        None if !seen => Err(format!("no interface {ifname}")),
        None if !up => Err(format!("{ifname} is down")),
        None => Err(format!("{ifname} has no IPv4 address")),
    }
}

#[cfg(not(unix))]
fn interface_ipv4(ifname: &str) -> Result<std::net::Ipv4Addr, String> {
    Err(format!("cannot look up {ifname} on this platform"))
}

/// The IPv4 nameservers of the system resolver's configuration.
fn system_dns() -> Vec<std::net::Ipv4Addr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|ip| ip.trim().parse().ok())
        .collect()
}

/// A lane whose interface is looked up on every use: its address now, or down.
fn bound_lane(args: LaneArgs, system: &[std::net::Ipv4Addr]) -> Lane {
    let dns = args.dns.unwrap_or_else(|| system.to_vec());
    let ifname = args.ifname;
    let down_file = args.down_file;
    Lane::bound(&args.name, move || {
        if let Some(path) = &down_file {
            if path.exists() {
                return Err(format!("forced down ({} exists)", path.display()));
            }
        }
        Ok(Via {
            ifname: ifname.clone(),
            addr: interface_ipv4(&ifname)?,
            dns: dns.clone(),
        })
    })
}

/// Load a 32-byte seed from `path`, creating it with fresh randomness on first use.
fn seed_file(path: &Path) -> [u8; 32] {
    if let Ok(text) = std::fs::read_to_string(path) {
        return hex_fixed(text.trim())
            .unwrap_or_else(|_| panic!("{} is not 64 hex chars", path.display()));
    }
    let seed: [u8; 32] = microtor::crypto::rand_array();
    std::fs::write(path, format!("{}\n", hex_encode(&seed))).expect("write seed file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    seed
}

fn main() {
    let mut state: Option<PathBuf> = None;
    let mut config = NodeConfig::default();
    let mut small = false;
    let mut verbose = false;
    let mut intro_points = 3;
    let mut members_file: Option<PathBuf> = None;
    let mut contract: Option<String> = None;
    let mut rpc_urls: Vec<String> = Vec::new();
    let mut slash_key: Option<[u8; 32]> = None;
    let mut elders: Vec<[u8; 32]> = Vec::new();
    let mut operator: Option<String> = None;
    let mut operator_sig: Option<String> = None;
    let mut weight = 10u64;
    let mut canary = false;
    let mut lanes: Vec<LaneArgs> = Vec::new();
    let mut lane_dns: Vec<(String, Vec<std::net::Ipv4Addr>)> = Vec::new();
    let mut lane_down: Vec<(String, PathBuf)> = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| {
            args.next()
                .unwrap_or_else(|| panic!("{name} needs a value"))
        };
        match arg.as_str() {
            "--state" => state = Some(value("--state").into()),
            "--members" => members_file = Some(value("--members").into()),
            "--root" => config.extra_roots.push(value("--root")),
            "--epoch-seconds" => {
                config.epoch_seconds = value("--epoch-seconds").parse().expect("number")
            }
            "--allow" => config.allow = value("--allow"),
            "--deny" => config.deny = value("--deny"),
            "--allow-private" => config.allow_private_targets = true,
            "--small" => small = true,
            "--intro-points" => intro_points = value("--intro-points").parse().expect("number"),
            "--contract" => contract = Some(value("--contract").to_ascii_lowercase()),
            "--rpc" => rpc_urls = value("--rpc").split(',').map(str::to_string).collect(),
            "--slash-key-file" => {
                let text = std::fs::read_to_string(value("--slash-key-file"))
                    .expect("read slash key file");
                slash_key = Some(
                    hex_fixed(text.trim().trim_start_matches("0x"))
                        .expect("slash key is 64 hex chars"),
                );
            }
            "--elder" => {
                elders.push(parse_onion(&value("--elder")).expect("elder is a v3 onion address"))
            }
            "--operator" => operator = Some(value("--operator")),
            "--operator-sig" => operator_sig = Some(value("--operator-sig")),
            "--weight" => weight = value("--weight").parse().expect("number"),
            "--bandwidth" => config.bandwidth = Some(value("--bandwidth").parse().expect("number")),
            "--canary" => canary = true,
            "--receipts" => config.receipts = true,
            "--no-sessions" => config.session_tickets = false,
            "--lane" => {
                let v = value("--lane");
                let (name, ifname) = v.split_once(':').expect("--lane NAME:IFNAME");
                assert!(
                    !name.is_empty()
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                    "a lane name is letters, digits, - and _ (it names a directory)"
                );
                lanes.push(LaneArgs {
                    name: name.into(),
                    ifname: ifname.into(),
                    dns: None,
                    down_file: None,
                });
            }
            "--lane-dns" => {
                let v = value("--lane-dns");
                let (name, ips) = v.split_once(':').expect("--lane-dns NAME:IP[,IP]");
                let ips = ips
                    .split(',')
                    .map(|ip| ip.trim().parse().expect("an IPv4 address"))
                    .collect();
                lane_dns.push((name.into(), ips));
            }
            "--lane-down-file" => {
                let v = value("--lane-down-file");
                let (name, path) = v.split_once(':').expect("--lane-down-file NAME:PATH");
                lane_down.push((name.into(), path.into()));
            }
            "-v" => verbose = true,
            "-h" | "--help" => {
                print!("{USAGE}");
                return;
            }
            other => {
                eprintln!("unknown argument {other}\n\n{USAGE}");
                std::process::exit(2);
            }
        }
    }
    let Some(state) = state else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    for (name, ips) in lane_dns {
        let lane = lanes.iter_mut().find(|l| l.name == name);
        lane.unwrap_or_else(|| panic!("--lane-dns for unknown lane {name}"))
            .dns = Some(ips);
    }
    for (name, path) in lane_down {
        let lane = lanes.iter_mut().find(|l| l.name == name);
        lane.unwrap_or_else(|| panic!("--lane-down-file for unknown lane {name}"))
            .down_file = Some(path);
    }
    let logger: &'static Stderr = Box::leak(Box::new(Stderr(Instant::now())));
    log::set_logger(logger).ok();
    log::set_max_level(if verbose {
        log::LevelFilter::Debug
    } else {
        log::LevelFilter::Info
    });

    if small {
        let device = NodeConfig::for_small_device();
        config.max_conns = device.max_conns;
        config.max_conns_per_nullifier = device.max_conns_per_nullifier;
        config.max_envelope_bytes = device.max_envelope_bytes;
        config.spent_capacity = device.spent_capacity;
        config.session_max = device.session_max;
    }
    if let Some(path) = &members_file {
        let text = std::fs::read_to_string(path).expect("read members file");
        let json: serde_json::Value = serde_json::from_str(&text).expect("members file is JSON");
        config.members = json["members"]
            .as_array()
            .expect("members file has a `members` array")
            .iter()
            .map(|m| m.as_str().expect("members are strings").to_string())
            .collect();
    }
    let options = Options {
        config,
        small,
        intro_points,
        contract,
        rpc_urls,
        slash_key,
        elders,
        operator,
        operator_sig,
        weight,
        canary,
    };

    if lanes.is_empty() {
        run_node(&state, options, Lane::unbound());
        return;
    }
    // The operator's signature names one onion; each lane has its own.
    assert!(
        options.operator.is_none(),
        "--operator authorizes one onion; it cannot be used with --lane"
    );
    let mut names: Vec<&str> = lanes.iter().map(|l| l.name.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), lanes.len(), "lane names must differ");
    let system = system_dns();
    let nodes: Vec<_> = lanes
        .into_iter()
        .map(|args| {
            let dir = state.join(&args.name);
            let name = args.name.clone();
            let lane = bound_lane(args, &system);
            match lane.via() {
                Ok(Some(via)) => log::info!(
                    "lane {name}: {} {}, DNS {:?}",
                    via.ifname,
                    via.addr,
                    via.dns
                ),
                Ok(None) => {}
                Err(e) => log::warn!("lane {name} starts down: {e}"),
            }
            let options = options.clone();
            std::thread::Builder::new()
                .name(name)
                .stack_size(8 << 20)
                .spawn(move || run_node(&dir, options, lane))
                .expect("start a lane's thread")
        })
        .collect();
    for node in nodes {
        if node.join().is_err() {
            std::process::exit(1);
        }
    }
}

/// One node: its own Tor client, onion service and executor, on the calling thread, all of
/// its traffic through `lane`. Never returns.
fn run_node(state: &Path, options: Options, lane: Lane) {
    let Options {
        mut config,
        small,
        intro_points,
        contract,
        rpc_urls,
        slash_key,
        elders,
        operator,
        operator_sig,
        weight,
        canary,
    } = options;
    // Limits and job slots are per thread, so each lane's node takes turns only with itself:
    // a lane whose link is dead holds its own slots while its connects time out, never the
    // other lane's.
    if small {
        microtor::rt::set_limits(microtor::rt::Limits::SMALL);
    }
    // What this prints is read by scripts; a lane's lines carry its name.
    let tag = if lane.is_bound() {
        format!("[{}] ", lane.label())
    } else {
        String::new()
    };
    config.lane = lane.clone();

    std::fs::create_dir_all(state).expect("create state directory");
    let identity_seed = seed_file(&state.join("identity.seed"));
    let guard_seed = seed_file(&state.join("guard.seed"));

    let tor = Tor::with_lane(Box::<MemScratch>::default(), guard_seed, lane.clone());
    let service = OnionService::new(
        tor.clone(),
        &identity_seed,
        ServiceConfig {
            intro_points,
            peers: elders.clone(),
            ..ServiceConfig::default()
        },
    );
    let node = Node::new(service.clone(), config).expect("node configuration");
    println!("{tag}onion: {}", service.onion());
    for root in node.roots() {
        println!("{tag}accepted root: {root}");
    }
    println!("{tag}artifact: {}", node.artifact_ids().join(","));
    println!("{tag}epoch: {} s", node.config().epoch_seconds);
    node.start();

    let http: Arc<dyn Http> = if lane.is_bound() {
        Arc::new(lane_http::LaneHttp::new(lane.clone()))
    } else {
        Arc::new(UreqHttp)
    };
    if let Some(contract) = &contract {
        assert!(!rpc_urls.is_empty(), "--contract needs --rpc");
        node.start_chain(ChainConfig {
            http: http.clone(),
            rpc_urls: rpc_urls.clone(),
            contract: contract.clone(),
            block_tag: "finalized".into(),
            poll: Duration::from_secs(12),
            freshness: Duration::from_secs(node.config().epoch_seconds),
            slash_key,
            tiers: vec![8],
            exclusive: false,
        });
    }
    if canary {
        node.start_canary(CanaryConfig {
            http: http.clone(),
            urls: DEFAULT_URLS.iter().map(|u| u.to_string()).collect(),
            interval: Duration::from_secs(600),
            exclusive: false,
        });
    }
    if !elders.is_empty() {
        node.start_heartbeat(HeartbeatConfig {
            elders,
            interval: Duration::from_secs(300),
            weight,
            operator: operator.zip(operator_sig),
            region: None,
            admits: if contract.is_some() {
                vec!["staked".into()]
            } else {
                vec!["invited".into()]
            },
            sets: contract.iter().cloned().collect(),
            root_freshness_seconds: node.config().epoch_seconds,
        });
    }

    let mut exec = Executor::new();
    let mut announced = false;
    let mut last_report = Instant::now();
    loop {
        turn(tor.core(), &mut exec);
        if service.is_published() && !announced {
            announced = true;
            println!("{tag}ready: {}", service.onion());
        }
        if last_report.elapsed() > Duration::from_secs(60) {
            last_report = Instant::now();
            log::info!(
                "intro points {}, circuits {}, node {:?}, service {:?}",
                service.intro_count(),
                tor.core().borrow().circuit_count(),
                node.stats(),
                service.stats()
            );
        }
    }
}
