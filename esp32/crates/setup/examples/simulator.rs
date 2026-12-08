//! The setup page and core on a desktop, against a pretend board and a pretend Sepolia.
//!
//! ```sh
//! cd esp32
//! cargo run -p shadenode-setup --example simulator             # http://127.0.0.1:8080/
//! cargo run -p shadenode-setup --example simulator -- --ip 192.168.1.20 --port 8080
//! cargo run -p shadenode-setup --example simulator -- --scenario prefunded
//! ```
//!
//! `--scenario` picks the board on the bench's way out (default `fresh`):
//!
//! ```text
//! fresh       no settings at all: Wi-Fi only; after the Wi-Fi it finishes as an unlisted node
//! unlisted    contract set at flash time, no consent: Wi-Fi only, nothing else written
//! prefunded   consent stored and the wallet funded: after the Wi-Fi the page says it is
//!             finishing its registration, the bond goes out and is mined, then finished
//! unfunded    consent stored, no ETH: registration runs (and gives up 20 min after the
//!             Wi-Fi was set; `fund 0.002` to let it bond)
//! failed      consent stored but three bonds already reverted: registration failed
//! set-up      already set up and on Home Wi-Fi, entered with the BOOT button: the page
//!             offers to move it to another network
//! ```
//!
//! Use `--ip` with this computer's address to click through it from a phone on the same
//! network. The pretend networks: `Home Wi-Fi` (password `correct-horse`) works,
//! `Neighbours` refuses every password, `Cafe Guest` (open) never hands out an address,
//! `Mesh` uses addresses that overlap the hotspot's, and any other name is not found. Blocks
//! are mined every 12 seconds. A finished board "restarts" (the simulator prints its
//! settings; `reboot` brings it back into setup mode).
//!
//! Requests count as arriving over the hotspot until you switch (`mode lan`). Commands on
//! standard input, or the same as debug URLs (`/debug/fund?eth=0.002`, `/debug/mode?via=lan`,
//! `/debug/mine`, `/debug/button`) for a phone:
//!
//! ```text
//! consent             store bond_ok, as the bench's console would
//! fund <eth>          send the board's wallet this much pretend ETH
//! button              press the BOOT button (the backup key needs a recent press)
//! fees <gwei>         the tip the endpoints quote (5000 shows the fee ceiling at work)
//! mode hotspot|lan    which side requests arrive on
//! mine                mine a block now
//! rpc down|up         every RPC endpoint fails, or works again
//! revert              the next bond transaction reverts
//! revert-all on|off   every bond transaction reverts (the bounded retry)
//! wifi-drop           the home network goes away for a moment
//! reboot              restart the board into setup mode (as if BOOT was held)
//! settings            print the stored settings (secrets masked)
//! ```

use std::io::BufRead;
use std::net::{Ipv4Addr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use num_bigint::BigUint;
use shadenode_setup::fake::{demo_networks, Clock, FakePlatform};
use shadenode_setup::platform::{Platform, KEY_BOND_FAILS, KEY_CONSENT, KEY_SLASH};
use shadenode_setup::{read_request, Config, Method, Response, Setup, SetupReason, Via};

type Shared = Arc<Mutex<Arc<Setup<FakePlatform>>>>;

struct Sim {
    platform: FakePlatform,
    config: Config,
    setup: Shared,
    lan: AtomicBool,
}

impl Sim {
    fn current(&self) -> Arc<Setup<FakePlatform>> {
        self.setup.lock().unwrap().clone()
    }

    fn reboot(&self) {
        self.platform.drop_connection();
        let setup = Setup::new(self.platform.clone(), self.config.clone()).expect("setup");
        *self.setup.lock().unwrap() = Arc::new(setup);
        println!("board restarted into setup mode");
    }

    fn address(&self) -> Option<String> {
        let key = self.platform.get(KEY_SLASH).ok()??;
        let secret = microtor::util::hex_fixed::<32>(key.trim_start_matches("0x")).ok()?;
        Some(
            shadenode::chain::Wallet::from_secret(&secret)
                .ok()?
                .address_hex(),
        )
    }

    /// Run one command; returns what to tell the user.
    fn command(&self, line: &str) -> String {
        let mut words = line.split_whitespace();
        match (words.next(), words.next()) {
            (Some("fund"), Some(amount)) => match (parse_eth(amount), self.address()) {
                (Some(wei), Some(address)) => {
                    self.platform.chain.fund(&address, &wei);
                    format!(
                        "sent {amount} ETH to {address}; balance {}",
                        shadenode::chain::format_eth(&self.platform.chain.balance(&address), 6)
                    )
                }
                (None, _) => "usage: fund <eth>, for example fund 0.002".into(),
                (_, None) => "the board has no wallet yet (store consent first: consent)".into(),
            },
            (Some("consent"), _) => {
                self.platform.set(KEY_CONSENT, "1").expect("store");
                "bond_ok stored; the board notices it within 5 s".into()
            }
            (Some("revert-all"), Some(state @ ("on" | "off"))) => {
                self.platform
                    .chain
                    .revert_all
                    .store(state == "on", Ordering::SeqCst);
                format!("every bond reverts: {state}")
            }
            (Some("button"), _) => {
                self.platform.press_button();
                "BOOT button pressed".into()
            }
            (Some("fees"), Some(tip)) => match tip.parse() {
                Ok(tip) => {
                    let tip: u64 = tip;
                    self.platform
                        .chain
                        .tip_mgwei
                        .store(tip.saturating_mul(1000), Ordering::SeqCst);
                    format!("endpoints now quote a {tip} gwei tip")
                }
                Err(_) => "usage: fees <gwei>".into(),
            },
            (Some("mode"), Some(via @ ("hotspot" | "lan"))) => {
                self.lan.store(via == "lan", Ordering::SeqCst);
                format!("requests now arrive over the {via}")
            }
            (Some("mine"), _) => {
                self.platform.chain.mine();
                "mined a block".into()
            }
            (Some("rpc"), Some(state @ ("down" | "up"))) => {
                self.platform
                    .chain
                    .down
                    .store(state == "down", Ordering::SeqCst);
                format!("RPC endpoints are {state}")
            }
            (Some("revert"), _) => {
                self.platform.chain.revert_next.store(true, Ordering::SeqCst);
                "the next bond transaction will revert".into()
            }
            (Some("wifi-drop"), _) => {
                self.platform.drop_connection();
                "the home network dropped the board".into()
            }
            (Some("reboot"), _) => {
                self.reboot();
                "rebooted".into()
            }
            (Some("settings"), _) => {
                let store = self.platform.store.lock().unwrap();
                store
                    .iter()
                    .map(|(k, v)| match k.as_str() {
                        "slash_key" | "pass" | "ap_pass" => {
                            format!("{k} = (secret, {} chars)", v.len())
                        }
                        _ => format!("{k} = {v}"),
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            }
            _ => "commands: consent | fund <eth> | button | fees <gwei> | mode hotspot|lan | mine | rpc down|up | revert | revert-all on|off | wifi-drop | reboot | settings".into(),
        }
    }
}

/// A decimal ETH amount in wei (`0.002` -> 2 * 10^15).
fn parse_eth(text: &str) -> Option<BigUint> {
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    if frac.len() > 18 || !(whole.chars().chain(frac.chars())).all(|c| c.is_ascii_digit()) {
        return None;
    }
    let digits = format!("{whole}{frac:0<18}");
    BigUint::parse_bytes(digits.trim_start_matches('0').as_bytes(), 10).or(Some(BigUint::default()))
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut ip, mut port) = (Ipv4Addr::LOCALHOST, 8080u16);
    let mut scenario = "fresh".to_string();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--ip" => {
                ip = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .expect("--ip <IPv4 address>")
            }
            "--port" => {
                port = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .expect("--port <number>")
            }
            "--scenario" => scenario = args.next().expect("--scenario <name>"),
            _ => {
                eprintln!("usage: simulator [--ip <address>] [--port <port>] [--scenario fresh|unlisted|prefunded|unfunded|failed|set-up]");
                std::process::exit(2);
            }
        }
    }
    // The browser reaches the simulator at one address for both sides; `mode` decides which
    // side a request counts as. The home network side is that address. The hotspot side has
    // the board's real hotspot address (never contacted), and in hotspot mode the address in
    // `Host` and `Origin` is swapped for it, as if the phone had resolved it.
    let platform = FakePlatform::new(Clock::Real(Instant::now()), demo_networks(ip), None);
    let set = |key: &str, value: &str| platform.set(key, value).expect("store");
    let mut reason = SetupReason::NoCredentials;
    match scenario.as_str() {
        "fresh" => {}
        "unlisted" => set("contract", shadenode_setup::network::STAKING_CONTRACT),
        "prefunded" | "unfunded" | "failed" => {
            // A fixed pretend key, so the wallet can be funded before the board boots.
            let secret = [0x11u8; 32];
            set(KEY_SLASH, &microtor::util::hex_encode(&secret));
            set(KEY_CONSENT, "1");
            if scenario == "prefunded" {
                let address = shadenode::chain::Wallet::from_secret(&secret)
                    .expect("key")
                    .address_hex();
                platform
                    .chain
                    .fund(&address, &parse_eth("0.01").expect("amount"));
            }
            if scenario == "failed" {
                set(KEY_BOND_FAILS, "3");
            }
        }
        "set-up" => {
            set("ssid", "Home Wi-Fi");
            set("pass", "correct-horse");
            set("contract", shadenode_setup::network::STAKING_CONTRACT);
            reason = SetupReason::Button;
        }
        other => panic!("unknown scenario {other}"),
    }
    *platform.reason.lock().unwrap() = reason;
    let config = Config {
        http_port: port,
        ..Config::default()
    };
    let hotspot_ip = config.hotspot_ip;
    let first = Setup::new(platform.clone(), config.clone()).expect("setup");
    let hotspot = first.hotspot().clone();
    let sim = Arc::new(Sim {
        platform,
        config,
        setup: Arc::new(Mutex::new(Arc::new(first))),
        lan: AtomicBool::new(false),
    });
    println!("setup page: http://{ip}:{port}/ (scenario {scenario})");
    println!(
        "pretend hotspot {} (the password on the sticker: {})",
        hotspot.ssid, hotspot.password
    );
    println!("Home Wi-Fi password: correct-horse. Type `help` for commands.");

    // The worker, which also notices the board restarting itself.
    let worker = sim.clone();
    std::thread::spawn(move || {
        let restarts = AtomicUsize::new(0);
        loop {
            let wait = worker.current().poll();
            let now = worker.platform.restarts.load(Ordering::SeqCst);
            if now != restarts.swap(now, Ordering::SeqCst) {
                println!(
                    "the board restarted as a node with these settings:\n{}",
                    worker.command("settings")
                );
                println!("(type `reboot` to go back into setup mode)");
            }
            std::thread::sleep(wait.min(Duration::from_secs(1)));
        }
    });
    let miner = sim.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(12));
        miner.platform.chain.mine();
    });
    let console = sim.clone();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if !line.trim().is_empty() {
                println!("{}", console.command(line.trim()));
            }
        }
    });

    let listener = TcpListener::bind((ip, port)).expect("bind the simulator's port");
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let via = if sim.lan.load(Ordering::SeqCst) {
            Via::Lan
        } else {
            Via::Hotspot
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let response = match read_request(&mut stream, via, deadline) {
            Ok(request) if request.path.starts_with("/debug/") => {
                let arg = |key: &str| request.query.strip_prefix(key).unwrap_or("").to_string();
                let line = match request.path.as_str() {
                    "/debug/fund" => format!("fund {}", arg("eth=")),
                    "/debug/mode" => format!("mode {}", arg("via=")),
                    "/debug/mine" => "mine".into(),
                    "/debug/button" => "button".into(),
                    _ => "help".into(),
                };
                let reply = sim.command(&line);
                println!("{reply}");
                Response::text(200, &reply)
            }
            Ok(mut request) => {
                let real = format!("{ip}:{port}");
                let pretend = format!("{hotspot_ip}:{port}");
                if via == Via::Hotspot {
                    if request.host.as_deref() == Some(real.as_str()) {
                        request.host = Some(pretend.clone());
                    }
                    if request.origin.as_deref() == Some(format!("http://{real}").as_str()) {
                        request.origin = Some(format!("http://{pretend}"));
                    }
                }
                let head_only = request.method == Method::Head;
                let mut response = sim.current().handle(&request);
                if let Some(location) = &mut response.location {
                    *location = location.replace(&pretend, &real);
                }
                let _ = response.write_to(&mut stream, head_only);
                continue;
            }
            Err(e) => match e.response() {
                Some(response) => response,
                None => continue,
            },
        };
        let _ = response.write_to(&mut stream, false);
    }
}
