//! A pretend board and a pretend Sepolia, for the tests and the desktop simulator
//! (`examples/simulator.rs`). Nothing here is used by the firmware, so none of it is linked
//! into the image.
//!
//! The chain is strict where the real one is: it checks every transaction's chain id, nonce,
//! balance and signature (recovering the sender), replaces a waiting transaction only for a
//! 10 % higher fee, and the registry only accepts `register()` with exactly `BOND` from an
//! address that is not staked. Faults can be switched on: a flash that fails reads or writes
//! or loses power, endpoints that are down, lose replies or refuse transactions, an
//! `isStaked` that lags the receipts, and fee spikes.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use num_bigint::BigUint;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shadenode::chain::{keccak256, Http};

use crate::network;
use crate::platform::{JoinFailure, JoinStatus, Network, Platform, SetupReason};

/// The onion of the golden vectors (`testdata/vectors.json`), standing in for the board's.
pub const FAKE_ONION: &str = "ucnkl5d2m5myal7zkx4nyljkcss4thjdx2l7qzasp74tqncvutypp3ad.onion";
/// How long a pretend join takes.
pub const JOIN_TIME: Duration = Duration::from_secs(3);
const GWEI: u64 = 1_000_000_000;

/// What happens when the board tries a pretend network.
#[derive(Clone, Debug)]
pub enum Outcome {
    /// Joins with this password (`None`: an open network) and gets this address in a subnet
    /// of this prefix length, gateway at the subnet's first address.
    Joins(Option<String>, Ipv4Addr, u8),
    /// The same, with this gateway.
    JoinsVia(Option<String>, Ipv4Addr, u8, Ipv4Addr),
    /// Refuses every password.
    RejectsPassword,
    /// Associates, but never hands out an address.
    NoDhcp,
}

#[derive(Clone, Debug)]
pub struct FakeNetwork {
    pub ssid: String,
    pub rssi: i8,
    pub secure: bool,
    pub outcome: Outcome,
}

/// The simulator's networks: one that works (password `correct-horse`), one that rejects
/// every password, an open one that never gives an address, a mesh system whose addresses
/// overlap the hotspot's, and a weak duplicate of the first (merged by the scan).
pub fn demo_networks(lan_ip: Ipv4Addr) -> Vec<FakeNetwork> {
    let n = |ssid: &str, rssi, secure, outcome| FakeNetwork {
        ssid: ssid.into(),
        rssi,
        secure,
        outcome,
    };
    let home = Outcome::Joins(Some("correct-horse".into()), lan_ip, 24);
    vec![
        n("Home Wi-Fi", -48, true, home.clone()),
        n("Neighbours", -71, true, Outcome::RejectsPassword),
        n("Cafe Guest", -80, false, Outcome::NoDhcp),
        n(
            "Mesh",
            -75,
            true,
            Outcome::Joins(
                Some("correct-horse".into()),
                Ipv4Addr::new(10, 231, 83, 20),
                22,
            ),
        ),
        n("Home Wi-Fi", -85, true, home),
    ]
}

/// The clock: real time for the simulator, moved by hand in tests.
#[derive(Clone)]
pub enum Clock {
    Real(Instant),
    Manual(Arc<AtomicU64>),
}

impl Clock {
    pub fn now(&self) -> Duration {
        match self {
            Clock::Real(start) => start.elapsed(),
            Clock::Manual(ms) => Duration::from_millis(ms.load(Ordering::SeqCst)),
        }
    }

    pub fn advance(&self, by: Duration) {
        if let Clock::Manual(ms) = self {
            ms.fetch_add(by.as_millis() as u64, Ordering::SeqCst);
        }
    }
}

struct Radio {
    status: JoinStatus,
    target: Option<(String, String, Duration)>,
}

/// Ways the pretend flash can misbehave.
#[derive(Default)]
pub struct Faults {
    /// Reads of these keys fail.
    pub get: BTreeSet<String>,
    /// Writes of these keys fail.
    pub set: BTreeSet<String>,
    /// Writes of these keys report success but store something else.
    pub lie: BTreeSet<String>,
    /// The power goes after this many more writes or removals: every later one fails.
    pub writes_left: Option<usize>,
}

/// A pretend board. Cloning shares everything (store, radio, chain), the way a reboot keeps
/// the flash.
#[derive(Clone)]
pub struct FakePlatform {
    pub clock: Clock,
    pub chain: Arc<FakeChain>,
    pub networks: Arc<Mutex<Vec<FakeNetwork>>>,
    pub store: Arc<Mutex<BTreeMap<String, String>>>,
    pub faults: Arc<Mutex<Faults>>,
    pub reason: Arc<Mutex<SetupReason>>,
    pub button: Arc<Mutex<Option<Duration>>>,
    radio: Arc<Mutex<Radio>>,
    /// `None`: the system's random source. `Some`: a counter, so tests are repeatable.
    seed: Option<Arc<AtomicU64>>,
    pub restarts: Arc<AtomicUsize>,
    /// What the core did, in order: `set <key>`, `remove <key>`, `rpc <method>`, `join_start`,
    /// `scan`, `restart`.
    pub calls: Arc<Mutex<Vec<String>>>,
}

impl FakePlatform {
    pub fn new(clock: Clock, networks: Vec<FakeNetwork>, seed: Option<u64>) -> Self {
        let calls = Arc::new(Mutex::new(Vec::new()));
        Self {
            clock,
            chain: Arc::new(FakeChain::new(calls.clone())),
            networks: Arc::new(Mutex::new(networks)),
            store: Arc::new(Mutex::new(BTreeMap::new())),
            faults: Arc::new(Mutex::new(Faults::default())),
            reason: Arc::new(Mutex::new(SetupReason::NoCredentials)),
            button: Arc::new(Mutex::new(None)),
            radio: Arc::new(Mutex::new(Radio {
                status: JoinStatus::Idle,
                target: None,
            })),
            seed: seed.map(|s| Arc::new(AtomicU64::new(s))),
            restarts: Arc::new(AtomicUsize::new(0)),
            calls,
        }
    }

    fn note(&self, call: &str) {
        self.calls.lock().unwrap().push(call.to_string());
    }

    /// Someone pressed the BOOT button now.
    pub fn press_button(&self) {
        *self.button.lock().unwrap() = Some(self.clock.now());
    }

    /// The station loses its network (the router went away).
    pub fn drop_connection(&self) {
        let mut radio = self.radio.lock().unwrap();
        radio.status = JoinStatus::Idle;
        radio.target = None;
    }

    pub fn setting(&self, key: &str) -> Option<String> {
        self.store.lock().unwrap().get(key).cloned()
    }

    /// Every stored setting, sorted, for "nothing was written" checks.
    pub fn settings_snapshot(&self) -> Vec<(String, String)> {
        let mut all: Vec<(String, String)> = self
            .store
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        all.sort();
        all
    }

    fn write_allowed(&self, key: &str) -> Result<(), String> {
        let mut faults = self.faults.lock().unwrap();
        if let Some(left) = &mut faults.writes_left {
            if *left == 0 {
                return Err("power lost".into());
            }
            *left -= 1;
        }
        if faults.set.contains(key) {
            return Err("NVS write failed".into());
        }
        Ok(())
    }
}

impl Platform for FakePlatform {
    fn scan(&self) -> Result<Vec<Network>, String> {
        self.note("scan");
        Ok(self
            .networks
            .lock()
            .unwrap()
            .iter()
            .map(|n| Network {
                ssid: n.ssid.clone(),
                rssi: n.rssi,
                secure: n.secure,
            })
            .collect())
    }

    fn join_start(&self, ssid: &str, password: &str) -> Result<(), String> {
        self.note("join_start");
        let mut radio = self.radio.lock().unwrap();
        radio.status = JoinStatus::Joining;
        radio.target = Some((ssid.into(), password.into(), self.clock.now()));
        Ok(())
    }

    fn join_status(&self) -> JoinStatus {
        let mut radio = self.radio.lock().unwrap();
        let Some((ssid, password, started)) = radio.target.clone() else {
            return radio.status.clone();
        };
        if radio.status != JoinStatus::Joining
            || self.clock.now().saturating_sub(started) < JOIN_TIME
        {
            return radio.status.clone();
        }
        let networks = self.networks.lock().unwrap();
        radio.status = match networks.iter().find(|n| n.ssid == ssid).map(|n| &n.outcome) {
            None => JoinStatus::Failed(JoinFailure::NotFound),
            Some(Outcome::RejectsPassword) => JoinStatus::Failed(JoinFailure::WrongPassword),
            Some(Outcome::NoDhcp) => JoinStatus::Failed(JoinFailure::NoAddress),
            Some(Outcome::Joins(expected, ip, prefix))
            | Some(Outcome::JoinsVia(expected, ip, prefix, _)) => {
                let gateway = match networks.iter().find(|n| n.ssid == ssid).map(|n| &n.outcome) {
                    Some(Outcome::JoinsVia(.., gateway)) => Some(*gateway),
                    _ => None,
                };
                if expected.as_deref().unwrap_or("") == password {
                    let mask = u32::MAX.checked_shl(32 - u32::from(*prefix)).unwrap_or(0);
                    JoinStatus::Connected {
                        ip: *ip,
                        netmask: Ipv4Addr::from(mask),
                        gateway: gateway.unwrap_or(Ipv4Addr::from((u32::from(*ip) & mask) + 1)),
                    }
                } else {
                    JoinStatus::Failed(JoinFailure::WrongPassword)
                }
            }
        };
        radio.status.clone()
    }

    fn leave(&self) {
        self.drop_connection();
    }

    fn get(&self, key: &str) -> Result<Option<String>, String> {
        if self.faults.lock().unwrap().get.contains(key) {
            return Err("NVS read failed".into());
        }
        Ok(self
            .store
            .lock()
            .unwrap()
            .get(key)
            .filter(|v| !v.is_empty())
            .cloned())
    }

    fn set(&self, key: &str, value: &str) -> Result<(), String> {
        assert!(key.len() <= 15, "NVS keys are at most 15 bytes: {key}");
        self.write_allowed(key)?;
        self.note(&format!("set {key}"));
        let value = if self.faults.lock().unwrap().lie.contains(key) {
            format!("{value}0")
        } else {
            value.to_string()
        };
        self.store.lock().unwrap().insert(key.into(), value);
        Ok(())
    }

    fn remove(&self, key: &str) -> Result<(), String> {
        self.write_allowed(key)?;
        self.note(&format!("remove {key}"));
        self.store.lock().unwrap().remove(key);
        Ok(())
    }

    fn http(&self) -> Arc<dyn Http> {
        self.chain.clone()
    }

    fn onion(&self) -> Result<String, String> {
        Ok(FAKE_ONION.into())
    }

    fn fill_random(&self, out: &mut [u8]) {
        match &self.seed {
            None => {
                for chunk in out.chunks_mut(32) {
                    let bytes: [u8; 32] = microtor::crypto::rand_array();
                    chunk.copy_from_slice(&bytes[..chunk.len()]);
                }
            }
            Some(counter) => {
                for chunk in out.chunks_mut(32) {
                    let n = counter.fetch_add(1, Ordering::SeqCst);
                    let bytes = Sha256::digest(n.to_be_bytes());
                    chunk.copy_from_slice(&bytes[..chunk.len()]);
                }
            }
        }
    }

    fn now(&self) -> Duration {
        self.clock.now()
    }

    fn setup_reason(&self) -> SetupReason {
        *self.reason.lock().unwrap()
    }

    fn button_pressed_at(&self) -> Option<Duration> {
        *self.button.lock().unwrap()
    }

    fn restart(&self) {
        self.note("restart");
        self.restarts.fetch_add(1, Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------------------------------------
// The chain

/// Gas a pretend `register()` uses.
/// About what `register()` used on Sepolia on 2026-12-07 (estimates 268,137 to 271,432); a
/// bond signed with a lower gas limit is mined and fails, out of gas, as on the real chain.
pub const REGISTER_GAS: u64 = 270_000;
/// Units of the fake's fee settings: a thousandth of a gwei.
pub const MGWEI: u64 = 1_000_000;

/// What `eth_sendRawTransaction` does.
pub const BROADCAST_NORMAL: u8 = 0;
/// Accepts the transaction, but the reply is lost (the caller sees a transport error).
pub const BROADCAST_LOSE_REPLY: u8 = 1;
/// Refuses it with a JSON-RPC error and forgets it.
pub const BROADCAST_REFUSE: u8 = 2;

/// A transaction the fake chain accepted.
#[derive(Clone, Debug)]
pub struct SentTransaction {
    pub hash: String,
    pub from: String,
    pub to: String,
    pub value: BigUint,
    pub data: Vec<u8>,
    pub nonce: u64,
    pub gas: u64,
    pub max_fee: BigUint,
    pub priority: BigUint,
    /// `None` while waiting, then whether it succeeded.
    pub mined: Option<bool>,
    /// Not the board's own (made by [`FakeChain::inject_foreign`]).
    pub foreign: bool,
    /// Whether it shows in the `pending` transaction count.
    pub visible: bool,
}

struct Ledger {
    balances: BTreeMap<String, BigUint>,
    staked: BTreeMap<String, bool>,
    /// Registered, but `isStaked` does not show it yet (a lagging endpoint).
    lagging: BTreeSet<String>,
    exiting: BTreeMap<String, bool>,
    mined_nonce: BTreeMap<String, u64>,
    txs: Vec<SentTransaction>,
    /// Every transaction ever accepted, including replaced ones.
    history: Vec<SentTransaction>,
    block: u64,
}

pub struct FakeChain {
    ledger: Mutex<Ledger>,
    pub bond: BigUint,
    /// The base fee, in thousandths of a gwei ([`MGWEI`]); Sepolia sat far below 1 gwei.
    pub base_fee_mgwei: AtomicU64,
    /// The median tip the fee history reports, in thousandths of a gwei.
    pub tip_mgwei: AtomicU64,
    /// Every endpoint fails to connect.
    pub down: AtomicBool,
    /// The next transaction mined reverts.
    pub revert_next: AtomicBool,
    /// Every bond mined reverts (the registry refuses this address).
    pub revert_all: AtomicBool,
    /// `isStaked` lags behind receipts until [`FakeChain::catch_up`].
    pub stake_lag: AtomicBool,
    pub broadcast: AtomicU8,
    /// The chain id every endpoint reports.
    pub chain_id: AtomicU64,
    /// The gas `eth_estimateGas` reports.
    pub estimate: AtomicU64,
    /// Endpoints (by URL) that fail to connect.
    pub down_urls: Mutex<BTreeSet<String>>,
    /// An endpoint (by URL) whose `isStaked` says yes for everyone.
    pub staked_liar: Mutex<Option<(String, bool)>>,
    /// An endpoint (by URL) that reports this mined nonce for every account.
    pub nonce_liar: Mutex<Option<(String, u64)>>,
    /// An endpoint (by URL) whose `eth_estimateGas` reports this instead.
    pub estimate_liar: Mutex<Vec<(String, u64)>>,
    /// Every endpoint answers `BOND()` with this instead of the registry's bond.
    pub bond_liar: Mutex<Option<BigUint>>,
    /// Every endpoint reports this mined nonce for every account (`u64::MAX`: off).
    pub nonce_all: AtomicU64,
    /// Endpoints (by URL) whose receipt queries fail (the rest of their methods work).
    pub receipts_down: Mutex<BTreeSet<String>>,
    /// A method whose result is replaced by this value.
    pub hostile: Mutex<Option<(String, Value)>>,
    /// A method whose whole reply body is replaced by this text.
    pub hostile_raw: Mutex<Option<(String, String)>>,
    /// Every request as (method, URL).
    pub asked: Mutex<Vec<(String, String)>>,
    calls: Arc<Mutex<Vec<String>>>,
}

fn lower(address: &str) -> String {
    address.to_ascii_lowercase()
}

fn quantity(value: &BigUint) -> String {
    format!("0x{}", value.to_str_radix(16))
}

fn word(value: &BigUint) -> String {
    format!("0x{:0>64}", value.to_str_radix(16))
}

fn parse_quantity(value: &Value) -> BigUint {
    value
        .as_str()
        .and_then(|t| t.strip_prefix("0x"))
        .and_then(|h| BigUint::parse_bytes(if h.is_empty() { b"0" } else { h.as_bytes() }, 16))
        .unwrap_or_default()
}

fn selector(signature: &str) -> String {
    microtor::util::hex_encode(&keccak256(signature.as_bytes())[..4])
}

impl FakeChain {
    pub fn new(calls: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            ledger: Mutex::new(Ledger {
                balances: BTreeMap::new(),
                staked: BTreeMap::new(),
                lagging: BTreeSet::new(),
                exiting: BTreeMap::new(),
                mined_nonce: BTreeMap::new(),
                txs: Vec::new(),
                history: Vec::new(),
                block: 100,
            }),
            // 0.001 ETH, the registry's BOND at deploy (network/sepolia/contracts.json).
            bond: BigUint::from(1_000_000_000_000_000u64),
            base_fee_mgwei: AtomicU64::new(100),
            tip_mgwei: AtomicU64::new(100),
            down: AtomicBool::new(false),
            revert_next: AtomicBool::new(false),
            revert_all: AtomicBool::new(false),
            stake_lag: AtomicBool::new(false),
            broadcast: AtomicU8::new(BROADCAST_NORMAL),
            chain_id: AtomicU64::new(network::CHAIN_ID),
            estimate: AtomicU64::new(REGISTER_GAS),
            down_urls: Mutex::new(BTreeSet::new()),
            staked_liar: Mutex::new(None),
            nonce_liar: Mutex::new(None),
            estimate_liar: Mutex::new(Vec::new()),
            bond_liar: Mutex::new(None),
            nonce_all: AtomicU64::new(u64::MAX),
            receipts_down: Mutex::new(BTreeSet::new()),
            hostile: Mutex::new(None),
            hostile_raw: Mutex::new(None),
            asked: Mutex::new(Vec::new()),
            calls,
        }
    }

    /// Give `address` this much more wei (someone sent it ETH).
    pub fn fund(&self, address: &str, wei: &BigUint) {
        let mut ledger = self.ledger.lock().unwrap();
        *ledger.balances.entry(lower(address)).or_default() += wei;
    }

    pub fn balance(&self, address: &str) -> BigUint {
        let ledger = self.ledger.lock().unwrap();
        ledger
            .balances
            .get(&lower(address))
            .cloned()
            .unwrap_or_default()
    }

    /// Mark an address as already bonded (set up before, from another wallet).
    pub fn set_staked(&self, address: &str) {
        self.ledger
            .lock()
            .unwrap()
            .staked
            .insert(lower(address), true);
    }

    /// Mark an address as exiting: its bond is held but it is not staked.
    pub fn set_exiting(&self, address: &str) {
        self.ledger
            .lock()
            .unwrap()
            .exiting
            .insert(lower(address), true);
    }

    pub fn is_staked(&self, address: &str) -> bool {
        self.ledger
            .lock()
            .unwrap()
            .staked
            .get(&lower(address))
            .copied()
            .unwrap_or(false)
    }

    /// The lagging `isStaked` catches up with the receipts.
    pub fn catch_up(&self) {
        let mut ledger = self.ledger.lock().unwrap();
        let lagging = std::mem::take(&mut ledger.lagging);
        for address in lagging {
            ledger.staked.insert(address, true);
        }
    }

    /// Transactions waiting or mined (replaced ones are gone).
    pub fn transactions(&self) -> Vec<SentTransaction> {
        self.ledger.lock().unwrap().txs.clone()
    }

    /// Every transaction the chain ever accepted, replaced ones included.
    pub fn accepted(&self) -> Vec<SentTransaction> {
        self.ledger.lock().unwrap().history.clone()
    }

    /// Another transaction from `from` (a slash, say), at its next nonce. `visible`: whether
    /// endpoints count it in the `pending` nonce. It is mined before anything else waiting.
    pub fn inject_foreign(&self, from: &str, visible: bool) {
        let mut ledger = self.ledger.lock().unwrap();
        let from = lower(from);
        let nonce = ledger.mined_nonce.get(&from).copied().unwrap_or(0);
        let n = ledger.history.len();
        let tx = SentTransaction {
            hash: format!("0x{:064x}", 0xf0f0_0000 + n),
            from,
            to: "0x0000000000000000000000000000000000000001".into(),
            value: BigUint::default(),
            data: Vec::new(),
            nonce,
            gas: 21_000,
            max_fee: BigUint::from(GWEI),
            priority: BigUint::from(GWEI),
            mined: None,
            foreign: true,
            visible,
        };
        ledger.txs.insert(0, tx);
    }

    /// The board's own transactions the chain ever accepted.
    pub fn own(&self) -> Vec<SentTransaction> {
        self.accepted().into_iter().filter(|t| !t.foreign).collect()
    }

    /// The network forgets every waiting transaction (as if dropped from the pool).
    pub fn drop_pending(&self) {
        self.ledger
            .lock()
            .unwrap()
            .txs
            .retain(|t| t.mined.is_some());
    }

    /// Mine one block holding every waiting transaction whose nonce is next.
    pub fn mine(&self) {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.block += 1;
        let registry = lower(network::GATEWAY_REGISTRY);
        let register = selector("register()");
        let base = BigUint::from(self.base_fee_mgwei.load(Ordering::SeqCst) * MGWEI);
        for i in 0..ledger.txs.len() {
            let tx = ledger.txs[i].clone();
            if tx.mined.is_some()
                || ledger.mined_nonce.get(&tx.from).copied().unwrap_or(0) != tx.nonce
            {
                continue;
            }
            let price = (&base + &tx.priority).min(tx.max_fee.clone());
            let fee = price * REGISTER_GAS.min(tx.gas);
            let balance = ledger.balances.entry(tx.from.clone()).or_default();
            *balance -= fee.min(balance.clone());
            *ledger.mined_nonce.entry(tx.from.clone()).or_default() += 1;
            if tx.foreign {
                ledger.txs[i].mined = Some(true);
                continue;
            }
            let ok = tx.gas >= REGISTER_GAS
                && !self.revert_next.swap(false, Ordering::SeqCst)
                && !self.revert_all.load(Ordering::SeqCst)
                && tx.to == registry
                && microtor::util::hex_encode(&tx.data) == register
                && tx.value == self.bond
                && !ledger.staked.get(&tx.from).copied().unwrap_or(false)
                && !ledger.lagging.contains(&tx.from)
                && !ledger.exiting.get(&tx.from).copied().unwrap_or(false);
            if ok {
                let balance = ledger.balances.entry(tx.from.clone()).or_default();
                *balance -= &tx.value;
                if self.stake_lag.load(Ordering::SeqCst) {
                    ledger.lagging.insert(tx.from.clone());
                } else {
                    ledger.staked.insert(tx.from.clone(), true);
                }
            }
            ledger.txs[i].mined = Some(ok);
        }
        // A waiting transaction whose nonce is now used can never be mined: nodes drop it.
        let Ledger {
            txs, mined_nonce, ..
        } = &mut *ledger;
        txs.retain(|t| {
            t.mined.is_some() || mined_nonce.get(&t.from).copied().unwrap_or(0) <= t.nonce
        });
    }

    fn answer(&self, method: &str, params: &Value) -> Result<Value, String> {
        let mut ledger = self.ledger.lock().unwrap();
        let waiting = |ledger: &Ledger, from: &str| {
            ledger
                .txs
                .iter()
                .filter(|t| t.from == from && t.mined.is_none() && t.visible)
                .count() as u64
        };
        Ok(match method {
            "eth_chainId" => json!(quantity(&BigUint::from(
                self.chain_id.load(Ordering::SeqCst)
            ))),
            "eth_getBalance" => {
                let address = lower(params[0].as_str().unwrap_or(""));
                json!(quantity(
                    &ledger.balances.get(&address).cloned().unwrap_or_default()
                ))
            }
            "eth_feeHistory" => {
                let base = quantity(&BigUint::from(
                    self.base_fee_mgwei.load(Ordering::SeqCst) * MGWEI,
                ));
                let tip = quantity(&BigUint::from(
                    self.tip_mgwei.load(Ordering::SeqCst) * MGWEI,
                ));
                json!({"baseFeePerGas": [base, base], "reward": [[tip]]})
            }
            "eth_getTransactionCount" => {
                let address = lower(params[0].as_str().unwrap_or(""));
                let mined = ledger.mined_nonce.get(&address).copied().unwrap_or(0);
                let count = if params[1] == "pending" {
                    mined + waiting(&ledger, &address)
                } else {
                    mined
                };
                json!(quantity(&BigUint::from(count)))
            }
            "eth_call" => {
                let to = lower(params[0]["to"].as_str().unwrap_or(""));
                let data = params[0]["data"]
                    .as_str()
                    .unwrap_or("")
                    .trim_start_matches("0x");
                if to != lower(network::GATEWAY_REGISTRY) {
                    return Ok(json!("0x"));
                }
                let arg = data
                    .get(8 + 24..8 + 64)
                    .map(|a| format!("0x{a}"))
                    .unwrap_or_default();
                let staked = ledger.staked.get(&arg).copied().unwrap_or(false);
                let held = staked
                    || ledger.lagging.contains(&arg)
                    || ledger.exiting.get(&arg).copied().unwrap_or(false);
                let one = |b: bool| word(&BigUint::from(b as u8));
                match &data[..8.min(data.len())] {
                    s if s == selector("BOND()") => json!(word(&self.bond)),
                    s if s == selector("isStaked(address)") => json!(one(staked)),
                    // (bond, index, exitInitiatedAt)
                    s if s == selector("stakes(address)") => json!(format!(
                        "{}{:064x}{:064x}",
                        word(&if held {
                            self.bond.clone()
                        } else {
                            BigUint::default()
                        }),
                        0,
                        ledger.exiting.get(&arg).copied().unwrap_or(false) as u8
                    )),
                    _ => return Err("execution reverted".into()),
                }
            }
            "eth_estimateGas" => {
                let from = lower(params[0]["from"].as_str().unwrap_or(""));
                let value = parse_quantity(&params[0]["value"]);
                let balance = ledger.balances.get(&from).cloned().unwrap_or_default();
                if balance < value {
                    return Err("insufficient funds for transfer".into());
                }
                if value != self.bond {
                    return Err("execution reverted".into());
                }
                json!(quantity(&BigUint::from(
                    self.estimate.load(Ordering::SeqCst)
                )))
            }
            "eth_sendRawTransaction" => {
                let mode = self.broadcast.load(Ordering::SeqCst);
                if mode == BROADCAST_REFUSE {
                    return Err("transaction underpriced".into());
                }
                let raw = params[0].as_str().unwrap_or("").trim_start_matches("0x");
                let raw = microtor::util::hex_decode(raw).map_err(|_| "invalid hex")?;
                let tx = decode_transaction(&raw)?;
                let mined = ledger.mined_nonce.get(&tx.from).copied().unwrap_or(0);
                if ledger.txs.iter().any(|t| t.hash == tx.hash) {
                    return Err("already known".into());
                }
                if tx.nonce < mined {
                    return Err("nonce too low".into());
                }
                if let Some(old) = ledger.txs.iter().position(|t| {
                    t.from == tx.from && t.nonce == tx.nonce && t.mined.is_none() && t.visible
                }) {
                    let old_fee = &ledger.txs[old].max_fee;
                    if &tx.max_fee * 10u32 < old_fee * 11u32 {
                        return Err("replacement transaction underpriced".into());
                    }
                    ledger.txs.remove(old);
                } else if tx.nonce != mined + waiting(&ledger, &tx.from) {
                    return Err("nonce too high".into());
                }
                let balance = ledger.balances.get(&tx.from).cloned().unwrap_or_default();
                if balance < &tx.value + &tx.max_fee * tx.gas {
                    return Err("insufficient funds for gas * price + value".into());
                }
                let hash = tx.hash.clone();
                ledger.history.push(tx.clone());
                ledger.txs.push(tx);
                if mode == BROADCAST_LOSE_REPLY {
                    return Err("connection reset".into());
                }
                json!(hash)
            }
            "eth_getTransactionReceipt" => {
                let hash = params[0].as_str().unwrap_or("");
                let block = ledger.block;
                match ledger
                    .txs
                    .iter()
                    .find(|t| t.hash == hash)
                    .and_then(|t| t.mined)
                {
                    Some(ok) => json!({
                        "status": if ok { "0x1" } else { "0x0" },
                        "blockNumber": quantity(&BigUint::from(block)),
                    }),
                    None => Value::Null,
                }
            }
            "eth_getTransactionByHash" => {
                let hash = params[0].as_str().unwrap_or("");
                match ledger.txs.iter().any(|t| t.hash == hash) {
                    true => json!({"hash": hash}),
                    false => Value::Null,
                }
            }
            _ => return Err(format!("method {method} not supported")),
        })
    }
}

impl Http for FakeChain {
    fn post_json(&self, url: &str, body: &str) -> Result<String, String> {
        let request: Value = serde_json::from_str(body).map_err(|_| "not JSON")?;
        let method = request["method"].as_str().unwrap_or("").to_string();
        self.calls.lock().unwrap().push(format!("rpc {method}"));
        self.asked
            .lock()
            .unwrap()
            .push((method.clone(), url.to_string()));
        if self.down.load(Ordering::SeqCst) || self.down_urls.lock().unwrap().contains(url) {
            return Err("connection refused".into());
        }
        if method == "eth_getTransactionReceipt" && self.receipts_down.lock().unwrap().contains(url)
        {
            return Err("connection refused".into());
        }
        if let Some((m, raw)) = self.hostile_raw.lock().unwrap().clone() {
            if m == method {
                return Ok(raw);
            }
        }
        if let Some((m, value)) = self.hostile.lock().unwrap().clone() {
            if m == method {
                return Ok(json!({"jsonrpc": "2.0", "id": 1, "result": value}).to_string());
            }
        }
        if let Some((liar, says)) = self.staked_liar.lock().unwrap().clone() {
            let data = request["params"][0]["data"].as_str().unwrap_or("");
            if method == "eth_call"
                && liar == url
                && data
                    .trim_start_matches("0x")
                    .starts_with(&selector("isStaked(address)"))
            {
                let answer = format!("0x{:064x}", says as u8);
                return Ok(json!({"jsonrpc": "2.0", "id": 1, "result": answer}).to_string());
            }
        }
        if let Some((_, gas)) = self
            .estimate_liar
            .lock()
            .unwrap()
            .iter()
            .find(|(liar, _)| liar == url)
            .cloned()
        {
            if method == "eth_estimateGas" {
                let answer = format!("0x{gas:x}");
                return Ok(json!({"jsonrpc": "2.0", "id": 1, "result": answer}).to_string());
            }
        }
        if let Some(bond) = self.bond_liar.lock().unwrap().clone() {
            let data = request["params"][0]["data"].as_str().unwrap_or("");
            if method == "eth_call"
                && data
                    .trim_start_matches("0x")
                    .starts_with(&selector("BOND()"))
            {
                return Ok(json!({"jsonrpc": "2.0", "id": 1, "result": word(&bond)}).to_string());
            }
        }
        let all = self.nonce_all.load(Ordering::SeqCst);
        if all != u64::MAX
            && method == "eth_getTransactionCount"
            && request["params"][1] == "latest"
        {
            let answer = format!("0x{all:x}");
            return Ok(json!({"jsonrpc": "2.0", "id": 1, "result": answer}).to_string());
        }
        if let Some((liar, nonce)) = self.nonce_liar.lock().unwrap().clone() {
            if method == "eth_getTransactionCount"
                && liar == url
                && request["params"][1] == "latest"
            {
                let answer = format!("0x{nonce:x}");
                return Ok(json!({"jsonrpc": "2.0", "id": 1, "result": answer}).to_string());
            }
        }
        let reply = match self.answer(&method, &request["params"]) {
            Ok(result) => json!({"jsonrpc": "2.0", "id": 1, "result": result}),
            // A lost reply is a transport error, not an answer.
            Err(message) if message == "connection reset" => return Err(message),
            Err(message) => {
                json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": message}})
            }
        };
        Ok(reply.to_string())
    }

    fn get_status(&self, _url: &str) -> Result<(u16, bool), String> {
        Err("not used in setup".into())
    }
}

// ---------------------------------------------------------------------------------------------
// Reading a signed type-2 transaction back

/// One RLP item: `(payload, is_list, bytes used)`.
fn rlp_item(data: &[u8]) -> Result<(&[u8], bool, usize), String> {
    let bad = || "invalid RLP".to_string();
    let first = *data.first().ok_or_else(bad)?;
    let (offset, len, list) = match first {
        0x00..=0x7f => return Ok((&data[..1], false, 1)),
        0x80..=0xb7 => (1, (first - 0x80) as usize, false),
        0xb8..=0xbf => {
            let n = (first - 0xb7) as usize;
            let len = data.get(1..1 + n).ok_or_else(bad)?;
            (
                1 + n,
                len.iter().fold(0usize, |a, b| a << 8 | *b as usize),
                false,
            )
        }
        0xc0..=0xf7 => (1, (first - 0xc0) as usize, true),
        0xf8..=0xff => {
            let n = (first - 0xf7) as usize;
            let len = data.get(1..1 + n).ok_or_else(bad)?;
            (
                1 + n,
                len.iter().fold(0usize, |a, b| a << 8 | *b as usize),
                true,
            )
        }
    };
    let payload = data.get(offset..offset + len).ok_or_else(bad)?;
    Ok((payload, list, offset + len))
}

fn rlp_list_header(len: usize, out: &mut Vec<u8>) {
    if len < 56 {
        out.push(0xc0 + len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0xf7 + (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

/// Decode a signed EIP-1559 transaction and recover who signed it.
pub fn decode_transaction(raw: &[u8]) -> Result<SentTransaction, String> {
    if raw.first() != Some(&0x02) {
        return Err("not a type-2 transaction".into());
    }
    let (body, list, _) = rlp_item(&raw[1..])?;
    if !list {
        return Err("invalid RLP".into());
    }
    let mut fields = Vec::new();
    let mut ends = Vec::new();
    let mut at = 0;
    while at < body.len() {
        let (payload, _, used) = rlp_item(&body[at..])?;
        fields.push(payload);
        at += used;
        ends.push(at);
    }
    if fields.len() != 12 {
        return Err("a type-2 transaction has 12 fields".into());
    }
    let number = |i: usize| BigUint::from_bytes_be(fields[i]);
    if number(0) != BigUint::from(network::CHAIN_ID) {
        return Err("wrong chain id".into());
    }
    let mut unsigned = vec![0x02];
    rlp_list_header(ends[8], &mut unsigned);
    unsigned.extend_from_slice(&body[..ends[8]]);
    let mut rs = [0u8; 64];
    rs[32 - fields[10].len()..32].copy_from_slice(fields[10]);
    rs[64 - fields[11].len()..].copy_from_slice(fields[11]);
    let signature = Signature::from_slice(&rs).map_err(|_| "invalid signature")?;
    let recovery = RecoveryId::from_byte(fields[9].first().copied().unwrap_or(0))
        .ok_or("invalid recovery id")?;
    let key = VerifyingKey::recover_from_prehash(&keccak256(&unsigned), &signature, recovery)
        .map_err(|_| "invalid signature")?;
    let public = key.to_encoded_point(false);
    let from = format!(
        "0x{}",
        microtor::util::hex_encode(&keccak256(&public.as_bytes()[1..])[12..])
    );
    let small = |i: usize| u64::try_from(number(i)).unwrap_or(u64::MAX);
    Ok(SentTransaction {
        hash: format!("0x{}", microtor::util::hex_encode(&keccak256(raw))),
        from,
        to: format!("0x{}", microtor::util::hex_encode(fields[5])),
        value: number(6),
        data: fields[7].to_vec(),
        nonce: small(1),
        gas: small(4),
        priority: number(2),
        max_fee: number(3),
        mined: None,
        foreign: false,
        visible: true,
    })
}
