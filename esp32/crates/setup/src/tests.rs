//! The setup flow against the fake board and chain (`fake.rs`). Item numbers refer to the
//! review of the first version.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use num_bigint::BigUint;
use serde_json::{json, Value};
use shadenode::chain::Wallet;

use crate::fake::{
    demo_networks, Clock, FakePlatform, BROADCAST_LOSE_REPLY, BROADCAST_NORMAL, BROADCAST_REFUSE,
    FAKE_ONION,
};
use crate::http::{Method, Request, Response, Via};
use crate::network;
use crate::platform::{
    Platform, SetupReason, KEY_BOND_TX, KEY_CONSENT, KEY_HOTSPOT_PASS, KEY_IN_PROGRESS, KEY_SLASH,
};
use crate::setup::same;
use crate::{
    checksum_address, hmac_sha256, hotspot_ssid, local_name, setup_needed, Config, Setup,
    SetupNeeded, LOGIN_CONTEXT,
};

/// An obviously fake sticker password.
const STICKER: &str = "test-sticker-pass";
const HOME: &str = "Home Wi-Fi";
const HOME_PASS: &str = "correct-horse";
const LAN_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 23);
const HOTSPOT: &str = "10.231.83.1";
/// 0.001 ETH in wei.
const MILLI_ETH: u64 = 1_000_000_000_000_000;

fn vector() -> Value {
    let all: Value =
        serde_json::from_str(include_str!("../../../../testdata/vectors.json")).unwrap();
    all["operatorAnnounce"].clone()
}

struct Board {
    p: FakePlatform,
    setup: Setup<FakePlatform>,
}

impl Board {
    fn platform(seed: u64) -> FakePlatform {
        let clock = Clock::Manual(Arc::new(AtomicU64::new(0)));
        let p = FakePlatform::new(clock, demo_networks(LAN_IP), Some(seed));
        p.set(KEY_HOTSPOT_PASS, STICKER).unwrap();
        p.calls.lock().unwrap().clear();
        p
    }

    fn new(seed: u64) -> Self {
        Self::boot(Self::platform(seed))
    }

    /// Power on with what is in flash (the radio starts disconnected).
    fn boot(p: FakePlatform) -> Self {
        p.drop_connection();
        let setup = Setup::new(p.clone(), Config::default()).unwrap();
        Self { p, setup }
    }

    fn reboot(self) -> Self {
        Self::boot(self.p)
    }

    /// Let `seconds` of board time pass, polling as the worker would.
    fn run(&self, seconds: u64) {
        for _ in 0..seconds * 4 {
            self.setup.poll();
            self.p.clock.advance(Duration::from_millis(250));
        }
    }

    fn host(via: Via) -> String {
        match via {
            Via::Hotspot => HOTSPOT.into(),
            Via::Lan => LAN_IP.to_string(),
        }
    }

    fn call(
        &self,
        method: Method,
        target: &str,
        via: Via,
        body: Value,
        session: Option<&str>,
    ) -> Response {
        let mut r = Request::new(method, target, via);
        let host = Self::host(via);
        if method == Method::Post {
            r.setup_header = true;
            r.origin = Some(format!("http://{host}"));
            r.fetch_site = Some("same-origin".into());
            r.body = body.to_string().into_bytes();
        }
        r.host = Some(host);
        r.session = session.map(str::to_owned);
        self.setup.handle(&r)
    }

    fn get(&self, target: &str, via: Via, session: Option<&str>) -> Response {
        self.call(Method::Get, target, via, Value::Null, session)
    }

    fn post(&self, target: &str, via: Via, body: Value, session: Option<&str>) -> Response {
        self.call(Method::Post, target, via, body, session)
    }

    fn state(&self) -> Value {
        body(&self.get("/api/state", Via::Hotspot, None))
    }

    fn chain(&self) -> Value {
        self.state()["chain"].clone()
    }

    /// The page's login: a nonce, then the HMAC of the password over it.
    fn try_login(&self, password: &str) -> Response {
        let nonce = body(&self.post("/api/challenge", Via::Lan, json!({}), None))["nonce"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let proof = microtor::util::hex_encode(&hmac_sha256(
            password.as_bytes(),
            format!("{LOGIN_CONTEXT}{nonce}").as_bytes(),
        ));
        self.post(
            "/api/login",
            Via::Lan,
            json!({"nonce": nonce, "proof": proof}),
            None,
        )
    }

    fn login(&self) -> String {
        let r = self.try_login(STICKER);
        assert_eq!(r.status, 200, "{:?}", body(&r));
        let cookie = r.set_cookie.unwrap();
        assert!(
            cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"),
            "{cookie}"
        );
        let token = cookie
            .split(';')
            .next()
            .unwrap()
            .strip_prefix("sn_setup=")
            .unwrap();
        assert_eq!(token.len(), 32);
        token.to_string()
    }

    fn join(&self, ssid: &str, password: &str) {
        let r = self.post(
            "/api/wifi",
            Via::Hotspot,
            json!({"ssid": ssid, "password": password}),
            None,
        );
        assert_eq!(r.status, 200);
        self.run(5);
    }

    fn join_home(&self) {
        self.join(HOME, HOME_PASS);
        assert_eq!(self.state()["wifi"]["status"], "connected");
    }

    fn consent(&self) {
        let r = self.post("/api/start", Via::Hotspot, json!({}), None);
        assert_eq!(r.status, 200, "{:?}", body(&r));
        self.run(1);
        assert_eq!(self.p.setting(KEY_CONSENT).as_deref(), Some("1"));
    }

    fn address(&self) -> String {
        self.state()["wallet"]["address"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
    }

    fn secret(&self) -> String {
        self.p.setting(KEY_SLASH).unwrap()
    }

    fn rpc(&self, method: &str) -> usize {
        let call = format!("rpc {method}");
        self.p
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| **c == call)
            .count()
    }

    fn sent(&self) -> usize {
        self.p.chain.accepted().len()
    }

    fn fund(&self, milli: u64) {
        self.p.chain.fund(&self.address(), &wei(milli));
    }
}

fn body(r: &Response) -> Value {
    serde_json::from_slice(r.body.bytes()).unwrap_or(Value::Null)
}

fn wei(milli: u64) -> BigUint {
    BigUint::from(milli * MILLI_ETH)
}

fn gwei(n: u64) -> BigUint {
    BigUint::from(n * 1_000_000_000)
}

/// A board that already has the golden vector's key (funded) and these settings.
fn board_with_key(seed: u64, settings: &[(&str, &str)]) -> Board {
    let p = Board::platform(seed);
    p.set(KEY_SLASH, vector()["operatorPriv"].as_str().unwrap())
        .unwrap();
    for (key, value) in settings {
        p.set(key, value).unwrap();
    }
    p.calls.lock().unwrap().clear();
    Board::boot(p)
}

fn vector_operator() -> String {
    vector()["operator"].as_str().unwrap().to_ascii_lowercase()
}

#[test]
fn full_setup_from_hotspot_to_node() {
    let b = Board::new(1);
    b.run(2);
    let s = b.state();
    assert_eq!(s["step"], "wifi");
    assert_eq!(s["hotspot"], hotspot_ssid(STICKER));
    assert_eq!(s["local"], format!("http://{}/", local_name(STICKER)));
    let names: Vec<&str> = s["scan"]["networks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["ssid"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [HOME, "Neighbours", "Mesh", "Cafe Guest"],
        "strongest first, duplicates merged"
    );
    b.join_home();
    assert_eq!(b.p.setting("ssid").as_deref(), Some(HOME));
    assert_eq!(b.p.setting("pass").as_deref(), Some(HOME_PASS));

    // Before the tap: no wallet made and nothing signed or written, but the real bond and
    // fee are on the page (item C).
    b.run(30);
    let s = b.state();
    assert_eq!(s["wallet"]["status"], "none");
    assert_eq!(
        (s["chain"]["bond"].clone(), s["chain"]["ceiling"].clone()),
        (json!("0.001"), json!("0.0005"))
    );
    assert_eq!(b.p.setting(KEY_SLASH), None);
    assert_eq!(
        b.rpc("eth_estimateGas") + b.rpc("eth_sendRawTransaction"),
        0
    );

    b.consent();
    let secret: [u8; 32] = microtor::util::hex_fixed(&b.secret()).unwrap();
    let wallet = Wallet::from_secret(&secret).unwrap();
    let address = wallet.address_hex();
    let s = b.state();
    assert_eq!(
        s["wallet"]["address"],
        checksum_address(&address),
        "shown with its checksum"
    );
    assert_eq!(
        s["wallet"]["uri"],
        format!("ethereum:{}@11155111", checksum_address(&address))
    );

    b.run(3);
    let c = b.chain();
    assert_eq!(c["status"], "funding");
    // 0.001 ETH bond plus the 0.0005 ETH fee ceiling; the current fee is 120,000 gas at
    // 2 * 1 gwei base + 1 gwei tip.
    assert_eq!(
        (c["bond"].clone(), c["needed"].clone(), c["ceiling"].clone()),
        (json!("0.001"), json!("0.0015"), json!("0.0005"))
    );
    assert_eq!(c["fee"], "0.00036");

    b.fund(1);
    b.run(15);
    assert_eq!(b.chain()["more"], "0.0005");
    assert_eq!(b.sent(), 0, "not enough for the bond and its fee");

    b.fund(1);
    b.run(15);
    let s = b.state();
    assert_eq!(s["step"], "bonding");
    assert_eq!(s["chain"]["status"], "pending");
    let txs = b.p.chain.accepted();
    assert_eq!(txs.len(), 1);
    let tx = &txs[0];
    assert_eq!(tx.from, address);
    assert_eq!(tx.to, network::GATEWAY_REGISTRY);
    assert_eq!(tx.value, b.p.chain.bond, "exactly BOND");
    assert_eq!(tx.data, shadenode::chain::register_calldata());
    assert_eq!(
        (tx.gas, tx.max_fee.clone(), tx.priority.clone()),
        (120_000, gwei(3), gwei(1))
    );
    assert!(&tx.max_fee * tx.gas <= BigUint::from(network::FEE_CEILING_WEI));
    // Item 31: saved before it was broadcast.
    {
        let calls = b.p.calls.lock().unwrap();
        let saved = calls.iter().position(|c| c == "set bond_tx").unwrap();
        let sent = calls
            .iter()
            .position(|c| c == "rpc eth_sendRawTransaction")
            .unwrap();
        assert!(saved < sent, "bond_tx is saved before the broadcast");
    }
    assert!(b.p.setting(KEY_BOND_TX).unwrap().ends_with(&tx.hash));

    b.run(60);
    assert_eq!(b.sent(), 1, "never a second bond while one is pending");
    b.p.chain.mine();
    b.run(10);
    let s = b.state();
    assert_eq!(s["step"], "authorized");
    assert_eq!(s["operator"], checksum_address(&address));
    assert_eq!(s["can_finish"], true);

    let store = b.p.store.lock().unwrap().clone();
    let keys: Vec<&str> = store.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "ap_pass",
            "contract",
            "elders",
            "epoch",
            "operator",
            "operator_sig",
            "pass",
            "rpc",
            "slash_key",
            "ssid"
        ]
    );
    assert_eq!(store["epoch"], "60");
    assert_eq!(store["contract"], network::STAKING_CONTRACT);
    assert_eq!(store["rpc"], network::RPC_URLS.join(","));
    assert_eq!(store["elders"], network::ELDERS.join(","));
    assert_eq!(store["operator"], address, "settings keep lower case");
    assert_eq!(
        store["operator_sig"],
        wallet.operator_signature(FAKE_ONION).unwrap()
    );
    assert_eq!(setup_needed(&b.p), None);

    assert_eq!(
        b.post("/api/finish", Via::Hotspot, json!({}), None).status,
        200
    );
    assert_eq!(
        b.post("/api/scan", Via::Hotspot, json!({}), None).status,
        409
    );
    b.run(3);
    assert_eq!(b.p.restarts.load(Ordering::SeqCst), 1);
}

/// Item 2: a node set up by hand, with a funded wallet and no operator, that fell into setup
/// mode: with nobody at the page nothing is sent and nothing is overwritten.
#[test]
fn a_funded_board_does_nothing_without_the_tap_and_keeps_its_settings() {
    let own = [
        ("ssid", HOME),
        ("pass", HOME_PASS),
        ("contract", network::STAKING_CONTRACT),
        ("rpc", "https://own.rpc.example"),
    ];
    let b = board_with_key(2, &own);
    *b.p.reason.lock().unwrap() = SetupReason::Button;
    let b = b.reboot();
    b.p.chain.fund(&vector_operator(), &wei(1000));
    let before = b.p.store.lock().unwrap().clone();
    b.run(10 * 60);
    assert_eq!(b.sent(), 0);
    assert_eq!(b.rpc("eth_estimateGas"), 0);
    assert_eq!(
        *b.p.store.lock().unwrap(),
        before,
        "no setting written without the tap"
    );
    assert_eq!(b.chain()["status"], "ready");

    // With the tap it bonds, and writes only what was missing.
    b.consent();
    b.run(20);
    assert_eq!(b.sent(), 1);
    b.p.chain.mine();
    b.run(10);
    assert_eq!(b.state()["step"], "authorized");
    assert_eq!(
        b.p.setting("rpc").as_deref(),
        Some("https://own.rpc.example"),
        "kept"
    );
    assert_eq!(b.p.setting("epoch").as_deref(), Some("60"), "added");
    assert_eq!(
        b.p.setting("operator_sig").as_deref(),
        vector()["operatorSig"].as_str()
    );
}

#[test]
fn conflicting_settings_stop_setup_before_the_tap() {
    let b = board_with_key(
        3,
        &[("contract", "0x000000000000000000000000000000000000dead")],
    );
    b.p.chain.fund(&vector_operator(), &wei(1000));
    b.run(1);
    b.join_home();
    b.run(5);
    let s = b.state();
    assert!(
        s["start_refused"]
            .as_str()
            .unwrap()
            .contains("not the public staking contract"),
        "{s}"
    );
    let r = b.post("/api/start", Via::Hotspot, json!({}), None);
    assert_eq!(r.status, 409);
    b.run(60);
    assert_eq!(b.p.setting(KEY_CONSENT), None);
    assert_eq!(b.sent(), 0);
    let b = board_with_key(4, &[("epoch", "120")]);
    b.run(1);
    b.join_home();
    assert!(b.state()["start_refused"]
        .as_str()
        .unwrap()
        .contains("epoch"));
}

/// Item 3: a quote above the ceiling waits; the ask is the bond plus the ceiling.
#[test]
fn fees_over_the_ceiling_wait() {
    let b = Board::new(5);
    b.run(1);
    b.join_home();
    b.consent();
    b.p.chain.tip_gwei.store(5000, Ordering::SeqCst);
    b.fund(1000);
    b.run(30);
    let c = b.chain();
    assert_eq!(c["status"], "fees_high", "{c}");
    assert_eq!(c["needed"], "0.0015");
    assert_eq!(b.sent(), 0);
    assert_eq!(b.rpc("eth_estimateGas"), 0, "not even prepared");
    b.p.chain.tip_gwei.store(1, Ordering::SeqCst);
    b.run(70);
    let txs = b.p.chain.accepted();
    assert_eq!(txs.len(), 1);
    assert!(&txs[0].max_fee * txs[0].gas <= BigUint::from(network::FEE_CEILING_WEI));
}

/// Item 4: whatever write the power goes out on, the node never sees a half-written set as
/// complete, and the next boot finishes the job.
#[test]
fn a_power_cut_during_the_settings_write_is_never_mistaken_for_done() {
    let mut completed_at = None;
    for writes in 0..12 {
        // The saved network is joined without writing anything, so every write counted is
        // the authorize step's.
        let b = board_with_key(
            6,
            &[("ssid", HOME), ("pass", HOME_PASS), (KEY_CONSENT, "1")],
        );
        b.p.chain.set_staked(&vector_operator());
        b.p.faults.lock().unwrap().writes_left = Some(writes);
        b.run(20);
        if b.state()["step"] == "authorized" {
            completed_at = Some(writes);
            break;
        }
        assert!(
            setup_needed(&b.p).is_some(),
            "power cut after {writes} writes looks complete"
        );
        assert!(
            b.p.setting("operator_sig").is_none()
                || b.p.setting(KEY_IN_PROGRESS).is_some()
                || b.p.setting(KEY_CONSENT).is_some(),
            "a signature without the marker after {writes} writes"
        );
        b.p.faults.lock().unwrap().writes_left = None;
        let b = b.reboot();
        b.run(20);
        // A cut at the very last write (removing bond_ok) leaves a set-up board that only
        // tidies up on the next boot, so it shows as already configured.
        let step = b.state()["step"].clone();
        assert!(
            step == "authorized" || writes == 9 && step == "configured",
            "after a cut at write {writes}: {step}"
        );
        assert_eq!(setup_needed(&b.p), None);
        assert_eq!(
            b.p.setting("operator_sig").as_deref(),
            vector()["operatorSig"].as_str()
        );
        assert_eq!(b.p.setting(KEY_IN_PROGRESS), None);
    }
    // wip, 4 settings, operator, operator_sig, then removing bond_tx, bond_ok and wip.
    assert_eq!(completed_at, Some(10));
}

/// Item 1: an unreadable key is never replaced, and nothing goes ahead.
#[test]
fn an_unreadable_wallet_key_is_not_replaced() {
    let b = board_with_key(7, &[]);
    b.p.faults.lock().unwrap().get.insert(KEY_SLASH.into());
    let b = b.reboot();
    b.run(1);
    b.join_home();
    b.run(30);
    let s = b.state();
    assert_eq!(s["wallet"]["status"], "broken");
    assert!(s["start_refused"]
        .as_str()
        .unwrap()
        .contains("could not read"));
    assert_eq!(
        b.post("/api/start", Via::Hotspot, json!({}), None).status,
        409
    );
    assert_eq!(
        b.p.setting(KEY_SLASH).as_deref(),
        vector()["operatorPriv"].as_str(),
        "untouched"
    );
    assert!(!b
        .p
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|c| c == "set slash_key"
            || c == "rpc eth_estimateGas"
            || c == "rpc eth_sendRawTransaction"));
}

#[test]
fn unreadable_settings_stop_the_flow_and_keep_the_node_off() {
    let b = Board::new(8);
    b.p.faults.lock().unwrap().get.insert("contract".into());
    assert!(matches!(setup_needed(&b.p), Some(SetupNeeded::NoWifi)));
    b.p.set("ssid", HOME).unwrap();
    assert!(matches!(
        setup_needed(&b.p),
        Some(SetupNeeded::Unreadable(_))
    ));
    let b = b.reboot();
    b.run(1);
    let s = b.state();
    assert!(s["fault"].as_str().unwrap().contains("could not read"));
    assert!(s["start_refused"].is_string());
    assert_eq!(s["can_finish"], false);
}

/// Items 1 and 32: failed writes.
#[test]
fn failed_writes_stop_the_step_that_needed_them() {
    // The consent itself.
    let b = Board::new(9);
    b.run(1);
    b.join_home();
    b.p.faults.lock().unwrap().set.insert(KEY_CONSENT.into());
    b.post("/api/start", Via::Hotspot, json!({}), None);
    b.run(2);
    assert!(b.state()["settings_error"]
        .as_str()
        .unwrap()
        .contains("could not save"));
    assert_eq!(b.state()["consent"], false);
    // The wallet key: never used if it did not save, or saved differently.
    for fault in ["set", "lie"] {
        let b = Board::new(10);
        b.run(1);
        b.join_home();
        let mut f = b.p.faults.lock().unwrap();
        if fault == "set" {
            f.set.insert(KEY_SLASH.into())
        } else {
            f.lie.insert(KEY_SLASH.into())
        };
        drop(f);
        b.post("/api/start", Via::Hotspot, json!({}), None);
        b.run(2);
        assert_eq!(b.state()["wallet"]["status"], "broken", "{fault}");
        assert_eq!(b.get("/wallet.svg", Via::Hotspot, None).status, 404);
    }
    // The bond record: nothing is sent if it cannot be saved first.
    let b = Board::new(11);
    b.run(1);
    b.join_home();
    b.consent();
    b.p.faults.lock().unwrap().set.insert(KEY_BOND_TX.into());
    b.fund(2);
    b.run(30);
    assert_eq!(b.sent(), 0);
    assert_eq!(b.rpc("eth_sendRawTransaction"), 0);
    assert!(b.chain()["error"]
        .as_str()
        .unwrap()
        .contains("nothing was sent"));
}

/// Item 31: the settings must read back as written before the marker is removed.
#[test]
fn a_settings_write_that_reads_back_wrong_keeps_setup_open() {
    let b = board_with_key(12, &[(KEY_CONSENT, "1")]);
    b.p.chain.set_staked(&vector_operator());
    b.p.faults.lock().unwrap().lie.insert("operator_sig".into());
    b.run(1);
    b.join_home();
    b.run(10);
    let s = b.state();
    assert!(
        s["settings_error"]
            .as_str()
            .unwrap()
            .contains("could not save its node settings"),
        "{s}"
    );
    assert!(b
        .p
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|c| c == "set operator_sig"));
    assert_eq!(s["can_finish"], false);
    assert_eq!(b.p.setting(KEY_IN_PROGRESS).as_deref(), Some("1"));
    assert!(setup_needed(&b.p).is_some());
}

/// Items 6 and N: refused only when the station's address or its gateway is inside the
/// hotspot's /24; a 10.0.0.0/8 home network that merely contains it is fine, and the
/// listener still decides which side a client is on.
#[test]
fn only_a_real_clash_with_the_hotspot_subnet_is_refused() {
    use crate::fake::{FakeNetwork, Outcome};
    let b = Board::new(13);
    let add = |ssid: &str, outcome| {
        b.p.networks.lock().unwrap().push(FakeNetwork {
            ssid: ssid.into(),
            rssi: -50,
            secure: true,
            outcome,
        })
    };
    let ip = |a, b2, c, d| Ipv4Addr::new(a, b2, c, d);
    add(
        "Gateway clash",
        Outcome::JoinsVia(
            Some(HOME_PASS.into()),
            ip(192, 168, 50, 10),
            24,
            ip(10, 231, 83, 1),
        ),
    );
    add(
        "Big LAN",
        Outcome::Joins(Some(HOME_PASS.into()), ip(10, 1, 2, 3), 8),
    );
    b.run(1);
    for clash in ["Mesh", "Gateway clash"] {
        b.join(clash, HOME_PASS);
        let s = b.state();
        assert_eq!(s["wifi"]["status"], "failed", "{clash}");
        assert!(
            s["wifi"]["failure"]["reason"]
                .as_str()
                .unwrap()
                .contains("inside the board's own setup network"),
            "{s}"
        );
        assert_eq!(b.p.setting("ssid"), None);
    }
    b.join("Big LAN", HOME_PASS);
    assert_eq!(b.state()["wifi"]["status"], "connected");
    assert_eq!(
        b.setup.classify(Via::Hotspot, ip(10, 231, 83, 40)),
        Some(Via::Hotspot)
    );
    assert_eq!(
        b.setup.classify(Via::Hotspot, ip(10, 1, 2, 50)),
        None,
        "a LAN client routed to the hotspot address"
    );
    assert_eq!(b.setup.classify(Via::Lan, ip(10, 1, 2, 50)), Some(Via::Lan));
    assert_eq!(
        b.setup.classify(Via::Lan, ip(10, 231, 83, 40)),
        Some(Via::Lan),
        "the listener decides"
    );
    let mut r = Request::new(Method::Get, "/api/state", Via::Lan);
    r.host = Some("10.1.2.3".into());
    assert_eq!(
        b.setup.handle(&r).status,
        401,
        "the LAN side still needs the login"
    );
}

#[test]
fn which_side_a_connection_came_from() {
    let b = Board::new(14);
    let ip = |a, b2, c, d| Ipv4Addr::new(a, b2, c, d);
    assert_eq!(
        b.setup.classify(Via::Hotspot, ip(10, 231, 83, 20)),
        Some(Via::Hotspot)
    );
    assert_eq!(
        b.setup.classify(Via::Hotspot, ip(192, 168, 1, 50)),
        None,
        "routed in from the home network"
    );
    assert_eq!(b.setup.classify(Via::Hotspot, ip(10, 231, 83, 1)), None);
    assert_eq!(
        b.setup.classify(Via::Lan, ip(192, 168, 1, 50)),
        None,
        "not joined yet"
    );
    b.run(1);
    b.join_home();
    assert_eq!(
        b.setup.classify(Via::Lan, ip(192, 168, 1, 50)),
        Some(Via::Lan)
    );
    assert_eq!(
        b.setup.classify(Via::Lan, ip(10, 231, 83, 20)),
        Some(Via::Lan),
        "the listener decides; the home network side always needs the login"
    );
    // The home network may use the mDNS name as Host.
    let mut r = Request::new(Method::Get, "/api/state", Via::Lan);
    r.host = Some(local_name(STICKER));
    assert_eq!(b.setup.handle(&r).status, 401);
    r.host = Some("evil.example".into());
    assert_eq!(b.setup.handle(&r).status, 421);
}

/// Item 7: a lost reply, then "nonce too low" from the next endpoint: the bond is followed,
/// not forgotten.
#[test]
fn a_lost_broadcast_reply_is_followed_not_forgotten() {
    let b = Board::new(15);
    b.run(1);
    b.join_home();
    b.consent();
    b.p.chain
        .broadcast
        .store(BROADCAST_LOSE_REPLY, Ordering::SeqCst);
    b.fund(2);
    b.run(20);
    b.p.chain
        .broadcast
        .store(BROADCAST_NORMAL, Ordering::SeqCst);
    let c = b.chain();
    assert_eq!(c["status"], "pending", "{c}");
    assert_eq!(c["unsure"], true);
    assert!(b.p.setting(KEY_BOND_TX).is_some());
    b.run(200);
    assert_eq!(
        b.chain()["status"],
        "pending",
        "still known, so still pending"
    );
    b.p.chain.mine();
    b.run(40);
    assert_eq!(b.state()["step"], "authorized");
    assert_eq!(b.sent(), 1);
}

/// Item 7: a receipt from an endpoint ahead of the one answering isStaked.
#[test]
fn a_receipt_is_not_trusted_without_is_staked() {
    let b = Board::new(16);
    b.run(1);
    b.join_home();
    b.consent();
    b.p.chain.stake_lag.store(true, Ordering::SeqCst);
    b.fund(2);
    b.run(20);
    b.p.chain.mine();
    b.run(120);
    let c = b.chain();
    assert_eq!(c["status"], "confirming", "{c}");
    assert_ne!(b.state()["step"], "authorized");
    assert!(b.p.setting("operator_sig").is_none());
    b.p.chain.catch_up();
    b.run(10);
    assert_eq!(b.state()["step"], "authorized");
}

/// Item 7: a staked address wins over a failure, without a tap.
#[test]
fn staked_wins_over_a_stale_failure() {
    let b = Board::new(17);
    b.run(1);
    b.join_home();
    b.consent();
    b.fund(3);
    b.run(20);
    b.p.chain.revert_next.store(true, Ordering::SeqCst);
    b.p.chain.mine();
    b.run(20);
    let c = b.chain();
    assert_eq!(c["status"], "failed");
    assert!(c["reason"].as_str().unwrap().contains("reverted"));
    assert_eq!(b.p.setting(KEY_BOND_TX), None);
    b.p.chain.set_staked(&b.address());
    b.run(6 * 60);
    assert_eq!(b.state()["step"], "authorized");
}

/// Items J and 32: a refused broadcast (or a power cut between saving and broadcasting) is
/// "not seen yet", never "dropped": once no endpoint knows it and its nonce is unused, the same
/// transaction is sent again, and it goes through when an endpoint takes it.
#[test]
fn a_bond_no_endpoint_has_seen_is_sent_again_not_called_dropped() {
    let b = Board::new(18);
    b.run(1);
    b.join_home();
    b.consent();
    b.p.chain
        .broadcast
        .store(BROADCAST_REFUSE, Ordering::SeqCst);
    b.fund(3);
    b.run(20);
    assert_eq!(b.sent(), 0);
    assert_eq!(b.chain()["status"], "pending");
    let record =
        b.p.setting(KEY_BOND_TX)
            .expect("kept while it is looked for");
    let b = b.reboot();
    b.run(1);
    b.join_home();
    b.run(200);
    let c = b.chain();
    assert_eq!(c["status"], "pending", "{c}");
    assert_eq!(c["unseen"], true);
    assert_eq!(
        b.p.setting(KEY_BOND_TX).as_deref(),
        Some(record.as_str()),
        "the same transaction, not a new one"
    );
    let asked = b.p.chain.asked.lock().unwrap().clone();
    for url in network::RPC_URLS {
        assert!(
            asked
                .iter()
                .any(|(m, u)| m == "eth_getTransactionByHash" && u == url),
            "{url} was not asked"
        );
    }
    assert!(!b.state().to_string().contains("Nothing was spent"));
    b.p.chain
        .broadcast
        .store(BROADCAST_NORMAL, Ordering::SeqCst);
    b.run(200);
    let own = b.p.chain.own();
    assert!(
        !own.is_empty() && own.iter().all(|t| t.nonce == 0),
        "one nonce only"
    );
    assert!(
        record.ends_with(&own[0].hash),
        "the saved transaction itself went out first"
    );
    b.p.chain.mine();
    b.run(20);
    assert_eq!(b.state()["step"], "authorized");
}

/// Item 8: a bond that stays unmined is replaced at a higher fee, under the ceiling.
#[test]
fn a_stuck_bond_is_replaced_at_higher_fees_under_the_ceiling() {
    let b = Board::new(19);
    b.run(1);
    b.join_home();
    b.consent();
    b.fund(3);
    b.run(20);
    assert_eq!(b.sent(), 1);
    b.run(6 * 60);
    let c = b.chain();
    assert_eq!(c["attempts"], 2, "{c}");
    assert!(c["pending_seconds"].as_u64().unwrap() > 300);
    b.run(30 * 60);
    let txs = b.p.chain.accepted();
    assert_eq!(
        txs.len(),
        3,
        "3 → 3.375 → 3.8 gwei; 4.27 would pass the ceiling"
    );
    assert!(txs.iter().all(|t| t.nonce == txs[0].nonce));
    assert!(txs.windows(2).all(|w| w[1].max_fee > w[0].max_fee));
    assert!(txs
        .iter()
        .all(|t| &t.max_fee * t.gas <= BigUint::from(network::FEE_CEILING_WEI)));
    assert_eq!(b.chain()["capped"], true);
    assert_eq!(b.p.chain.transactions().len(), 1, "each replaced the last");
    b.p.chain.mine();
    b.run(20);
    assert_eq!(b.state()["step"], "authorized");
}

/// Item 9.
#[test]
fn a_set_up_board_leaves_setup_mode_by_itself() {
    let configured = [
        ("ssid", HOME),
        ("pass", HOME_PASS),
        ("operator", "0x00000000000000000000000000000000000000aa"),
        ("operator_sig", "0x01"),
    ];
    // (reason, page in use, the network is reachable, settings complete,
    //  restarted within 2.5 minutes, restarted within 16 minutes)
    use SetupReason::*;
    for (reason, page_open, home, complete, early, late) in [
        (NetworkUnreachable, false, true, true, true, true),
        (NetworkUnreachable, true, true, true, false, false),
        (Button, false, true, true, false, true),
        (Console, false, true, true, false, true),
        (NotConfigured, false, true, true, false, true),
        // Off the network: the unreachable reason's 2 minutes need the network back, the
        // 15 minutes do not.
        (NetworkUnreachable, false, false, true, false, true),
        (Button, false, false, true, false, true),
        (Button, true, true, true, false, false),
        // Not set up: it cannot run as a node, so it never leaves.
        (Button, false, true, false, false, false),
        (NoCredentials, false, true, false, false, false),
    ] {
        let p = Board::platform(20);
        for (k, v) in configured {
            if complete || !k.starts_with("operator") {
                p.set(k, v).unwrap();
            }
        }
        if !home {
            p.drop_connection();
            p.networks.lock().unwrap().retain(|n| n.ssid != HOME);
        }
        *p.reason.lock().unwrap() = reason;
        let b = Board::boot(p);
        let mut restarted_early = false;
        for minute in 0..64 {
            b.run(15);
            if page_open {
                b.state();
            }
            if minute == 9 {
                restarted_early = b.p.restarts.load(Ordering::SeqCst) > 0;
            }
        }
        let label = format!("{reason:?} page_open={page_open} home={home} complete={complete}");
        assert_eq!(restarted_early, early, "{label}: within 2.5 minutes");
        assert_eq!(
            b.p.restarts.load(Ordering::SeqCst) > 0,
            late,
            "{label}: within 16 minutes"
        );
    }
}

/// A board set up for the first time in a setup mode whose reason was the unreachable network
/// gets the 15 minutes to take the backup, not the 2-minute return of a board that was set up
/// before.
#[test]
fn a_first_time_setup_gets_fifteen_minutes_whatever_the_reason() {
    let b = board_with(
        35,
        SetupReason::NetworkUnreachable,
        &[("ssid", HOME), ("pass", HOME_PASS)],
    );
    b.run(10);
    assert_eq!(b.state()["wifi"]["status"], "connected");
    b.consent();
    b.fund(2);
    for _ in 0..30 {
        b.run(5);
        b.p.chain.mine();
        if b.state()["step"] == "authorized" {
            break;
        }
    }
    assert_eq!(b.state()["step"], "authorized");
    // Nobody on the page from now on.
    for _ in 0..12 {
        b.run(15);
    }
    assert_eq!(
        b.p.restarts.load(Ordering::SeqCst),
        0,
        "not after 3 minutes"
    );
    b.run(15 * 60);
    assert_eq!(b.p.restarts.load(Ordering::SeqCst), 1, "after 15");
}

/// A bond on its way keeps a set-up board in setup mode: it never restarts by itself, and the
/// node would not start either.
#[test]
fn a_bond_record_keeps_a_set_up_board_in_setup_mode() {
    let b = board_with(
        36,
        SetupReason::Console,
        &[
            ("ssid", HOME),
            ("pass", HOME_PASS),
            ("operator", "0x00000000000000000000000000000000000000aa"),
            ("operator_sig", "0x01"),
            (KEY_BOND_TX, "not a record"),
        ],
    );
    assert_eq!(setup_needed(&b.p), Some(SetupNeeded::Unfinished));
    b.run(20 * 60);
    assert_eq!(b.p.restarts.load(Ordering::SeqCst), 0);
    assert_eq!(b.state()["restart_in"], Value::Null);
}

/// The largest reply setup mode reads is the receipt of its `register()` bond. The firmware's
/// HTTPS client reads at most 4 KB of a reply (`firmware/src/http.rs`) and `Rpc::call` refuses
/// JSON nested more than 8 deep. A real receipt of a `register()` call to the gateway registry
/// on Sepolia (read on 2026-11-30) was 2,228 and 2,248 bytes from two endpoints, 5 deep: 15
/// fields, two logs with 3 and 2 topics and a 32-byte data word each, and the 256-byte bloom.
/// This builds the same shape with every number at its widest and checks it fits with room
/// to spare, passes the depth check and reads as a receipt. (Every other reply setup mode
/// reads was under 800 bytes: the bond transaction itself 759, `eth_feeHistory` 219.)
#[test]
fn the_largest_reply_fits_the_firmware_s_cap() {
    let word = format!("0x{}", "f".repeat(64));
    let address = format!("0x{}", "a".repeat(40));
    let wide = "0xffffffffffffffff";
    let log = |topics: usize, index: &str| {
        json!({
            "address": address, "blockHash": word, "blockNumber": wide,
            "blockTimestamp": wide, "data": word, "logIndex": index, "removed": false,
            "topics": vec![word.clone(); topics], "transactionHash": word,
            "transactionIndex": wide,
        })
    };
    let receipt = json!({
        "blobGasUsed": wide, "blockHash": word, "blockNumber": "0xffffffff",
        "contractAddress": null, "cumulativeGasUsed": wide, "effectiveGasPrice": wide,
        "from": address, "gasUsed": wide, "logs": [log(3, wide), log(2, wide)],
        "logsBloom": format!("0x{}", "f".repeat(512)), "status": "0x1", "to": address,
        "transactionHash": word, "transactionIndex": wide, "type": "0x2",
    });
    let reply = json!({"jsonrpc": "2.0", "id": 1, "result": receipt}).to_string();
    assert!(
        reply.len() <= 3 * 1024,
        "{} bytes: within 4 KB with a quarter to spare",
        reply.len()
    );
    assert_eq!(shadenode::proto::too_deep(reply.as_bytes(), 8), None);

    struct One(String);
    impl shadenode::chain::Http for One {
        fn post_json(&self, _url: &str, _body: &str) -> Result<String, String> {
            Ok(self.0.clone())
        }
        fn get_status(&self, _url: &str) -> Result<(u16, bool), String> {
            Err("unused".into())
        }
    }
    let rpc = shadenode::chain::Rpc::new(std::sync::Arc::new(One(reply)), vec!["x".into()]);
    assert_eq!(
        shadenode::chain::receipt(&rpc, &word),
        Ok(shadenode::chain::Receipt::Succeeded { block: 0xffff_ffff })
    );
}

/// Item 10: one request per poll, and a Wi-Fi change goes before chain work.
#[test]
fn one_network_call_per_poll_and_wifi_first() {
    let b = Board::new(21);
    b.run(1);
    b.join_home();
    b.consent();
    b.fund(3);
    let rpcs = |b: &Board| {
        b.p.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.starts_with("rpc"))
            .count()
    };
    for _ in 0..400 {
        let before = rpcs(&b);
        b.setup.poll();
        assert!(rpcs(&b) - before <= 1);
        b.p.clock.advance(Duration::from_millis(250));
    }
    b.p.chain.down.store(true, Ordering::SeqCst);
    b.run(5);
    b.post(
        "/api/wifi",
        Via::Hotspot,
        json!({"ssid": "Neighbours", "password": "something"}),
        None,
    );
    b.setup.poll();
    assert_eq!(
        b.p.calls.lock().unwrap().last().map(String::as_str),
        Some("join_start")
    );
}

/// Item 11c: the login lock decays, and says the hotspot still works.
#[test]
fn login_attempts_are_limited_and_recover() {
    let b = Board::new(22);
    b.run(1);
    b.join_home();
    for left in (1..5).rev() {
        let r = b.try_login("guess-guess");
        assert_eq!(r.status, 401);
        assert!(body(&r)["error"]
            .as_str()
            .unwrap()
            .contains(&format!("{left} tries")));
    }
    let r = b.try_login("guess-guess");
    assert_eq!(r.status, 429);
    let message = body(&r)["error"].as_str().unwrap().to_string();
    assert!(
        message.contains(&hotspot_ssid(STICKER)) && message.contains("still works"),
        "{message}"
    );
    assert_eq!(
        b.try_login(STICKER).status,
        429,
        "locked even for the right password"
    );
    b.p.clock.advance(Duration::from_secs(121));
    b.login();
    // Nonces are single use.
    let nonce = body(&b.post("/api/challenge", Via::Lan, json!({}), None))["nonce"]
        .as_str()
        .unwrap()
        .to_string();
    let proof = microtor::util::hex_encode(&hmac_sha256(
        STICKER.as_bytes(),
        format!("{LOGIN_CONTEXT}{nonce}").as_bytes(),
    ));
    assert_eq!(
        b.post(
            "/api/login",
            Via::Lan,
            json!({"nonce": nonce, "proof": proof}),
            None
        )
        .status,
        200
    );
    assert_eq!(
        b.post(
            "/api/login",
            Via::Lan,
            json!({"nonce": nonce, "proof": proof}),
            None
        )
        .status,
        401
    );
}

#[test]
fn lan_requests_need_the_sticker_password() {
    let b = Board::new(23);
    b.run(1);
    b.join_home();
    assert_eq!(b.get("/", Via::Lan, None).status, 200);
    let r = b.get("/api/state", Via::Lan, None);
    assert_eq!((r.status, body(&r)["login"].clone()), (401, json!(true)));
    assert_eq!(b.get("/wallet.svg", Via::Lan, None).status, 401);
    for path in [
        "/api/wifi",
        "/api/scan",
        "/api/retry",
        "/api/finish",
        "/api/backup",
        "/api/start",
        "/api/cancel",
        "/api/logout",
    ] {
        assert_eq!(
            b.post(path, Via::Lan, json!({"ssid": "x"}), None).status,
            401,
            "{path}"
        );
    }
    let token = b.login();
    assert_eq!(
        body(&b.get("/api/state", Via::Lan, Some(&token)))["via"],
        "lan"
    );
    // Item 31: the whole token, not a prefix.
    for wrong in [
        format!("{}0000000000000000000000000", &token[..7]),
        format!(
            "{}{}",
            &token[..31],
            if token.ends_with('0') { "1" } else { "0" }
        ),
    ] {
        assert_eq!(b.get("/api/state", Via::Lan, Some(&wrong)).status, 401);
    }
    b.p.press_button();
    let r = b.post(
        "/api/backup",
        Via::Lan,
        json!({"confirm": crate::BACKUP_CONFIRM}),
        Some(&token),
    );
    assert_eq!(r.status, 403, "never over the home network");
    assert_eq!(
        b.post("/api/logout", Via::Lan, json!({}), Some(&token))
            .status,
        200
    );
    assert_eq!(b.get("/api/state", Via::Lan, Some(&token)).status, 401);
    let token = b.login();
    b.p.clock.advance(Duration::from_secs(31 * 60));
    assert_eq!(b.get("/api/state", Via::Lan, Some(&token)).status, 401);
    assert_eq!(
        b.post("/api/challenge", Via::Hotspot, json!({}), None)
            .status,
        400
    );
}

/// Item 31: secrets are compared over the whole digest.
#[test]
fn secrets_are_compared_in_full() {
    let base = "proof-0";
    let first = crate::setup::sha256(base.as_bytes())[0];
    let twin = (1..10_000)
        .map(|i| format!("proof-{i}"))
        .find(|c| crate::setup::sha256(c.as_bytes())[0] == first)
        .unwrap();
    assert!(
        !same(base, &twin),
        "same first digest byte, different secrets"
    );
    assert!(same(base, base));
}

#[test]
fn the_backup_needs_the_hotspot_the_button_and_a_confirmation() {
    let b = Board::new(24);
    b.run(1);
    b.join_home();
    b.consent();
    let ask = |confirm: &str| {
        b.post(
            "/api/backup",
            Via::Hotspot,
            json!({"confirm": confirm}),
            None,
        )
    };
    assert_eq!(ask(crate::BACKUP_CONFIRM).status, 403, "no button press");
    b.p.press_button();
    assert_eq!(ask("yes").status, 400);
    let r = ask(crate::BACKUP_CONFIRM);
    assert_eq!(r.status, 200);
    assert_eq!(body(&r)["key"], format!("0x{}", b.secret()));
    b.p.clock.advance(Duration::from_secs(181));
    assert_eq!(
        ask(crate::BACKUP_CONFIRM).status,
        403,
        "the press was too long ago"
    );
}

#[test]
fn cross_site_requests_cannot_act() {
    let b = Board::new(25);
    b.run(2);
    let joins = || {
        b.p.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| *c == "join_start")
            .count()
    };
    let before = joins();
    let attempt = |via: Via, tweak: &dyn Fn(&mut Request)| {
        let mut r = Request::new(Method::Post, "/api/wifi", via);
        r.host = Some(Board::host(via));
        r.setup_header = true;
        r.body = json!({"ssid": HOME, "password": HOME_PASS})
            .to_string()
            .into_bytes();
        tweak(&mut r);
        b.setup.handle(&r).status
    };
    assert_eq!(attempt(Via::Hotspot, &|r| r.setup_header = false), 403);
    assert_eq!(
        attempt(Via::Hotspot, &|r| r.origin =
            Some("http://evil.example".into())),
        403
    );
    assert_eq!(
        attempt(Via::Hotspot, &|r| r.fetch_site = Some("cross-site".into())),
        403
    );
    assert_eq!(
        attempt(Via::Hotspot, &|r| r.host = Some("evil.example".into())),
        421
    );
    b.run(2);
    assert_eq!(joins(), before);
    assert_eq!(
        attempt(Via::Hotspot, &|r| r.origin =
            Some(format!("http://{HOTSPOT}"))),
        200
    );
    b.run(5);
    let token = b.login();
    let with = |tweak: &dyn Fn(&mut Request)| {
        attempt(Via::Lan, &|r| {
            r.session = Some(token.clone());
            tweak(r)
        })
    };
    assert_eq!(with(&|r| r.setup_header = false), 403);
    assert_eq!(
        with(&|r| r.origin = Some("http://evil.example".into())),
        403
    );
    assert_eq!(with(&|r| r.fetch_site = Some("same-site".into())), 403);
}

#[test]
fn captive_portal_checks_lead_to_the_page() {
    let b = Board::new(26);
    let probe = |via: Via, host: &str, path: &str| {
        let mut r = Request::new(Method::Get, path, via);
        r.host = Some(host.into());
        b.setup.handle(&r)
    };
    for (host, path) in [
        ("connectivitycheck.gstatic.com", "/generate_204"),
        ("captive.apple.com", "/hotspot-detect.html"),
        ("www.msftconnecttest.com", "/connecttest.txt"),
        ("www.msftncsi.com", "/ncsi.txt"),
        ("example.com", "/anything"),
        (HOTSPOT, "/generate_204"),
    ] {
        let r = probe(Via::Hotspot, host, path);
        assert_eq!(r.status, 302, "{host}{path}");
        assert_eq!(r.location.as_deref(), Some("http://10.231.83.1/"));
    }
    assert_eq!(probe(Via::Hotspot, HOTSPOT, "/").status, 200);
    b.run(1);
    b.join_home();
    assert_eq!(
        probe(Via::Lan, &LAN_IP.to_string(), "/generate_204").status,
        404
    );
}

/// Item 13 and the other Wi-Fi failures.
#[test]
fn wifi_failures_are_explained_and_the_saved_network_comes_back() {
    let b = Board::new(27);
    b.run(1);
    let fail = |ssid: &str, password: &str| {
        b.join(ssid, password);
        let s = b.state();
        assert_eq!(s["wifi"]["failure"]["ssid"], ssid, "{s}");
        s["wifi"]["failure"]["reason"].as_str().unwrap().to_string()
    };
    assert!(fail("Neighbours", "some-password").contains("refused the password"));
    assert!(fail("Cafe Guest", "").contains("did not get an address"));
    assert!(fail("Nowhere", "").contains("cannot see that network"));
    assert_eq!(
        b.p.setting("ssid"),
        None,
        "nothing saved from a failed join"
    );
    b.join_home();
    // A mistyped password for the saved network itself still leads back to it.
    assert!(fail(HOME, "wrong-password").contains("refused the password"));
    b.run(10);
    assert_eq!(b.state()["wifi"]["status"], "connected");
    assert_eq!(b.p.setting("pass").as_deref(), Some(HOME_PASS));
    // Item 25: a drop shows as reconnecting, and the board comes back by itself.
    b.p.drop_connection();
    b.run(3);
    assert_eq!(b.state()["wifi"]["status"], "reconnecting");
    b.run(10);
    assert_eq!(b.state()["wifi"]["status"], "connected");
}

/// Item 14: the Wi-Fi save error and the settings error are separate.
#[test]
fn a_wifi_save_error_clears_with_a_good_save() {
    let b = Board::new(28);
    b.run(1);
    b.p.faults.lock().unwrap().set.insert("pass".into());
    b.join_home();
    let s = b.state();
    assert!(s["wifi"]["save_error"]
        .as_str()
        .unwrap()
        .contains("could not save"));
    assert_eq!(s["settings_error"], Value::Null);
    b.p.faults.lock().unwrap().set.clear();
    b.join_home();
    assert_eq!(b.state()["wifi"]["save_error"], Value::Null);
}

#[test]
fn inputs_are_bounded() {
    let b = Board::new(29);
    let join = |ssid: &str, password: &str| {
        b.post(
            "/api/wifi",
            Via::Hotspot,
            json!({"ssid": ssid, "password": password}),
            None,
        )
        .status
    };
    assert_eq!(join("", "password1"), 400);
    assert_eq!(join(&"n".repeat(33), "password1"), 400);
    assert_eq!(join("ok", "seven77"), 400);
    assert_eq!(join("ok", &"p".repeat(64)), 400);
    assert_eq!(join("ok", "pässwörter"), 400);
    assert_eq!(join(&"n".repeat(32), &"p".repeat(63)), 200);
    assert_eq!(join("open network", ""), 200);
    let mut r = Request::new(Method::Post, "/api/wifi", Via::Hotspot);
    r.host = Some(HOTSPOT.into());
    r.setup_header = true;
    r.body = format!("{{\"ssid\":{}", "[".repeat(1000)).into_bytes();
    assert_eq!(b.setup.handle(&r).status, 400);
}

/// Items 17 and 31: an exiting address is caught before anyone is asked for money; a board
/// already an operator does no chain work at all, even with a funded key.
#[test]
fn exiting_and_configured_boards_are_caught_before_funding() {
    let b = board_with_key(30, &[]);
    b.p.chain.set_exiting(&vector_operator());
    b.run(1);
    b.join_home();
    b.run(5);
    let s = b.state();
    assert_eq!(s["chain"]["status"], "blocked");
    assert!(s["start_refused"].as_str().unwrap().contains("leaving"));
    assert_eq!(
        b.post("/api/start", Via::Hotspot, json!({}), None).status,
        409
    );

    let b = board_with_key(
        31,
        &[
            ("operator", &vector_operator()),
            ("operator_sig", vector()["operatorSig"].as_str().unwrap()),
        ],
    );
    b.p.chain.fund(&vector_operator(), &wei(1000));
    b.run(1);
    b.join_home();
    b.run(120);
    let s = b.state();
    assert_eq!(s["step"], "configured");
    // Only the wallet's balance is read, for the page (the owner tops it up for slash gas).
    let calls: Vec<String> = b.p.calls.lock().unwrap().clone();
    let rpc: Vec<&String> = calls.iter().filter(|c| c.starts_with("rpc")).collect();
    assert!(!rpc.is_empty(), "the balance is read");
    assert!(
        rpc.iter().all(|c| *c == "rpc eth_getBalance"),
        "no other chain work: {rpc:?}"
    );
    assert_eq!(s["chain"]["balance"], "1");
    assert_eq!(s["wallet"]["status"], "ready");
    assert_eq!(
        b.post("/api/start", Via::Hotspot, json!({}), None).status,
        409
    );
}

/// A bonded board reads its balance for the page: about every 10 s while the page is in use,
/// and not at all once nobody has used it for a minute.
#[test]
fn a_bonded_board_reads_its_balance_at_the_page_rate() {
    let b = board_with_key(
        34,
        &[
            ("operator", &vector_operator()),
            ("operator_sig", vector()["operatorSig"].as_str().unwrap()),
        ],
    );
    b.p.chain.fund(&vector_operator(), &wei(1000));
    b.run(1);
    b.join_home();
    let reads = |b: &Board| {
        let mut calls = b.p.calls.lock().unwrap();
        let n = calls.iter().filter(|c| *c == "rpc eth_getBalance").count();
        assert!(calls
            .iter()
            .filter(|c| c.starts_with("rpc"))
            .all(|c| c == "rpc eth_getBalance"));
        calls.clear();
        n
    };
    b.run(5);
    reads(&b);
    // Two minutes with the page open (it asks for the state every 2 s).
    for _ in 0..60 {
        b.run(2);
        b.state();
    }
    let active = reads(&b);
    assert!(
        (11..=13).contains(&active),
        "{active} reads in 120 s of use"
    );
    // Nobody on the page: it stops within the minute the page counts as in use.
    b.run(60);
    reads(&b);
    b.run(600);
    assert_eq!(reads(&b), 0, "no reads while nobody looks");
}

/// Item 31: isStaked is read again just before preparing a bond.
#[test]
fn an_address_staked_meanwhile_gets_no_transaction() {
    let b = Board::new(32);
    b.run(1);
    b.join_home();
    b.consent();
    b.run(12);
    b.p.chain.set_staked(&b.address());
    b.fund(3);
    b.run(15);
    assert_eq!(b.rpc("eth_estimateGas"), 0);
    assert_eq!(b.sent(), 0);
    assert_eq!(b.state()["step"], "authorized");
}

/// Item 18: the hotspot password is made by `Setup::new`, so LAN login can never be left
/// without one.
#[test]
fn setup_makes_its_own_hotspot_password_once() {
    let clock = Clock::Manual(Arc::new(AtomicU64::new(0)));
    let p = FakePlatform::new(clock, demo_networks(LAN_IP), Some(99));
    let b = Board::boot(p);
    let password = b.setup.hotspot().password.clone();
    assert_eq!(password.len(), 23);
    assert!(password.split('-').all(|g| g.len() == 5));
    assert_eq!(
        b.p.setting(KEY_HOTSPOT_PASS).as_deref(),
        Some(password.as_str())
    );
    assert_eq!(b.setup.hotspot().ssid, hotspot_ssid(&password));
    let b = b.reboot();
    assert_eq!(b.setup.hotspot().password, password);
    b.p.set(KEY_HOTSPOT_PASS, "short").unwrap();
    assert!(Setup::new(b.p.clone(), Config::default()).is_err());
}

#[test]
fn addresses_carry_their_checksum() {
    let v = vector();
    let operator = v["operator"].as_str().unwrap();
    assert_eq!(checksum_address(&operator.to_ascii_lowercase()), operator);
    assert_eq!(
        checksum_address("0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"),
        "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
    );
}

#[test]
fn when_setup_mode_is_needed() {
    let p = Board::platform(1);
    assert_eq!(setup_needed(&p), Some(SetupNeeded::NoWifi));
    p.set("ssid", HOME).unwrap();
    assert_eq!(setup_needed(&p), Some(SetupNeeded::NotConfigured));
    p.set("members", "123").unwrap();
    assert_eq!(setup_needed(&p), None, "an invited-set node set up by hand");
    p.set(KEY_CONSENT, "1").unwrap();
    assert_eq!(setup_needed(&p), Some(SetupNeeded::Unfinished));
    p.remove(KEY_CONSENT).unwrap();
    p.set(KEY_IN_PROGRESS, "1").unwrap();
    assert_eq!(setup_needed(&p), Some(SetupNeeded::Unfinished));
    p.remove(KEY_IN_PROGRESS).unwrap();
    p.set(KEY_BOND_TX, "1 2 3 0xab").unwrap();
    assert_eq!(setup_needed(&p), Some(SetupNeeded::Unfinished));
    p.remove(KEY_BOND_TX).unwrap();
    assert_eq!(setup_needed(&p), None);
}

#[test]
fn the_hotspot_name_comes_from_the_password() {
    // The same pair is checked by `firmware/tools/sticker.py --self-test`.
    assert_eq!(
        hotspot_ssid("correct horse battery staple"),
        "ShadeNode-EBD2"
    );
    assert_eq!(
        local_name("correct horse battery staple"),
        "shadenode-ebd2.local"
    );
}

/// Walk every route, in every state of the flow, over the hotspot and the home network with
/// and without a session, and look for the wallet key, the sticker password and the Wi-Fi
/// password in every byte sent back. Only the confirmed backup over the hotspot, after a
/// button press, may carry the key; nothing ever carries the passwords.
#[test]
fn secrets_never_leave_the_board_except_the_confirmed_backup() {
    let b = Board::new(33);
    b.p.press_button();
    let mut checked = 0;
    let mut walk = |b: &Board, label: &str| {
        b.p.press_button();
        let token = (b.state()["wifi"]["status"] == "connected").then(|| b.login());
        let key = b.p.setting(KEY_SLASH);
        let key_forms: Vec<String> = key
            .iter()
            .flat_map(|k| [k.clone(), k.to_ascii_uppercase(), format!("0x{k}")])
            .collect();
        let mut secrets = vec![STICKER.to_string(), HOME_PASS.to_string()];
        secrets.extend(key_forms.iter().cloned());
        let gets = [
            "/",
            "/index.html",
            "/api/state",
            "/wallet.svg",
            "/generate_204",
            "/favicon.ico",
            "/api/nothing",
        ];
        let posts: [(&str, Value); 9] = [
            ("/api/challenge", json!({})),
            ("/api/login", json!({"nonce": "00", "proof": "00"})),
            ("/api/scan", json!({})),
            ("/api/retry", json!({})),
            ("/api/wifi", json!({"ssid": "", "password": HOME_PASS})),
            ("/api/backup", json!({})),
            ("/api/backup", json!({"confirm": "yes"})),
            ("/api/backup", json!({"confirm": crate::BACKUP_CONFIRM})),
            ("/api/nothing", json!({})),
        ];
        for (via, session) in [
            (Via::Hotspot, None),
            (Via::Lan, None),
            (Via::Lan, token.as_deref()),
        ] {
            let mut responses: Vec<(String, Response)> = gets
                .iter()
                .map(|p| (format!("GET {p}"), b.get(p, via, session)))
                .collect();
            for (path, body) in &posts {
                responses.push((
                    format!("POST {path} {body}"),
                    b.post(path, via, body.clone(), session),
                ));
            }
            for (what, response) in responses {
                let bytes = String::from_utf8_lossy(&response.to_bytes()).to_string();
                assert!(bytes.contains("Cache-Control: no-store"), "{what}");
                let backup = what.contains(crate::BACKUP_CONFIRM) && via == Via::Hotspot;
                for secret in &secrets {
                    if backup && key_forms.contains(secret) {
                        continue;
                    }
                    assert!(
                        !bytes.contains(secret.as_str()),
                        "{label}: {what} over {via:?} carries a secret"
                    );
                }
                if backup && key.is_some() && label != "finishing" {
                    assert!(
                        bytes.contains(&format!("0x{}", key.clone().unwrap())),
                        "{label}: backup works"
                    );
                }
                checked += 1;
            }
        }
        if let Some(token) = token {
            b.post("/api/logout", Via::Lan, json!({}), Some(&token));
        }
    };
    walk(&b, "fresh");
    b.run(2);
    walk(&b, "scanned");
    b.post(
        "/api/wifi",
        Via::Hotspot,
        json!({"ssid": "Neighbours", "password": HOME_PASS}),
        None,
    );
    b.run(1);
    walk(&b, "joining");
    b.run(5);
    walk(&b, "join failed");
    b.join_home();
    walk(&b, "on the home network");
    b.consent();
    b.run(3);
    walk(&b, "funding");
    b.fund(3);
    b.run(15);
    walk(&b, "bond pending");
    b.p.chain.mine();
    b.run(10);
    assert_eq!(b.state()["step"], "authorized");
    walk(&b, "authorized");
    let b = b.reboot();
    b.run(1);
    walk(&b, "configured");
    b.join_home();
    b.post("/api/finish", Via::Hotspot, json!({}), None);
    walk(&b, "finishing");
    assert!(checked > 450, "{checked}");
}

struct Capture;
static LOGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        LOGS.lock().unwrap().push(record.args().to_string());
    }
    fn flush(&self) {}
}

#[test]
fn logs_never_carry_secrets() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let _ = log::set_logger(&Capture);
        log::set_max_level(log::LevelFilter::Trace);
    });
    let b = Board::new(34);
    b.run(1);
    b.join_home();
    b.consent();
    b.p.chain.down.store(true, Ordering::SeqCst);
    b.run(5);
    b.p.chain.down.store(false, Ordering::SeqCst);
    b.fund(3);
    b.run(60);
    b.p.chain.mine();
    b.run(10);
    b.p.press_button();
    b.post(
        "/api/backup",
        Via::Hotspot,
        json!({"confirm": crate::BACKUP_CONFIRM}),
        None,
    );
    assert_eq!(b.state()["step"], "authorized");
    let key = b.secret();
    let logs = LOGS.lock().unwrap();
    assert!(
        logs.iter().any(|l| l.contains("bond sent")),
        "the flow logged"
    );
    for line in logs.iter() {
        for secret in [key.as_str(), STICKER, HOME_PASS, HOME] {
            assert!(
                !line
                    .to_ascii_lowercase()
                    .contains(&secret.to_ascii_lowercase()),
                "{line}"
            );
        }
    }
}

const PAGE: &[u8] = include_bytes!("../page/setup.html");
const PAGE_GZ: &[u8] = include_bytes!("../page/setup.html.gz");

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 2, 0xff];
    out.extend(miniz_oxide::deflate::compress_to_vec(data, 10));
    out.extend(crc32(data).to_le_bytes());
    out.extend((data.len() as u32).to_le_bytes());
    out
}

/// `page/setup.html.gz` is `page/setup.html`, gzipped. After editing the page, regenerate it
/// with `SETUP_WRITE_PAGE=1 cargo test -p shadenode-setup page_gzip`.
#[test]
fn page_gzip_is_current() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/page/setup.html.gz");
    if std::env::var_os("SETUP_WRITE_PAGE").is_some() {
        std::fs::write(path, gzip(PAGE)).unwrap();
        return;
    }
    let n = PAGE_GZ.len();
    assert!(
        n > 18 && PAGE_GZ[..4] == [0x1f, 0x8b, 8, 0],
        "regenerate {path}"
    );
    let inflated = miniz_oxide::inflate::decompress_to_vec(&PAGE_GZ[10..n - 8])
        .expect("regenerate the gzipped page");
    assert!(
        inflated == PAGE,
        "the gzipped page is stale: run SETUP_WRITE_PAGE=1 cargo test -p shadenode-setup page_gzip"
    );
    assert_eq!(PAGE_GZ[n - 8..n - 4], crc32(PAGE).to_le_bytes());
    eprintln!(
        "setup page: {} bytes, {} gzipped",
        PAGE.len(),
        PAGE_GZ.len()
    );
}

/// Nothing on the page loads from anywhere: there is no internet on the hotspot.
#[test]
fn the_page_is_self_contained() {
    let page = std::str::from_utf8(PAGE).unwrap();
    for forbidden in [
        "<link",
        "@import",
        "url(",
        "src=\"http",
        "//cdn",
        "localStorage",
        "target=\"_blank\"",
        "innerHTML",
    ] {
        assert!(!page.contains(forbidden), "{forbidden}");
    }
    let urls: Vec<&str> = page
        .match_indices("http")
        .map(|(i, _)| &page[i..(i + 30).min(page.len())])
        .collect();
    assert!(
        urls.iter()
            .all(|u| u.starts_with("https://sepolia.etherscan.io/")),
        "{urls:?}"
    );
    assert_eq!(LOGIN_CONTEXT, "shadenode-setup-login\n");
    assert!(
        page.contains(r#""shadenode-setup-login\n""#),
        "the page signs the same context"
    );
    assert!(PAGE.len() < 24_000);
}

// ---------------------------------------------------------------------------------------------
// Round 2 of the review: scenarios A to M, and the mutations it listed.

fn board_with(seed: u64, reason: SetupReason, settings: &[(&str, &str)]) -> Board {
    let p = Board::platform(seed);
    for (key, value) in settings {
        p.set(key, value).unwrap();
    }
    *p.reason.lock().unwrap() = reason;
    p.calls.lock().unwrap().clear();
    Board::boot(p)
}

/// A: a bond record makes the bond "in flight" before any network, cancel is refused, and
/// nothing is signed once the stored consent is gone.
#[test]
fn a_bond_in_flight_cannot_be_called_back_and_nothing_signs_without_consent() {
    let b = Board::new(40);
    b.run(1);
    b.join_home();
    b.consent();
    b.fund(3);
    b.run(20);
    assert_eq!(b.p.chain.own().len(), 1);
    // A power cut, and the router is still off when the board comes back.
    let b = b.reboot();
    b.p.networks.lock().unwrap().retain(|n| n.ssid != HOME);
    b.run(2);
    let s = b.state();
    assert_eq!(
        s["chain"]["status"], "pending",
        "known from the record, before any network"
    );
    assert_eq!(s["can_cancel"], false);
    assert_eq!(
        b.post("/api/cancel", Via::Hotspot, json!({}), None).status,
        409
    );
    b.run(2);
    assert_eq!(b.p.setting(KEY_CONSENT).as_deref(), Some("1"));
    // Consent removed behind the board's back (over the console): no replacement is signed.
    b.p.remove(KEY_CONSENT).unwrap();
    b.p.networks
        .lock()
        .unwrap()
        .extend(demo_networks(LAN_IP).into_iter().filter(|n| n.ssid == HOME));
    b.run(15 * 60);
    assert_eq!(b.p.chain.own().len(), 1, "no replacement without consent");
    assert!(b.state().to_string().contains("not agreed to bond"));
}

/// A: the authorization is signed only with consent in the store at that moment.
#[test]
fn the_authorization_is_not_signed_without_stored_consent() {
    let b = board_with_key(
        41,
        &[("ssid", HOME), ("pass", HOME_PASS), (KEY_CONSENT, "1")],
    );
    b.p.chain.set_staked(&vector_operator());
    b.p.remove(KEY_CONSENT).unwrap();
    b.run(20);
    assert!(b.p.setting("operator_sig").is_none());
    assert!(b.state()["settings_error"]
        .as_str()
        .unwrap()
        .contains("not agreed"));
}

/// B: a slash from the same key takes the bond's nonce. The board says the bond did not
/// happen and sends it again at a fresh nonce, without a tap, and only on complete evidence.
#[test]
fn a_bond_whose_nonce_was_taken_is_sent_again_at_a_fresh_nonce() {
    for interrupted in [false, true] {
        let b = Board::new(42);
        b.run(1);
        b.join_home();
        b.consent();
        let address = b.address();
        b.p.chain.inject_foreign(&address, false);
        b.fund(3);
        b.run(20);
        assert_eq!(b.p.chain.own().len(), 1);
        assert_eq!(b.p.chain.own()[0].nonce, 0);
        b.p.chain.mine();
        if interrupted {
            // Two endpoints do not answer receipt queries (they agree on the nonce): no
            // sweep is complete enough to count, so no verdict, however long. (With one
            // silent, two of three are enough.)
            for url in &network::RPC_URLS[1..] {
                b.p.chain
                    .receipts_down
                    .lock()
                    .unwrap()
                    .insert(url.to_string());
            }
            b.run(15 * 60);
            assert_eq!(
                b.p.chain.own().len(),
                1,
                "no second bond on incomplete evidence"
            );
            assert_eq!(b.chain()["status"], "pending");
            b.p.chain.receipts_down.lock().unwrap().clear();
        }
        b.run(10 * 60);
        // One bond at the taken nonce, then bonds (and replacements) only at the next one.
        let nonces: Vec<u64> = b.p.chain.own().iter().map(|t| t.nonce).collect();
        assert!(
            nonces.len() >= 2 && nonces[0] == 0 && nonces[1..].iter().all(|n| *n == 1),
            "interrupted={interrupted}: {nonces:?}"
        );
        assert!(b.chain()["notice"]
            .as_str()
            .unwrap()
            .contains("did not happen"));
        let asked = b.p.chain.asked.lock().unwrap().clone();
        for url in network::RPC_URLS {
            assert!(
                asked
                    .iter()
                    .any(|(m, u)| m == "eth_getTransactionReceipt" && u == url),
                "{url} not asked for the receipt"
            );
        }
        // Between the first bond and the second, the nonce was used: no "is it known" sweep
        // (which would lead to sending the first one again).
        let calls = b.p.calls.lock().unwrap().clone();
        let second = calls
            .iter()
            .enumerate()
            .filter(|(_, c)| *c == "rpc eth_sendRawTransaction")
            .nth(1)
            .unwrap()
            .0;
        assert!(!calls[..second]
            .iter()
            .any(|c| c == "rpc eth_getTransactionByHash"));
        b.p.chain.mine();
        b.run(30);
        assert_eq!(b.state()["step"], "authorized");
    }
}

/// Q: an endpoint that is down is skipped.
#[test]
fn a_dead_endpoint_is_skipped() {
    let b = Board::new(43);
    b.p.chain
        .down_urls
        .lock()
        .unwrap()
        .insert(network::RPC_URLS[0].to_string());
    b.run(1);
    b.join_home();
    b.consent();
    b.fund(3);
    b.run(60);
    assert_eq!(b.p.chain.own().len(), 1);
    b.p.chain.mine();
    b.run(60);
    assert_eq!(b.state()["step"], "authorized");
}

/// C: a power cut between the key and the consent leaves a key, no consent, and the button.
#[test]
fn the_consent_step_survives_a_power_cut_at_either_write() {
    let b = Board::new(44);
    b.run(1);
    b.join_home();
    b.p.faults.lock().unwrap().writes_left = Some(1);
    b.post("/api/start", Via::Hotspot, json!({}), None);
    b.run(2);
    let key = b.p.setting(KEY_SLASH).expect("the key is written first");
    assert_eq!(b.p.setting(KEY_CONSENT), None);
    b.p.faults.lock().unwrap().writes_left = None;
    let b = b.reboot();
    b.run(1);
    b.join_home();
    let s = b.state();
    assert_eq!(
        (s["consent"].clone(), s["start_refused"].clone()),
        (json!(false), Value::Null)
    );
    assert_eq!(s["wallet"]["status"], "ready");
    b.consent();
    assert_eq!(b.p.setting(KEY_SLASH), Some(key), "the same key");
    // The other order (an older version): consent stored, no key. The key is made.
    let b = board_with(45, SetupReason::NotConfigured, &[(KEY_CONSENT, "1")]);
    b.run(1);
    b.join_home();
    b.run(5);
    assert_eq!(b.state()["wallet"]["status"], "ready");
    assert_eq!(b.chain()["status"], "funding");
}

/// D: only authenticated use keeps a set-up board in setup mode.
#[test]
fn unauthenticated_requests_do_not_keep_a_board_in_setup_mode() {
    let configured = [
        ("ssid", HOME),
        ("pass", HOME_PASS),
        ("operator", "0x00000000000000000000000000000000000000aa"),
        ("operator_sig", "0x01"),
    ];
    let b = board_with(46, SetupReason::NetworkUnreachable, &configured);
    for _ in 0..20 {
        b.run(60);
        b.get("/api/state", Via::Lan, None);
        b.get("/", Via::Lan, None);
        b.post("/api/challenge", Via::Lan, json!({}), None);
    }
    assert_eq!(b.p.restarts.load(Ordering::SeqCst), 1);
    let b = board_with(47, SetupReason::NetworkUnreachable, &configured);
    b.run(5);
    let token = b.login();
    for _ in 0..20 {
        b.run(60);
        b.get("/api/state", Via::Lan, Some(&token));
    }
    assert_eq!(
        b.p.restarts.load(Ordering::SeqCst),
        0,
        "a logged-in page keeps it"
    );
}

/// E: nothing a setting holds makes the core panic.
#[test]
fn hostile_settings_do_not_panic() {
    let long = "x".repeat(5000);
    let f63 = format!("0x{}", "f".repeat(63));
    let zeros = format!("0x{}", "0".repeat(200));
    let two = format!("0x{} 0x{}", "a".repeat(64), "b".repeat(64));
    let record = format!("0 1 1 0x{}", "c".repeat(64));
    let huge = format!("{} 1 1 0x{}", "9".repeat(30), "c".repeat(64));
    let values = [
        "",
        " ",
        long.as_str(),
        "zz",
        f63.as_str(),
        zeros.as_str(),
        "é漢\u{fffd}\u{7f}",
        "-1",
        "18446744073709551616",
        "1 2 3 4",
        two.as_str(),
        "\n\t",
        record.as_str(),
        huge.as_str(),
    ];
    let keys = [
        "ssid",
        "pass",
        "slash_key",
        "operator",
        "operator_sig",
        "contract",
        "epoch",
        "members",
        "rpc",
        "elders",
        KEY_CONSENT,
        KEY_IN_PROGRESS,
        KEY_BOND_TX,
    ];
    for key in keys {
        for value in values {
            let p = Board::platform(48);
            if key != "ssid" && key != "pass" {
                p.set("ssid", HOME).unwrap();
                p.set("pass", HOME_PASS).unwrap();
            }
            p.set(key, value).unwrap();
            let _ = setup_needed(&p);
            let b = Board::boot(p);
            b.p.press_button();
            b.run(20);
            for path in ["/", "/api/state", "/wallet.svg"] {
                b.get(path, Via::Hotspot, None);
            }
            for path in [
                "/api/start",
                "/api/backup",
                "/api/cancel",
                "/api/retry",
                "/api/finish",
            ] {
                b.post(
                    path,
                    Via::Hotspot,
                    json!({"confirm": crate::BACKUP_CONFIRM}),
                    None,
                );
            }
            if let Some(address) = b.state()["wallet"]["address"].as_str() {
                b.p.chain.fund(address, &wei(3));
            }
            b.run(20);
            assert_eq!(
                b.get("/api/state", Via::Hotspot, None).status,
                200,
                "{key}={value:.40}"
            );
        }
    }
    for value in values {
        let p = Board::platform(49);
        p.set(KEY_HOTSPOT_PASS, value).unwrap();
        let _ = Setup::new(p, Config::default());
    }
}

/// E: nothing an endpoint answers makes the core panic.
#[test]
fn hostile_rpc_replies_do_not_panic() {
    let deep = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
    let big = format!("0x{}", "f".repeat(3000));
    let results = [
        json!(null),
        json!(""),
        json!("0x"),
        json!("0xzz"),
        json!(7),
        json!(big),
        json!({}),
        json!([]),
        json!("-0x1"),
        json!({"baseFeePerGas": "x", "reward": [[7]]}),
        json!(true),
        json!({"status": "0x1", "blockNumber": big}),
    ];
    let raws = [
        "",
        "{",
        "null",
        "[]",
        deep.as_str(),
        "{\"result\":",
        "{\"error\":7}",
        "{\"error\":{\"message\":[1]}}",
    ];
    let methods = [
        "eth_call",
        "eth_getBalance",
        "eth_feeHistory",
        "eth_chainId",
        "eth_getTransactionCount",
        "eth_estimateGas",
        "eth_sendRawTransaction",
        "eth_getTransactionReceipt",
        "eth_getTransactionByHash",
    ];
    for method in methods {
        let cases: Vec<(Option<Value>, Option<&str>)> = results
            .iter()
            .map(|r| (Some(r.clone()), None))
            .chain(raws.iter().map(|r| (None, Some(*r))))
            .collect();
        for (result, raw) in cases {
            let b = Board::new(50);
            b.run(1);
            b.join_home();
            b.consent();
            *b.p.chain.hostile.lock().unwrap() = result.map(|r| (method.to_string(), r));
            *b.p.chain.hostile_raw.lock().unwrap() =
                raw.map(|r| (method.to_string(), r.to_string()));
            b.fund(3);
            b.run(200);
            assert_eq!(
                b.get("/api/state", Via::Hotspot, None).status,
                200,
                "{method}"
            );
            assert!(
                b.rpc(method) > 0,
                "{method} was never called, so this case proved nothing"
            );
        }
    }
}

/// E: the case found by the review, an operator setting longer than an address.
#[test]
fn a_long_operator_setting_is_shown_not_a_crash() {
    let sig = vector()["operatorSig"].as_str().unwrap().to_string();
    let b = board_with(
        51,
        SetupReason::Button,
        &[
            ("ssid", HOME),
            ("pass", HOME_PASS),
            ("operator", &sig),
            ("operator_sig", &sig),
        ],
    );
    b.run(1);
    let s = b.state();
    assert_eq!(s["operator"], sig);
    assert_eq!(checksum_address("0x123"), "0x123");
}

/// F: one endpoint saying "already staked" is not enough without a receipt of the board's own.
#[test]
fn a_lying_endpoint_cannot_end_setup_without_a_bond() {
    let b = Board::new(52);
    *b.p.chain.staked_liar.lock().unwrap() = Some((network::RPC_URLS[0].to_string(), true));
    b.run(1);
    b.join_home();
    b.consent();
    b.run(30);
    assert!(b.p.setting("operator_sig").is_none());
    assert_ne!(b.state()["step"], "authorized");
    b.fund(3);
    b.run(60);
    assert_eq!(b.p.chain.own().len(), 1, "it bonds after all");
    b.p.chain.mine();
    b.run(30);
    assert_eq!(b.state()["step"], "authorized");
    assert!(b.p.chain.is_staked(&b.address()));
}

/// G: a signature without an operator is a conflict before the tap.
#[test]
fn a_stray_operator_signature_stops_setup_before_the_tap() {
    let b = board_with_key(53, &[("operator_sig", "0x01")]);
    b.run(1);
    b.join_home();
    assert!(b.state()["start_refused"]
        .as_str()
        .unwrap()
        .contains("unset operator_sig"));
    assert_eq!(
        b.post("/api/start", Via::Hotspot, json!({}), None).status,
        409
    );
}

/// K: an empty latest block (a zero median tip) still gets a tip.
#[test]
fn a_zero_tip_quote_gets_the_floor() {
    let b = Board::new(54);
    b.p.chain.tip_gwei.store(0, Ordering::SeqCst);
    b.run(1);
    b.join_home();
    b.consent();
    b.fund(3);
    b.run(30);
    let tx = &b.p.chain.own()[0];
    assert_eq!(
        tx.priority,
        BigUint::from(shadenode::chain::MIN_PRIORITY_FEE)
    );
}

/// L: asking for many nonces does not invalidate the owner's; an old one is refused with a
/// hint to fetch a new one.
#[test]
fn login_nonces_cannot_be_crowded_out_and_expire() {
    let b = Board::new(55);
    b.run(1);
    b.join_home();
    let nonce = body(&b.post("/api/challenge", Via::Lan, json!({}), None))["nonce"]
        .as_str()
        .unwrap()
        .to_string();
    for _ in 0..50 {
        b.post("/api/challenge", Via::Lan, json!({}), None);
    }
    let proof = |nonce: &str| {
        microtor::util::hex_encode(&hmac_sha256(
            STICKER.as_bytes(),
            format!("{LOGIN_CONTEXT}{nonce}").as_bytes(),
        ))
    };
    assert_eq!(
        b.post(
            "/api/login",
            Via::Lan,
            json!({"nonce": nonce, "proof": proof(&nonce)}),
            None
        )
        .status,
        200
    );
    let old = body(&b.post("/api/challenge", Via::Lan, json!({}), None))["nonce"]
        .as_str()
        .unwrap()
        .to_string();
    b.p.clock.advance(Duration::from_secs(121));
    let r = b.post(
        "/api/login",
        Via::Lan,
        json!({"nonce": old, "proof": proof(&old)}),
        None,
    );
    assert_eq!((r.status, body(&r)["retry"].clone()), (401, json!(true)));
    let forged = format!("{}{}", &old[..24], "0".repeat(32));
    let r = b.post(
        "/api/login",
        Via::Lan,
        json!({"nonce": forged, "proof": proof(&forged)}),
        None,
    );
    assert_eq!(r.status, 401);
}

/// M: after a first-time setup the owner gets 15 minutes (and is told) before the board
/// restarts by itself; Finish restarts at once.
#[test]
fn a_first_time_setup_waits_for_the_owner_before_restarting() {
    let b = board_with(56, SetupReason::NotConfigured, &[]);
    b.run(1);
    b.join_home();
    b.consent();
    b.fund(3);
    b.run(20);
    b.p.chain.mine();
    b.run(20);
    let s = b.state();
    assert_eq!(s["step"], "authorized");
    assert!(s["restart_in"].as_u64().unwrap() > 14 * 60, "{s}");
    for _ in 0..12 {
        b.p.clock.advance(Duration::from_secs(60));
        b.run(1);
    }
    assert_eq!(
        b.p.restarts.load(Ordering::SeqCst),
        0,
        "not after 2 minutes"
    );
    b.run(4 * 60);
    assert_eq!(
        b.p.restarts.load(Ordering::SeqCst),
        1,
        "after 15 idle minutes"
    );
}

/// Q: a key that does not parse is never replaced by the tap.
#[test]
fn an_unparsable_key_is_never_replaced() {
    let b = board_with(57, SetupReason::NotConfigured, &[(KEY_SLASH, "zz")]);
    b.run(1);
    b.join_home();
    assert_eq!(
        b.post("/api/start", Via::Hotspot, json!({}), None).status,
        409
    );
    b.run(5);
    assert_eq!(b.p.setting(KEY_SLASH).as_deref(), Some("zz"));
    assert!(!b
        .p
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|c| c == "set slash_key" || c == "set bond_ok"));
}

/// Q: an unreadable bond record blocks sending and calling back.
#[test]
fn an_unreadable_bond_record_blocks_everything() {
    let b = board_with_key(58, &[(KEY_CONSENT, "1"), (KEY_BOND_TX, "not a record")]);
    b.p.chain.fund(&vector_operator(), &wei(5));
    b.run(1);
    b.join_home();
    b.run(60);
    assert_eq!(b.p.chain.own().len(), 0);
    let s = b.state();
    assert_eq!(s["chain"]["status"], "blocked");
    assert!(s["chain"]["reason"]
        .as_str()
        .unwrap()
        .contains("unset bond_tx"));
    assert_eq!(
        b.post("/api/cancel", Via::Hotspot, json!({}), None).status,
        409
    );
}

/// Q: the checks before signing a bond each stop it: a transaction already waiting, an
/// endpoint on another chain, and a gas estimate over the limit.
#[test]
fn each_check_before_sending_stops_the_bond() {
    for (case, expected) in [
        ("pending", "still waiting"),
        ("chain", "not a Sepolia endpoint"),
        ("gas", "more gas"),
    ] {
        let b = Board::new(59);
        b.run(1);
        b.join_home();
        b.consent();
        match case {
            "pending" => b.p.chain.inject_foreign(&b.address(), true),
            "chain" => b.p.chain.chain_id.store(1, Ordering::SeqCst),
            _ => b.p.chain.estimate.store(200_000, Ordering::SeqCst),
        }
        b.fund(3);
        b.run(60);
        assert_eq!(b.p.chain.own().len(), 0, "{case}");
        let error = b.chain()["error"].as_str().unwrap_or("").to_string();
        assert!(error.contains(expected), "{case}: {error}");
    }
}

/// Q: the tap is refused when settings cannot be read, and re-checked by the worker against
/// the settings as they are when it acts.
#[test]
fn the_tap_is_checked_by_the_handler_and_again_by_the_worker() {
    let b = Board::new(60);
    b.p.faults.lock().unwrap().get.insert("contract".into());
    let b = b.reboot();
    b.run(1);
    b.join_home();
    assert_eq!(
        b.post("/api/start", Via::Hotspot, json!({}), None).status,
        409
    );
    let b = Board::new(61);
    b.run(1);
    b.join_home();
    assert_eq!(
        b.post("/api/start", Via::Hotspot, json!({}), None).status,
        200
    );
    b.p.set("contract", "0x000000000000000000000000000000000000dead")
        .unwrap();
    b.run(2);
    assert_eq!(b.p.setting(KEY_CONSENT), None);
    assert_eq!(b.p.setting(KEY_SLASH), None);
    // A setting that becomes unreadable between the tap and the worker: nothing is written.
    let b = board_with_key(66, &[]);
    b.run(1);
    b.join_home();
    assert_eq!(
        b.post("/api/start", Via::Hotspot, json!({}), None).status,
        200
    );
    b.p.faults.lock().unwrap().get.insert("epoch".into());
    b.run(2);
    assert_eq!(b.p.setting(KEY_CONSENT), None);
    assert!(b.state()["fault"].as_str().unwrap().contains("epoch"));
}

/// Q: Finish only when the board is really ready.
#[test]
fn finish_waits_until_the_board_is_ready() {
    let b = Board::new(62);
    b.run(1);
    assert_eq!(
        b.post("/api/finish", Via::Hotspot, json!({}), None).status,
        409,
        "no Wi-Fi, no settings"
    );
    let contract = [
        ("ssid", HOME),
        ("pass", HOME_PASS),
        ("contract", network::STAKING_CONTRACT),
    ];
    for marker in [KEY_CONSENT, KEY_IN_PROGRESS] {
        let mut settings = contract.to_vec();
        settings.push((marker, "1"));
        let b = board_with(63, SetupReason::Button, &settings);
        b.run(10);
        assert_eq!(b.state()["can_finish"], false, "{marker}");
        assert_eq!(
            b.post("/api/finish", Via::Hotspot, json!({}), None).status,
            409,
            "{marker}"
        );
        assert_eq!(setup_needed(&b.p), Some(SetupNeeded::Unfinished));
    }
    let b = board_with(64, SetupReason::Button, &contract);
    b.p.faults.lock().unwrap().set.insert("pass".into());
    b.join_home();
    assert_eq!(
        b.post("/api/finish", Via::Hotspot, json!({}), None).status,
        409,
        "the Wi-Fi did not save"
    );
}

/// Q: a button press in the future does not count.
#[test]
fn a_future_button_press_does_not_count() {
    let b = Board::new(65);
    b.run(1);
    b.join_home();
    b.consent();
    *b.p.button.lock().unwrap() = Some(b.p.clock.now() + Duration::from_secs(60));
    let r = b.post(
        "/api/backup",
        Via::Hotspot,
        json!({"confirm": crate::BACKUP_CONFIRM}),
        None,
    );
    assert_eq!(r.status, 403);
}

// ---------------------------------------------------------------------------------------------
// Round 3 of the review.

fn lock_login(b: &Board) {
    for _ in 0..5 {
        b.try_login("guess-guess");
    }
    assert_eq!(b.try_login(STICKER).status, 429, "locked");
}

fn proof(nonce: &str) -> String {
    microtor::util::hex_encode(&hmac_sha256(
        STICKER.as_bytes(),
        format!("{LOGIN_CONTEXT}{nonce}").as_bytes(),
    ))
}

/// 1: the review's scenario. The owner's proof, presented during a lock, is refused, and
/// replaying it once an attempt comes back fails too.
#[test]
fn a_login_proof_presented_during_a_lock_cannot_be_replayed() {
    let b = Board::new(70);
    b.run(1);
    b.join_home();
    lock_soon_after(&b);
    let owner = body(&b.post("/api/challenge", Via::Lan, json!({}), None))["nonce"]
        .as_str()
        .unwrap()
        .to_string();
    lock_login(&b);
    assert_eq!(
        b.post(
            "/api/login",
            Via::Lan,
            json!({"nonce": owner, "proof": proof(&owner)}),
            None
        )
        .status,
        429
    );
    // 21 s later an attempt is back; the replay is refused.
    b.p.clock.advance(Duration::from_secs(21));
    let r = b.post(
        "/api/login",
        Via::Lan,
        json!({"nonce": owner, "proof": proof(&owner)}),
        None,
    );
    assert_eq!(r.status, 401);
    assert!(r.set_cookie.is_none());
    b.login();
}

/// The review's timing: one wrong guess early, so an attempt comes back soon after the lock,
/// while nonces from around the lock are still alive.
fn lock_soon_after(b: &Board) {
    b.try_login("guess-guess");
    b.p.clock.advance(Duration::from_secs(100));
}

/// 1, spending alone: a nonce made after the lock began (so the secret change cannot void
/// it), presented while locked, never works later.
#[test]
fn a_nonce_is_spent_when_presented_even_while_locked() {
    let b = Board::new(71);
    b.run(1);
    b.join_home();
    lock_soon_after(&b);
    lock_login(&b);
    let nonce = b.setup.issue_nonce(b.p.clock.now());
    let present = |b: &Board| {
        b.post(
            "/api/login",
            Via::Lan,
            json!({"nonce": nonce, "proof": proof(&nonce)}),
            None,
        )
    };
    assert_eq!(present(&b).status, 429);
    // An attempt is back (120 s after the first guess); the nonce is 25 s old.
    b.p.clock.advance(Duration::from_secs(25));
    let r = present(&b);
    assert_ne!(r.status, 200, "{:?}", body(&r));
    assert!(r.set_cookie.is_none());
}

/// 1, the secret change alone: a nonce handed out before the lock, never presented, is void
/// once the lock begins.
#[test]
fn a_lock_voids_nonces_handed_out_before_it() {
    let b = Board::new(72);
    b.run(1);
    b.join_home();
    lock_soon_after(&b);
    let before = body(&b.post("/api/challenge", Via::Lan, json!({}), None))["nonce"]
        .as_str()
        .unwrap()
        .to_string();
    lock_login(&b);
    b.p.clock.advance(Duration::from_secs(25));
    let r = b.post(
        "/api/login",
        Via::Lan,
        json!({"nonce": before, "proof": proof(&before)}),
        None,
    );
    assert_ne!(r.status, 200, "{:?}", body(&r));
}

/// 2: a key set over the console after boot is not replaced by the tap.
#[test]
fn a_key_written_after_boot_is_used_not_replaced() {
    let b = Board::new(73);
    b.run(1);
    b.join_home();
    assert_eq!(b.state()["wallet"]["status"], "none");
    let console_key = vector()["operatorPriv"].as_str().unwrap().to_string();
    b.p.set(KEY_SLASH, &console_key).unwrap();
    b.consent();
    assert_eq!(b.p.setting(KEY_SLASH), Some(console_key));
    assert_eq!(b.address(), vector_operator());
}

/// 3: a really-staked address with one endpoint saying "not staked" is never called
/// "exiting"; the disagreement is shown and resolved by asking again.
#[test]
fn a_disagreement_about_staked_is_not_called_an_exit() {
    let b = board_with_key(74, &[]);
    b.p.chain.set_staked(&vector_operator());
    *b.p.chain.staked_liar.lock().unwrap() = Some((network::RPC_URLS[0].to_string(), false));
    b.run(1);
    b.join_home();
    for _ in 0..10 {
        b.run(60);
        let s = b.state().to_string();
        assert!(
            !s.contains("leaving the gateway registry") && !s.contains("withdrawn"),
            "{s}"
        );
    }
    let s = b.state();
    assert_eq!(s["start_refused"], Value::Null);
    assert_eq!(
        s["chain"]["status"], "staked",
        "two of three endpoints say it is bonded"
    );
    assert_eq!(
        b.post("/api/start", Via::Hotspot, json!({}), None).status,
        200
    );
    b.run(60);
    let s = b.state();
    assert_eq!(s["step"], "authorized", "{s}");
    assert_eq!(
        b.p.chain.own().len(),
        0,
        "no bond for an address that is bonded"
    );
}

/// 4: one endpoint's nonce is not enough to say the bond did not happen.
#[test]
fn one_endpoints_nonce_does_not_end_a_waiting_bond() {
    let b = Board::new(75);
    b.run(1);
    b.join_home();
    b.consent();
    b.fund(3);
    b.run(20);
    *b.p.chain.nonce_liar.lock().unwrap() = Some((network::RPC_URLS[0].to_string(), 1));
    b.run(20 * 60);
    assert!(
        b.p.chain.own().iter().all(|t| t.nonce == 0),
        "no second bond at another nonce"
    );
    assert!(!b.state().to_string().contains("did not happen"));
    b.p.chain.mine();
    b.run(60);
    assert_eq!(b.state()["step"], "authorized");
}

/// 5: with one endpoint down for good, a bond whose nonce was taken still concludes, and the
/// page names the endpoint that is not answering meanwhile.
#[test]
fn one_dead_endpoint_does_not_stop_a_verdict() {
    let b = Board::new(76);
    b.run(1);
    b.join_home();
    b.consent();
    let address = b.address();
    b.p.chain.inject_foreign(&address, false);
    b.p.chain
        .down_urls
        .lock()
        .unwrap()
        .insert(network::RPC_URLS[2].to_string());
    b.fund(3);
    b.run(30);
    // The slash is mined at the bond's nonce: the receipt sweeps find nothing, and the page
    // names the endpoint that is not answering.
    b.p.chain.mine();
    b.run(150);
    let silent = b.chain()["silent"].clone();
    assert!(
        silent.to_string().contains(network::RPC_URLS[2]),
        "{silent}"
    );
    b.run(10 * 60);
    let nonces: Vec<u64> = b.p.chain.own().iter().map(|t| t.nonce).collect();
    assert!(nonces.contains(&1), "{nonces:?}");
    b.p.chain.mine();
    b.run(60);
    assert_eq!(b.state()["step"], "authorized");
}

/// 6: while no endpoint has seen it, the fee still goes up every five minutes, and "already
/// known" is not shown as an error.
#[test]
fn an_unseen_bond_still_gets_a_higher_fee() {
    let b = Board::new(77);
    b.run(1);
    b.join_home();
    b.consent();
    b.p.chain
        .broadcast
        .store(BROADCAST_REFUSE, Ordering::SeqCst);
    b.fund(3);
    b.run(20 * 60);
    let c = b.chain();
    assert!(c["attempts"].as_u64().unwrap() >= 3, "{c}");
    assert_eq!(c["unseen"], true);
    // An endpoint that already has it says so: no error for the owner.
    let b = Board::new(78);
    b.run(1);
    b.join_home();
    b.consent();
    b.fund(3);
    b.run(20);
    // Endpoints still hold it but say they do not know it: the board sends it again and
    // hears "already known".
    *b.p.chain.hostile.lock().unwrap() = Some(("eth_getTransactionByHash".into(), Value::Null));
    b.run(200);
    assert!(b.rpc("eth_sendRawTransaction") >= 2, "sent again");
    assert_eq!(b.chain()["error"], Value::Null, "{}", b.chain());
}

/// 7: no key is made without stored consent, and none while a bond record exists.
#[test]
fn no_key_is_made_without_consent_or_beside_a_record() {
    let b = board_with(79, SetupReason::NotConfigured, &[(KEY_IN_PROGRESS, "1")]);
    b.run(1);
    b.join_home();
    b.run(10);
    assert_eq!(
        b.p.setting(KEY_SLASH),
        None,
        "setup_wip alone is not consent"
    );
    let record = format!("0 1000000000 1000000000 0x{}", "c".repeat(64));
    let b = board_with(
        80,
        SetupReason::NotConfigured,
        &[(KEY_CONSENT, "1"), (KEY_BOND_TX, &record)],
    );
    b.run(1);
    b.join_home();
    b.run(10);
    assert_eq!(
        b.p.setting(KEY_SLASH),
        None,
        "a record means a key existed: never make another"
    );
}

/// 7: the record has an explicit cap that fits the stated value length.
#[test]
fn the_bond_record_fits_its_stated_length() {
    let longest = format!(
        "{} {} {} {}",
        u64::MAX,
        u128::MAX,
        u128::MAX,
        vec![format!("0x{}", "f".repeat(64)); crate::bond::MAX_ATTEMPTS].join(" ")
    );
    assert!(
        longest.len() <= crate::platform::MAX_VALUE_BYTES,
        "{}",
        longest.len()
    );
    assert!(crate::bond::Sent::parse(&longest, Duration::ZERO).is_some());
    let one_more = format!("{longest} 0x{}", "e".repeat(64));
    assert!(crate::bond::Sent::parse(&one_more, Duration::ZERO).is_none());
}

/// 7: hand-written operator settings beside a bond record: the record is followed first.
#[test]
fn a_bond_record_is_followed_even_beside_hand_written_operator_settings() {
    let b = Board::new(81);
    b.run(1);
    b.join_home();
    b.consent();
    b.fund(3);
    b.run(20);
    let record = b.p.setting(KEY_BOND_TX).unwrap();
    let address = b.address();
    b.p.set("operator", &address).unwrap();
    b.p.set("operator_sig", "0x01").unwrap();
    *b.p.reason.lock().unwrap() = SetupReason::NetworkUnreachable;
    assert_eq!(setup_needed(&b.p), Some(SetupNeeded::Unfinished));
    let b = b.reboot();
    b.run(1);
    b.join_home();
    b.run(5 * 60);
    assert_eq!(
        b.p.restarts.load(Ordering::SeqCst),
        0,
        "stays in setup while the record is open"
    );
    // Still open: the same nonce (it may have been replaced at a higher fee meanwhile).
    let open =
        b.p.setting(KEY_BOND_TX)
            .expect("the record is still followed");
    assert_eq!(open.split(' ').next(), record.split(' ').next());
    assert_eq!(b.p.setting(KEY_CONSENT).as_deref(), Some("1"));
    b.p.chain.mine();
    b.run(60);
    assert_eq!(b.p.setting(KEY_BOND_TX), None, "followed to its end");
    assert!(b.p.chain.is_staked(&address));
}

/// 9: the worker's own cancel check: a record that appears after the handler said yes.
#[test]
fn the_worker_refuses_a_cancel_once_a_record_exists() {
    let b = Board::new(82);
    b.run(1);
    b.join_home();
    b.consent();
    assert_eq!(
        b.post("/api/cancel", Via::Hotspot, json!({}), None).status,
        200
    );
    b.p.set(KEY_BOND_TX, &format!("0 1 1 0x{}", "c".repeat(64)))
        .unwrap();
    b.run(2);
    assert_eq!(b.p.setting(KEY_CONSENT).as_deref(), Some("1"));
}

/// 9: nothing is signed when bond_ok cannot be read.
#[test]
fn nothing_is_signed_when_consent_cannot_be_read() {
    let b = Board::new(83);
    b.run(1);
    b.join_home();
    b.consent();
    b.p.faults.lock().unwrap().get.insert(KEY_CONSENT.into());
    b.fund(3);
    b.run(60);
    assert_eq!(b.p.chain.own().len(), 0);
    assert!(b.chain()["error"]
        .as_str()
        .unwrap_or("")
        .contains("bond_ok"));
}

/// 9: one empty sweep is not enough, and an answer that the nonce is free again resets the
/// count. The nonce is reported used (by every endpoint) while the bond is simply waiting.
#[test]
fn one_empty_sweep_is_not_enough_and_a_free_nonce_resets_the_count() {
    let b = Board::new(84);
    b.run(1);
    b.join_home();
    b.consent();
    b.fund(3);
    b.run(20);
    // Every endpoint reports the nonce as used (1) or not (off).
    let lie = |b: &Board, on: bool| {
        b.p.chain
            .nonce_all
            .store(if on { 1 } else { u64::MAX }, Ordering::SeqCst);
    };
    // One empty sweep while the nonce is reported used.
    lie(&b, true);
    b.run(140);
    // Long enough for two endpoints to say it is free again.
    lie(&b, false);
    b.run(300);
    // Used again for long enough for exactly one more empty sweep (at about t = 690 s; the
    // next could not come before about 810 s). With the count reset, that is one: no verdict.
    lie(&b, true);
    b.run(260);
    lie(&b, false);
    let nonces: Vec<u64> = b.p.chain.own().iter().map(|t| t.nonce).collect();
    assert!(nonces.iter().all(|n| *n == 0), "{nonces:?}");
}

/// 9: the nonce's MAC is checked (a fresh timestamp with a wrong tag is refused).
#[test]
fn a_nonce_with_a_wrong_mac_is_refused() {
    let b = Board::new(85);
    b.run(1);
    b.join_home();
    let n = body(&b.post("/api/challenge", Via::Lan, json!({}), None))["nonce"]
        .as_str()
        .unwrap()
        .to_string();
    let forged = format!("{}{}", &n[..24], "0".repeat(32));
    let p = microtor::util::hex_encode(&hmac_sha256(
        STICKER.as_bytes(),
        format!("{LOGIN_CONTEXT}{forged}").as_bytes(),
    ));
    assert_eq!(
        b.post(
            "/api/login",
            Via::Lan,
            json!({"nonce": forged, "proof": p}),
            None
        )
        .status,
        401
    );
}
