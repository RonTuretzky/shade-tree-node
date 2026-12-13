//! Lane settings.
//!
//! **Namespaces.** Lane 0 keeps the single-node firmware's NVS namespace, `shadenet`, so its
//! onion identity (`id_seed`), guard seed and node settings are the board's existing ones.
//! Lane N > 0 has a namespace of its own, `shadenet<N>` (`shadenet1`), with the same key names:
//! its own identity, guard seed, operator and node settings. A key means the same in every
//! namespace; nothing is shared between lanes but the board.
//!
//! **Modems.** The lane-to-modem mapping is fixed by the board: lane 0 is the onboard SIM7670G
//! (UART), lane 1 the external USB modem. A lane's modem starts only with `cell=on` and a valid
//! `apn`; the USB lane also needs `usb_vid`, `usb_pid`, `usb_itf` read from the dongle's own
//! descriptors and `usb_ok=1` (the bench's "I have confirmed the USB PPP interface" box). No key
//! holds a SIM PIN or an eSIM activation code, and nothing reads one.
//!
//! **Private unless asked and complete.** A lane runs as a private node (invited `members`
//! only: no Elders, no chain, no canary, no slashing) unless its own namespace has `public=1`
//! *and* everything a public single node needs: `elders`, `operator`, `operator_sig`,
//! `contract`, `rpc`. Asked for but incomplete stays private and says what is missing. In a
//! private lane the public-only keys are ignored even when set, so a board whose `shadenet`
//! namespace still holds a single node's public settings comes up private on lane 0.

/// Lanes on this board.
pub const LANES: usize = 2;

/// NVS namespace of each lane (at most 15 bytes each, the NVS limit).
pub const NAMESPACES: [&str; LANES] = ["shadenet", "shadenet1"];

/// The modem behind each lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Modem {
    /// The onboard SIM7670G on UART1 (C slot 0).
    Uart,
    /// The external USB PPP modem (C slot 1).
    Usb,
}

pub const MODEMS: [Modem; LANES] = [Modem::Uart, Modem::Usb];

impl Modem {
    pub fn name(self) -> &'static str {
        match self {
            Modem::Uart => "uart",
            Modem::Usb => "usb",
        }
    }

    /// The C component's slot number (`SN_CELL_SLOT_*`).
    pub fn slot(self) -> i32 {
        match self {
            Modem::Uart => 0,
            Modem::Usb => 1,
        }
    }
}

/// The single-node firmware's node settings (`node.rs`), per lane here.
pub const NODE_KEYS: [&str; 19] = [
    "members",
    "roots",
    "epoch",
    "allow",
    "deny",
    "bandwidth",
    "intro_points",
    "elders",
    "operator",
    "operator_sig",
    "weight",
    "region",
    "contract",
    "rpc",
    "slash_key",
    "canary",
    "sessions",
    "receipts",
    "conns",
];

/// Settings that only the multicell firmware has, per lane.
pub const LANE_KEYS: [&str; 8] = ["cell", "apn", "usb_vid", "usb_pid", "usb_itf", "usb_ok", "public", "node"];

/// Settings the console never prints.
pub const SECRET_KEYS: [&str; 1] = ["slash_key"];

/// Settings that only a public lane uses; a private lane ignores them.
pub const PUBLIC_ONLY: [&str; 9] = [
    "elders",
    "operator",
    "operator_sig",
    "weight",
    "region",
    "contract",
    "rpc",
    "slash_key",
    "canary",
];

/// What a public lane must have, besides `public=1`.
pub const PUBLIC_NEEDS: [&str; 5] = ["elders", "operator", "operator_sig", "contract", "rpc"];

/// Whether the console may set `key` on a lane.
pub fn settable(key: &str) -> bool {
    NODE_KEYS.contains(&key) || LANE_KEYS.contains(&key)
}

/// One setting as the firmware reads it: absent, empty and all-blank are all `None`.
pub type Get<'a> = &'a dyn Fn(&str) -> Option<String>;

fn value(get: Get, key: &str) -> Option<String> {
    get(key)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn switch_on(get: Get, key: &str) -> bool {
    value(get, key).is_some_and(|v| matches!(v.as_str(), "1" | "on" | "true"))
}

/// Whether the lane runs its node once its modem is up. `node=off` (or `0`, `false`) keeps the
/// lane at its modem and clock only: the first power-on test brings the modems up before any
/// node runs. Default on.
pub fn node_enabled(get: Get) -> bool {
    !value(get, "node").is_some_and(|v| matches!(v.as_str(), "0" | "off" | "false"))
}

/// The USB modem's descriptor values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbIds {
    pub vid: u16,
    pub pid: u16,
    /// The PPP (modem) interface number.
    pub ppp_itf: u8,
}

/// What a lane's modem starts with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellConfig {
    pub modem: Modem,
    pub apn: String,
    /// Present for the USB lane only.
    pub usb: Option<UsbIds>,
}

/// Whether, and with what, a lane's modem starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CellPlan {
    /// `cell` is not `on`: the lane is off (the default).
    Off,
    Start(CellConfig),
    /// `cell=on` but the parameters are not usable; the modem is not started.
    Refused(String),
}

/// An APN as the C component accepts it: 1 to 100 of `[A-Za-z0-9._-]`.
pub fn valid_apn(apn: &str) -> bool {
    (1..=100).contains(&apn.len())
        && apn
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// A 16-bit USB id written as hex, with or without `0x`; zero is refused.
pub fn parse_usb_id(text: &str) -> Option<u16> {
    let text = text.trim();
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if hex.is_empty() || hex.len() > 4 {
        return None;
    }
    u16::from_str_radix(hex, 16).ok().filter(|id| *id != 0)
}

pub fn cell_plan(lane: usize, get: Get) -> CellPlan {
    let Some(&modem) = MODEMS.get(lane) else {
        return CellPlan::Refused(format!("no lane {lane} on this board"));
    };
    match value(get, "cell").as_deref() {
        Some("on") => {}
        None | Some("off") => return CellPlan::Off,
        Some(other) => return CellPlan::Refused(format!("cell must be on or off, not {other:?}")),
    }
    let apn = match value(get, "apn") {
        Some(apn) if valid_apn(&apn) => apn,
        Some(_) => return CellPlan::Refused("apn must be 1 to 100 of A-Z a-z 0-9 . - _".into()),
        None => return CellPlan::Refused("apn is not set (ask the provider; never guessed)".into()),
    };
    let usb = match modem {
        Modem::Uart => None,
        Modem::Usb => {
            let vid = value(get, "usb_vid").as_deref().and_then(parse_usb_id);
            let pid = value(get, "usb_pid").as_deref().and_then(parse_usb_id);
            let itf = value(get, "usb_itf").and_then(|v| v.parse::<u8>().ok());
            let (Some(vid), Some(pid), Some(ppp_itf)) = (vid, pid, itf) else {
                return CellPlan::Refused(
                    "usb_vid, usb_pid (hex, non-zero) and usb_itf (0 to 255) must be set from the dongle's descriptors".into(),
                );
            };
            if !switch_on(get, "usb_ok") {
                return CellPlan::Refused(
                    "usb_ok=1 is missing: confirm the PPP interface for this exact modem firmware first".into(),
                );
            }
            Some(UsbIds { vid, pid, ppp_itf })
        }
    };
    CellPlan::Start(CellConfig { modem, apn, usb })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Private,
    Public,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Private => "private",
            Mode::Public => "public",
        }
    }
}

/// A lane's mode, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModeDecision {
    pub mode: Mode,
    /// `public=1` was set.
    pub asked: bool,
    /// What a public lane needs and this one lacks (empty when public or not asked).
    pub missing: Vec<&'static str>,
}

pub fn mode(get: Get) -> ModeDecision {
    let asked = switch_on(get, "public");
    if !asked {
        return ModeDecision {
            mode: Mode::Private,
            asked,
            missing: Vec::new(),
        };
    }
    let missing: Vec<&'static str> = PUBLIC_NEEDS
        .iter()
        .copied()
        .filter(|key| value(get, key).is_none())
        .collect();
    ModeDecision {
        mode: if missing.is_empty() {
            Mode::Public
        } else {
            Mode::Private
        },
        asked,
        missing,
    }
}

/// Whether a lane in `mode` uses `key` at all.
pub fn honoured(mode: Mode, key: &str) -> bool {
    mode == Mode::Public || !PUBLIC_ONLY.contains(&key)
}

/// The lane's settings as the node will see them: `None` for a key its mode ignores.
pub fn effective<'a>(mode: Mode, get: Get<'a>) -> impl Fn(&str) -> Option<String> + 'a {
    move |key: &str| {
        if honoured(mode, key) {
            value(get, key)
        } else {
            None
        }
    }
}

/// Parse `lane <n> ...` lane numbers.
pub fn parse_lane(text: &str) -> Option<usize> {
    text.parse::<usize>().ok().filter(|n| *n < LANES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn store(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn getter(map: &HashMap<String, String>) -> impl Fn(&str) -> Option<String> + '_ {
        move |key| map.get(key).cloned()
    }

    #[test]
    fn namespaces_fit_nvs_and_differ() {
        for ns in NAMESPACES {
            assert!(!ns.is_empty() && ns.len() <= 15, "{ns}");
        }
        assert_eq!(NAMESPACES[0], "shadenet", "lane 0 keeps the single node's namespace");
        assert_ne!(NAMESPACES[0], NAMESPACES[1]);
        assert_eq!(MODEMS, [Modem::Uart, Modem::Usb]);
        assert_eq!((Modem::Uart.slot(), Modem::Usb.slot()), (0, 1));
    }

    #[test]
    fn keys() {
        assert!(settable("members") && settable("apn") && settable("public"));
        assert!(!settable("ssid") && !settable("pin") && !settable("activation_code"));
        for key in PUBLIC_ONLY.iter().chain(PUBLIC_NEEDS.iter()) {
            assert!(NODE_KEYS.contains(key), "{key}");
        }
        for key in SECRET_KEYS {
            assert!(settable(key));
        }
    }

    #[test]
    fn cell_off_by_default() {
        let empty = store(&[]);
        assert_eq!(cell_plan(0, &getter(&empty)), CellPlan::Off);
        assert_eq!(cell_plan(1, &getter(&empty)), CellPlan::Off);
        let off = store(&[("cell", "off"), ("apn", "internet")]);
        assert_eq!(cell_plan(0, &getter(&off)), CellPlan::Off);
        let blank = store(&[("cell", "  ")]);
        assert_eq!(cell_plan(0, &getter(&blank)), CellPlan::Off);
        assert!(matches!(cell_plan(2, &getter(&empty)), CellPlan::Refused(_)));
        let odd = store(&[("cell", "yes")]);
        assert!(matches!(cell_plan(0, &getter(&odd)), CellPlan::Refused(_)));
    }

    #[test]
    fn uart_lane_needs_an_apn() {
        let s = store(&[("cell", "on")]);
        assert!(matches!(cell_plan(0, &getter(&s)), CellPlan::Refused(m) if m.contains("apn")));
        let s = store(&[("cell", "on"), ("apn", "bad apn!")]);
        assert!(matches!(cell_plan(0, &getter(&s)), CellPlan::Refused(_)));
        let s = store(&[("cell", "on"), ("apn", " iot.1nce.net ")]);
        assert_eq!(
            cell_plan(0, &getter(&s)),
            CellPlan::Start(CellConfig {
                modem: Modem::Uart,
                apn: "iot.1nce.net".into(),
                usb: None
            })
        );
        // The UART lane ignores USB keys.
        let s = store(&[("cell", "on"), ("apn", "internet"), ("usb_vid", "zz")]);
        assert!(matches!(cell_plan(0, &getter(&s)), CellPlan::Start(_)));
    }

    #[test]
    fn usb_lane_needs_descriptor_values_and_confirmation() {
        let base = [("cell", "on"), ("apn", "internet")];
        let s = store(&base);
        assert!(matches!(cell_plan(1, &getter(&s)), CellPlan::Refused(m) if m.contains("usb_vid")));
        let mut pairs = base.to_vec();
        pairs.extend([("usb_vid", "0x1e0e"), ("usb_pid", "9011"), ("usb_itf", "4")]);
        let s = store(&pairs);
        assert!(matches!(cell_plan(1, &getter(&s)), CellPlan::Refused(m) if m.contains("usb_ok")));
        pairs.push(("usb_ok", "1"));
        let s = store(&pairs);
        assert_eq!(
            cell_plan(1, &getter(&s)),
            CellPlan::Start(CellConfig {
                modem: Modem::Usb,
                apn: "internet".into(),
                usb: Some(UsbIds {
                    vid: 0x1e0e,
                    pid: 0x9011,
                    ppp_itf: 4
                })
            })
        );
        for (key, bad) in [
            ("usb_vid", "0"),
            ("usb_vid", "0x10000"),
            ("usb_pid", "xyz"),
            ("usb_itf", "256"),
            ("usb_itf", "-1"),
        ] {
            let mut p = pairs.clone();
            p.retain(|(k, _)| *k != key);
            p.push((key, bad));
            let s = store(&p);
            assert!(matches!(cell_plan(1, &getter(&s)), CellPlan::Refused(_)), "{key}={bad}");
        }
    }

    #[test]
    fn usb_ids() {
        assert_eq!(parse_usb_id("0x1E0E"), Some(0x1e0e));
        assert_eq!(parse_usb_id("1e0e"), Some(0x1e0e));
        assert_eq!(parse_usb_id("0X0001"), Some(1));
        assert_eq!(parse_usb_id("0x"), None);
        assert_eq!(parse_usb_id("0000"), None);
        assert_eq!(parse_usb_id("12345"), None);
    }

    #[test]
    fn apns() {
        assert!(valid_apn("internet"));
        assert!(valid_apn("iot.1nce.net"));
        assert!(valid_apn("a_b-c"));
        assert!(!valid_apn(""));
        assert!(!valid_apn("has space"));
        assert!(!valid_apn("quote\""));
        assert!(!valid_apn(&"a".repeat(101)));
        assert!(valid_apn(&"a".repeat(100)));
    }

    #[test]
    fn private_by_default_even_with_public_settings() {
        let s = store(&[
            ("elders", "x.onion"),
            ("operator", "0xabc"),
            ("operator_sig", "0xsig"),
            ("contract", "0xc"),
            ("rpc", "https://rpc.example"),
            ("members", "1,2"),
            ("canary", "on"),
        ]);
        let get = getter(&s);
        let d = mode(&get);
        assert_eq!(d.mode, Mode::Private);
        assert!(!d.asked && d.missing.is_empty());
        let eff = effective(d.mode, &get);
        assert_eq!(eff("members").as_deref(), Some("1,2"));
        for key in PUBLIC_ONLY {
            assert_eq!(eff(key), None, "{key} must be ignored by a private lane");
        }
    }

    #[test]
    fn public_needs_the_switch_and_everything() {
        let full = [
            ("public", "1"),
            ("elders", "x.onion"),
            ("operator", "0xabc"),
            ("operator_sig", "0xsig"),
            ("contract", "0xc"),
            ("rpc", "https://rpc.example"),
        ];
        let s = store(&full);
        let get = getter(&s);
        let d = mode(&get);
        assert_eq!(d.mode, Mode::Public);
        assert!(d.asked && d.missing.is_empty());
        assert_eq!(effective(d.mode, &get)("contract").as_deref(), Some("0xc"));
        for drop in PUBLIC_NEEDS {
            let mut p = full.to_vec();
            p.retain(|(k, _)| *k != drop);
            let s = store(&p);
            let d = mode(&getter(&s));
            assert_eq!(d.mode, Mode::Private, "without {drop}");
            assert_eq!(d.missing, vec![drop]);
        }
        let mut p = full.to_vec();
        p[0] = ("public", "0");
        let s = store(&p);
        assert_eq!(mode(&getter(&s)).mode, Mode::Private);
    }

    #[test]
    fn lane_numbers() {
        assert_eq!(parse_lane("0"), Some(0));
        assert_eq!(parse_lane("1"), Some(1));
        assert_eq!(parse_lane("2"), None);
        assert_eq!(parse_lane("x"), None);
    }

    #[test]
    fn node_switch_defaults_on() {
        let on = |pairs: &[(&str, &str)]| {
            let map = store(pairs);
            let get = getter(&map);
            node_enabled(&get)
        };
        assert!(on(&[]));
        assert!(on(&[("node", "on")]));
        assert!(on(&[("node", " ")]));
        assert!(!on(&[("node", "off")]));
        assert!(!on(&[("node", " 0 ")]));
        assert!(settable("node"));
    }
}
