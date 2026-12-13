//! Per-lane NVS settings and keys (namespace per lane, see `shadenet_lanes::settings`), and the
//! lanes' live status for the console.

use std::sync::Mutex;

use anyhow::{Context, Result};
use esp_idf_svc::nvs::{EspDefaultNvsPartition, EspNvs, NvsDefault};
use shadenet_lanes::settings::{LANES, NAMESPACES};

/// One lane's namespace.
pub struct Store(EspNvs<NvsDefault>);

impl Store {
    pub fn open(nvs: &EspDefaultNvsPartition, lane: usize) -> Result<Self> {
        Ok(Self(
            EspNvs::new(nvs.clone(), NAMESPACES[lane], true)
                .with_context(|| format!("open NVS namespace {}", NAMESPACES[lane]))?,
        ))
    }

    /// A 32-byte secret, created from the hardware RNG on first use (as `node.rs` does).
    pub fn seed(&self, key: &str) -> Result<[u8; 32]> {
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

    /// A string setting; absent and empty are both `None`.
    pub fn text(&self, key: &str) -> Option<String> {
        let len = self.0.str_len(key).ok().flatten()?;
        let mut buf = vec![0u8; len + 1];
        self.0
            .get_str(key, &mut buf)
            .ok()
            .flatten()
            .map(str::to_owned)
            .filter(|s| !s.is_empty())
    }

    pub fn set(&self, key: &str, value: &str) -> Result<()> {
        Ok(self.0.set_str(key, value)?)
    }

    pub fn remove(&self, key: &str) -> Result<bool> {
        Ok(self.0.remove(key)?)
    }
}

/// What the console shows of a lane besides its modem (which it reads live).
#[derive(Clone, Default)]
pub struct LaneView {
    /// `off`, `refused`, `waiting_link`, `waiting_clock`, `running`, `stopped`.
    pub phase: &'static str,
    pub mode: &'static str,
    pub onion: Option<String>,
    pub published: bool,
    pub tunnels: usize,
    pub link_losses: u32,
    pub address_changes: u32,
    pub operator: Option<String>,
    pub note: Option<String>,
}

pub static VIEWS: Mutex<[Option<LaneView>; LANES]> = Mutex::new([None, None]);

pub fn update(lane: usize, f: impl FnOnce(&mut LaneView)) {
    let mut views = VIEWS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let view = views[lane].get_or_insert_with(LaneView::default);
    f(view);
}

pub fn view(lane: usize) -> LaneView {
    VIEWS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)[lane]
        .clone()
        .unwrap_or(LaneView {
            phase: "off",
            mode: "-",
            ..Default::default()
        })
}
