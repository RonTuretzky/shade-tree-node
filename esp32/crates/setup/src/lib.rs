//! Phone setup for the ESP32 Shade Tree node, independent of the device.
//!
//! A board with nothing to run opens a WPA2 hotspot (`ShadeNode-XXXX`, password on its
//! sticker). The phone that joins it is sent to the setup page by the captive-portal check,
//! picks the home network, and the board joins it while staying a hotspot. The owner then
//! goes back to the home Wi-Fi and continues at the board's address there (after logging in
//! with the sticker password): the board shows its own wallet address, waits for a little
//! Sepolia ETH, posts its operator bond to the gateway registry, signs its operator
//! authorization, stores the node settings and restarts as a node.
//!
//! The firmware provides a [`Platform`] and runs two loops against one [`Setup`]:
//!
//! ```text
//! let setup = Setup::new(platform, Config::default())?;   // makes ap_pass if missing
//! start the access point with setup.hotspot()
//!
//! HTTP, one listener per interface            worker
//!   via = setup.classify(listener, peer)?       loop {
//!   read_request(stream, via, deadline)            let wait = setup.poll();
//!   setup.handle(&request)                         sleep(wait);
//!     .write_to(stream, head_only)               }
//! DNS on the hotspot (UDP 53)                mDNS on the home network (UDP 5353)
//!   dns::reply(query, hotspot_ip, &mut out)      mdns::reply(packet, port, name, ip, &mut out)
//! ```
//!
//! There is no web server while the node runs: setup mode is a separate boot.
//!
//! # What it protects, and what it does not
//!
//! - The page is plain HTTP. Someone active on the home network (ARP or name spoofing) can
//!   take a logged-in session, or the password if the owner types it into a page they
//!   control instead of the board's. The login itself never sends the password.
//! - The wallet key is shown only over the board's own hotspot, after a press of its BOOT
//!   button. That press opens a 3-minute window for every hotspot client, not just the
//!   owner's phone.
//! - The bond transaction may spend at most 0.0005 ETH on fees. With its 120,000 gas limit
//!   that caps the fee per gas near 4.2 gwei, so when Sepolia's base fee is above roughly
//!   1.5 gwei (twice the base fee plus the tip must fit) the board waits and says so.

mod bond;
pub mod device;
pub mod dns;
// The pretend board and chain, for the tests and the simulator. It uses 64-bit atomics, which
// the ESP32 (32-bit Xtensa) does not have, and the firmware does not need it.
#[cfg(target_has_atomic = "64")]
pub mod fake;
pub mod http;
pub mod mdns;
pub mod network;
pub mod platform;
pub mod qr;
mod setup;

pub use http::{read_request, Method, Request, Response, Via};
pub use platform::{JoinFailure, JoinStatus, Network, Platform, SetupReason};
pub use setup::{
    checksum_address, hmac_sha256, hotspot_ssid, local_name, setup_needed, setup_needed_by,
    valid_wpa_password, Config, HotspotCredentials, Setup, SetupNeeded, BACKUP_CONFIRM,
    HOTSPOT_PREFIX, LOGIN_CONTEXT, PRESENCE,
};

#[cfg(test)]
mod tests;
