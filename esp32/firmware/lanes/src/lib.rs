//! The portable part of the multicell firmware (`--features multicell`): one ShadeNet node per
//! cellular modem, each node's traffic through its own modem only. Everything here is plain
//! Rust with host tests; `firmware/src/multicell/` is the device side.
//!
//! * [`settings`]: which NVS namespace holds a lane's settings, which keys a lane has, the
//!   modem parameters, and whether a lane runs private (the default) or public.
//! * [`link`]: a lane's link as seen from its PPP netif, sampled; what changed.
//! * [`sntp`]: the SNTP packet each lane sends through its own modem to set the clock.
//! * [`url`]: the HTTPS URLs of chain reads and the canary, split so the host can be resolved
//!   through the lane and the connection made by address.
//! * [`console`]: splitting a console line into its fixed words and a free-text value.

pub mod console;
pub mod link;
pub mod settings;
pub mod sntp;
pub mod url;
