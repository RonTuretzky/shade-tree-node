//! The modems (C component `components/shadenet_multicell`) and each lane's live view of its
//! PPP netif: the `Via` a bound `microtor::net::Lane` asks for on every connect and lookup.

use std::ffi::{c_char, c_int, CString};
use std::net::Ipv4Addr;

use anyhow::{bail, Result};
use esp_idf_svc::sys;
use microtor::net::Via;
use shadenet_lanes::settings::{CellConfig, Modem};

extern "C" {
    fn sn_cell_start_uart(apn: *const c_char) -> sys::esp_err_t;
    fn sn_cell_start_usb(apn: *const c_char, vid: u16, pid: u16, ppp_itf: c_int) -> sys::esp_err_t;
    fn sn_cell_netif(slot: c_int) -> *mut sys::esp_netif_t;
    fn sn_cell_state(slot: c_int) -> c_int;
    fn sn_cell_redials(slot: c_int) -> c_int;
}

/// Start a lane's modem. Returns at once: bring-up runs on the slot's own task.
pub fn start(config: &CellConfig) -> Result<()> {
    let apn = CString::new(config.apn.as_str())?;
    // SAFETY: `apn` is a valid C string for the call; the component copies it.
    let err = unsafe {
        match (config.modem, config.usb) {
            (Modem::Uart, _) => sn_cell_start_uart(apn.as_ptr()),
            (Modem::Usb, Some(usb)) => {
                sn_cell_start_usb(apn.as_ptr(), usb.vid, usb.pid, c_int::from(usb.ppp_itf))
            }
            (Modem::Usb, None) => bail!("USB lane without descriptor values"),
        }
    };
    sys::esp!(err)?;
    Ok(())
}

/// The C slot's driver state, as a word for logs and the console.
pub fn state(modem: Modem) -> &'static str {
    // SAFETY: no preconditions; out-of-range slots read as off.
    match unsafe { sn_cell_state(modem.slot()) } {
        0 => "off",
        1 => "starting",
        2 => "blocked_sim",
        3 => "failed",
        4 => "data",
        5 => "redial",
        _ => "unknown",
    }
}

pub fn redials(modem: Modem) -> i32 {
    // SAFETY: no preconditions.
    unsafe { sn_cell_redials(modem.slot()) }
}

fn ipv4(addr: &sys::esp_ip4_addr_t) -> Ipv4Addr {
    // lwIP keeps addresses in network byte order: the u32's bytes in memory are the octets.
    Ipv4Addr::from(addr.addr.to_ne_bytes())
}

/// Where the lane's traffic goes right now: the netif's lwIP name, its address and the DNS
/// servers its PPP link negotiated. `Err` whenever the link is not usable, so the lane fails
/// rather than anything leaving another way. Called on every connect and lookup; reads the
/// netif live (cheap: a few IPC calls into the TCP/IP task) and caches nothing.
pub fn via(modem: Modem) -> Result<Via, String> {
    // SAFETY: the component returns NULL or a netif that is never destroyed while the board
    // runs (neither driver is uninstalled).
    let netif = unsafe { sn_cell_netif(modem.slot()) };
    if netif.is_null() {
        return Err(format!("{} modem: no netif ({})", modem.name(), state(modem)));
    }
    // SAFETY: `netif` is live (above); every out-parameter is a local of the right type.
    unsafe {
        if !sys::esp_netif_is_netif_up(netif) {
            return Err(format!("{} link down", modem.name()));
        }
        let mut info = sys::esp_netif_ip_info_t::default();
        sys::esp!(sys::esp_netif_get_ip_info(netif, &mut info)).map_err(|e| e.to_string())?;
        let addr = ipv4(&info.ip);
        if addr.is_unspecified() {
            return Err(format!("{} link has no address", modem.name()));
        }
        // lwIP's NETIF_NAMESIZE is 6 (two letters, a number, the terminator).
        let mut name = [0 as c_char; 8];
        sys::esp!(sys::esp_netif_get_netif_impl_name(netif, name.as_mut_ptr()))
            .map_err(|e| e.to_string())?;
        let ifname = std::ffi::CStr::from_ptr(name.as_ptr())
            .to_str()
            .map_err(|_| "netif name is not UTF-8".to_string())?
            .to_string();
        if ifname.is_empty() {
            return Err(format!("{} netif has no name", modem.name()));
        }
        // Per-netif DNS needs CONFIG_ESP_NETIF_SET_DNS_PER_DEFAULT_NETIF (main.rs checks it);
        // without it both lanes would read the one global table.
        let mut dns = Vec::with_capacity(2);
        for kind in [
            sys::esp_netif_dns_type_t_ESP_NETIF_DNS_MAIN,
            sys::esp_netif_dns_type_t_ESP_NETIF_DNS_BACKUP,
        ] {
            let mut entry = sys::esp_netif_dns_info_t::default();
            if sys::esp_netif_get_dns_info(netif, kind, &mut entry) == sys::ESP_OK
                && u32::from(entry.ip.type_) == sys::ESP_IPADDR_TYPE_V4
            {
                let server = ipv4(&entry.ip.u_addr.ip4);
                if !server.is_unspecified() && !dns.contains(&server) {
                    dns.push(server);
                }
            }
        }
        Ok(Via { ifname, addr, dns })
    }
}
