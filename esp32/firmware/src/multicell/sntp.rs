//! The wall clock, set by SNTP through one lane.
//!
//! The single-node firmware starts ESP-IDF's SNTP client after joining Wi-Fi. That client
//! sends from an unbound lwIP UDP socket, so with two PPP links its packets leave by the
//! default netif, through whichever modem lwIP picked, and it looks the pool name up through
//! the global resolver the same way. Here each lane, before its node starts, asks an NTP
//! server itself: the name resolved through the lane (`Lane::resolve`), the request from a UDP
//! socket bound to the lane's netif and address, the answer accepted only if it echoes the
//! request's random nonce (`shadenet_lanes::sntp`). The clock is one per board: the first lane
//! to get an answer sets it and a later lane whose clock is already plausible does not ask.
//!
//! Weakness: NTP is unauthenticated. Whoever is on the path (the carrier included) can set the
//! board's clock, for both lanes, since the clock is shared. Tor's consensus checks bound how
//! far a wrong clock gets (a consensus outside its validity window is refused, so a large error
//! stops the nodes rather than misleading them). The modem's own network time (NITZ, AT+CCLK)
//! would avoid IP traffic altogether but is just as unauthenticated, often absent, and needs
//! the AT channel while PPP holds the UART; not used.

use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use esp_idf_svc::sys;
use microtor::net::{Lane, Via};
use shadenet_lanes::link::{clock_plausible, CLOCK_FLOOR};
use shadenet_lanes::sntp;

/// Servers asked in turn. Names, so the pool's own rotation applies.
const SERVERS: [&str; 2] = ["pool.ntp.org", "time.cloudflare.com"];
const ANSWER_WAIT: Duration = Duration::from_secs(4);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(8);

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn clock_ok() -> bool {
    clock_plausible(now_unix(), CLOCK_FLOOR)
}

/// A UDP socket bound to the lane's address and pinned to its netif (`SO_BINDTODEVICE`).
fn bound_udp(via: &Via) -> Result<UdpSocket, String> {
    let sock = UdpSocket::bind(SocketAddrV4::new(via.addr, 0)).map_err(|e| e.to_string())?;
    let mut ifr = sys::ifreq::default();
    let name = via.ifname.as_bytes();
    if name.is_empty() || name.len() >= ifr.ifr_name.len() {
        return Err(format!("interface name {:?} does not fit", via.ifname));
    }
    for (dst, src) in ifr.ifr_name.iter_mut().zip(name) {
        *dst = *src as core::ffi::c_char;
    }
    // SAFETY: a live socket and a live, correctly sized `struct ifreq`.
    let r = unsafe {
        sys::lwip_setsockopt(
            sock.as_raw_fd(),
            sys::SOL_SOCKET as i32,
            sys::SO_BINDTODEVICE as i32,
            &ifr as *const sys::ifreq as *const core::ffi::c_void,
            core::mem::size_of::<sys::ifreq>() as sys::socklen_t,
        )
    };
    if r != 0 {
        return Err(format!("SO_BINDTODEVICE {} failed", via.ifname));
    }
    Ok(sock)
}

fn ask(sock: &UdpSocket, server: SocketAddr) -> Result<Duration, String> {
    let nonce: [u8; 8] = microtor::crypto::rand_array();
    sock.send_to(&sntp::request(nonce), server)
        .map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + ANSWER_WAIT;
    let mut buf = [0u8; 64];
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err("no answer".into());
        }
        sock.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
        let (n, from) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
        // Anything not from the server, or not echoing the nonce, is ignored.
        if from != server {
            continue;
        }
        match sntp::parse(&buf[..n], nonce) {
            Ok(t) => return Ok(t),
            Err(sntp::NtpError::NotOurs) => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn set_clock(t: Duration) -> Result<(), String> {
    let tv = sys::timeval {
        tv_sec: t.as_secs() as _,
        tv_usec: t.subsec_micros() as _,
    };
    // SAFETY: a live timeval; no time zone.
    if unsafe { sys::settimeofday(&tv, core::ptr::null()) } != 0 {
        return Err("settimeofday failed".into());
    }
    Ok(())
}

/// Ask through `lane` and set the clock. Returns the server and the step applied (seconds).
pub fn sync(lane: &Lane) -> Result<(SocketAddr, i64), String> {
    let via = lane.via()?.ok_or_else(|| "SNTP on an unbound lane".to_string())?;
    let mut last = String::from("no server");
    for name in SERVERS {
        let servers = match super::http::resolve_v4(lane, name, 123, RESOLVE_TIMEOUT) {
            Ok(s) if !s.is_empty() => s,
            Ok(_) => {
                last = format!("{name}: no IPv4 address");
                continue;
            }
            Err(e) => {
                last = format!("{name}: {e}");
                continue;
            }
        };
        let sock = bound_udp(&via)?;
        for server in servers.into_iter().take(2) {
            match ask(&sock, server) {
                Ok(t) if clock_plausible(t.as_secs(), CLOCK_FLOOR) => {
                    let step = t.as_secs() as i64 - now_unix() as i64;
                    set_clock(t)?;
                    return Ok((server, step));
                }
                Ok(t) => last = format!("{server}: implausible time {}", t.as_secs()),
                Err(e) => last = format!("{server}: {e}"),
            }
        }
    }
    Err(last)
}
