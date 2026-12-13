//! SNTP (RFC 4330 client mode), one request and one answer, for setting the clock through a
//! lane. ESP-IDF's SNTP client uses an unbound lwIP UDP socket, which leaves by the default
//! netif, i.e. through whichever modem lwIP picked; the firmware sends this packet from a
//! socket bound to the lane instead (`src/multicell/sntp.rs`).
//!
//! The request's transmit timestamp is 8 random bytes, not the time (the clock is what is
//! unknown), and an answer counts only if it echoes them as its origin timestamp, so an
//! off-path sender cannot set the clock with a stray datagram. On-path (the carrier, or anyone
//! between it and the server) it can: NTP is not authenticated. See MULTICELL.md.

use std::time::Duration;

pub const PACKET: usize = 48;
/// Seconds from 1900-01-01 (NTP era 0) to 1970-01-01.
const UNIX_OFFSET: u64 = 2_208_988_800;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NtpError {
    Short,
    NotServer,
    Version(u8),
    Unsynchronised,
    Stratum(u8),
    /// Not the answer to this request (origin timestamp does not echo the nonce).
    NotOurs,
    NoTime,
}

impl core::fmt::Display for NtpError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            NtpError::Short => f.write_str("short packet"),
            NtpError::NotServer => f.write_str("not a server reply"),
            NtpError::Version(v) => write!(f, "version {v}"),
            NtpError::Unsynchronised => f.write_str("server unsynchronised"),
            NtpError::Stratum(s) => write!(f, "stratum {s}"),
            NtpError::NotOurs => f.write_str("reply to another request"),
            NtpError::NoTime => f.write_str("no transmit time"),
        }
    }
}

/// A client request carrying `nonce` as its transmit timestamp.
pub fn request(nonce: [u8; 8]) -> [u8; PACKET] {
    let mut p = [0u8; PACKET];
    // LI 0, version 4, mode 3 (client).
    p[0] = (4 << 3) | 3;
    p[40..48].copy_from_slice(&nonce);
    p
}

/// The server's transmit time as time since the Unix epoch.
pub fn parse(reply: &[u8], nonce: [u8; 8]) -> Result<Duration, NtpError> {
    if reply.len() < PACKET {
        return Err(NtpError::Short);
    }
    let li = reply[0] >> 6;
    let version = (reply[0] >> 3) & 7;
    let mode = reply[0] & 7;
    if mode != 4 {
        return Err(NtpError::NotServer);
    }
    if !(3..=4).contains(&version) {
        return Err(NtpError::Version(version));
    }
    if li == 3 {
        return Err(NtpError::Unsynchronised);
    }
    // 0 is a kiss-o'-death; 16 and above are unsynchronised or reserved.
    let stratum = reply[1];
    if !(1..=15).contains(&stratum) {
        return Err(NtpError::Stratum(stratum));
    }
    if reply[24..32] != nonce {
        return Err(NtpError::NotOurs);
    }
    let secs = u32::from_be_bytes([reply[40], reply[41], reply[42], reply[43]]) as u64;
    let frac = u32::from_be_bytes([reply[44], reply[45], reply[46], reply[47]]) as u64;
    if secs == 0 && frac == 0 {
        return Err(NtpError::NoTime);
    }
    // Era 0 ends in February 2036; a value with the top bit clear is era 1 (RFC 4330 3).
    let since_1900 = if secs & 0x8000_0000 != 0 {
        secs
    } else {
        secs + (1u64 << 32)
    };
    let unix = since_1900 - UNIX_OFFSET;
    let nanos = (frac * 1_000_000_000) >> 32;
    Ok(Duration::new(unix, nanos as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    fn reply(unix: u64, frac: u32) -> [u8; PACKET] {
        let mut p = [0u8; PACKET];
        p[0] = (4 << 3) | 4;
        p[1] = 2;
        p[24..32].copy_from_slice(&NONCE);
        let secs = ((unix + UNIX_OFFSET) & 0xFFFF_FFFF) as u32;
        p[40..44].copy_from_slice(&secs.to_be_bytes());
        p[44..48].copy_from_slice(&frac.to_be_bytes());
        p
    }

    #[test]
    fn request_layout() {
        let p = request(NONCE);
        assert_eq!(p[0], 0x23);
        assert!(p[1..40].iter().all(|b| *b == 0));
        assert_eq!(&p[40..], &NONCE);
    }

    #[test]
    fn good_reply() {
        // 2025-12-12T00:00:00Z and a half second.
        let t = parse(&reply(1_765_497_600, 0x8000_0000), NONCE).unwrap();
        assert_eq!(t.as_secs(), 1_765_497_600);
        assert_eq!(t.subsec_millis(), 500);
    }

    #[test]
    fn after_2036() {
        // July 2036: the 32-bit NTP seconds have wrapped (era 1).
        let t = parse(&reply(2_100_001_000, 0), NONCE).unwrap();
        assert_eq!(t.as_secs(), 2_100_001_000);
    }

    #[test]
    fn refusals() {
        let good = reply(1_765_497_600, 0);
        assert_eq!(parse(&good[..47], NONCE), Err(NtpError::Short));
        assert_eq!(parse(&good, [9; 8]), Err(NtpError::NotOurs));
        let mut p = good;
        p[0] = (4 << 3) | 3;
        assert_eq!(parse(&p, NONCE), Err(NtpError::NotServer));
        let mut p = good;
        p[0] = (3 << 6) | (4 << 3) | 4;
        assert_eq!(parse(&p, NONCE), Err(NtpError::Unsynchronised));
        let mut p = good;
        p[0] = (2 << 3) | 4;
        assert_eq!(parse(&p, NONCE), Err(NtpError::Version(2)));
        for stratum in [0u8, 16, 255] {
            let mut p = good;
            p[1] = stratum;
            assert_eq!(parse(&p, NONCE), Err(NtpError::Stratum(stratum)));
        }
        let mut p = good;
        p[40..48].fill(0);
        assert_eq!(parse(&p, NONCE), Err(NtpError::NoTime));
    }
}
