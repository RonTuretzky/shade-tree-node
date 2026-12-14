//! Small encoders and parsers: base64, base32, hex, dates, a line splitter.

use crate::Error;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64, with or without `=` padding, ignoring ASCII whitespace.
pub fn b64_decode(input: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4 + 3);
    b64_decode_into(input.as_bytes(), &mut out)?;
    Ok(out)
}

/// A base64 character's value; `Ok(None)` for padding and whitespace, which are skipped.
fn b64_value(c: u8) -> Result<Option<u8>, Error> {
    Ok(Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        b'=' | b'\n' | b'\r' | b' ' => return Ok(None),
        _ => return Err(Error::Parse("base64")),
    }))
}

pub fn b64_decode_into(input: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &c in input {
        let Some(v) = b64_value(c)? else { continue };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Ok(())
}

/// Decode the base64 in `buf[start..end]` into the front of `buf`, and cut `buf` to the
/// decoded bytes. Four characters make at most three bytes, so every byte is written behind
/// the characters still to be read: a large object needs no second buffer.
pub fn b64_decode_in_place(buf: &mut Vec<u8>, start: usize, end: usize) -> Result<(), Error> {
    let end = end.min(buf.len());
    let (mut acc, mut bits, mut written) = (0u32, 0u32, 0usize);
    for i in start..end {
        let Some(v) = b64_value(buf[i])? else {
            continue;
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            // `written` <= the characters read so far * 3 / 4 < `i` + 1.
            buf[written] = (acc >> bits) as u8;
            written += 1;
            acc &= (1 << bits) - 1;
        }
    }
    buf.truncate(written);
    Ok(())
}

/// Decode base64 into a fixed-size array; the decoded length must match exactly.
pub fn b64_fixed<const N: usize>(input: &str) -> Result<[u8; N], Error> {
    let v = b64_decode(input)?;
    v.as_slice()
        .try_into()
        .map_err(|_| Error::Parse("base64 length"))
}

pub fn b64_encode(data: &[u8], pad: bool) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    b64_encode_into(data, pad, &mut out);
    out
}

/// [`b64_encode`] appending to `out`.
fn b64_encode_into(data: &[u8], pad: bool, out: &mut String) {
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(B64[(n >> 6) as usize & 63] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64[n as usize & 63] as char);
        } else if pad {
            out.push('=');
        }
    }
}

/// Base64 broken into 64-character lines, each ending in `\n` (the PEM-like body Tor uses),
/// appended to `out`. Encoded straight into `out`, 48 bytes to a line, after growing it
/// fallibly: encoding the whole of a descriptor's 10 KB layer into a string of its own first
/// was a 13.4 KB allocation that could abort a publish when memory was short.
pub fn b64_lines(data: &[u8], out: &mut String) -> Result<(), Error> {
    let lines = data.len().div_ceil(48);
    let mut bytes = core::mem::take(out).into_bytes();
    let reserved = try_reserve(&mut bytes, data.len().div_ceil(3) * 4 + lines);
    *out = String::from_utf8(bytes).unwrap_or_default();
    reserved?;
    for line in data.chunks(48) {
        b64_encode_into(line, true, out);
        out.push('\n');
    }
    Ok(())
}

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub fn b32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 8 / 5 + 1);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[(acc >> bits) as usize & 31] as char);
        }
    }
    if bits > 0 {
        out.push(B32[(acc << (5 - bits)) as usize & 31] as char);
    }
    out
}

pub fn b32_decode(input: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in input.bytes() {
        let v = match c {
            b'a'..=b'z' => c - b'a',
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return Err(Error::Parse("base32")),
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

pub fn hex_encode(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 15) as usize] as char);
    }
    out
}

pub fn hex_decode(input: &str) -> Result<Vec<u8>, Error> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(2) {
        return Err(Error::Parse("hex length"));
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(Error::Parse("hex")),
    };
    bytes
        .chunks(2)
        .map(|p| Ok((nib(p[0])? << 4) | nib(p[1])?))
        .collect()
}

pub fn hex_fixed<const N: usize>(input: &str) -> Result<[u8; N], Error> {
    let v = hex_decode(input)?;
    v.as_slice()
        .try_into()
        .map_err(|_| Error::Parse("hex length"))
}

/// `YYYY-MM-DD` and `HH:MM:SS` (UTC) to unix seconds.
pub fn parse_datetime(date: &str, time: &str) -> Result<u64, Error> {
    let bad = || Error::Parse("date");
    let mut d = date.split('-');
    let year: i64 = d.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
    let month: i64 = d.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
    let day: i64 = d.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
    let mut t = time.split(':');
    let hour: i64 = t.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
    let minute: i64 = t.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
    let second: i64 = t.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
    if !(1970..=2200).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(bad());
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second;
    u64::try_from(secs).map_err(|_| bad())
}

// ---------------------------------------------------------------------------------------------
// Fallible allocation

/// What an allocation that could not be had returns (see [`try_reserve`]).
pub const OUT_OF_MEMORY: Error = Error::Unavailable("out of memory");

#[cfg(test)]
thread_local! {
    static FAIL_ABOVE: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
}

/// For tests: allocations through this module larger than `bytes` fail, until the returned
/// guard is dropped. The host's allocator never says no, so this is how the refusal paths
/// get exercised.
#[cfg(test)]
pub(crate) fn fail_allocations_above(bytes: usize) -> impl Drop {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            FAIL_ABOVE.with(|f| f.set(usize::MAX));
        }
    }
    FAIL_ABOVE.with(|f| f.set(bytes));
    Restore
}

pub(crate) fn refused(bytes: usize) -> bool {
    #[cfg(test)]
    {
        bytes > FAIL_ABOVE.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        let _ = bytes;
        false
    }
}

/// Make room for `additional` more elements in `v` (exactly that many), or return
/// [`OUT_OF_MEMORY`] instead of aborting the program. On the device an allocation that fails
/// restarts the node; every buffer of a few kilobytes or more on the refresh, publish and
/// link paths goes through here. Unlike a check of the free-heap gauge followed by an
/// allocation, nothing another task allocates in between can turn this into an abort.
pub fn try_reserve_exact<T>(v: &mut Vec<T>, additional: usize) -> Result<(), Error> {
    let wanted = v.len().saturating_add(additional);
    if wanted > v.capacity() && refused(wanted.saturating_mul(core::mem::size_of::<T>())) {
        return Err(OUT_OF_MEMORY);
    }
    v.try_reserve_exact(additional).map_err(|_| OUT_OF_MEMORY)
}

/// [`try_reserve_exact`], growing by the usual amortized steps.
pub fn try_reserve<T>(v: &mut Vec<T>, additional: usize) -> Result<(), Error> {
    let wanted = v.len().saturating_add(additional);
    if wanted > v.capacity() && refused(wanted.saturating_mul(core::mem::size_of::<T>())) {
        return Err(OUT_OF_MEMORY);
    }
    v.try_reserve(additional).map_err(|_| OUT_OF_MEMORY)
}

/// [`try_reserve`] for a deque.
pub fn try_reserve_deque<T>(
    v: &mut std::collections::VecDeque<T>,
    additional: usize,
) -> Result<(), Error> {
    let wanted = v.len().saturating_add(additional);
    if wanted > v.capacity() && refused(wanted.saturating_mul(core::mem::size_of::<T>())) {
        return Err(OUT_OF_MEMORY);
    }
    v.try_reserve(additional).map_err(|_| OUT_OF_MEMORY)
}

/// [`try_reserve_exact`] for a deque.
pub fn try_reserve_exact_deque<T>(
    v: &mut std::collections::VecDeque<T>,
    additional: usize,
) -> Result<(), Error> {
    let wanted = v.len().saturating_add(additional);
    if wanted > v.capacity() && refused(wanted.saturating_mul(core::mem::size_of::<T>())) {
        return Err(OUT_OF_MEMORY);
    }
    v.try_reserve_exact(additional).map_err(|_| OUT_OF_MEMORY)
}

/// An empty vector with room for `capacity` elements, or [`OUT_OF_MEMORY`].
pub fn try_vec<T>(capacity: usize) -> Result<Vec<T>, Error> {
    let mut v = Vec::new();
    try_reserve_exact(&mut v, capacity)?;
    Ok(v)
}

/// An empty string with room for `capacity` bytes, or [`OUT_OF_MEMORY`].
pub fn try_string(capacity: usize) -> Result<String, Error> {
    Ok(String::from_utf8(try_vec(capacity)?).unwrap_or_default())
}

/// Splits a byte stream into lines without holding more than one line in memory.
///
/// Lines longer than the cap are truncated (the rest of the line is dropped); callers that
/// need whole lines choose a cap above the longest line they care about.
pub struct LineSplitter {
    buf: Vec<u8>,
    cap: usize,
    overflow: bool,
    /// The line buffer could not grow; the caller fails the document (see
    /// [`LineSplitter::out_of_memory`]).
    oom: bool,
}

impl LineSplitter {
    pub fn new(cap: usize) -> Self {
        Self {
            buf: Vec::new(),
            cap,
            overflow: false,
            oom: false,
        }
    }

    /// Whether the line buffer failed to grow at some point. The lines fed since were cut
    /// short, so the document cannot be trusted to have parsed.
    pub fn out_of_memory(&self) -> bool {
        self.oom
    }

    /// Feed bytes; `on_line` gets each complete line without its `\n`.
    pub fn feed<E>(
        &mut self,
        mut data: &[u8],
        mut on_line: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        while !data.is_empty() {
            match data.iter().position(|&b| b == b'\n') {
                Some(pos) => {
                    self.push(&data[..pos]);
                    let result = on_line(&self.buf);
                    self.buf.clear();
                    self.overflow = false;
                    result?;
                    data = &data[pos + 1..];
                }
                None => {
                    self.push(data);
                    break;
                }
            }
        }
        Ok(())
    }

    /// Flush a final line that had no trailing newline.
    pub fn finish<E>(&mut self, mut on_line: impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let result = on_line(&self.buf);
        self.buf.clear();
        result
    }

    fn push(&mut self, data: &[u8]) {
        let room = self.cap.saturating_sub(self.buf.len());
        if data.len() > room {
            self.overflow = true;
        }
        let take = data.len().min(room);
        if try_reserve(&mut self.buf, take).is_err() {
            self.oom = true;
            return;
        }
        self.buf.extend_from_slice(&data[..take]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An allocation refused on the way is an error, not an abort, and a line buffer that
    /// cannot grow says so.
    #[test]
    fn refused_allocations_are_errors() {
        let _limit = fail_allocations_above(1024);
        assert_eq!(try_vec::<u8>(1025).unwrap_err(), OUT_OF_MEMORY);
        assert_eq!(try_vec::<u8>(1024).unwrap().capacity(), 1024);
        let mut lines = LineSplitter::new(4096);
        let mut got = Vec::new();
        lines
            .feed::<()>(&[b'x'; 2000], |l| {
                got.push(l.len());
                Ok(())
            })
            .unwrap();
        assert!(lines.out_of_memory());
    }

    /// The room for the lines is taken fallibly before anything is written.
    #[test]
    fn base64_lines_without_memory_are_an_error() {
        let _limit = fail_allocations_above(512);
        let mut out = String::new();
        assert_eq!(b64_lines(&[7u8; 1000], &mut out), Err(OUT_OF_MEMORY));
        assert!(out.is_empty());
    }

    /// Lines of 64 characters, the same text as the whole encoding cut up.
    #[test]
    fn base64_lines_are_the_encoding_cut_into_64s() {
        for len in [0usize, 1, 47, 48, 49, 96, 1000, 10_048] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let mut out = String::from("x\n");
            b64_lines(&data, &mut out).unwrap();
            let whole = b64_encode(&data, true);
            let mut expected = String::from("x\n");
            for line in whole.as_bytes().chunks(64) {
                expected.push_str(core::str::from_utf8(line).unwrap());
                expected.push('\n');
            }
            assert_eq!(out, expected, "len {len}");
        }
    }

    /// From hudsonhrh's 5693eed: with the room already there, wrapping allocates nothing
    /// (no whole encoding first).
    #[test]
    fn base64_lines_into_room_allocate_nothing() {
        for len in [0usize, 1, 2, 47, 48, 49, 95, 96, 97, 10_048] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut out = String::with_capacity(len.div_ceil(48) * 65);
            let (result, peak) =
                crate::test_alloc::largest_allocation(|| b64_lines(&data, &mut out));
            result.unwrap();
            assert_eq!(peak, 0, "len {len}");
        }
    }

    #[test]
    fn base64_decodes_in_place_like_into_a_new_buffer() {
        for len in [0usize, 1, 2, 3, 47, 48, 49, 1000] {
            let data: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
            for pad in [false, true] {
                let mut text = String::from("head\n");
                let encoded = b64_encode(&data, pad);
                let start = text.len();
                for (i, c) in encoded.chars().enumerate() {
                    if i > 0 && i % 64 == 0 {
                        text.push('\n');
                    }
                    text.push(c);
                }
                let end = text.len();
                text.push_str("\ntail");
                let mut buf = text.into_bytes();
                b64_decode_in_place(&mut buf, start, end).unwrap();
                assert_eq!(buf, data, "len {len} pad {pad}");
            }
        }
        let mut bad = b"ab!c".to_vec();
        assert!(b64_decode_in_place(&mut bad, 0, 4).is_err());
    }

    #[test]
    fn base64_round_trips() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(b64_decode(&b64_encode(&data, true)).unwrap(), data);
            assert_eq!(b64_decode(&b64_encode(&data, false)).unwrap(), data);
        }
        assert_eq!(b64_encode(b"hello", true), "aGVsbG8=");
    }

    #[test]
    fn base32_round_trips() {
        let data = [0xde, 0xad, 0xbe, 0xef, 0x01];
        assert_eq!(b32_decode(&b32_encode(&data)).unwrap(), data);
        assert_eq!(b32_encode(b"hello"), "nbswy3dp");
    }

    #[test]
    fn dates() {
        assert_eq!(parse_datetime("1970-01-01", "00:00:00").unwrap(), 0);
        assert_eq!(
            parse_datetime("2026-11-27", "15:00:00").unwrap(),
            1_795_791_600
        );
        assert_eq!(
            parse_datetime("2024-02-29", "12:34:56").unwrap(),
            1_709_210_096
        );
    }

    #[test]
    fn lines() {
        let mut s = LineSplitter::new(8);
        let mut got = Vec::new();
        s.feed::<()>(b"ab\ncdefghijkl", |l| {
            got.push(l.to_vec());
            Ok(())
        })
        .unwrap();
        s.feed::<()>(b"mn\nx", |l| {
            got.push(l.to_vec());
            Ok(())
        })
        .unwrap();
        s.finish::<()>(|l| {
            got.push(l.to_vec());
            Ok(())
        })
        .unwrap();
        assert_eq!(
            got,
            vec![b"ab".to_vec(), b"cdefghij".to_vec(), b"x".to_vec()]
        );
    }
}
