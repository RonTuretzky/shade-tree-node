//! The board's name on the home network: just enough multicast DNS (RFC 6762) for
//! `shadenode-xxxx.local` to resolve to the station's address, so the sticker's address works.
//!
//! The firmware runs one UDP socket on port 5353 of the station interface only, joined to
//! [`GROUP`], from the moment the station has an address until setup mode ends. It sends
//! [`announcement`] when the address is new, and answers each datagram with [`reply`].
//!
//! Only the one name is answered, and only for `A` (the address) and `AAAA` (an `NSEC` record
//! saying there is no IPv6 address, so a resolver asking for both does not wait for one).
//! Nothing else of mDNS is here: no probing for conflicts, no service discovery, no
//! known-answer suppression (answering anyway is allowed, only less quiet).

use std::net::Ipv4Addr;

/// The mDNS port.
pub const PORT: u16 = 5353;
/// The mDNS IPv4 group.
pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
/// The largest reply this writes (a name is at most 255 bytes, so it always fits).
pub const MAX_REPLY: usize = 512;
/// Seconds a multicast answer may be cached (RFC 6762's recommendation for address records).
const TTL: u32 = 120;
/// ... and a one-shot (legacy unicast) answer: at most 10 s (RFC 6762 section 6.7).
const LEGACY_TTL: u32 = 10;

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const TYPE_NSEC: u16 = 47;
const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;
const CLASS_ANY: u16 = 255;
/// In a question: "unicast response requested". In an answer: "cache flush" (this record
/// replaces what caches hold for the name; it is ours alone).
const TOP_BIT: u16 = 0x8000;

/// Where to send a reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    /// To [`GROUP`] on [`PORT`].
    Multicast,
    /// Back to the address and port the query came from.
    Unicast,
}

/// The reply to one datagram received on [`PORT`] from `source_port`, for the board's `name`
/// (`shadenode-xxxx.local`, without a trailing dot) at `address`: its length in `out` and
/// where to send it, or `None` if it asks nothing about the name (or is not a query, or is
/// malformed). Names are compared without regard to ASCII case.
///
/// A query from port 5353 is answered by multicast, or by unicast when every question about
/// the name asked for it (the QU bit); one from another port (a one-shot resolver) gets a
/// unicast reply with its ID and questions echoed and a short TTL.
pub fn reply(
    packet: &[u8],
    source_port: u16,
    name: &str,
    address: [u8; 4],
    out: &mut [u8; MAX_REPLY],
) -> Option<(usize, Destination)> {
    if packet.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let opcode = (flags >> 11) & 0xf;
    if flags & 0x8000 != 0 || opcode != 0 {
        return None;
    }
    let questions = u16::from_be_bytes([packet[4], packet[5]]);
    let legacy = source_port != PORT;
    let (mut want_a, mut want_nsec, mut multicast) = (false, false, false);
    let mut at = 12;
    // The questions about the name, for a legacy reply (offset and length of each).
    let mut echoed: [(usize, usize); 4] = [(0, 0); 4];
    let mut echo_count = 0;
    for _ in 0..questions.min(32) {
        let start = at;
        let (matches, end) = read_name(packet, at, name)?;
        let fixed = packet.get(end..end + 4)?;
        at = end + 4;
        let qtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let qclass = u16::from_be_bytes([fixed[2], fixed[3]]);
        let class = qclass & !TOP_BIT;
        if !matches || class != CLASS_IN && class != CLASS_ANY {
            continue;
        }
        let a = qtype == TYPE_A || qtype == TYPE_ANY;
        let nsec = qtype == TYPE_AAAA;
        if !a && !nsec {
            continue;
        }
        want_a |= a;
        want_nsec |= nsec;
        multicast |= qclass & TOP_BIT == 0;
        if echo_count < echoed.len() {
            echoed[echo_count] = (start, at - start);
            echo_count += 1;
        }
    }
    if !want_a && !want_nsec {
        return None;
    }
    let mut w = Writer { out, len: 0 };
    if legacy {
        // A one-shot resolver needs its own ID and the questions back (section 6.7). A
        // question's name may point elsewhere in the query, so each is written out in full.
        w.put(&packet[..2]);
        w.put(&0x8400u16.to_be_bytes());
        w.put(&0u16.to_be_bytes()); // question count, patched below
    } else {
        w.put(&[0, 0]);
        w.put(&0x8400u16.to_be_bytes());
        w.put(&0u16.to_be_bytes());
    }
    let answers = want_a as u16 + want_nsec as u16;
    w.put(&answers.to_be_bytes());
    w.put(&[0, 0, 0, 0]);
    if legacy {
        let mut count = 0u16;
        for &(start, len) in &echoed[..echo_count] {
            let fixed = &packet[start + len - 4..start + len];
            w.name(name)?;
            w.put(fixed);
            count += 1;
        }
        w.out[4..6].copy_from_slice(&count.to_be_bytes());
    }
    let (ttl, class) = if legacy {
        (LEGACY_TTL, CLASS_IN)
    } else {
        (TTL, CLASS_IN | TOP_BIT)
    };
    let name_at = w.len;
    w.name(name)?;
    if want_a {
        w.put(&TYPE_A.to_be_bytes());
        w.put(&class.to_be_bytes());
        w.put(&ttl.to_be_bytes());
        w.put(&4u16.to_be_bytes());
        w.put(&address);
    }
    if want_nsec {
        if want_a {
            w.pointer(name_at);
        }
        // Next domain name: the name itself (a pointer); then the type bitmap, window 0,
        // one byte, with only type A (bit 1) set.
        w.put(&TYPE_NSEC.to_be_bytes());
        w.put(&class.to_be_bytes());
        w.put(&ttl.to_be_bytes());
        w.put(&5u16.to_be_bytes());
        w.pointer(name_at);
        w.put(&[0, 1, 0x40]);
    }
    let destination = if legacy || !multicast {
        Destination::Unicast
    } else {
        Destination::Multicast
    };
    Some((w.len, destination))
}

/// An unsolicited response announcing `name` at `address`, for [`GROUP`]: send it when the
/// station gets an address, and once more a second later (RFC 6762 section 8.3).
pub fn announcement(name: &str, address: [u8; 4], out: &mut [u8; MAX_REPLY]) -> Option<usize> {
    let mut w = Writer { out, len: 0 };
    w.put(&[0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
    w.name(name)?;
    w.put(&TYPE_A.to_be_bytes());
    w.put(&(CLASS_IN | TOP_BIT).to_be_bytes());
    w.put(&TTL.to_be_bytes());
    w.put(&4u16.to_be_bytes());
    w.put(&address);
    Some(w.len)
}

struct Writer<'a> {
    out: &'a mut [u8; MAX_REPLY],
    len: usize,
}

impl Writer<'_> {
    fn put(&mut self, bytes: &[u8]) {
        // Every caller writes at most one name (at most 255 bytes) and a few fixed fields per
        // record, which always fits; this only guards against a mistake here.
        let end = (self.len + bytes.len()).min(MAX_REPLY);
        let n = end - self.len;
        self.out[self.len..end].copy_from_slice(&bytes[..n]);
        self.len = end;
    }

    fn name(&mut self, name: &str) -> Option<()> {
        if name.len() > 253 {
            return None;
        }
        for label in name.trim_end_matches('.').split('.') {
            if label.is_empty() || label.len() > 63 {
                return None;
            }
            self.put(&[label.len() as u8]);
            self.put(label.as_bytes());
        }
        self.put(&[0]);
        Some(())
    }

    fn pointer(&mut self, at: usize) {
        self.put(&(0xc000 | at as u16).to_be_bytes());
    }
}

/// Read the name at `at` (which may use compression pointers, as mDNS queries with several
/// questions do) and compare it with `name`. Returns whether it is `name` and where the name
/// ends in the packet (after its zero byte or its first pointer).
fn read_name(packet: &[u8], mut at: usize, name: &str) -> Option<(bool, usize)> {
    let mut expected = name.trim_end_matches('.').split('.');
    let mut matches = true;
    let mut end = None;
    let mut total = 0;
    // Pointers must go backwards, so a packet cannot make this loop forever; the count is a
    // second guard.
    for _ in 0..128 {
        let len = *packet.get(at)? as usize;
        match len {
            0 => {
                matches &= expected.next().is_none();
                return Some((matches, end.unwrap_or(at + 1)));
            }
            0xc0..=0xff => {
                let target = (len & 0x3f) << 8 | *packet.get(at + 1)? as usize;
                if target >= at {
                    return None;
                }
                end.get_or_insert(at + 2);
                at = target;
            }
            1..=63 => {
                let label = packet.get(at + 1..at + 1 + len)?;
                total += len + 1;
                if total > 255 {
                    return None;
                }
                matches &= expected
                    .next()
                    .is_some_and(|e| e.as_bytes().eq_ignore_ascii_case(label));
                at += 1 + len;
            }
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str = "shadenode-3f0a.local";
    const IP: [u8; 4] = [192, 168, 1, 180];

    fn encode(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn query(id: u16, questions: &[(&str, u16, u16)]) -> Vec<u8> {
        let mut q = id.to_be_bytes().to_vec();
        q.extend_from_slice(&[0, 0]);
        q.extend_from_slice(&(questions.len() as u16).to_be_bytes());
        q.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for (name, qtype, qclass) in questions {
            q.extend_from_slice(&encode(name));
            q.extend_from_slice(&qtype.to_be_bytes());
            q.extend_from_slice(&qclass.to_be_bytes());
        }
        q
    }

    /// The answers of a reply as (type, class, ttl, rdata), names skipped.
    fn answers(reply: &[u8]) -> Vec<(u16, u16, u32, Vec<u8>)> {
        let questions = u16::from_be_bytes([reply[4], reply[5]]);
        let count = u16::from_be_bytes([reply[6], reply[7]]);
        let mut at = 12;
        let skip = |at: &mut usize| loop {
            let len = reply[*at] as usize;
            if len == 0 {
                *at += 1;
                break;
            }
            if len >= 0xc0 {
                *at += 2;
                break;
            }
            *at += 1 + len;
        };
        for _ in 0..questions {
            skip(&mut at);
            at += 4;
        }
        let mut out = Vec::new();
        for _ in 0..count {
            skip(&mut at);
            let f = &reply[at..at + 10];
            let rdlen = u16::from_be_bytes([f[8], f[9]]) as usize;
            out.push((
                u16::from_be_bytes([f[0], f[1]]),
                u16::from_be_bytes([f[2], f[3]]),
                u32::from_be_bytes([f[4], f[5], f[6], f[7]]),
                reply[at + 10..at + 10 + rdlen].to_vec(),
            ));
            at += 10 + rdlen;
        }
        assert_eq!(at, reply.len(), "nothing after the answers");
        out
    }

    #[test]
    fn answers_its_name_by_multicast_in_any_case() {
        let mut out = [0u8; MAX_REPLY];
        let q = query(0, &[("ShadeNode-3F0A.local", TYPE_A, CLASS_IN)]);
        let (n, to) = reply(&q, PORT, NAME, IP, &mut out).unwrap();
        assert_eq!(to, Destination::Multicast);
        let r = &out[..n];
        assert_eq!(&r[..12], &[0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
        assert_eq!(&r[12..12 + encode(NAME).len()], &encode(NAME)[..]);
        assert_eq!(answers(r), vec![(TYPE_A, 0x8001, TTL, IP.to_vec())]);
    }

    #[test]
    fn other_names_and_types_get_nothing() {
        let mut out = [0u8; MAX_REPLY];
        for q in [
            query(0, &[("shadenode-0000.local", TYPE_A, CLASS_IN)]),
            query(0, &[("shadenode-3f0a.local.evil", TYPE_A, CLASS_IN)]),
            query(0, &[("shadenode-3f0a", TYPE_A, CLASS_IN)]),
            query(0, &[(NAME, 12, CLASS_IN)]), // PTR
            query(0, &[(NAME, TYPE_A, 3)]),    // class CHAOS
        ] {
            assert!(reply(&q, PORT, NAME, IP, &mut out).is_none());
        }
    }

    #[test]
    fn aaaa_gets_a_negative_answer_and_any_gets_the_address() {
        let mut out = [0u8; MAX_REPLY];
        let q = query(0, &[(NAME, TYPE_AAAA, CLASS_IN)]);
        let (n, _) = reply(&q, PORT, NAME, IP, &mut out).unwrap();
        let a = answers(&out[..n]);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].0, TYPE_NSEC);
        // Next name: a pointer to the name; the bitmap lists only A.
        assert_eq!(a[0].3, vec![0xc0, 12, 0, 1, 0x40]);

        let q = query(0, &[(NAME, TYPE_A, CLASS_IN), (NAME, TYPE_AAAA, CLASS_IN)]);
        let (n, _) = reply(&q, PORT, NAME, IP, &mut out).unwrap();
        let types: Vec<u16> = answers(&out[..n]).iter().map(|a| a.0).collect();
        assert_eq!(types, vec![TYPE_A, TYPE_NSEC]);

        let q = query(0, &[(NAME, TYPE_ANY, CLASS_ANY)]);
        let (n, _) = reply(&q, PORT, NAME, IP, &mut out).unwrap();
        assert_eq!(answers(&out[..n])[0].3, IP.to_vec());
    }

    #[test]
    fn unicast_when_asked_and_for_one_shot_resolvers() {
        let mut out = [0u8; MAX_REPLY];
        let q = query(7, &[(NAME, TYPE_A, CLASS_IN | TOP_BIT)]);
        let (_, to) = reply(&q, PORT, NAME, IP, &mut out).unwrap();
        assert_eq!(to, Destination::Unicast);

        // From another port: the ID and the question come back, no cache-flush bit, short TTL.
        let q = query(
            0x1234,
            &[("other.local", TYPE_A, CLASS_IN), (NAME, TYPE_A, CLASS_IN)],
        );
        let (n, to) = reply(&q, 49152, NAME, IP, &mut out).unwrap();
        assert_eq!(to, Destination::Unicast);
        let r = &out[..n];
        assert_eq!(&r[..2], &[0x12, 0x34]);
        assert_eq!(&r[4..6], &[0, 1], "only the question about the name");
        assert_eq!(
            answers(r),
            vec![(TYPE_A, CLASS_IN, LEGACY_TTL, IP.to_vec())]
        );
    }

    #[test]
    fn compressed_questions_are_followed() {
        let mut out = [0u8; MAX_REPLY];
        // Two questions; the second's name points to the first's ("x.local", then a pointer).
        let mut q = query(0, &[("x.local", TYPE_A, CLASS_IN)]);
        q[5] = 2;
        q.extend_from_slice(&[14]);
        q.extend_from_slice(b"shadenode-3f0a");
        q.extend_from_slice(&[0xc0, 14]); // "local" inside the first question
        q.extend_from_slice(&TYPE_A.to_be_bytes());
        q.extend_from_slice(&CLASS_IN.to_be_bytes());
        let (n, _) = reply(&q, PORT, NAME, IP, &mut out).unwrap();
        assert_eq!(answers(&out[..n]).len(), 1);
    }

    #[test]
    fn drops_responses_and_malformed_packets() {
        let mut out = [0u8; MAX_REPLY];
        assert!(reply(&[0; 11], PORT, NAME, IP, &mut out).is_none());
        let mut response = query(0, &[(NAME, TYPE_A, CLASS_IN)]);
        response[2] = 0x84;
        assert!(reply(&response, PORT, NAME, IP, &mut out).is_none());
        let q = query(0, &[(NAME, TYPE_A, CLASS_IN)]);
        for cut in 12..q.len() {
            assert!(reply(&q[..cut], PORT, NAME, IP, &mut out).is_none());
        }
        // A pointer to itself, and one forwards.
        let mut looped = query(0, &[]);
        looped[5] = 1;
        looped.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        assert!(reply(&looped, PORT, NAME, IP, &mut out).is_none());
        looped[13] = 14;
        assert!(reply(&looped, PORT, NAME, IP, &mut out).is_none());
        // Fuzz a little: nothing panics.
        let mut x = 0x2545_f491_u32;
        for _ in 0..20_000 {
            let mut p = q.clone();
            for _ in 0..3 {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                let i = x as usize % p.len();
                p[i] = (x >> 8) as u8;
            }
            let _ = reply(&p, PORT, NAME, IP, &mut out);
        }
    }

    #[test]
    fn the_announcement_is_one_address_record() {
        let mut out = [0u8; MAX_REPLY];
        let n = announcement(NAME, IP, &mut out).unwrap();
        assert_eq!(answers(&out[..n]), vec![(TYPE_A, 0x8001, TTL, IP.to_vec())]);
    }
}
