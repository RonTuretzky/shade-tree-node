//! The hotspot's DNS answer: every name is the board. Phones resolve their connectivity-check
//! host through it, get the board's address, fetch the check URL from the board and so learn
//! that this network has a login page, which opens the captive-portal sheet.
//!
//! The firmware runs a UDP socket on port 53 of the hotspot interface only (never on the
//! home network) and answers each datagram with [`reply`].

/// Largest DNS message over UDP without EDNS.
pub const MAX_MESSAGE: usize = 512;
/// Seconds a phone may cache the answer. Short, so that names resolve properly again soon
/// after the phone goes back to its own network.
const TTL: u32 = 10;

const TYPE_A: u16 = 1;
const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;

/// The reply to one DNS query packet: an `A` record with `address` for any name asked as `A`
/// or `ANY`, and an empty answer (no error) for other record types, so that a phone asking
/// for `AAAA` falls back to `A`. Writes into `out` and returns the reply's length, or `None`
/// to drop the packet (not a standard query with one question, malformed, or a response).
/// Additional records in the query (EDNS) are not echoed.
pub fn reply(query: &[u8], address: [u8; 4], out: &mut [u8; MAX_MESSAGE]) -> Option<usize> {
    if query.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let is_response = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0xf;
    let questions = u16::from_be_bytes([query[4], query[5]]);
    if is_response || opcode != 0 || questions != 1 {
        return None;
    }
    // The question: labels up to a zero byte (no compression in a question), then type and
    // class.
    let mut at = 12;
    loop {
        let len = *query.get(at)? as usize;
        if len == 0 {
            at += 1;
            break;
        }
        if len > 63 {
            return None;
        }
        at += 1 + len;
        if at - 12 > 255 {
            return None;
        }
    }
    let question_end = at + 4;
    let question = query.get(12..question_end)?;
    let qtype = u16::from_be_bytes([query[at], query[at + 1]]);
    let qclass = u16::from_be_bytes([query[at + 2], query[at + 3]]);
    let answer = qclass == CLASS_IN && (qtype == TYPE_A || qtype == TYPE_ANY);

    let mut len = 0;
    let mut put = |bytes: &[u8]| {
        out[len..len + bytes.len()].copy_from_slice(bytes);
        len += bytes.len();
    };
    put(&query[..2]); // id
                      // QR=1, opcode 0, AA=1, RD copied from the query, RA=0, RCODE=0.
    put(&(0x8400 | (flags & 0x0100)).to_be_bytes());
    put(&1u16.to_be_bytes());
    put(&(answer as u16).to_be_bytes());
    put(&[0, 0, 0, 0]); // no authority, no additional records
    put(question);
    if answer {
        put(&[0xc0, 0x0c]); // the name: a pointer to the question's
        put(&TYPE_A.to_be_bytes());
        put(&CLASS_IN.to_be_bytes());
        put(&TTL.to_be_bytes());
        put(&4u16.to_be_bytes());
        put(&address);
    }
    Some(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16, extra: &[u8]) -> Vec<u8> {
        let mut q = vec![
            0xab,
            0xcd,
            0x01,
            0x00,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            extra.is_empty() as u8 ^ 1,
        ];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&CLASS_IN.to_be_bytes());
        q.extend_from_slice(extra);
        q
    }

    #[test]
    fn answers_every_name_with_the_board() {
        let mut out = [0u8; MAX_MESSAGE];
        let q = query("connectivitycheck.gstatic.com", TYPE_A, &[]);
        let n = reply(&q, [192, 168, 4, 1], &mut out).unwrap();
        let r = &out[..n];
        assert_eq!(&r[..2], &[0xab, 0xcd]);
        assert_eq!(r[2] & 0x80, 0x80, "a response");
        assert_eq!(r[2] & 0x01, 0x01, "recursion desired echoed");
        assert_eq!(&r[4..8], &[0, 1, 0, 1]);
        assert_eq!(&r[12..q.len()], &q[12..]);
        assert_eq!(&r[n - 4..], &[192, 168, 4, 1]);
        assert_eq!(n, q.len() + 16);
    }

    #[test]
    fn other_types_get_an_empty_answer_and_edns_is_dropped() {
        let mut out = [0u8; MAX_MESSAGE];
        // An OPT record in the additional section, as many resolvers send.
        let opt = [0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0];
        let q = query("captive.apple.com", 28, &opt);
        let n = reply(&q, [192, 168, 4, 1], &mut out).unwrap();
        assert_eq!(&out[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(n, q.len() - opt.len());
    }

    #[test]
    fn drops_what_is_not_a_plain_query() {
        let mut out = [0u8; MAX_MESSAGE];
        assert!(reply(&[0; 11], [1, 2, 3, 4], &mut out).is_none());
        let mut response = query("a.b", TYPE_A, &[]);
        response[2] |= 0x80;
        assert!(reply(&response, [1, 2, 3, 4], &mut out).is_none());
        let mut two = query("a.b", TYPE_A, &[]);
        two[5] = 2;
        assert!(reply(&two, [1, 2, 3, 4], &mut out).is_none());
        // Truncated in the middle of a label, or a compression pointer in the question.
        let q = query("connectivitycheck.gstatic.com", TYPE_A, &[]);
        assert!(reply(&q[..20], [1, 2, 3, 4], &mut out).is_none());
        let mut pointer = q.clone();
        pointer[12] = 0xc0;
        assert!(reply(&pointer, [1, 2, 3, 4], &mut out).is_none());
        // A name longer than 255 bytes.
        let long = vec!["a".repeat(63); 5].join(".");
        assert!(reply(&query(&long, TYPE_A, &[]), [1, 2, 3, 4], &mut out).is_none());
    }
}
