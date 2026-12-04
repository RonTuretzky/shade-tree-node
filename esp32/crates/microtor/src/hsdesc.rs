//! v3 onion-service identities and descriptors (rend-spec-v3 sections 1 and 2).

use crate::circuit::RelayInfo;
use crate::crypto::{
    aes256_ctr_apply, ct_eq, curve_to_ed_public, ed_verify, rand_array, sha3_256, shake256,
    EdExpanded,
};
use crate::util::{
    b32_decode, b32_encode, b64_decode, b64_decode_in_place, b64_encode, b64_fixed, b64_lines,
};
use crate::{Error, Result};

const CERT_LIFETIME_HOURS: u64 = 54;
const SUPERENCRYPTED_PAD: usize = 10_000;
const SIGNATURE_DOMAIN: &str = "Tor onion service descriptor sig v3";
const SIG_PREFIX: &[u8] = SIGNATURE_DOMAIN.as_bytes();
const LAYER_OVERHEAD: usize = 16 + 32;

pub mod cert_type {
    /// Blinded key certifies the descriptor signing key.
    pub const HS_DESC_SIGNING: u8 = 0x08;
    /// Descriptor signing key certifies an introduction point authentication key.
    pub const HS_IP_AUTH: u8 = 0x09;
    /// Descriptor signing key certifies the ed25519 form of an introduction point
    /// encryption key.
    pub const HS_IP_ENC: u8 = 0x0b;
}

/// `<56 base32 chars>.onion` for an identity key.
pub fn onion_address(public: &[u8; 32]) -> String {
    let checksum = sha3_256(&[b".onion checksum", public, &[3]]);
    let mut raw = [0u8; 35];
    raw[..32].copy_from_slice(public);
    raw[32..34].copy_from_slice(&checksum[..2]);
    raw[34] = 3;
    format!("{}.onion", b32_encode(&raw))
}

/// The identity key inside an onion address (with or without the `.onion` suffix).
pub fn parse_onion(address: &str) -> Result<[u8; 32]> {
    let label = address.strip_suffix(".onion").unwrap_or(address);
    if label.len() != 56 {
        return Err(Error::Parse("onion address length"));
    }
    let raw = b32_decode(label)?;
    if raw.len() != 35 || raw[34] != 3 {
        return Err(Error::Parse("onion address version"));
    }
    let public: [u8; 32] = raw[..32].try_into().unwrap();
    let checksum = sha3_256(&[b".onion checksum", &public, &[3]]);
    if raw[32..34] != checksum[..2] {
        return Err(Error::Parse("onion address checksum"));
    }
    Ok(public)
}

/// `N_hs_subcred = H("subcredential" | H("credential" | identity) | blinded)`.
pub fn subcredential(identity: &[u8; 32], blinded: &[u8; 32]) -> [u8; 32] {
    let credential = sha3_256(&[b"credential", identity]);
    sha3_256(&[b"subcredential", &credential, blinded])
}

/// An ed25519 certificate (cert-spec 2.1) with the signing key included as an extension.
pub fn make_cert(kind: u8, certified: &[u8; 32], signer: &EdExpanded, now: u64) -> Vec<u8> {
    let expires_hours = (now / 3600 + CERT_LIFETIME_HOURS) as u32;
    let mut cert = Vec::with_capacity(140);
    cert.push(1);
    cert.push(kind);
    cert.extend_from_slice(&expires_hours.to_be_bytes());
    cert.push(1); // certified key type: ed25519
    cert.extend_from_slice(certified);
    cert.push(1); // one extension
    cert.extend_from_slice(&[0, 32, 4, 0]); // length, type "signed-with-ed25519-key", flags
    cert.extend_from_slice(&signer.public);
    let sig = signer.sign(&cert);
    cert.extend_from_slice(&sig);
    cert
}

/// Check a certificate's type, expiry and signature. Returns the certified key and the
/// signing key it names. `expected_signer`, when given, must match.
pub fn check_cert(
    cert: &[u8],
    kind: u8,
    expected_signer: Option<&[u8; 32]>,
    now: u64,
) -> Result<([u8; 32], [u8; 32])> {
    let bad = Error::Proto("bad certificate");
    if cert.len() < 40 + 64 || cert[0] != 1 || cert[1] != kind || cert[6] != 1 {
        return Err(bad);
    }
    let expires = u64::from(u32::from_be_bytes(cert[2..6].try_into().unwrap())) * 3600;
    if expires < now {
        return Err(Error::Proto("certificate expired"));
    }
    let certified: [u8; 32] = cert[7..39].try_into().unwrap();
    let body_len = cert.len() - 64;
    let mut at = 40;
    let mut signer: Option<[u8; 32]> = None;
    for _ in 0..cert[39] {
        let header = cert.get(at..at + 4).ok_or(bad.clone())?;
        let len = u16::from_be_bytes([header[0], header[1]]) as usize;
        let data = cert.get(at + 4..at + 4 + len).ok_or(bad.clone())?;
        if at + 4 + len > body_len {
            return Err(bad);
        }
        if header[2] == 4 && len == 32 {
            signer = Some(data.try_into().unwrap());
        }
        at += 4 + len;
    }
    let signer = match (signer, expected_signer) {
        (Some(s), Some(e)) if s != *e => return Err(bad),
        (Some(s), _) => s,
        (None, Some(e)) => *e,
        (None, None) => return Err(bad),
    };
    if !ed_verify(&signer, &cert[..body_len], &cert[body_len..]) {
        return Err(Error::Proto("certificate signature"));
    }
    Ok((certified, signer))
}

fn push_cert(out: &mut String, cert: &[u8]) {
    out.push_str("-----BEGIN ED25519 CERT-----\n");
    b64_lines(cert, out);
    out.push_str("-----END ED25519 CERT-----\n");
}

fn layer_keys(
    blinded: &[u8; 32],
    subcred: &[u8; 32],
    revision: u64,
    salt: &[u8],
    constant: &[u8],
) -> ([u8; 32], [u8; 16], [u8; 32]) {
    let mut keys = [0u8; 80];
    shake256(
        &[blinded, subcred, &revision.to_be_bytes(), salt, constant],
        &mut keys,
    );
    (
        keys[..32].try_into().unwrap(),
        keys[32..48].try_into().unwrap(),
        keys[48..].try_into().unwrap(),
    )
}

fn layer_mac(mac_key: &[u8; 32], salt: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    sha3_256(&[
        &32u64.to_be_bytes(),
        mac_key,
        &(salt.len() as u64).to_be_bytes(),
        salt,
        ciphertext,
    ])
}

/// `salt | AES-256-CTR(plaintext) | MAC` for one descriptor layer; consumes the plaintext
/// buffer to avoid a second copy.
fn seal_layer(
    mut plaintext: Vec<u8>,
    blinded: &[u8; 32],
    subcred: &[u8; 32],
    revision: u64,
    constant: &[u8],
) -> Result<Vec<u8>> {
    plaintext
        .try_reserve_exact(LAYER_OVERHEAD)
        .map_err(|_| Error::Unavailable("insufficient memory to encrypt descriptor"))?;
    let salt: [u8; 16] = rand_array();
    let (key, iv, mac_key) = layer_keys(blinded, subcred, revision, &salt, constant);
    aes256_ctr_apply(&key, &iv, &mut plaintext);
    let mac = layer_mac(&mac_key, &salt, &plaintext);
    let length = plaintext.len();
    plaintext.resize(length + LAYER_OVERHEAD, 0);
    plaintext.copy_within(..length, salt.len());
    plaintext[..salt.len()].copy_from_slice(&salt);
    plaintext[salt.len() + length..].copy_from_slice(&mac);
    Ok(plaintext)
}

fn open_layer<'a>(
    blob: &'a mut [u8],
    blinded: &[u8; 32],
    subcred: &[u8; 32],
    revision: u64,
    constant: &[u8],
) -> Result<&'a mut [u8]> {
    if blob.len() < 16 + 32 {
        return Err(Error::Proto("descriptor layer too short"));
    }
    let (salt, rest) = blob.split_at_mut(16);
    let (ciphertext, mac) = rest.split_at_mut(rest.len() - 32);
    let (key, iv, mac_key) = layer_keys(blinded, subcred, revision, salt, constant);
    if !ct_eq(&layer_mac(&mac_key, salt, ciphertext), mac) {
        return Err(Error::Proto("descriptor layer mac"));
    }
    aes256_ctr_apply(&key, &iv, ciphertext);
    Ok(ciphertext)
}

/// The public half of an introduction point, as it appears in a descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntroInfo {
    pub relay: RelayInfo,
    /// `KP_hs_ipt_sid`: the ed25519 key the service authenticates to this point with.
    pub auth_key: [u8; 32],
    /// `KP_hss_ntor`: the curve25519 key clients encrypt their introduction to.
    pub enc_key: [u8; 32],
}

/// Build and sign a descriptor for one time period.
///
/// `blinded` is the identity key blinded for that period; `revision` must grow with every
/// upload under the same blinded key.
pub fn build_descriptor(
    identity: &[u8; 32],
    blinded: &EdExpanded,
    intros: &[IntroInfo],
    revision: u64,
    now: u64,
) -> Result<String> {
    let subcred = subcredential(identity, &blinded.public);
    let signing = EdExpanded::generate();

    // Inner layer: what a client needs to introduce itself.
    let mut inner = String::with_capacity(64 + intros.len() * 720 + LAYER_OVERHEAD);
    inner.push_str("create2-formats 2\n");
    for intro in intros {
        inner.push_str("introduction-point ");
        inner.push_str(&b64_encode(&intro.relay.link_specifiers(), true));
        inner.push_str("\nonion-key ntor ");
        inner.push_str(&b64_encode(&intro.relay.ntor_key, true));
        inner.push_str("\nauth-key\n");
        push_cert(
            &mut inner,
            &make_cert(cert_type::HS_IP_AUTH, &intro.auth_key, &signing, now),
        );
        inner.push_str("enc-key ntor ");
        inner.push_str(&b64_encode(&intro.enc_key, true));
        inner.push_str("\nenc-key-cert\n");
        let enc_as_ed = curve_to_ed_public(&intro.enc_key)?;
        push_cert(
            &mut inner,
            &make_cert(cert_type::HS_IP_ENC, &enc_as_ed, &signing, now),
        );
    }
    let inner_blob = seal_layer(
        inner.into_bytes(),
        &blinded.public,
        &subcred,
        revision,
        b"hsdir-encrypted-data",
    )?;

    // Middle layer: client authorization (unused, so sixteen decoy entries) around the inner
    // blob, padded so its size says nothing about the number of introduction points.
    let mut middle = String::new();
    middle
        .try_reserve_exact(SUPERENCRYPTED_PAD + LAYER_OVERHEAD)
        .map_err(|_| Error::Unavailable("insufficient memory to build descriptor"))?;
    middle.push_str("desc-auth-type x25519\ndesc-auth-ephemeral-key ");
    middle.push_str(&b64_encode(&rand_array::<32>(), true));
    middle.push('\n');
    for _ in 0..16 {
        middle.push_str("auth-client ");
        middle.push_str(&b64_encode(&rand_array::<8>(), false));
        middle.push(' ');
        middle.push_str(&b64_encode(&rand_array::<16>(), false));
        middle.push(' ');
        middle.push_str(&b64_encode(&rand_array::<16>(), false));
        middle.push('\n');
    }
    middle.push_str("encrypted\n-----BEGIN MESSAGE-----\n");
    b64_lines(&inner_blob, &mut middle);
    drop(inner_blob);
    middle.push_str("-----END MESSAGE-----");
    let mut middle = middle.into_bytes();
    let padded = middle.len().div_ceil(SUPERENCRYPTED_PAD) * SUPERENCRYPTED_PAD;
    middle
        .try_reserve_exact(padded - middle.len() + LAYER_OVERHEAD)
        .map_err(|_| Error::Unavailable("insufficient memory to pad descriptor"))?;
    middle.resize(padded, 0);
    let outer_blob = seal_layer(
        middle,
        &blinded.public,
        &subcred,
        revision,
        b"hsdir-superencrypted-data",
    )?;

    let mut desc = String::new();
    desc.try_reserve_exact(outer_blob.len() * 4 / 3 + 1024 + SIG_PREFIX.len())
        .map_err(|_| Error::Unavailable("insufficient memory to sign descriptor"))?;
    desc.push_str(SIGNATURE_DOMAIN);
    desc.push_str("hs-descriptor 3\ndescriptor-lifetime 180\ndescriptor-signing-key-cert\n");
    push_cert(
        &mut desc,
        &make_cert(cert_type::HS_DESC_SIGNING, &signing.public, blinded, now),
    );
    desc.push_str(&format!(
        "revision-counter {revision}\nsuperencrypted\n-----BEGIN MESSAGE-----\n"
    ));
    b64_lines(&outer_blob, &mut desc);
    drop(outer_blob);
    desc.push_str("-----END MESSAGE-----\n");
    let signature = signing.sign(desc.as_bytes());
    desc.drain(..SIG_PREFIX.len());
    desc.push_str("signature ");
    desc.push_str(&b64_encode(&signature, false));
    desc.push('\n');
    Ok(desc)
}

// Like str::lines, with the remaining input available for bounded PEM slices.
fn next_line<'a>(remaining: &mut &'a str) -> Option<&'a str> {
    if remaining.is_empty() {
        return None;
    }
    if let Some((line, tail)) = remaining.split_once('\n') {
        *remaining = tail;
        Some(line.strip_suffix('\r').unwrap_or(line))
    } else {
        Some(core::mem::take(remaining))
    }
}

/// Locate a wrapped PEM body without joining its lines into another allocation.
fn object_after<'a>(lines: &mut &'a str) -> Result<&'a str> {
    match next_line(lines) {
        Some(l) if l.starts_with("-----BEGIN ") => {}
        _ => return Err(Error::Parse("descriptor object")),
    }
    let body = *lines;
    loop {
        let consumed = body.len() - lines.len();
        match next_line(lines) {
            Some(line) if line.starts_with("-----END ") => return Ok(&body[..consumed]),
            Some(_) => {}
            None => return Err(Error::Parse("descriptor object unterminated")),
        }
    }
}

// 'part' is a slice returned by object_after() inside 'whole'.
fn byte_range(whole: &str, part: &str) -> core::ops::Range<usize> {
    let start = part.as_ptr() as usize - whole.as_ptr() as usize;
    start..start + part.len()
}

const MAX_DESCRIPTOR_BYTES: usize = 50_000;

/// Receive, verify and decrypt a fetched descriptor using one large buffer.
/// The first bytes are reserved for Ed25519's domain-separated signed message.
pub(crate) struct DescriptorBuffer(Vec<u8>);

impl DescriptorBuffer {
    pub(crate) fn new() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn append(&mut self, chunk: &[u8]) -> Result<()> {
        let size = self
            .0
            .len()
            .max(SIG_PREFIX.len())
            .checked_add(chunk.len())
            .filter(|&n| n <= MAX_DESCRIPTOR_BYTES + SIG_PREFIX.len())
            .ok_or(Error::Parse("descriptor too large"))?;
        if size > self.0.capacity() {
            // Grow in small increments: doubling at 16 KiB can exhaust a small device.
            let target = size
                .next_multiple_of(2048)
                .min(MAX_DESCRIPTOR_BYTES + SIG_PREFIX.len());
            self.0
                .try_reserve_exact(target - self.0.len())
                .or_else(|_| self.0.try_reserve_exact(size - self.0.len()))
                .map_err(|_| Error::Unavailable("descriptor buffer allocation"))?;
        }
        if self.0.is_empty() {
            self.0.extend_from_slice(SIG_PREFIX);
        }
        self.0.extend_from_slice(chunk);
        Ok(())
    }

    pub(crate) fn wire_len(&self) -> usize {
        self.0.len().saturating_sub(SIG_PREFIX.len())
    }

    pub(crate) fn open(
        mut self,
        identity: &[u8; 32],
        blinded: &[u8; 32],
        now: u64,
    ) -> Result<Vec<IntroInfo>> {
        let text = core::str::from_utf8(self.0.get(SIG_PREFIX.len()..).unwrap_or_default())
            .map_err(|_| Error::Parse("descriptor utf8"))?;
        let sig_at = text
            .rfind("\nsignature ")
            .ok_or(Error::Parse("descriptor signature"))?
            + 1;
        let sig_range = byte_range(text, text[sig_at + 10..].trim());

        let mut signing_key = None;
        let mut revision = None;
        let mut outer_range = None;
        let mut lines = &text[..sig_at];
        while let Some(line) = next_line(&mut lines) {
            match line.split(' ').next() {
                Some("hs-descriptor") if line != "hs-descriptor 3" => {
                    return Err(Error::Parse("descriptor version"));
                }
                Some("descriptor-signing-key-cert") => {
                    let cert = b64_decode(object_after(&mut lines)?)?;
                    let (key, _) =
                        check_cert(&cert, cert_type::HS_DESC_SIGNING, Some(blinded), now)?;
                    signing_key = Some(key);
                }
                Some("revision-counter") => {
                    revision = line.split(' ').nth(1).and_then(|v| v.parse::<u64>().ok());
                }
                Some("superencrypted") => {
                    outer_range = Some(byte_range(text, object_after(&mut lines)?))
                }
                _ => {}
            }
        }
        let signing_key = signing_key.ok_or(Error::Parse("descriptor has no signing key"))?;
        let revision = revision.ok_or(Error::Parse("descriptor has no revision"))?;
        let outer = outer_range.ok_or(Error::Parse("descriptor has no body"))?;
        let (signed, tail) = self.0.split_at_mut(SIG_PREFIX.len() + sig_at);
        let signature =
            b64_decode_in_place(&mut tail[sig_range.start - sig_at..sig_range.end - sig_at])?;
        if !ed_verify(&signing_key, signed, signature) {
            return Err(Error::Proto("descriptor signature"));
        }

        // Only after the original signed bytes have been verified can their storage be reused.
        let subcred = subcredential(identity, blinded);
        let outer_blob = b64_decode_in_place(
            &mut signed[SIG_PREFIX.len() + outer.start..SIG_PREFIX.len() + outer.end],
        )?;
        let middle = open_layer(
            outer_blob,
            blinded,
            &subcred,
            revision,
            b"hsdir-superencrypted-data",
        )?;
        let end = middle.iter().position(|&b| b == 0).unwrap_or(middle.len());
        let text =
            core::str::from_utf8(&middle[..end]).map_err(|_| Error::Parse("descriptor utf8"))?;
        let mut lines = text;
        let mut inner_range = None;
        while let Some(line) = next_line(&mut lines) {
            if line == "encrypted" {
                inner_range = Some(byte_range(text, object_after(&mut lines)?));
            }
        }
        let inner_range = inner_range.ok_or(Error::Parse("descriptor has no inner layer"))?;
        let inner_blob = b64_decode_in_place(&mut middle[inner_range])?;
        let inner = open_layer(
            inner_blob,
            blinded,
            &subcred,
            revision,
            b"hsdir-encrypted-data",
        )?;
        let text = core::str::from_utf8(inner).map_err(|_| Error::Parse("descriptor utf8"))?;
        parse_intro_points(text, &signing_key, now)
    }
}

/// Verify and decrypt a descriptor fetched for 'blinded' (no client authorization).
pub fn parse_descriptor(
    text: &str,
    identity: &[u8; 32],
    blinded: &[u8; 32],
    now: u64,
) -> Result<Vec<IntroInfo>> {
    let mut buffer = DescriptorBuffer::new();
    buffer.append(text.as_bytes())?;
    buffer.open(identity, blinded, now)
}

fn parse_intro_points(inner: &str, signing_key: &[u8; 32], now: u64) -> Result<Vec<IntroInfo>> {
    struct Partial {
        specifiers: Vec<u8>,
        ntor_key: Option<[u8; 32]>,
        auth_key: Option<[u8; 32]>,
        enc_key: Option<[u8; 32]>,
    }
    fn finish(p: Option<Partial>, out: &mut Vec<IntroInfo>) {
        let Some(p) = p else { return };
        let (Some(ntor_key), Some(auth_key), Some(enc_key)) = (p.ntor_key, p.auth_key, p.enc_key)
        else {
            return;
        };
        if let Ok((relay, _)) = RelayInfo::from_link_specifiers(&p.specifiers, ntor_key) {
            out.push(IntroInfo {
                relay,
                auth_key,
                enc_key,
            });
        }
    }

    let mut intros = Vec::new();
    let mut current: Option<Partial> = None;
    let mut lines = inner;
    while let Some(line) = next_line(&mut lines) {
        let mut words = line.split(' ');
        match (words.next(), words.next(), words.next()) {
            (Some("introduction-point"), Some(spec), _) => {
                finish(current.take(), &mut intros);
                current = Some(Partial {
                    specifiers: b64_decode(spec)?,
                    ntor_key: None,
                    auth_key: None,
                    enc_key: None,
                });
            }
            (Some("onion-key"), Some("ntor"), Some(key)) => {
                if let Some(p) = current.as_mut() {
                    p.ntor_key = b64_fixed::<32>(key).ok();
                }
            }
            (Some("enc-key"), Some("ntor"), Some(key)) => {
                if let Some(p) = current.as_mut() {
                    p.enc_key = b64_fixed::<32>(key).ok();
                }
            }
            (Some("auth-key"), None, _) => {
                let cert = b64_decode(object_after(&mut lines)?)?;
                let (key, _) = check_cert(&cert, cert_type::HS_IP_AUTH, Some(signing_key), now)?;
                if let Some(p) = current.as_mut() {
                    p.auth_key = Some(key);
                }
            }
            _ => {}
        }
    }
    finish(current, &mut intros);
    if intros.is_empty() {
        return Err(Error::Proto(
            "descriptor lists no usable introduction point",
        ));
    }
    Ok(intros)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::x25519_keypair;

    #[test]
    fn bounded_receive_and_malformed_objects_fail_cleanly() {
        let mut received = DescriptorBuffer::new();
        received.append(&vec![0; MAX_DESCRIPTOR_BYTES]).unwrap();
        assert_eq!(received.wire_len(), MAX_DESCRIPTOR_BYTES);
        assert_eq!(
            received.append(b"x"),
            Err(Error::Parse("descriptor too large"))
        );
        assert_eq!(received.wire_len(), MAX_DESCRIPTOR_BYTES);
        assert!(received.open(&[0; 32], &[0; 32], 0).is_err());
        let mut lines = "-----BEGIN MESSAGE-----\r\nYQ==\r\n-----END MESSAGE-----\r\nnext";
        assert_eq!(object_after(&mut lines).unwrap(), "YQ==\r\n");
        assert_eq!(lines, "next");
        let mut broken = "-----BEGIN MESSAGE-----\nYQ==";
        assert_eq!(
            object_after(&mut broken),
            Err(Error::Parse("descriptor object unterminated"))
        );
    }

    #[test]
    fn sealing_a_padded_layer_reuses_its_buffer() {
        let mut plain = Vec::with_capacity(SUPERENCRYPTED_PAD + LAYER_OVERHEAD);
        plain.resize(SUPERENCRYPTED_PAD, 37);
        let address = plain.as_ptr();
        let (sealed, peak) = crate::test_alloc::largest_allocation(|| {
            seal_layer(plain, &[4; 32], &[7; 32], 23, b"hsdir-superencrypted-data")
        });
        let mut blob = sealed.unwrap();
        assert_eq!(blob.as_ptr(), address);
        assert!(peak < SUPERENCRYPTED_PAD);
        let opened = open_layer(
            &mut blob,
            &[4; 32],
            &[7; 32],
            23,
            b"hsdir-superencrypted-data",
        )
        .unwrap();
        assert_eq!(opened.len(), SUPERENCRYPTED_PAD);
        assert!(opened.iter().all(|&b| b == 37));
    }

    #[test]
    fn invalid_layer_mac_leaves_ciphertext_untouched() {
        let identity = [1; 32];
        let subcred = [2; 32];
        for domain in [
            b"hsdir-encrypted-data".as_slice(),
            b"hsdir-superencrypted-data".as_slice(),
        ] {
            let mut data = seal_layer(
                vec![17; SUPERENCRYPTED_PAD],
                &identity,
                &subcred,
                71,
                domain,
            )
            .unwrap();
            data[37] ^= 1;
            let unchanged = data.clone();
            assert_eq!(
                open_layer(&mut data, &identity, &subcred, 71, domain),
                Err(Error::Proto("descriptor layer mac"))
            );
            assert_eq!(data, unchanged);
        }
    }

    #[test]
    fn onion_addresses_round_trip() {
        // docs/WIRE-SPEC.md fixture seeds produce valid addresses; check our own encoding.
        let key = EdExpanded::from_seed(&[1u8; 32]).public;
        let address = onion_address(&key);
        assert_eq!(address.len(), 62);
        assert_eq!(parse_onion(&address).unwrap(), key);
        let mut wrong = address.clone();
        wrong.replace_range(0..1, if address.starts_with('a') { "b" } else { "a" });
        assert!(parse_onion(&wrong).is_err());
        // A well-known address (the Tor Project's site) must pass the checksum.
        assert!(
            parse_onion("2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion").is_ok()
        );
    }

    #[test]
    fn descriptor_round_trips_through_both_layers() {
        let now = 1_795_791_600;
        let identity = EdExpanded::from_seed(&[9u8; 32]);
        let blinded = identity.blind(20_784, 1440).unwrap();
        let intros: Vec<IntroInfo> = (1..=3u8)
            .map(|n| IntroInfo {
                relay: RelayInfo {
                    rsa_id: [n; 20],
                    ed_id: Some([n + 10; 32]),
                    ntor_key: [n + 20; 32],
                    addr: format!("10.0.0.{n}:9001").parse().unwrap(),
                },
                auth_key: EdExpanded::from_seed(&[n; 32]).public,
                enc_key: x25519_keypair().1,
            })
            .collect();
        let text = build_descriptor(&identity.public, &blinded, &intros, 77, now).unwrap();
        assert!(text.starts_with("hs-descriptor 3\n"));
        assert!(text.len() > 13_000 && text.len() < 20_000, "{}", text.len());
        let parsed = parse_descriptor(&text, &identity.public, &blinded.public, now).unwrap();
        assert_eq!(parsed, intros);

        // Use the network receive path, then observe allocations *after* the
        // padded wire body has been assembled. The old parser allocated 10,053
        // bytes here to decode the outer layer alone.
        let mut received = DescriptorBuffer::new();
        for chunk in text.as_bytes().chunks(511) {
            received.append(chunk).unwrap();
        }
        assert_eq!(received.wire_len(), text.len());
        let (result, peak) = crate::test_alloc::largest_allocation(|| {
            received.open(&identity.public, &blinded.public, now)
        });
        assert_eq!(result.unwrap(), intros);
        eprintln!(
            "descriptor wire bytes {}; largest allocation while opening: {peak}",
            text.len()
        );
        assert!(peak < 2048, "unexpected parse allocation: {peak} bytes");

        // Wrong period key, expired certificates and tampering are all refused.
        let other = identity.blind(20_785, 1440).unwrap();
        assert!(parse_descriptor(&text, &identity.public, &other.public, now).is_err());
        assert!(
            parse_descriptor(&text, &identity.public, &blinded.public, now + 60 * 3600).is_err()
        );
        let tampered = text.replacen("revision-counter 77", "revision-counter 78", 1);
        assert!(parse_descriptor(&tampered, &identity.public, &blinded.public, now).is_err());
    }
}
