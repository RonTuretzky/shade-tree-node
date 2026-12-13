//! v3 onion-service identities and descriptors (rend-spec-v3 sections 1 and 2).

use crate::circuit::RelayInfo;
use crate::crypto::{
    aes256_ctr_apply, ct_eq, curve_to_ed_public, ed_verify, rand_array, sha3_256, shake256,
    EdExpanded,
};
use crate::util::{
    b32_decode, b32_encode, b64_decode, b64_decode_in_place, b64_decode_into, b64_encode,
    b64_fixed, b64_lines, try_reserve_exact, try_string, try_vec,
};
use crate::{Error, Result};

const CERT_LIFETIME_HOURS: u64 = 54;
const SUPERENCRYPTED_PAD: usize = 10_000;
/// What a descriptor's signature covers before the descriptor text itself. Buffers that hold
/// a descriptor start with it, so signing and verifying never need a second copy.
const SIG_PREFIX: &str = "Tor onion service descriptor sig v3";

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

fn push_cert(out: &mut String, cert: &[u8]) -> Result<()> {
    out.push_str("-----BEGIN ED25519 CERT-----\n");
    b64_lines(cert, out)?;
    out.push_str("-----END ED25519 CERT-----\n");
    Ok(())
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

/// `salt | AES-256-CTR(plaintext) | MAC` for one descriptor layer, built in the plaintext's
/// own buffer (callers leave 48 bytes of spare capacity).
fn seal_layer(
    mut plaintext: Vec<u8>,
    blinded: &[u8; 32],
    subcred: &[u8; 32],
    revision: u64,
    constant: &[u8],
) -> Result<Vec<u8>> {
    // Salt in front and MAC behind, in the same buffer: room for both first, fallibly (the
    // middle layer is 10 KB).
    try_reserve_exact(&mut plaintext, 16 + 32)?;
    let salt: [u8; 16] = rand_array();
    let (key, iv, mac_key) = layer_keys(blinded, subcred, revision, &salt, constant);
    aes256_ctr_apply(&key, &iv, &mut plaintext);
    let mac = layer_mac(&mac_key, &salt, &plaintext);
    plaintext.splice(0..0, salt);
    plaintext.extend_from_slice(&mac);
    Ok(plaintext)
}

/// Check and remove one layer, in the blob's own buffer.
fn open_layer(
    mut blob: Vec<u8>,
    blinded: &[u8; 32],
    subcred: &[u8; 32],
    revision: u64,
    constant: &[u8],
) -> Result<Vec<u8>> {
    if blob.len() < 16 + 32 {
        return Err(Error::Proto("descriptor layer too short"));
    }
    let end = blob.len() - 32;
    let (key, iv, mac_key) = layer_keys(blinded, subcred, revision, &blob[..16], constant);
    if !ct_eq(
        &layer_mac(&mac_key, &blob[..16], &blob[16..end]),
        &blob[end..],
    ) {
        return Err(Error::Proto("descriptor layer mac"));
    }
    aes256_ctr_apply(&key, &iv, &mut blob[16..end]);
    blob.truncate(end);
    blob.drain(..16);
    Ok(blob)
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
) -> Result<Descriptor> {
    let subcred = subcredential(identity, &blinded.public);
    let signing = EdExpanded::generate();

    // Inner layer: what a client needs to introduce itself.
    // Every buffer of a few kilobytes here is allocated fallibly: a publish that cannot have
    // its memory is postponed (the set stays dirty and the service tries again), where an
    // aborted allocation restarted the node.
    let mut inner = try_string(64 + intros.len() * 720 + 48)?;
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
        )?;
        inner.push_str("enc-key ntor ");
        inner.push_str(&b64_encode(&intro.enc_key, true));
        inner.push_str("\nenc-key-cert\n");
        let enc_as_ed = curve_to_ed_public(&intro.enc_key)?;
        push_cert(
            &mut inner,
            &make_cert(cert_type::HS_IP_ENC, &enc_as_ed, &signing, now),
        )?;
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
    let mut middle = try_string(SUPERENCRYPTED_PAD + 48)?;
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
    b64_lines(&inner_blob, &mut middle)?;
    drop(inner_blob);
    middle.push_str("-----END MESSAGE-----");
    let mut middle = middle.into_bytes();
    let padded = middle.len().div_ceil(SUPERENCRYPTED_PAD) * SUPERENCRYPTED_PAD;
    let grow = padded - middle.len();
    try_reserve_exact(&mut middle, grow)?;
    middle.resize(padded, 0);
    let outer_blob = seal_layer(
        middle,
        &blinded.public,
        &subcred,
        revision,
        b"hsdir-superencrypted-data",
    )?;

    // The signed bytes are the prefix followed by the text, so the text is built right after
    // the prefix in one buffer.
    let mut text = try_string(SIG_PREFIX.len() + outer_blob.len() * 4 / 3 + 1024)?;
    text.push_str(SIG_PREFIX);
    text.push_str("hs-descriptor 3\ndescriptor-lifetime 180\ndescriptor-signing-key-cert\n");
    push_cert(
        &mut text,
        &make_cert(cert_type::HS_DESC_SIGNING, &signing.public, blinded, now),
    )?;
    text.push_str(&format!(
        "revision-counter {revision}\nsuperencrypted\n-----BEGIN MESSAGE-----\n"
    ));
    b64_lines(&outer_blob, &mut text)?;
    drop(outer_blob);
    text.push_str("-----END MESSAGE-----\n");
    let signature = signing.sign(text.as_bytes());
    text.push_str("signature ");
    text.push_str(&b64_encode(&signature, false));
    text.push('\n');
    Ok(Descriptor { text })
}

/// A signed descriptor, ready to upload.
pub struct Descriptor {
    /// `SIG_PREFIX` followed by the descriptor.
    text: String,
}

impl Descriptor {
    pub fn as_str(&self) -> &str {
        &self.text[SIG_PREFIX.len()..]
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.as_str().as_bytes()
    }
}

/// The largest descriptor this client fetches. The middle layer is padded to a multiple of
/// 10,000 bytes (rend-spec-v3 2.5.1.1, `SUPERENCRYPTED_PAD` here), so sizes come in steps.
/// This service's are 14,111 bytes with one to eight introduction points, 27,651 with nine
/// to eighteen and 41,191 with twenty; C Tor's differ by a few dozen bytes. Tor's own limit
/// is 50,000. C Tor publishes three introduction points unless told otherwise, and the
/// Elders run stock C Tor without `HiddenServiceNumIntroductionPoints`, so theirs are on the
/// first step. The second would need a 28 KB block, often more than the largest free one
/// during a download, so it is refused instead (see `hs::DESCRIPTOR_ROOM`).
pub const DESCRIPTOR_MAX: usize = 16 * 1024;

/// An empty buffer to download a descriptor into: it starts with the signature prefix, which
/// [`parse_outer`] expects in front of the text, and has room for [`DESCRIPTOR_MAX`] bytes in
/// one block, so filling it never reallocates (see [`append_descriptor`]).
pub fn descriptor_buffer() -> Result<Vec<u8>> {
    let mut buf = try_vec(SIG_PREFIX.len() + DESCRIPTOR_MAX)?;
    buf.extend_from_slice(SIG_PREFIX.as_bytes());
    Ok(buf)
}

/// The error for a descriptor larger than [`DESCRIPTOR_MAX`].
pub const DESCRIPTOR_TOO_LARGE: Error = Error::Parse("descriptor larger than this device fetches");

/// Add downloaded text to a buffer from [`descriptor_buffer`], refusing to go past
/// [`DESCRIPTOR_MAX`]. The buffer never grows: growing it in steps once needed the old block
/// and the new one at the same moment, about twice the descriptor, which the memory a fetch
/// waits for did not cover.
pub fn append_descriptor(buf: &mut Vec<u8>, chunk: &[u8]) -> Result<()> {
    if buf.len() + chunk.len() > SIG_PREFIX.len() + DESCRIPTOR_MAX {
        return Err(DESCRIPTOR_TOO_LARGE);
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

/// Where the base64 body of the object after the current line lies in `text`, as byte
/// offsets. `lines` must iterate over `text` itself. The body is decoded straight from there
/// (see `b64_decode_in_place`): joining it into a string first held a second copy of a
/// descriptor's largest part, and during a download the node ran out of memory doing so.
fn object_range<'a>(
    text: &str,
    lines: &mut impl Iterator<Item = &'a str>,
) -> Result<(usize, usize)> {
    let offset = |line: &str| line.as_ptr() as usize - text.as_ptr() as usize;
    match lines.next() {
        Some(l) if l.starts_with("-----BEGIN ") => {}
        _ => return Err(Error::Parse("descriptor object")),
    }
    let mut start = None;
    for line in lines {
        if line.starts_with("-----END ") {
            let end = offset(line);
            return Ok((start.unwrap_or(end), end));
        }
        start.get_or_insert(offset(line));
    }
    Err(Error::Parse("descriptor object unterminated"))
}

/// A small object (a certificate), decoded into a buffer of its own.
fn small_object<'a>(text: &str, lines: &mut impl Iterator<Item = &'a str>) -> Result<Vec<u8>> {
    let (start, end) = object_range(text, lines)?;
    let mut out = Vec::with_capacity((end - start) * 3 / 4 + 3);
    b64_decode_into(&text.as_bytes()[start..end], &mut out)?;
    Ok(out)
}

/// The verified outside of a descriptor: what is left once its signature has been checked.
pub struct OuterLayer {
    blob: Vec<u8>,
    revision: u64,
    signing_key: [u8; 32],
}

/// Verify the signature and certificate of a descriptor fetched for `blinded`. `prefixed` is
/// the buffer from [`descriptor_buffer`] with the descriptor text appended; it becomes the
/// returned layer. The signature is checked before anything large is decoded, and the
/// encrypted body is then decoded in place over the text, so checking a descriptor needs no
/// memory beyond the downloaded buffer and a certificate.
pub fn parse_outer(mut prefixed: Vec<u8>, blinded: &[u8; 32], now: u64) -> Result<OuterLayer> {
    let (body, signing_key, revision) = {
        let all = core::str::from_utf8(&prefixed).map_err(|_| Error::Parse("descriptor utf8"))?;
        let text = all
            .strip_prefix(SIG_PREFIX)
            .ok_or(Error::Parse("descriptor buffer has no prefix"))?;
        let sig_at = text
            .rfind("\nsignature ")
            .ok_or(Error::Parse("descriptor signature"))?
            + 1;
        let signature = b64_decode(text[sig_at + 10..].trim())?;

        let mut signing_key = None;
        let mut revision = None;
        let mut body = None;
        let mut lines = text[..sig_at].lines();
        while let Some(line) = lines.next() {
            match line.split(' ').next() {
                Some("hs-descriptor") if line != "hs-descriptor 3" => {
                    return Err(Error::Parse("descriptor version"));
                }
                Some("descriptor-signing-key-cert") => {
                    let cert = small_object(text, &mut lines)?;
                    let (key, _) =
                        check_cert(&cert, cert_type::HS_DESC_SIGNING, Some(blinded), now)?;
                    signing_key = Some(key);
                }
                Some("revision-counter") => {
                    revision = line.split(' ').nth(1).and_then(|v| v.parse::<u64>().ok());
                }
                Some("superencrypted") => body = Some(object_range(text, &mut lines)?),
                _ => {}
            }
        }
        let signing_key = signing_key.ok_or(Error::Parse("descriptor has no signing key"))?;
        let revision = revision.ok_or(Error::Parse("descriptor has no revision"))?;
        let (start, end) = body.ok_or(Error::Parse("descriptor has no body"))?;
        let signed = &all.as_bytes()[..SIG_PREFIX.len() + sig_at];
        if !ed_verify(&signing_key, signed, &signature) {
            return Err(Error::Proto("descriptor signature"));
        }
        (
            (SIG_PREFIX.len() + start, SIG_PREFIX.len() + end),
            signing_key,
            revision,
        )
    };
    b64_decode_in_place(&mut prefixed, body.0, body.1)?;
    Ok(OuterLayer {
        blob: prefixed,
        revision,
        signing_key,
    })
}

/// Verify and decrypt a whole descriptor (no client authorization), returning its
/// introduction points.
pub fn parse_descriptor(
    text: &str,
    identity: &[u8; 32],
    blinded: &[u8; 32],
    now: u64,
) -> Result<Vec<IntroInfo>> {
    let prefixed = format!("{SIG_PREFIX}{text}").into_bytes();
    let outer = parse_outer(prefixed, blinded, now)?;
    parse_inner(outer, identity, blinded, now)
}

/// Open both encrypted layers and read the introduction points.
pub fn parse_inner(
    outer: OuterLayer,
    identity: &[u8; 32],
    blinded: &[u8; 32],
    now: u64,
) -> Result<Vec<IntroInfo>> {
    let subcred = subcredential(identity, blinded);
    let OuterLayer {
        blob,
        revision,
        signing_key,
    } = outer;
    let middle = open_layer(
        blob,
        blinded,
        &subcred,
        revision,
        b"hsdir-superencrypted-data",
    )?;
    let mut middle = middle;
    let range = {
        let end = middle.iter().position(|&b| b == 0).unwrap_or(middle.len());
        let text =
            core::str::from_utf8(&middle[..end]).map_err(|_| Error::Parse("descriptor utf8"))?;
        let mut lines = text.lines();
        let mut range = None;
        while let Some(line) = lines.next() {
            if line == "encrypted" {
                range = Some(object_range(text, &mut lines)?);
            }
        }
        range.ok_or(Error::Parse("descriptor has no inner layer"))?
    };
    // Decoded in place, like the outer layer: the middle layer is not needed past this.
    b64_decode_in_place(&mut middle, range.0, range.1)?;
    let inner_blob = middle;
    let inner = open_layer(
        inner_blob,
        blinded,
        &subcred,
        revision,
        b"hsdir-encrypted-data",
    )?;
    let inner = core::str::from_utf8(&inner).map_err(|_| Error::Parse("descriptor utf8"))?;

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
    let mut lines = inner.lines();
    while let Some(line) = lines.next() {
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
                let cert = small_object(inner, &mut lines)?;
                let (key, _) = check_cert(&cert, cert_type::HS_IP_AUTH, Some(&signing_key), now)?;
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
        let descriptor = build_descriptor(&identity.public, &blinded, &intros, 77, now).unwrap();
        let text = descriptor.as_str();
        assert!(text.starts_with("hs-descriptor 3\n"));
        assert!(text.len() > 13_000 && text.len() < 20_000, "{}", text.len());
        let parsed = parse_descriptor(text, &identity.public, &blinded.public, now).unwrap();
        assert_eq!(parsed, intros);

        // Wrong period key, expired certificates and tampering are all refused.
        let other = identity.blind(20_785, 1440).unwrap();
        assert!(parse_descriptor(text, &identity.public, &other.public, now).is_err());
        assert!(
            parse_descriptor(text, &identity.public, &blinded.public, now + 60 * 3600).is_err()
        );
        let tampered = text.replacen("revision-counter 77", "revision-counter 78", 1);
        assert!(parse_descriptor(&tampered, &identity.public, &blinded.public, now).is_err());
    }

    fn intros(n: u8) -> Vec<IntroInfo> {
        (1..=n)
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
            .collect()
    }

    /// Building a descriptor that cannot have its 10 KB middle layer or 14.5 KB text is an
    /// error the publish handles by trying again, not an abort; so is a fetch buffer.
    #[test]
    fn a_descriptor_without_memory_is_an_error() {
        let now = 1_795_791_600;
        let identity = EdExpanded::from_seed(&[9u8; 32]);
        let blinded = identity.blind(20_784, 1440).unwrap();
        for limit in [12 * 1024, 9 * 1024] {
            let _limit = crate::util::fail_allocations_above(limit);
            assert_eq!(
                build_descriptor(&identity.public, &blinded, &intros(3), 1, now).err(),
                Some(crate::util::OUT_OF_MEMORY),
                "limit {limit}"
            );
            assert_eq!(descriptor_buffer().err(), Some(crate::util::OUT_OF_MEMORY));
        }
        assert!(build_descriptor(&identity.public, &blinded, &intros(3), 1, now).is_ok());
    }

    /// A descriptor of the usual size fills the download buffer without it ever growing;
    /// one past the next padding step is refused, cleanly, before the buffer grows.
    #[test]
    fn descriptors_fit_the_buffer_or_are_refused() {
        let now = 1_795_791_600;
        let identity = EdExpanded::from_seed(&[9u8; 32]);
        let blinded = identity.blind(20_784, 1440).unwrap();
        let fill = |text: &str| {
            let mut buf = descriptor_buffer().unwrap();
            let capacity = buf.capacity();
            let mut result = Ok(());
            for chunk in text.as_bytes().chunks(498) {
                result = append_descriptor(&mut buf, chunk);
                assert_eq!(buf.capacity(), capacity, "the buffer reallocated");
                if result.is_err() {
                    break;
                }
            }
            result.map(|()| buf)
        };
        // Three introduction points (the default) and eight, the most that keep the first
        // padding step: one block, no growth, and it parses.
        for n in [3, 8] {
            let points = intros(n);
            let built = build_descriptor(&identity.public, &blinded, &points, 1, now).unwrap();
            let text = built.as_str();
            assert!(
                text.len() <= DESCRIPTOR_MAX,
                "{n} intros: {} bytes",
                text.len()
            );
            let outer = parse_outer(fill(text).unwrap(), &blinded.public, now).unwrap();
            let parsed = parse_inner(outer, &identity.public, &blinded.public, now).unwrap();
            assert_eq!(parsed, points);
        }
        // Nine: the middle layer takes a second 10,000-byte step, 27,651 bytes.
        let built = build_descriptor(&identity.public, &blinded, &intros(9), 1, now).unwrap();
        assert!(built.as_str().len() > 25_000, "{}", built.as_str().len());
        assert_eq!(fill(built.as_str()).unwrap_err(), DESCRIPTOR_TOO_LARGE);
    }

    // From hudsonhrh's 20adc7b and 5693eed (pull request #1 on the fork), adapted.

    /// Once downloaded, a descriptor is checked and opened in its own buffer: nothing larger
    /// than a certificate is allocated on the way.
    #[test]
    fn opening_a_received_descriptor_allocates_nothing_large() {
        let now = 1_795_791_600;
        let identity = EdExpanded::from_seed(&[9u8; 32]);
        let blinded = identity.blind(20_784, 1440).unwrap();
        let points = intros(3);
        let built = build_descriptor(&identity.public, &blinded, &points, 1, now).unwrap();
        let mut buf = descriptor_buffer().unwrap();
        for chunk in built.as_str().as_bytes().chunks(511) {
            append_descriptor(&mut buf, chunk).unwrap();
        }
        let (parsed, peak) = crate::test_alloc::largest_allocation(|| {
            let outer = parse_outer(buf, &blinded.public, now)?;
            parse_inner(outer, &identity.public, &blinded.public, now)
        });
        assert_eq!(parsed.unwrap(), points);
        assert!(
            peak < 2048,
            "largest allocation while opening: {peak} bytes"
        );
    }

    /// A layer is sealed in its plaintext's own buffer, and a tampered one is refused.
    #[test]
    fn sealing_a_padded_layer_reuses_its_buffer() {
        for domain in [
            b"hsdir-superencrypted-data".as_slice(),
            b"hsdir-encrypted-data".as_slice(),
        ] {
            let mut plain = Vec::with_capacity(SUPERENCRYPTED_PAD + 48);
            plain.resize(SUPERENCRYPTED_PAD, 37);
            let address = plain.as_ptr();
            let (sealed, peak) = crate::test_alloc::largest_allocation(|| {
                seal_layer(plain, &[4; 32], &[7; 32], 23, domain)
            });
            let blob = sealed.unwrap();
            assert_eq!(blob.as_ptr(), address);
            assert!(peak < SUPERENCRYPTED_PAD, "{peak}");
            let mut tampered = blob.clone();
            tampered[37] ^= 1;
            assert_eq!(
                open_layer(tampered, &[4; 32], &[7; 32], 23, domain).err(),
                Some(Error::Proto("descriptor layer mac"))
            );
            let opened = open_layer(blob, &[4; 32], &[7; 32], 23, domain).unwrap();
            assert_eq!(opened.len(), SUPERENCRYPTED_PAD);
            assert!(opened.iter().all(|&b| b == 37));
        }
    }

    /// An object with no end line is an error, and one that ends is found where it lies.
    #[test]
    fn objects_are_found_in_place_or_refused() {
        let text = "x\n-----BEGIN MESSAGE-----\nYQ==\n-----END MESSAGE-----\nnext";
        let mut lines = text.lines();
        lines.next();
        let (start, end) = object_range(text, &mut lines).unwrap();
        assert_eq!(&text[start..end], "YQ==\n");
        assert_eq!(lines.next(), Some("next"));
        let broken = "-----BEGIN MESSAGE-----\nYQ==";
        assert_eq!(
            object_range(broken, &mut broken.lines()),
            Err(Error::Parse("descriptor object unterminated"))
        );
    }
}
