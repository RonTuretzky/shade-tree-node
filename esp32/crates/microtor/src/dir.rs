//! Directory documents (dir-spec): authority key certificates, the microdescriptor consensus,
//! microdescriptors, and the HTTP exchange that fetches them over a BEGIN_DIR stream.
//!
//! Every parser here is streaming. The consensus is a few megabytes; a device with 200 KB of
//! heap never sees more than one line of it at a time.

use std::net::{Ipv4Addr, SocketAddrV4};

use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
use miniz_oxide::inflate::stream::{inflate, InflateState, MinReset};
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::{MZFlush, MZStatus};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::bootstrap_data::AUTHORITIES;
use crate::circuit::Circuit;
use crate::crypto::{ct_eq, sha1, RsaPublic};
use crate::util::{
    b64_decode, b64_decode_into, b64_fixed, hex_fixed, parse_datetime, try_reserve, try_vec,
    LineSplitter, OUT_OF_MEMORY,
};
use crate::{Error, Result};

pub mod flag {
    pub const EXIT: u16 = 1 << 0;
    pub const FAST: u16 = 1 << 1;
    pub const GUARD: u16 = 1 << 2;
    pub const HSDIR: u16 = 1 << 3;
    pub const RUNNING: u16 = 1 << 4;
    pub const STABLE: u16 = 1 << 5;
    pub const V2DIR: u16 = 1 << 6;
    pub const VALID: u16 = 1 << 7;
    pub const BAD_EXIT: u16 = 1 << 8;
    pub const AUTHORITY: u16 = 1 << 9;
    pub const MIDDLE_ONLY: u16 = 1 << 10;
}

fn flag_bit(name: &str) -> u16 {
    match name {
        "Exit" => flag::EXIT,
        "Fast" => flag::FAST,
        "Guard" => flag::GUARD,
        "HSDir" => flag::HSDIR,
        "Running" => flag::RUNNING,
        "Stable" => flag::STABLE,
        "V2Dir" => flag::V2DIR,
        "Valid" => flag::VALID,
        "BadExit" => flag::BAD_EXIT,
        "Authority" => flag::AUTHORITY,
        "MiddleOnly" => flag::MIDDLE_ONLY,
        _ => 0,
    }
}

// ---------------------------------------------------------------------------------------------
// Authority key certificates

/// A directory authority's signing key, certified by its long-term identity key.
pub struct AuthCert {
    pub v3ident: [u8; 20],
    pub signing_key_digest: [u8; 20],
    pub signing_key: RsaPublic,
    pub expires: u64,
}

/// The most base64 lines one PEM block of a certificate may have: a 3072-bit identity key is
/// 7 lines of 64 characters, a 3072-bit signature 8.
const PEM_LINES_MAX: usize = 32;

fn pem_body(lines: &[String]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for line in lines {
        b64_decode_into(line.as_bytes(), &mut out)?;
    }
    Ok(out)
}

/// Parse and verify a concatenation of `dir-key-certificate-version 3` documents. Certificates
/// from unknown authorities, expired ones and ones whose signature fails are skipped.
pub struct AuthCertParser {
    lines: LineSplitter,
    hasher: Option<Sha1>,
    fingerprint: Option<[u8; 20]>,
    expires: u64,
    block: Option<&'static str>,
    block_lines: Vec<String>,
    identity_der: Vec<u8>,
    signing_der: Vec<u8>,
    now: u64,
    pub certs: Vec<AuthCert>,
}

impl AuthCertParser {
    pub fn new(now: u64) -> Self {
        Self {
            lines: LineSplitter::new(256),
            hasher: None,
            fingerprint: None,
            expires: 0,
            block: None,
            block_lines: Vec::new(),
            identity_der: Vec::new(),
            signing_der: Vec::new(),
            now,
            certs: Vec::new(),
        }
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<()> {
        let mut lines = core::mem::replace(&mut self.lines, LineSplitter::new(0));
        let result = lines.feed(data, |line| self.line(line));
        let oom = lines.out_of_memory();
        self.lines = lines;
        if oom {
            return Err(OUT_OF_MEMORY);
        }
        result
    }

    fn line(&mut self, raw: &[u8]) -> Result<()> {
        let line = core::str::from_utf8(raw).map_err(|_| Error::Parse("cert utf8"))?;
        if line == "dir-key-certificate-version 3" {
            self.hasher = Some(Sha1::new());
            self.fingerprint = None;
            self.expires = 0;
            self.identity_der.clear();
            self.signing_der.clear();
            self.block = None;
        }
        // The signed text runs from the first line through `dir-key-certification\n`.
        let in_signature = self.block == Some("certification");
        if let Some(h) = self.hasher.as_mut() {
            if !in_signature {
                h.update(raw);
                h.update(b"\n");
            }
        } else {
            return Ok(());
        }

        if line.starts_with("-----BEGIN ") {
            self.block_lines.clear();
            return Ok(());
        }
        if line.starts_with("-----END ") {
            let body = pem_body(&self.block_lines)?;
            self.block_lines.clear();
            match self.block.take() {
                Some("identity") => self.identity_der = body,
                Some("signing") => self.signing_der = body,
                Some("certification") => self.finish_cert(&body),
                _ => {}
            }
            return Ok(());
        }
        if self.block.is_some()
            && !line.contains(' ')
            && !line.is_empty()
            && !line.starts_with("dir-")
        {
            // A certificate's blocks are an RSA key or signature, a dozen lines at most;
            // anything longer is not a certificate, and is not kept growing.
            if self.block_lines.len() >= PEM_LINES_MAX {
                return Err(Error::Parse("certificate block too long"));
            }
            crate::util::try_reserve(&mut self.block_lines, 1)?;
            self.block_lines.push(line.to_string());
            return Ok(());
        }
        let mut words = line.split(' ');
        match words.next() {
            Some("fingerprint") => {
                self.fingerprint = words.next().and_then(|w| hex_fixed::<20>(w).ok());
            }
            Some("dir-key-expires") => {
                if let (Some(d), Some(t)) = (words.next(), words.next()) {
                    self.expires = parse_datetime(d, t).unwrap_or(0);
                }
            }
            Some("dir-identity-key") => self.block = Some("identity"),
            Some("dir-signing-key") => self.block = Some("signing"),
            Some("dir-key-crosscert") => self.block = Some("crosscert"),
            Some("dir-key-certification") => self.block = Some("certification"),
            _ => {}
        }
        Ok(())
    }

    fn finish_cert(&mut self, signature: &[u8]) {
        let Some(hasher) = self.hasher.take() else {
            return;
        };
        let digest: [u8; 20] = hasher.finalize().into();
        let Some(fingerprint) = self.fingerprint else {
            return;
        };
        if !AUTHORITIES.iter().any(|a| a.v3ident == fingerprint) {
            return;
        }
        if sha1(&[&self.identity_der]) != fingerprint || self.expires <= self.now {
            return;
        }
        let Ok(identity) = RsaPublic::from_der(&self.identity_der) else {
            return;
        };
        match identity.open(signature) {
            Ok(signed) if ct_eq(&signed, &digest) => {}
            _ => {
                log::warn!("authority certificate signature did not verify");
                return;
            }
        }
        let Ok(signing_key) = RsaPublic::from_der(&self.signing_der) else {
            return;
        };
        let signing_key_digest = sha1(&[&self.signing_der]);
        // Keep the newest certificate per authority.
        self.certs
            .retain(|c| c.v3ident != fingerprint || c.expires > self.expires);
        if !self.certs.iter().any(|c| c.v3ident == fingerprint) {
            self.certs.push(AuthCert {
                v3ident: fingerprint,
                signing_key_digest,
                signing_key,
                expires: self.expires,
            });
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Consensus

#[derive(Clone, Debug, Default)]
pub struct ConsensusMeta {
    pub valid_after: u64,
    pub fresh_until: u64,
    pub valid_until: u64,
    pub srv_current: Option<[u8; 32]>,
    pub srv_previous: Option<[u8; 32]>,
    /// Onion-service time period length in minutes (`hsdir_interval`).
    pub hsdir_interval: u64,
    pub hsdir_n_replicas: u8,
    pub hsdir_spread_store: u8,
    pub hsdir_spread_fetch: u8,
    pub relays: u32,
}

/// One relay's entry in the microdescriptor consensus.
#[derive(Clone, Debug)]
pub struct RouterEntry {
    pub rsa_id: [u8; 20],
    pub addr: SocketAddrV4,
    pub md_digest: [u8; 32],
    pub flags: u16,
    /// Consensus bandwidth weight (kilobytes per second, unitless in practice).
    pub bandwidth: u32,
}

/// Bytes of one relay in scratch storage.
pub const ROUTER_RECORD_LEN: usize = 64;

impl RouterEntry {
    pub fn to_record(&self) -> [u8; ROUTER_RECORD_LEN] {
        let mut out = [0u8; ROUTER_RECORD_LEN];
        out[..20].copy_from_slice(&self.rsa_id);
        out[20..24].copy_from_slice(&self.addr.ip().octets());
        out[24..26].copy_from_slice(&self.addr.port().to_be_bytes());
        out[26..28].copy_from_slice(&self.flags.to_be_bytes());
        out[28..32].copy_from_slice(&self.bandwidth.to_be_bytes());
        out[32..].copy_from_slice(&self.md_digest);
        out
    }

    pub fn from_record(r: &[u8; ROUTER_RECORD_LEN]) -> Self {
        Self {
            rsa_id: r[..20].try_into().unwrap(),
            addr: SocketAddrV4::new(
                Ipv4Addr::new(r[20], r[21], r[22], r[23]),
                u16::from_be_bytes([r[24], r[25]]),
            ),
            flags: u16::from_be_bytes([r[26], r[27]]),
            bandwidth: u32::from_be_bytes(r[28..32].try_into().unwrap()),
            md_digest: r[32..].try_into().unwrap(),
        }
    }
}

pub struct ConsensusSignature {
    pub v3ident: [u8; 20],
    pub signing_key_digest: [u8; 20],
    pub sha256: bool,
    pub signature: Vec<u8>,
}

const SIGNATURE_NEEDLE: &[u8] = b"directory-signature ";

/// Streaming parser for `consensus-microdesc`. It hashes the signed portion as it goes and
/// collects the signatures; nothing it reports is trustworthy until [`verify_consensus`]
/// accepts the result.
pub struct ConsensusParser {
    lines: LineSplitter,
    hasher: Option<Sha256>,
    /// How much of `SIGNATURE_NEEDLE` the current line has matched; `None` once it cannot.
    needle: Option<usize>,
    current: Option<RouterEntry>,
    in_signature: bool,
    sig_lines: Vec<u8>,
    pub meta: ConsensusMeta,
    pub signatures: Vec<ConsensusSignature>,
    digest: Option<[u8; 32]>,
    /// A consensus whose `valid-after` is earlier than this (or equal, unless allowed) is
    /// refused at its header (see [`ConsensusParser::newer_than`]).
    floor: Option<(u64, bool)>,
}

/// Why a consensus was refused at its header: it is not newer than the one in hand.
pub const NOT_NEWER: Error = Error::Proto("consensus is not newer than the one in hand");

impl Default for ConsensusParser {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsensusParser {
    pub fn new() -> Self {
        Self {
            lines: LineSplitter::new(4096),
            hasher: Some(Sha256::new()),
            needle: Some(0),
            current: None,
            in_signature: false,
            sig_lines: Vec::new(),
            meta: ConsensusMeta {
                hsdir_interval: 1440,
                hsdir_n_replicas: 2,
                hsdir_spread_store: 4,
                hsdir_spread_fetch: 3,
                ..Default::default()
            },
            signatures: Vec::new(),
            digest: None,
            floor: None,
        }
    }

    /// Refuse a consensus older than `valid_after`, or as old unless `allow_equal`, as soon as
    /// its `valid-after` line arrives ([`NOT_NEWER`]): the rest of it is never downloaded.
    pub fn newer_than(mut self, valid_after: u64, allow_equal: bool) -> Self {
        self.floor = Some((valid_after, allow_equal));
        self
    }

    /// Hash the signed part: everything through the space after the first
    /// `directory-signature` that starts a line.
    fn hash(&mut self, data: &[u8]) {
        let Some(hasher) = self.hasher.as_mut() else {
            return;
        };
        let mut i = 0;
        while i < data.len() {
            match self.needle {
                None => match data[i..].iter().position(|&b| b == b'\n') {
                    Some(pos) => {
                        i += pos + 1;
                        self.needle = Some(0);
                    }
                    None => i = data.len(),
                },
                Some(matched) if data[i] == SIGNATURE_NEEDLE[matched] => {
                    i += 1;
                    if matched + 1 == SIGNATURE_NEEDLE.len() {
                        hasher.update(&data[..i]);
                        self.digest = self.hasher.take().map(|h| h.finalize().into());
                        return;
                    }
                    self.needle = Some(matched + 1);
                }
                Some(_) => {
                    self.needle = (data[i] == b'\n').then_some(0);
                    i += 1;
                }
            }
        }
        hasher.update(data);
    }

    pub fn feed(&mut self, data: &[u8], on_router: &mut dyn FnMut(&RouterEntry)) -> Result<()> {
        self.hash(data);
        let mut lines = core::mem::replace(&mut self.lines, LineSplitter::new(0));
        let result = lines.feed(data, |line| self.line(line, on_router));
        let oom = lines.out_of_memory();
        self.lines = lines;
        if oom {
            return Err(OUT_OF_MEMORY);
        }
        result
    }

    fn flush_router(&mut self, on_router: &mut dyn FnMut(&RouterEntry)) {
        if let Some(entry) = self.current.take() {
            self.meta.relays += 1;
            on_router(&entry);
        }
    }

    fn line(&mut self, raw: &[u8], on_router: &mut dyn FnMut(&RouterEntry)) -> Result<()> {
        let Ok(line) = core::str::from_utf8(raw) else {
            return Ok(());
        };
        if self.in_signature {
            if line.starts_with("-----END") {
                self.in_signature = false;
                let mut signature = Vec::new();
                b64_decode_into(&self.sig_lines, &mut signature)?;
                self.sig_lines.clear();
                if let Some(last) = self.signatures.last_mut() {
                    last.signature = signature;
                }
            } else if !line.starts_with("-----BEGIN") {
                self.sig_lines.extend_from_slice(raw);
            }
            return Ok(());
        }
        let (keyword, rest) = line.split_once(' ').unwrap_or((line, ""));
        match keyword {
            "r" => {
                self.flush_router(on_router);
                // r nickname identity published-date published-time IP ORPort DirPort
                let mut f = rest.split(' ');
                let (_nick, id, _date, _time, ip, port) =
                    (f.next(), f.next(), f.next(), f.next(), f.next(), f.next());
                let parsed = (|| {
                    Some(RouterEntry {
                        rsa_id: b64_fixed::<20>(id?).ok()?,
                        addr: SocketAddrV4::new(ip?.parse().ok()?, port?.parse().ok()?),
                        md_digest: [0u8; 32],
                        flags: 0,
                        bandwidth: 0,
                    })
                })();
                self.current = parsed;
            }
            "m" => {
                if let Some(entry) = self.current.as_mut() {
                    match b64_fixed::<32>(rest.split(' ').next().unwrap_or("")) {
                        Ok(d) => entry.md_digest = d,
                        Err(_) => self.current = None,
                    }
                }
            }
            "s" => {
                if let Some(entry) = self.current.as_mut() {
                    entry.flags = rest.split(' ').fold(0, |acc, name| acc | flag_bit(name));
                }
            }
            "w" => {
                if let Some(entry) = self.current.as_mut() {
                    entry.bandwidth = rest
                        .split(' ')
                        .find_map(|kv| kv.strip_prefix("Bandwidth="))
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                }
            }
            "valid-after" | "fresh-until" | "valid-until" => {
                let (date, time) = rest.split_once(' ').ok_or(Error::Parse("consensus date"))?;
                let t = parse_datetime(date, time)?;
                match keyword {
                    "valid-after" => {
                        if let Some((floor, allow_equal)) = self.floor {
                            if t < floor || (t == floor && !allow_equal) {
                                return Err(NOT_NEWER);
                            }
                        }
                        self.meta.valid_after = t
                    }
                    "fresh-until" => self.meta.fresh_until = t,
                    _ => self.meta.valid_until = t,
                }
            }
            "shared-rand-current-value" | "shared-rand-previous-value" => {
                // shared-rand-*-value NumReveals Value
                let value = rest.split(' ').nth(1).and_then(|v| b64_fixed::<32>(v).ok());
                if keyword == "shared-rand-current-value" {
                    self.meta.srv_current = value;
                } else {
                    self.meta.srv_previous = value;
                }
            }
            "params" => {
                for kv in rest.split(' ') {
                    let Some((k, v)) = kv.split_once('=') else {
                        continue;
                    };
                    let Ok(v) = v.parse::<i64>() else { continue };
                    match k {
                        "hsdir_interval" if (30..=14400).contains(&v) => {
                            self.meta.hsdir_interval = v as u64;
                        }
                        "hsdir_n_replicas" if (1..=16).contains(&v) => {
                            self.meta.hsdir_n_replicas = v as u8;
                        }
                        "hsdir_spread_store" if (1..=128).contains(&v) => {
                            self.meta.hsdir_spread_store = v as u8;
                        }
                        "hsdir_spread_fetch" if (1..=128).contains(&v) => {
                            self.meta.hsdir_spread_fetch = v as u8;
                        }
                        _ => {}
                    }
                }
            }
            "directory-footer" => self.flush_router(on_router),
            "directory-signature" => {
                self.flush_router(on_router);
                // directory-signature [Algorithm] identity signing-key-digest
                let words: Vec<&str> = rest.split(' ').collect();
                let (sha256, ident, key) = match words.as_slice() {
                    [algo, ident, key] => (*algo == "sha256", *ident, *key),
                    [ident, key] => (false, *ident, *key),
                    _ => return Err(Error::Parse("directory-signature")),
                };
                self.signatures.push(ConsensusSignature {
                    v3ident: hex_fixed(ident)?,
                    signing_key_digest: hex_fixed(key)?,
                    sha256,
                    signature: Vec::new(),
                });
                self.in_signature = true;
            }
            _ => {}
        }
        Ok(())
    }

    /// The SHA-256 of the signed portion, once the first signature has been reached.
    pub fn signed_digest(&self) -> Option<[u8; 32]> {
        self.digest
    }
}

/// Accept a consensus when more than half of the known authorities signed its digest with a
/// certified key, and it is not expired (a day of slack past `valid-until`, as Tor clients
/// allow) or from the future.
pub fn verify_consensus(parser: &ConsensusParser, certs: &[AuthCert], now: u64) -> Result<()> {
    let digest = parser
        .signed_digest()
        .ok_or(Error::Proto("consensus has no signatures"))?;
    let meta = &parser.meta;
    if meta.valid_after == 0 || meta.valid_until < meta.valid_after {
        return Err(Error::Proto("consensus has no validity interval"));
    }
    if now + 3600 < meta.valid_after || now > meta.valid_until + 86_400 {
        return Err(Error::Proto("consensus is not valid at this time"));
    }
    let mut signers: Vec<[u8; 20]> = Vec::new();
    for sig in parser.signatures.iter().filter(|s| s.sha256) {
        let Some(cert) = certs
            .iter()
            .find(|c| c.v3ident == sig.v3ident && c.signing_key_digest == sig.signing_key_digest)
        else {
            continue;
        };
        if signers.contains(&sig.v3ident) {
            continue;
        }
        match cert.signing_key.open(&sig.signature) {
            Ok(signed) if ct_eq(&signed, &digest) => signers.push(sig.v3ident),
            _ => log::warn!("a consensus signature did not verify"),
        }
    }
    let needed = AUTHORITIES.len() / 2 + 1;
    log::info!(
        "consensus signed by {} of {} authorities ({} needed)",
        signers.len(),
        AUTHORITIES.len(),
        needed
    );
    if signers.len() < needed {
        return Err(Error::Proto("too few authority signatures on consensus"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Microdescriptors

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Microdesc {
    /// SHA-256 of the microdescriptor text; matches the consensus `m` line.
    pub digest: [u8; 32],
    pub ntor_key: Option<[u8; 32]>,
    pub ed_id: Option<[u8; 32]>,
}

const MD_START: &[u8] = b"onion-key\n";

/// Splits a concatenation of microdescriptors, hashing each one exactly as served.
pub struct MicrodescParser {
    hasher: Option<Sha256>,
    /// Bytes at the start of a line that may still turn out to be `onion-key\n`.
    pending: Vec<u8>,
    deciding: bool,
    head: Vec<u8>,
    ntor_key: Option<[u8; 32]>,
    ed_id: Option<[u8; 32]>,
}

impl Default for MicrodescParser {
    fn default() -> Self {
        Self::new()
    }
}

impl MicrodescParser {
    pub fn new() -> Self {
        Self {
            hasher: None,
            pending: Vec::with_capacity(MD_START.len()),
            deciding: true,
            head: Vec::with_capacity(96),
            ntor_key: None,
            ed_id: None,
        }
    }

    fn emit(&mut self, on_md: &mut dyn FnMut(Microdesc)) {
        if let Some(hasher) = self.hasher.take() {
            on_md(Microdesc {
                digest: hasher.finalize().into(),
                ntor_key: self.ntor_key.take(),
                ed_id: self.ed_id.take(),
            });
        }
    }

    fn hash(&mut self, data: &[u8]) {
        if let Some(h) = self.hasher.as_mut() {
            h.update(data);
        }
    }

    pub fn feed(&mut self, mut data: &[u8], on_md: &mut dyn FnMut(Microdesc)) {
        while !data.is_empty() {
            let (part, ended) = match data.iter().position(|&b| b == b'\n') {
                Some(pos) => (&data[..=pos], true),
                None => (data, false),
            };
            data = &data[part.len()..];

            let room = 96usize.saturating_sub(self.head.len());
            self.head.extend_from_slice(&part[..part.len().min(room)]);

            let mut rest = part;
            if self.deciding {
                let take = (MD_START.len() - self.pending.len()).min(rest.len());
                self.pending.extend_from_slice(&rest[..take]);
                rest = &rest[take..];
                if self.pending == MD_START {
                    self.emit(on_md);
                    self.hasher = Some(Sha256::new());
                    let pending = core::mem::take(&mut self.pending);
                    self.hash(&pending);
                } else if !MD_START.starts_with(&self.pending) || ended {
                    self.deciding = false;
                    let pending = core::mem::take(&mut self.pending);
                    self.hash(&pending);
                }
            }
            if !self.deciding || ended {
                self.hash(rest);
            }
            if ended {
                self.end_line();
            }
        }
    }

    fn end_line(&mut self) {
        if let Ok(line) = core::str::from_utf8(&self.head) {
            let line = line.trim_end();
            if let Some(key) = line.strip_prefix("ntor-onion-key ") {
                self.ntor_key = b64_fixed::<32>(key.split(' ').next().unwrap_or("")).ok();
            } else if let Some(key) = line.strip_prefix("id ed25519 ") {
                self.ed_id = b64_fixed::<32>(key).ok();
            }
        }
        self.head.clear();
        self.deciding = true;
        self.pending.clear();
    }

    pub fn finish(&mut self, on_md: &mut dyn FnMut(Microdesc)) {
        let pending = core::mem::take(&mut self.pending);
        self.hash(&pending);
        self.emit(on_md);
    }
}

// ---------------------------------------------------------------------------------------------
// HTTP over a directory stream

/// Bytes of miniz_oxide's inflate state: the 32 KB window and the Huffman tables, in one
/// block (43,280 on the ESP32).
pub const INFLATE_STATE_BYTES: usize = core::mem::size_of::<InflateState>();
const INFLATE_OUT: usize = 2048;

/// A zeroed `T` on the heap, or [`OUT_OF_MEMORY`] instead of an abort. Only for miniz_oxide's
/// decoder types, whose all-zero value is their default (its documentation says so of
/// `DecompressorOxide`; `InflateState` adds bytes, sizes, flags and two enums whose zero
/// variants are `DataFormat::Zlib` and `TINFLStatus::Done`), and which are reset before use
/// anyway. Made in place: building them on the stack first would need 10 to 43 KB of a stack
/// that has 9 KB to spare on the device.
fn try_box_zeroed<T>() -> Result<Box<T>> {
    let layout = std::alloc::Layout::new::<T>();
    if crate::util::refused(layout.size()) {
        return Err(OUT_OF_MEMORY);
    }
    // SAFETY: `layout` is that of `T` and not zero-sized; a null pointer is handled; the
    // memory is zeroed, which is a valid `T` for the two types this is used with (above), and
    // `Box::from_raw` takes ownership with the same layout the global allocator used.
    unsafe {
        let ptr = std::alloc::alloc_zeroed(layout) as *mut T;
        if ptr.is_null() {
            return Err(OUT_OF_MEMORY);
        }
        Ok(Box::from_raw(ptr))
    }
}

/// A zlib inflater for directory documents with any window up to 32 KB, kept for every
/// document of a refresh rather than made anew for each. It is 43 KB in one block, which a
/// serving node cannot count on (see `hs::DEFLATE_FREE`): only the boot refresh, or one
/// asked for with `refresh deflate`, uses it.
pub struct Inflater {
    state: Box<InflateState>,
    out: Vec<u8>,
    /// The heavy-job slot, when the owner took it for this memory: it is given back with
    /// the inflater.
    heavy: Option<crate::rt::Heavy>,
}

impl Inflater {
    /// One, or [`OUT_OF_MEMORY`]; never an aborted allocation.
    pub fn try_new() -> Result<Self> {
        let mut state = try_box_zeroed::<InflateState>()?;
        state.reset_as(MinReset);
        let mut out = try_vec(INFLATE_OUT)?;
        out.resize(INFLATE_OUT, 0);
        Ok(Self {
            state,
            out,
            heavy: None,
        })
    }

    /// Hold the heavy-job slot until this inflater is dropped.
    pub fn hold(&mut self, heavy: crate::rt::Heavy) {
        self.heavy = Some(heavy);
    }

    /// Ready for the next document. Only the decoder's position is reset; its window keeps
    /// the last document's bytes, which a valid stream overwrites before it refers to them.
    /// Every document here is a public directory document, so nothing private can show
    /// through a malformed one.
    fn restart(&mut self) {
        self.state.reset_as(MinReset);
    }

    fn feed(&mut self, mut data: &[u8], sink: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()> {
        loop {
            let r = inflate(&mut self.state, data, &mut self.out, MZFlush::None);
            data = &data[r.bytes_consumed..];
            if r.bytes_written > 0 {
                sink(&self.out[..r.bytes_written])?;
            }
            match r.status {
                Ok(MZStatus::StreamEnd) => return Ok(()),
                Ok(_) => {}
                // Nothing more can happen until there is more input.
                Err(miniz_oxide::MZError::Buf) => return Ok(()),
                Err(_) => return Err(Error::Parse("deflate")),
            }
            if data.is_empty() && r.bytes_written < self.out.len() {
                return Ok(());
            }
        }
    }
}

/// The window [`SmallInflater`] keeps: 2 KB, what Tor's directory caches compress
/// certificates and microdescriptors with (zlib header `0x38`). A survey of 49 caches on
/// 2026-11-30, answers over BEGIN_DIR to a request offering deflate: all 196 certificate and
/// microdescriptor answers declared 2 KB, all 49 consensuses 32 KB. That is how the caches behave,
/// not a guarantee of the protocol, so a larger window is refused at the header and the
/// document fetched again uncompressed.
pub const SMALL_WINDOW: usize = 2048;

/// Why a [`SmallInflater`] refused a document.
pub const WINDOW_TOO_LARGE: Error = Error::Parse("zlib window larger than 2 KB");

/// A zlib inflater for streams whose window is at most [`SMALL_WINDOW`]: miniz_oxide's
/// decoder (10.5 KB of tables) writing into a 2 KB ring, two blocks of 12.5 KB in all
/// against the 43 KB of [`Inflater`]. A stream that claims a small window and then reaches
/// further back decodes to wrong bytes, not to a memory error; every document it is used
/// for is checked after (certificates are signed, microdescriptors are matched by digest).
pub struct SmallInflater {
    decoder: Box<DecompressorOxide>,
    ring: Vec<u8>,
    pos: usize,
    header_checked: bool,
    done: bool,
}

impl SmallInflater {
    /// One, or [`OUT_OF_MEMORY`].
    pub fn try_new() -> Result<Self> {
        let mut decoder = try_box_zeroed::<DecompressorOxide>()?;
        decoder.init();
        let mut ring = try_vec(SMALL_WINDOW)?;
        ring.resize(SMALL_WINDOW, 0);
        Ok(Self {
            decoder,
            ring,
            pos: 0,
            header_checked: false,
            done: false,
        })
    }

    fn restart(&mut self) {
        self.decoder.init();
        self.pos = 0;
        self.header_checked = false;
        self.done = false;
    }

    fn feed(&mut self, mut data: &[u8], sink: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()> {
        if !self.header_checked {
            let Some(&cmf) = data.first() else {
                return Ok(());
            };
            if cmf & 15 != 8 || (1usize << ((cmf >> 4) + 8)) > SMALL_WINDOW {
                return Err(WINDOW_TOO_LARGE);
            }
            self.header_checked = true;
        }
        // With the zlib header parsed, miniz_oxide checks the stream's Adler-32 whether or not
        // COMPUTE_ADLER32 is given (`the_small_inflater_checks_the_checksum`).
        let flags = inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
            | inflate_flags::TINFL_FLAG_HAS_MORE_INPUT
            | inflate_flags::TINFL_FLAG_COMPUTE_ADLER32;
        while !self.done {
            let (status, read, written) =
                decompress(&mut self.decoder, data, &mut self.ring, self.pos, flags);
            data = &data[read..];
            if written > 0 {
                sink(&self.ring[self.pos..self.pos + written])?;
                self.pos = (self.pos + written) & (SMALL_WINDOW - 1);
            }
            match status {
                TINFLStatus::Done => self.done = true,
                TINFLStatus::HasMoreOutput => {}
                TINFLStatus::NeedsMoreInput if data.is_empty() || read + written == 0 => {
                    return Ok(())
                }
                TINFLStatus::NeedsMoreInput => {}
                _ => return Err(Error::Parse("deflate")),
            }
        }
        Ok(())
    }
}

/// How a directory answer is decoded, and so what the request offers.
pub enum Decode<'a> {
    /// Offer no compression and refuse a compressed answer.
    Identity,
    /// Offer deflate; any window.
    Inflate(&'a mut Inflater),
    /// Offer deflate; a window over [`SMALL_WINDOW`] is refused ([`WINDOW_TOO_LARGE`]).
    Small(&'a mut SmallInflater),
}

impl Decode<'_> {
    fn offers_deflate(&self) -> bool {
        !matches!(self, Decode::Identity)
    }
}

enum Body<'a> {
    Identity,
    Inflate(&'a mut Inflater),
    Small(&'a mut SmallInflater),
}

/// The longest response head accepted.
const HEAD_MAX: usize = 4096;

/// Incremental HTTP/1.0 response reader: status line, headers, then a body that is either
/// passed through or inflated.
struct HttpResponse<'a> {
    head: Vec<u8>,
    body: Option<Body<'a>>,
    status: u16,
    /// How the request said a body may come. Without an inflater a compressed answer is
    /// refused.
    decode: Option<Decode<'a>>,
}

impl<'a> HttpResponse<'a> {
    fn new(decode: Decode<'a>) -> Self {
        Self {
            head: Vec::new(),
            body: None,
            status: 0,
            decode: Some(decode),
        }
    }

    fn feed(&mut self, data: &[u8], sink: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()> {
        if self.body.is_none() {
            let take = data
                .len()
                .min(HEAD_MAX + 1 - self.head.len().min(HEAD_MAX + 1));
            try_reserve(&mut self.head, take)?;
            self.head.extend_from_slice(&data[..take]);
            let Some(end) = self.head.windows(4).position(|w| w == b"\r\n\r\n") else {
                if self.head.len() > HEAD_MAX {
                    return Err(Error::Parse("http header too long"));
                }
                return Ok(());
            };
            // What came after the head in this chunk: the part of `data` past what the head
            // took, plus the head buffer's own tail.
            let head = core::mem::take(&mut self.head);
            let text =
                core::str::from_utf8(&head[..end]).map_err(|_| Error::Parse("http header"))?;
            let mut lines = text.split("\r\n");
            self.status = lines
                .next()
                .and_then(|l| l.split(' ').nth(1))
                .and_then(|s| s.parse().ok())
                .ok_or(Error::Parse("http status"))?;
            if self.status != 200 {
                return Err(Error::Http(self.status));
            }
            let offered = self.decode.as_ref().is_some_and(Decode::offers_deflate);
            let mut deflate = false;
            for line in lines {
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-encoding") {
                        match value.trim() {
                            "identity" => {}
                            // The server picks this header, whatever was asked. A caller that
                            // asked for identity (a descriptor fetch, the consensus on a
                            // serving node) has no inflater: refuse.
                            "deflate" | "x-deflate" if !offered => {
                                return Err(Error::Parse("compressed answer not asked for"));
                            }
                            "deflate" | "x-deflate" => deflate = true,
                            _ => return Err(Error::Parse("http content-encoding")),
                        }
                    }
                }
            }
            self.body = Some(match self.decode.take() {
                Some(Decode::Inflate(inflater)) if deflate => {
                    inflater.restart();
                    Body::Inflate(inflater)
                }
                Some(Decode::Small(inflater)) if deflate => {
                    inflater.restart();
                    Body::Small(inflater)
                }
                _ => Body::Identity,
            });
            self.feed(&head[end + 4..], sink)?;
            return self.feed(&data[take..], sink);
        }
        match self.body.as_mut().unwrap() {
            Body::Identity => {
                if !data.is_empty() {
                    sink(data)?;
                }
                Ok(())
            }
            Body::Inflate(inflater) => inflater.feed(data, sink),
            Body::Small(inflater) => inflater.feed(data, sink),
        }
    }
}

/// [`dir_get_with`] that offers no compression and refuses a compressed answer: for a caller
/// that cannot afford an inflater (a descriptor fetch).
pub async fn dir_get_identity(
    circ: &Circuit,
    path: &str,
    sink: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<usize> {
    dir_get_with(circ, path, Decode::Identity, sink).await
}

/// The request line and headers, in one string allocated fallibly at its exact size: the
/// path of a microdescriptor batch is 4 KB, and a string built with `format!` could double to
/// 8 KB, after the memory check before the document and fifty-five times a refresh.
fn get_request(path: &str, deflate: bool) -> Result<String> {
    let encoding = if deflate {
        "deflate, identity"
    } else {
        "identity"
    };
    let parts = [
        "GET ",
        path,
        " HTTP/1.0\r\nAccept-Encoding: ",
        encoding,
        "\r\n\r\n",
    ];
    let mut request = crate::util::try_string(parts.iter().map(|p| p.len()).sum())?;
    for part in parts {
        request.push_str(part);
    }
    Ok(request)
}

/// The request for `path` and the reader for its answer, decoded as `decode` says: deflate is
/// offered exactly when there is an inflater to take it.
fn exchange<'a>(path: &str, decode: Decode<'a>) -> Result<(String, HttpResponse<'a>)> {
    Ok((
        get_request(path, decode.offers_deflate())?,
        HttpResponse::new(decode),
    ))
}

/// `GET path` over a fresh BEGIN_DIR stream on `circ`, feeding the decoded body to `sink`.
/// Returns the number of bytes received on the wire. Allocates nothing larger than 4 KB, and
/// that fallibly.
pub async fn dir_get_with(
    circ: &Circuit,
    path: &str,
    decode: Decode<'_>,
    sink: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<usize> {
    let stream = circ.begin_dir().await?;
    let (request, mut response) = exchange(path, decode)?;
    stream.write_all(request.as_bytes()).await?;
    // A microdescriptor batch's request is 4 KB: not held while the answer arrives (from
    // hudsonhrh's 36292d4).
    drop(request);
    let mut buf = try_vec(2048)?;
    buf.resize(2048, 0);
    let mut total = 0;
    loop {
        let n = crate::rt::timeout(
            core::time::Duration::from_secs(45),
            "directory response",
            stream.read(&mut buf),
        )
        .await?;
        if n == 0 {
            break;
        }
        total += n;
        response.feed(&buf[..n], sink)?;
    }
    if response.body.is_none() {
        return Err(Error::Parse("http response ended in headers"));
    }
    // A compressed body that ends before its stream does (no end-of-stream mark, no
    // checksum) is accepted as it is: what it decoded to is checked anyway, the consensus by
    // its signatures, certificates by theirs and microdescriptors by their digests, so a
    // truncated one fails there.
    Ok(total)
}

/// `POST path` with `body`; succeeds on a 200.
pub async fn dir_post(circ: &Circuit, path: &str, body: &[u8]) -> Result<()> {
    let stream = circ.begin_dir().await?;
    // A compressed answer is refused below, so none is offered (from hudsonhrh's b0b2830).
    let head = format!(
        "POST {path} HTTP/1.0\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    // Nothing offered compression, so a compressed answer is refused like any other.
    let mut response = HttpResponse::new(Decode::Identity);
    let mut buf = [0u8; 512];
    loop {
        let n = crate::rt::timeout(
            core::time::Duration::from_secs(45),
            "directory response",
            stream.read(&mut buf),
        )
        .await?;
        if n == 0 {
            break;
        }
        response.feed(&buf[..n], &mut |_| Ok(()))?;
    }
    match response.status {
        200 => Ok(()),
        0 => Err(Error::Parse("no http status")),
        other => Err(Error::Http(other)),
    }
}

/// Decode the base64 body of a PEM-like block given as one string.
pub fn decode_block(text: &str) -> Result<Vec<u8>> {
    b64_decode(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sha256;

    fn feed_all(response: &mut HttpResponse, wire: &[u8]) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        for piece in wire.chunks(97) {
            response.feed(piece, &mut |chunk| {
                body.extend_from_slice(chunk);
                Ok(())
            })?;
        }
        Ok(body)
    }

    /// The request a descriptor fetch sends (`dir_get_identity`) offers no compression; the
    /// consensus path's does, when the limits allow it.
    #[test]
    fn an_identity_request_offers_no_deflate() {
        let plain = get_request("/tor/hs/3/abc", false).unwrap();
        assert_eq!(
            plain,
            "GET /tor/hs/3/abc HTTP/1.0\r\nAccept-Encoding: identity\r\n\r\n"
        );
        assert!(!plain.contains("deflate"));
        assert!(get_request("/tor/status-vote/current/consensus", true)
            .unwrap()
            .contains("deflate"));
        // A batch's 4 KB path, exactly that size, and a refusal rather than an abort.
        let path = "x".repeat(4000);
        assert_eq!(
            get_request(&path, true).unwrap().capacity(),
            get_request(&path, true).unwrap().len()
        );
        let _limit = crate::util::fail_allocations_above(2048);
        assert_eq!(get_request(&path, true).err(), Some(OUT_OF_MEMORY));
    }

    /// From hudsonhrh's b0b2830: an uncompressed document of any size streams through
    /// without a large allocation (3.6 MB here, a consensus's size).
    #[test]
    fn an_identity_answer_streams_without_large_allocations() {
        let chunk = [7u8; 2048];
        let ((received, refused), largest) = crate::test_alloc::largest_allocation(|| {
            let mut response = HttpResponse::new(Decode::Identity);
            let mut bytes = 0;
            let mut sink = |buf: &[u8]| {
                bytes += buf.len();
                Ok(())
            };
            response
                .feed(
                    b"HTTP/1.0 200 OK\r\nContent-Encoding: identity\r\n\r\n",
                    &mut sink,
                )
                .unwrap();
            for _ in 0..1800 {
                response.feed(&chunk, &mut sink).unwrap();
            }
            let refused = HttpResponse::new(Decode::Identity).feed(
                b"HTTP/1.0 200 OK\r\nContent-Encoding: deflate\r\n\r\n",
                &mut |_| Ok(()),
            );
            (bytes, refused)
        });
        assert_eq!(received, 1800 * chunk.len());
        assert_eq!(
            refused,
            Err(Error::Parse("compressed answer not asked for"))
        );
        assert!(largest < 4096, "allocated {largest} bytes");
    }

    /// A server may answer deflate whatever was asked. To a request that did not offer it,
    /// that is refused at the header, before the inflater or its output buffer exist; to one
    /// that did, the body is inflated as before.
    #[test]
    fn a_compressed_answer_is_refused_unless_it_was_offered() {
        let text = b"hs-descriptor 3\ndescriptor-lifetime 180\n".repeat(50);
        let compressed = miniz_oxide::deflate::compress_to_vec_zlib(&text, 6);
        let mut wire = b"HTTP/1.0 200 OK\r\nContent-Encoding: deflate\r\n\r\n".to_vec();
        wire.extend_from_slice(&compressed);

        let mut refused = HttpResponse::new(Decode::Identity);
        let err = feed_all(&mut refused, &wire).unwrap_err();
        assert_eq!(err, Error::Parse("compressed answer not asked for"));
        assert!(refused.body.is_none(), "a body was started");

        let mut inflater = Inflater::try_new().unwrap();
        let mut offered = HttpResponse::new(Decode::Inflate(&mut inflater));
        assert_eq!(feed_all(&mut offered, &wire).unwrap(), text);
        assert!(matches!(offered.body, Some(Body::Inflate(_))));

        // An identity answer reads the same either way.
        let mut wire = b"HTTP/1.0 200 OK\r\n\r\n".to_vec();
        wire.extend_from_slice(&text);
        assert_eq!(
            feed_all(&mut HttpResponse::new(Decode::Identity), &wire).unwrap(),
            text
        );
        assert_eq!(
            feed_all(
                &mut HttpResponse::new(Decode::Inflate(&mut inflater)),
                &wire
            )
            .unwrap(),
            text
        );
    }

    /// Deterministic bytes for synthetic documents.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 33
        }

        fn b64(&mut self, n: usize) -> String {
            let bytes: Vec<u8> = (0..n).map(|_| self.next() as u8).collect();
            crate::util::b64_encode(&bytes, false)
        }
    }

    /// A consensus shaped like the real one: header, `relays` entries, footer, signatures.
    fn synthetic_consensus(relays: usize, seed: u64) -> String {
        let mut r = Lcg(seed);
        let mut text = String::from(
            "network-status-version 3 microdesc\nvalid-after 2026-11-27 15:00:00\n\
fresh-until 2026-11-27 16:00:00\nvalid-until 2026-11-27 18:00:00\n\
params hsdir_interval=1440 hsdir_spread_store=4\n",
        );
        text += &format!("shared-rand-current-value 9 {}=\n", r.b64(32));
        let flags = [
            "Fast Running Valid",
            "Fast Guard HSDir Running Stable V2Dir Valid",
        ];
        for i in 0..relays {
            text += &format!(
                "r relay{i} {} 2026-11-27 01:02:03 10.{}.{}.{} {} 0\nm {}\ns {}\nw Bandwidth={}\n",
                r.b64(20),
                r.next() % 256,
                r.next() % 256,
                r.next() % 256,
                9001 + r.next() % 100,
                r.b64(32),
                flags[(r.next() % 2) as usize],
                r.next() % 50_000
            );
        }
        text += "directory-footer\nbandwidth-weights Wbd=0\n";
        text += "directory-signature sha256 0232AF901C31A04EE9848595AF9BB7620D4C5B2E 1111111111111111111111111111111111111111\n";
        text += &format!(
            "-----BEGIN SIGNATURE-----\n{}\n-----END SIGNATURE-----\n",
            r.b64(96)
        );
        text
    }

    /// A batch of microdescriptors shaped like the real ones.
    fn synthetic_microdescs(count: usize, seed: u64) -> String {
        let mut r = Lcg(seed);
        let mut text = String::new();
        for _ in 0..count {
            text += &format!(
                "onion-key\nntor-onion-key {}\nfamily ${} ${}\nid ed25519 {}\n",
                r.b64(32),
                r.b64(20),
                r.b64(20),
                r.b64(32)
            );
        }
        text
    }

    fn deflate_answer(body: &str) -> Vec<u8> {
        let mut wire = b"HTTP/1.0 200 OK\r\nContent-Encoding: deflate\r\n\r\n".to_vec();
        wire.extend_from_slice(&miniz_oxide::deflate::compress_to_vec_zlib(
            body.as_bytes(),
            6,
        ));
        wire
    }

    fn identity_answer(body: &str) -> Vec<u8> {
        let mut wire = b"HTTP/1.0 200 OK\r\n\r\n".to_vec();
        wire.extend_from_slice(body.as_bytes());
        wire
    }

    /// What a refresh learns from a consensus and the microdescriptor batches after it.
    #[derive(Debug, PartialEq)]
    struct Parsed {
        routers: Vec<[u8; ROUTER_RECORD_LEN]>,
        digest: Option<[u8; 32]>,
        valid_after: u64,
        microdescs: Vec<Microdesc>,
    }

    /// How the answers of one refresh are inflated.
    enum Inflating<'a> {
        /// A new inflater for every document, as before.
        PerDocument,
        /// One for all of them.
        Shared(&'a mut Inflater),
        /// None: the answers are uncompressed.
        Not,
    }

    /// Run the wire answers of one refresh through the parsers, in pieces of `piece` bytes
    /// (a link delivers 498 at most at a time).
    fn parse_refresh(
        consensus: &[u8],
        batches: &[Vec<u8>],
        piece: usize,
        mut inflating: Inflating,
    ) -> Parsed {
        let mut parser = ConsensusParser::new();
        let mut routers = Vec::new();
        let mut microdescs = Vec::new();
        for (n, answer) in core::iter::once(consensus)
            .chain(batches.iter().map(|b| &b[..]))
            .enumerate()
        {
            let mut own = None;
            let decode = match &mut inflating {
                Inflating::PerDocument => Decode::Inflate(own.insert(Inflater::try_new().unwrap())),
                Inflating::Shared(inflater) => Decode::Inflate(inflater),
                Inflating::Not => Decode::Identity,
            };
            let mut http = HttpResponse::new(decode);
            let mut mds = MicrodescParser::new();
            for chunk in answer.chunks(piece) {
                http.feed(chunk, &mut |body| {
                    if n == 0 {
                        parser.feed(body, &mut |entry| routers.push(entry.to_record()))
                    } else {
                        mds.feed(body, &mut |md| microdescs.push(md));
                        Ok(())
                    }
                })
                .unwrap();
            }
            mds.finish(&mut |md| microdescs.push(md));
        }
        Parsed {
            routers,
            digest: parser.signed_digest(),
            valid_after: parser.meta.valid_after,
            microdescs,
        }
    }

    /// One inflater kept for the consensus and every microdescriptor batch after it gives
    /// exactly what an inflater per document gave, and what the same documents sent
    /// uncompressed give. A batch cut off mid-stream (a fetch that failed) leaves nothing
    /// behind for the next document.
    #[test]
    fn one_inflater_for_a_whole_refresh_parses_the_same() {
        let consensus = synthetic_consensus(400, 1);
        let batches: Vec<String> = (0..6).map(|i| synthetic_microdescs(90, 10 + i)).collect();
        let deflated: Vec<Vec<u8>> = batches.iter().map(|b| deflate_answer(b)).collect();
        let plain: Vec<Vec<u8>> = batches.iter().map(|b| identity_answer(b)).collect();
        let mut shared = Inflater::try_new().unwrap();
        for piece in [97, 498, 2048] {
            let consensus_z = deflate_answer(&consensus);
            let per_document =
                parse_refresh(&consensus_z, &deflated, piece, Inflating::PerDocument);
            assert_eq!(per_document.routers.len(), 400);
            assert_eq!(per_document.microdescs.len(), 6 * 90);
            assert!(per_document.digest.is_some());
            assert_eq!(per_document.valid_after, 1_795_791_600);

            let reused = parse_refresh(
                &consensus_z,
                &deflated,
                piece,
                Inflating::Shared(&mut shared),
            );
            assert_eq!(reused, per_document, "piece {piece}");

            let identity =
                parse_refresh(&identity_answer(&consensus), &plain, piece, Inflating::Not);
            assert_eq!(identity, per_document, "piece {piece}");
        }

        // A document that stops halfway, then the next one on the same inflater.
        let cut = &deflated[0][..deflated[0].len() / 2];
        let mut http = HttpResponse::new(Decode::Inflate(&mut shared));
        let mut partial = 0;
        for chunk in cut.chunks(498) {
            http.feed(chunk, &mut |body| {
                partial += body.len();
                Ok(())
            })
            .unwrap();
        }
        assert!(partial > 0 && partial < batches[0].len());
        drop(http);
        let body = feed_all(
            &mut HttpResponse::new(Decode::Inflate(&mut shared)),
            &deflated[1],
        )
        .unwrap();
        assert_eq!(body, batches[1].as_bytes());
    }

    fn http_deflate(body: &[u8]) -> Vec<u8> {
        let mut wire = b"HTTP/1.0 200 OK\r\nContent-Encoding: deflate\r\n\r\n".to_vec();
        wire.extend_from_slice(body);
        wire
    }

    /// Two microdescriptor batches as a directory cache sent them (2 KB window).
    const SMALL_WINDOW_ANSWERS: [&[u8]; 2] = [
        include_bytes!("../tests/data/microdescs-2k-window-0.z"),
        include_bytes!("../tests/data/microdescs-2k-window-1.z"),
    ];

    /// The small inflater decodes real 2 KB-window answers to exactly what the 32 KB one
    /// does, at any chunking, one inflater reused for both documents, and every
    /// microdescriptor in them parses.
    #[test]
    fn the_small_inflater_matches_the_large_one_on_real_answers() {
        let mut small = SmallInflater::try_new().unwrap();
        let mut large = Inflater::try_new().unwrap();
        for piece in [1usize, 97, 498, 2048] {
            for answer in SMALL_WINDOW_ANSWERS {
                assert_eq!(answer[0], 0x38, "a 2 KB window");
                let wire = http_deflate(answer);
                let mut by_small = Vec::new();
                let mut http = HttpResponse::new(Decode::Small(&mut small));
                for chunk in wire.chunks(piece) {
                    http.feed(chunk, &mut |b| {
                        by_small.extend_from_slice(b);
                        Ok(())
                    })
                    .unwrap();
                }
                let by_large =
                    feed_all(&mut HttpResponse::new(Decode::Inflate(&mut large)), &wire).unwrap();
                assert!(by_small.len() > 40_000, "piece {piece}: {}", by_small.len());
                assert_eq!(by_small, by_large, "piece {piece}");
                let mut parser = MicrodescParser::new();
                let mut n = 0;
                parser.feed(&by_small, &mut |md| {
                    assert!(md.ntor_key.is_some() && md.ed_id.is_some());
                    n += 1;
                });
                parser.finish(&mut |_| n += 1);
                assert_eq!(n, 90);
            }
        }
    }

    /// A 32 KB-window answer (what miniz_oxide and Tor's consensus use) is refused at its
    /// first byte, before anything reaches the sink, so the document can be fetched again
    /// uncompressed; the same inflater then decodes a small-window answer as if new.
    #[test]
    fn the_small_inflater_refuses_a_large_window_at_the_header() {
        let text = b"onion-key\nntor-onion-key AAAA\n".repeat(400);
        let large = miniz_oxide::deflate::compress_to_vec_zlib(&text, 6);
        assert_eq!(large[0] >> 4, 7, "a 32 KB window");
        let mut small = SmallInflater::try_new().unwrap();
        let mut got = 0;
        let mut http = HttpResponse::new(Decode::Small(&mut small));
        let err = http
            .feed(&http_deflate(&large), &mut |b| {
                got += b.len();
                Ok(())
            })
            .unwrap_err();
        assert_eq!(err, WINDOW_TOO_LARGE);
        assert_eq!(got, 0);
        drop(http);
        let wire = http_deflate(SMALL_WINDOW_ANSWERS[0]);
        let body = feed_all(&mut HttpResponse::new(Decode::Small(&mut small)), &wire).unwrap();
        assert!(body.starts_with(b"onion-key\n"));
    }

    /// The request offers deflate exactly when an inflater will take the answer; without
    /// one a compressed answer is refused.
    #[test]
    fn deflate_is_offered_exactly_when_there_is_an_inflater() {
        let (request, response) = exchange("/tor/keys/all", Decode::Identity).unwrap();
        assert!(!request.contains("deflate"));
        assert!(!response.decode.as_ref().unwrap().offers_deflate());
        let mut small = SmallInflater::try_new().unwrap();
        let (request, _) = exchange("/tor/keys/all", Decode::Small(&mut small)).unwrap();
        assert!(request.contains("Accept-Encoding: deflate, identity"));
        let mut large = Inflater::try_new().unwrap();
        let (request, _) = exchange("/tor/keys/all", Decode::Inflate(&mut large)).unwrap();
        assert!(request.contains("Accept-Encoding: deflate, identity"));
    }

    /// The small inflater checks the stream's Adler-32: a document whose checksum does not
    /// match is an error, not a body.
    #[test]
    fn the_small_inflater_checks_the_checksum() {
        let mut bad = SMALL_WINDOW_ANSWERS[0].to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let mut small = SmallInflater::try_new().unwrap();
        let r = feed_all(
            &mut HttpResponse::new(Decode::Small(&mut small)),
            &http_deflate(&bad),
        );
        assert_eq!(r.err(), Some(Error::Parse("deflate")));
    }

    /// `try_box_zeroed` takes an all-zero `DecompressorOxide` and `InflateState` as valid,
    /// which holds for miniz_oxide 0.8.9: zeroed and reset, each decodes exactly as one built
    /// the ordinary way. A different version fails here until someone has checked the
    /// assumption against its source (every field a number, an array of numbers, or an enum
    /// whose zero is a variant) and updated the version below.
    #[test]
    fn zeroed_decoders_are_still_valid_for_this_miniz_oxide() {
        let lock = include_str!("../../../Cargo.lock");
        assert!(
            lock.contains("name = \"miniz_oxide\"\nversion = \"0.8.9\""),
            "miniz_oxide changed: re-check try_box_zeroed against its source"
        );
        let wire = http_deflate(SMALL_WINDOW_ANSWERS[1]);
        let mut zeroed = SmallInflater::try_new().unwrap();
        let by_zeroed =
            feed_all(&mut HttpResponse::new(Decode::Small(&mut zeroed)), &wire).unwrap();
        let mut built = SmallInflater {
            decoder: Box::default(),
            ring: vec![0; SMALL_WINDOW],
            pos: 0,
            header_checked: false,
            done: false,
        };
        let by_built = feed_all(&mut HttpResponse::new(Decode::Small(&mut built)), &wire).unwrap();
        assert_eq!(by_zeroed, by_built);
        let mut large = Inflater::try_new().unwrap();
        let mut fresh = Inflater {
            state: InflateState::new_boxed(miniz_oxide::DataFormat::Zlib),
            out: vec![0; INFLATE_OUT],
            heavy: None,
        };
        assert_eq!(
            feed_all(&mut HttpResponse::new(Decode::Inflate(&mut large)), &wire).unwrap(),
            feed_all(&mut HttpResponse::new(Decode::Inflate(&mut fresh)), &wire).unwrap()
        );
    }

    /// The inflaters are allocated fallibly: refused, they are an error, not an abort.
    #[test]
    fn inflaters_that_cannot_be_had_are_errors() {
        let _limit = crate::util::fail_allocations_above(8 * 1024);
        assert_eq!(SmallInflater::try_new().err(), Some(OUT_OF_MEMORY));
        assert_eq!(Inflater::try_new().err(), Some(OUT_OF_MEMORY));
    }

    /// A consensus older than the one in hand is refused at its `valid-after` line, and so is
    /// an equal one unless allowed; nothing after the header is parsed.
    #[test]
    fn an_older_consensus_is_refused_at_its_header() {
        let head = "network-status-version 3 microdesc\nvalid-after 2026-11-27 15:00:00\nr relayA AAAAAAAAAAAAAAAAAAAAAAAAAAA 2026-11-27 01:02:03 10.1.2.3 9001 0\n";
        let at = 1_795_791_600;
        for (floor, allow_equal, refused) in [
            (at + 3600, false, true),
            (at, false, true),
            (at, true, false),
            (at - 3600, false, false),
        ] {
            let mut parser = ConsensusParser::new().newer_than(floor, allow_equal);
            let mut routers = 0;
            let r = parser.feed(head.as_bytes(), &mut |_| routers += 1);
            assert_eq!(r.is_err(), refused, "floor {floor} equal {allow_equal}");
            if refused {
                assert_eq!(r.unwrap_err(), NOT_NEWER);
                assert_eq!(parser.meta.valid_after, 0);
            }
        }
    }

    #[test]
    fn microdescs_split_and_hash_at_any_chunking() {
        let md1 = "onion-key\nntor-onion-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nfamily $ABC $DEF onion-key-lookalike\nid ed25519 AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\n";
        let md2 = "onion-key\nonion-keyX not a start\nntor-onion-key AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI\n";
        let text = format!("{md1}{md2}");
        for chunk in [1usize, 2, 5, 9, 10, 11, 64, 1000] {
            let mut parser = MicrodescParser::new();
            let mut out = Vec::new();
            for piece in text.as_bytes().chunks(chunk) {
                parser.feed(piece, &mut |md| out.push(md));
            }
            parser.finish(&mut |md| out.push(md));
            assert_eq!(out.len(), 2, "chunk {chunk}");
            assert_eq!(out[0].digest, sha256(&[md1.as_bytes()]), "chunk {chunk}");
            assert_eq!(out[1].digest, sha256(&[md2.as_bytes()]), "chunk {chunk}");
            assert_eq!(out[0].ntor_key, Some([0u8; 32]));
            assert_eq!(out[0].ed_id, Some([1u8; 32]));
            assert_eq!(out[1].ntor_key, Some([2u8; 32]));
            assert_eq!(out[1].ed_id, None);
        }
    }

    #[test]
    fn consensus_parser_hashes_the_signed_part_and_reads_routers() {
        let signed = "network-status-version 3 microdesc\n\
valid-after 2026-11-27 15:00:00\n\
fresh-until 2026-11-27 16:00:00\n\
valid-until 2026-11-27 18:00:00\n\
params hsdir_interval=1440 other=3\n\
shared-rand-previous-value 9 AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n\
shared-rand-current-value 9 AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\n\
r relayA AAAAAAAAAAAAAAAAAAAAAAAAAAA 2026-11-27 01:02:03 10.1.2.3 9001 0\n\
m AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM\n\
s Fast Guard HSDir Running Stable V2Dir Valid\n\
w Bandwidth=1234\n\
r relayB AQEBAQEBAQEBAQEBAQEBAQEBAQE 2026-11-27 01:02:03 10.9.8.7 443 0\n\
m BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ\n\
s Exit Running Valid\n\
w Bandwidth=7 Unmeasured=1\n\
directory-footer\n\
bandwidth-weights Wbd=0\n\
directory-signature ";
        let tail = "sha256 0232AF901C31A04EE9848595AF9BB7620D4C5B2E 1111111111111111111111111111111111111111\n\
-----BEGIN SIGNATURE-----\nAAEC\n-----END SIGNATURE-----\n\
directory-signature sha256 23D15D965BC35114467363C165C4F724B64B4F66 2222222222222222222222222222222222222222\n\
-----BEGIN SIGNATURE-----\nAwQF\n-----END SIGNATURE-----\n";
        let text = format!("{signed}{tail}");
        for chunk in [1usize, 3, 17, 4096] {
            let mut parser = ConsensusParser::new();
            let mut routers = Vec::new();
            for piece in text.as_bytes().chunks(chunk) {
                parser
                    .feed(piece, &mut |r| routers.push(r.clone()))
                    .unwrap();
            }
            assert_eq!(
                parser.signed_digest(),
                Some(sha256(&[signed.as_bytes()])),
                "chunk {chunk}"
            );
            assert_eq!(routers.len(), 2);
            assert_eq!(routers[0].addr, "10.1.2.3:9001".parse().unwrap());
            assert_eq!(routers[0].md_digest, [3u8; 32]);
            assert_eq!(routers[0].bandwidth, 1234);
            assert!(routers[0].flags & flag::HSDIR != 0 && routers[0].flags & flag::EXIT == 0);
            assert_eq!(routers[1].rsa_id, [1u8; 20]);
            assert_eq!(routers[1].flags, flag::EXIT | flag::RUNNING | flag::VALID);
            assert_eq!(parser.meta.valid_after, 1_795_791_600);
            assert_eq!(parser.meta.srv_current, Some([2u8; 32]));
            assert_eq!(parser.meta.srv_previous, Some([1u8; 32]));
            assert_eq!(parser.signatures.len(), 2);
            assert_eq!(parser.signatures[0].signature, vec![0, 1, 2]);
            assert_eq!(parser.signatures[1].signature, vec![3, 4, 5]);
            let record = routers[0].to_record();
            assert_eq!(
                RouterEntry::from_record(&record).md_digest,
                routers[0].md_digest
            );
        }
    }
}
