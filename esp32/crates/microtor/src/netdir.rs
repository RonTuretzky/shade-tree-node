//! The network view: fetch and verify a consensus, pick a guard and a small relay pool, and
//! locate hidden-service directories on the hash ring.
//!
//! A full Tor client keeps every relay in memory. This one keeps about thirty. The consensus is
//! parsed as a stream; relays that carry the HSDir flag are written to scratch storage (flash
//! on the device) so their microdescriptors can be fetched in a second pass, and only the ring
//! positions that matter are remembered.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::circuit::{Circuit, RelayInfo};
use crate::crypto::{rand_unit, sha256, sha3_256};
use crate::dir::{
    dir_get_with, flag, verify_consensus, AuthCert, AuthCertParser, ConsensusMeta, ConsensusParser,
    Inflater, Microdesc, MicrodescParser, RouterEntry, ROUTER_RECORD_LEN,
};
use crate::util::b64_encode;
use crate::{Error, Result};

/// Microdescriptors requested per directory fetch (Tor serves up to 92).
const MD_BATCH: usize = 90;
const GUARD_CANDIDATES: usize = 8;
const POOL_SIZE: usize = 24;

// ---------------------------------------------------------------------------------------------
// Clock

static CLOCK_BASE: std::sync::Mutex<Option<(u64, Instant)>> = std::sync::Mutex::new(None);

/// Unix time. Uses the system clock unless [`set_clock`] installed a network-derived time
/// (a device with no RTC and no SNTP learns the time from a relay's NETINFO cell).
pub fn now_unix() -> u64 {
    if let Some((base, at)) = *CLOCK_BASE.lock().unwrap() {
        return base + at.elapsed().as_secs();
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn set_clock(unix: u64) {
    *CLOCK_BASE.lock().unwrap() = Some((unix, Instant::now()));
}

/// Whether the system clock looks set at all (after 2025-01-01).
pub fn clock_is_plausible() -> bool {
    now_unix() > 1_735_689_600
}

// ---------------------------------------------------------------------------------------------
// Scratch storage

/// Append-only record storage that survives one directory refresh. RAM on a host, a raw flash
/// partition on the device.
pub trait Scratch {
    /// Discard everything.
    fn reset(&mut self) -> Result<()>;
    fn append(&mut self, record: &[u8]) -> Result<()>;
    /// Make appended records readable (flush any write buffer).
    fn seal(&mut self) -> Result<()>;
    fn read(&mut self, offset: usize, buf: &mut [u8]) -> Result<()>;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Default)]
pub struct MemScratch(Vec<u8>);

impl Scratch for MemScratch {
    fn reset(&mut self) -> Result<()> {
        self.0.clear();
        Ok(())
    }
    fn append(&mut self, record: &[u8]) -> Result<()> {
        self.0.extend_from_slice(record);
        Ok(())
    }
    fn seal(&mut self) -> Result<()> {
        Ok(())
    }
    fn read(&mut self, offset: usize, buf: &mut [u8]) -> Result<()> {
        let src = self
            .0
            .get(offset..offset + buf.len())
            .ok_or(Error::Parse("scratch read out of range"))?;
        buf.copy_from_slice(src);
        Ok(())
    }
    fn len(&self) -> usize {
        self.0.len()
    }
}

// ---------------------------------------------------------------------------------------------
// Onion-service time periods and the HSDir ring

/// The two (time period, shared random value) pairs a service publishes under at any moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HsPeriods {
    /// Time period length in minutes.
    pub length: u64,
    /// `[first descriptor, second descriptor]`: period number and SRV.
    pub pairs: [(u64, [u8; 32]); 2],
    /// Which pair a client uses to fetch right now.
    pub fetch: usize,
}

fn disaster_srv(length: u64, period: u64) -> [u8; 32] {
    sha3_256(&[
        b"shared-random-disaster",
        &length.to_be_bytes(),
        &period.to_be_bytes(),
    ])
}

impl ConsensusMeta {
    /// rend-spec-v3 2.2.1 and 2.2.4: periods rotate at 12:00 UTC, shared random values at
    /// 00:00 UTC, and which pair is "current" depends on which rotation came last.
    pub fn hs_periods(&self) -> HsPeriods {
        let length = self.hsdir_interval;
        // Time periods are offset by twelve voting rounds (twelve hours).
        let offset_minutes = 12 * 60;
        let period_of = |unix: u64| (unix / 60).saturating_sub(offset_minutes) / length;
        let now_period = period_of(self.valid_after);
        let srv_start = self.valid_after - self.valid_after % 86_400;
        let next_period_start = (period_of(srv_start) + 1) * length * 60 + offset_minutes * 60;
        let between_srv_and_period =
            self.valid_after >= srv_start && self.valid_after < next_period_start;
        let (first, second, fetch) = if between_srv_and_period {
            (now_period, now_period + 1, 0)
        } else {
            (now_period.saturating_sub(1), now_period, 1)
        };
        HsPeriods {
            length,
            pairs: [
                (
                    first,
                    self.srv_previous
                        .unwrap_or_else(|| disaster_srv(length, first)),
                ),
                (
                    second,
                    self.srv_current
                        .unwrap_or_else(|| disaster_srv(length, second)),
                ),
            ],
            fetch,
        }
    }
}

/// Where on the ring a descriptor for `blinded_key` is stored (`replica` counts from 1).
pub fn hs_service_index(blinded_key: &[u8; 32], replica: u8, period: u64, length: u64) -> [u8; 32] {
    sha3_256(&[
        b"store-at-idx",
        blinded_key,
        &u64::from(replica).to_be_bytes(),
        &length.to_be_bytes(),
        &period.to_be_bytes(),
    ])
}

fn hs_relay_index(ed_id: &[u8; 32], srv: &[u8; 32], period: u64, length: u64) -> [u8; 32] {
    sha3_256(&[
        b"node-idx",
        ed_id,
        srv,
        &period.to_be_bytes(),
        &length.to_be_bytes(),
    ])
}

/// `a - b` modulo 2^256, big-endian: how far clockwise `a` is from `b`.
fn ring_distance(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(a[i]) - i16::from(b[i]) - borrow;
        out[i] = d.rem_euclid(256) as u8;
        borrow = i16::from(d < 0);
    }
    out
}

/// A question for the ring: which directories follow `target`?
pub struct RingQuery {
    /// Index into [`HsPeriods::pairs`].
    pub pair: usize,
    pub target: [u8; 32],
    pub keep: usize,
    found: Vec<([u8; 32], RelayInfo)>,
}

impl RingQuery {
    pub fn new(pair: usize, target: [u8; 32], keep: usize) -> Self {
        Self {
            pair,
            target,
            keep,
            found: Vec::with_capacity(keep + 1),
        }
    }

    fn offer(&mut self, index: &[u8; 32], relay: &RelayInfo) {
        let distance = ring_distance(index, &self.target);
        if self.found.len() == self.keep && distance >= self.found[self.keep - 1].0 {
            return;
        }
        let pos = self.found.partition_point(|(d, _)| *d < distance);
        self.found.insert(pos, (distance, relay.clone()));
        self.found.truncate(self.keep);
    }

    /// The directories responsible for the target, nearest first.
    pub fn relays(&self) -> impl Iterator<Item = &RelayInfo> {
        self.found.iter().map(|(_, r)| r)
    }
}

// ---------------------------------------------------------------------------------------------
// Relay selection

/// Weighted sampling without replacement (Efraimidis-Spirakis): keep the `k` largest
/// `ln(u) / weight`.
struct Reservoir {
    k: usize,
    items: Vec<(f64, RouterEntry)>,
}

impl Reservoir {
    fn new(k: usize) -> Self {
        Self {
            k,
            items: Vec::with_capacity(k),
        }
    }

    fn offer(&mut self, unit: f64, entry: &RouterEntry) {
        let weight = f64::from(entry.bandwidth.max(1));
        let key = unit.ln() / weight;
        if self.items.len() < self.k {
            self.items.push((key, entry.clone()));
        } else if let Some(min) = self
            .items
            .iter_mut()
            .min_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(core::cmp::Ordering::Equal))
        {
            if key > min.0 {
                *min = (key, entry.clone());
            }
        }
    }

    fn into_sorted(mut self) -> Vec<RouterEntry> {
        self.items
            .sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(core::cmp::Ordering::Equal));
        self.items.into_iter().map(|(_, e)| e).collect()
    }
}

fn has(flags: u16, wanted: u16) -> bool {
    flags & wanted == wanted
}

const GUARD_FLAGS: u16 =
    flag::GUARD | flag::FAST | flag::STABLE | flag::RUNNING | flag::VALID | flag::V2DIR;
const POOL_FLAGS: u16 = flag::FAST | flag::STABLE | flag::RUNNING | flag::VALID;
const HSDIR_FLAGS: u16 = flag::HSDIR | flag::RUNNING | flag::VALID;

#[derive(Clone, Debug)]
pub struct Relay {
    pub info: RelayInfo,
    pub flags: u16,
}

/// What the client remembers of a consensus.
pub struct NetDir {
    pub meta: ConsensusMeta,
    /// Guard candidates in preference order. The order is a keyed function of the relay
    /// identity, so a device keeps choosing the same guard across refreshes.
    pub guards: Vec<RelayInfo>,
    /// A bandwidth-weighted sample of stable, fast relays for middle hops and
    /// introduction points.
    pub pool: Vec<Relay>,
    pub hsdirs: u32,
    pub fetched: Instant,
    pub wire_bytes: usize,
}

impl NetDir {
    /// A random pool relay that is not one of `exclude` and not in the same /16 as any.
    pub fn pick(&self, exclude: &[&RelayInfo]) -> Result<RelayInfo> {
        let ok = |r: &&Relay| {
            exclude.iter().all(|e| {
                e.rsa_id != r.info.rsa_id
                    && e.addr.ip().octets()[..2] != r.info.addr.ip().octets()[..2]
            })
        };
        let candidates: Vec<&Relay> = self.pool.iter().filter(ok).collect();
        if candidates.is_empty() {
            return Err(Error::Unavailable("no usable relay in the pool"));
        }
        let i = (crate::crypto::rand_u32() as usize) % candidates.len();
        Ok(candidates[i].info.clone())
    }

    /// Past `fresh-until`: time to fetch the next consensus.
    pub fn is_stale(&self) -> bool {
        now_unix() > self.meta.fresh_until
    }
}

/// The request path for some microdescriptors, written into `path` (cleared first). One path
/// is reused for every batch of a refresh: 4 KB for 90 digests, allocated once.
fn md_path_into<'a>(path: &mut String, digests: impl Iterator<Item = &'a [u8; 32]>) {
    path.clear();
    path.push_str("/tor/micro/d/");
    for (i, d) in digests.enumerate() {
        if i > 0 {
            path.push('-');
        }
        path.push_str(&b64_encode(d, false));
    }
}

async fn fetch_microdescs(
    circ: &Circuit,
    path: &str,
    inflater: Option<&mut Inflater>,
    on_md: &mut dyn FnMut(Microdesc),
) -> Result<usize> {
    let mut parser = MicrodescParser::new();
    let bytes = dir_get_with(circ, path, inflater, &mut |chunk| {
        parser.feed(chunk, on_md);
        Ok(())
    })
    .await?;
    parser.finish(on_md);
    Ok(bytes)
}

/// Free heap, and the largest block, a directory document needs besides the inflater: the
/// stream's receive buffer (up to 8 KB in one piece: a loop turn reads at most sixteen
/// cells), the 2 KB read buffer, the request path (4 KB for a microdescriptor batch), the
/// parser's line and the response head.
const DOCUMENT_FREE: usize = 24 * 1024;
const DOCUMENT_BLOCK: usize = 12 * 1024;
/// How long a document waits for that memory before the refresh gives up and is retried
/// later. Busy tunnels give memory back within a second or two as their buffers drain.
const DOCUMENT_WAIT: Duration = Duration::from_secs(5);
/// Between two documents, tunnels that moved data this recently are busy: a download has
/// started beside the refresh.
const DOCUMENT_QUIET: Duration = Duration::from_secs(5);
/// How long an uncompressed refresh waits between two documents for busy tunnels before it
/// goes on anyway.
const DOCUMENT_PATIENCE: Duration = Duration::from_secs(30 * 60);

/// Wait, briefly, until the next document's memory is there (see [`DOCUMENT_FREE`]). Every
/// allocation a document makes is a few kilobytes at most, so checking before each one keeps
/// the refresh from being the allocation that fails; a refresh that cannot have its memory
/// fails here, before allocating, and is tried again later.
async fn room_for_document() -> Result<()> {
    let started = Instant::now();
    loop {
        let free = crate::rt::free_heap().unwrap_or(usize::MAX);
        let largest = crate::rt::largest_free().unwrap_or(usize::MAX);
        if free >= DOCUMENT_FREE && largest >= DOCUMENT_BLOCK {
            return Ok(());
        }
        if started.elapsed() >= DOCUMENT_WAIT {
            log::info!(
                "directory fetch short of memory: {free} bytes free, largest block {largest}"
            );
            return Err(Error::Unavailable("short of memory for a directory fetch"));
        }
        crate::rt::sleep(Duration::from_millis(100)).await;
    }
}

/// Whether a refresh lets its inflater go before the next document, and why. It holds 45 KB
/// of a heap that is about 108 KB free at idle; on the board a client that arrived during a
/// compressed refresh took the rest, and the next allocation restarted the node. So it goes
/// as soon as anything else wants memory: a proof check waiting for the heavy slot (a client
/// has arrived), tunnels moving data, or less room than the next document needs.
fn inflater_must_go(
    free: usize,
    largest: usize,
    tunnels_busy: bool,
    proof_waiting: bool,
) -> Option<&'static str> {
    if proof_waiting {
        Some("a proof check is waiting")
    } else if tunnels_busy {
        Some("tunnels are moving data")
    } else if free < DOCUMENT_FREE || largest < DOCUMENT_BLOCK {
        Some("memory is short")
    } else {
        None
    }
}

/// Let go of the inflater between two documents when something else wants the memory (see
/// [`inflater_must_go`]).
fn shed_inflater(inflater: &mut Option<Inflater>) {
    if inflater.is_none() {
        return;
    }
    let free = crate::rt::free_heap().unwrap_or(usize::MAX);
    let largest = crate::rt::largest_free().unwrap_or(usize::MAX);
    let why = inflater_must_go(
        free,
        largest,
        crate::rt::tunnel_traffic_within(DOCUMENT_QUIET),
        crate::rt::heavy_wanted(),
    );
    if let Some(why) = why {
        log::info!(
            "directory fetch: letting the inflater go ({why}; {free} bytes free, largest block {largest}), the rest uncompressed"
        );
        *inflater = None;
    }
}

/// What a refresh holds while it fetches, given back as it goes.
#[derive(Default)]
pub struct DirTurn {
    /// The inflater, while there is one (see [`fetch_netdir`]).
    pub inflater: Option<Inflater>,
    /// The background-job slot, if the caller took it. Without an inflater the refresh gives
    /// it to a job waiting for it between two documents and takes it back afterwards (see
    /// [`crate::rt::give_way`]): an uncompressed refresh takes minutes, and a chain read that
    /// waited that long would let the accepted roots go stale. With the inflater held it does
    /// not: the job would find 43 KB less than it reckons on.
    pub background: Option<crate::rt::Background>,
    /// Give the guard link back to tunnels: stop the consensus download as soon as a tunnel
    /// moves data (see [`TUNNELS_BUSY`]), and wait between documents while they do. Without it
    /// the refresh only waits between documents, for [`DOCUMENT_PATIENCE`] at most.
    pub yield_to_tunnels: bool,
}

/// Why a refresh that gives way to tunnels stopped: a tunnel moved data while the consensus
/// was arriving. Directory cells and a download's cells share the one link to the guard, the
/// guard sends the directory's as fast as the link takes them, and the client's SENDMEs wait
/// behind them: on the board a 10 MB download that started while an uncompressed consensus
/// arrived moved 6 KB/s until it was in, then 110 KB/s, and the client gave up at 180 s. A
/// microdescriptor batch takes a second or two and is let finish; the consensus takes two
/// minutes uncompressed, so the refresh stops and is tried again once the tunnels are quiet.
pub const TUNNELS_BUSY: Error = Error::Unavailable("directory fetch stopped for busy tunnels");

/// Tunnels that moved data this recently stop a consensus download that yields to them.
const TUNNELS_BUSY_WINDOW: Duration = Duration::from_secs(2);

impl DirTurn {
    /// Give the background slot to a job waiting for it, if there is one and no inflater is
    /// held.
    async fn give_way(&mut self) {
        if self.inflater.is_none() && crate::rt::background_wanted() {
            if let Some(turn) = self.background.take() {
                let paused = Instant::now();
                self.background = Some(crate::rt::give_way(turn).await);
                log::info!(
                    "directory fetch: gave way to another background job for {} ms",
                    paused.elapsed().as_millis()
                );
            }
        }
    }

    /// Between two documents: let the inflater go if something else wants the memory, wait
    /// while tunnels move data (for [`DOCUMENT_PATIENCE`] at most: a refresh beside a
    /// download slows it to a crawl and both run the heap low), giving way to waiting jobs
    /// meanwhile, then wait for the next document's memory. What the next document allocates
    /// first comes right after this, with no wait in between.
    async fn between_documents(&mut self) -> Result<()> {
        shed_inflater(&mut self.inflater);
        let waiting = Instant::now();
        let mut logged = false;
        while crate::rt::tunnel_traffic_within(DOCUMENT_QUIET)
            && (self.yield_to_tunnels || waiting.elapsed() < DOCUMENT_PATIENCE)
        {
            if !logged {
                log::info!("directory fetch: waiting for tunnels to go quiet");
                logged = true;
            }
            self.give_way().await;
            crate::rt::sleep(Duration::from_millis(500)).await;
        }
        if logged {
            log::info!(
                "directory fetch: went on after {} s",
                waiting.elapsed().as_secs()
            );
        }
        self.give_way().await;
        room_for_document().await
    }
}

fn complete(entry: &RouterEntry, md: &Microdesc) -> Option<RelayInfo> {
    Some(RelayInfo {
        rsa_id: entry.rsa_id,
        ed_id: Some(md.ed_id?),
        ntor_key: md.ntor_key?,
        addr: entry.addr,
    })
}

/// Fetch authority certificates over `circ`, inflating with `inflater` if there is one.
pub async fn fetch_certs(circ: &Circuit, inflater: Option<&mut Inflater>) -> Result<Vec<AuthCert>> {
    room_for_document().await?;
    let mut parser = AuthCertParser::new(now_unix());
    dir_get_with(circ, "/tor/keys/all", inflater, &mut |chunk| {
        parser.feed(chunk)
    })
    .await?;
    if parser.certs.len() <= crate::bootstrap_data::AUTHORITIES.len() / 2 {
        return Err(Error::Proto("too few valid authority certificates"));
    }
    log::info!("{} authority certificates verified", parser.certs.len());
    Ok(parser.certs)
}

/// Download and verify a consensus over the directory circuit `circ`, sample relays, and
/// answer the ring queries that `make_queries` builds once the consensus header is known.
///
/// Every document is inflated with the turn's inflater while there is one, the same one for
/// all of them; it may be let go between two documents (see [`inflater_must_go`]), and
/// without one the documents are fetched uncompressed, four times the bytes on the wire and
/// nothing larger than a few kilobytes in memory. The caller takes the heavy-job slot for the
/// inflater if it wants one (see [`Inflater::hold`]); nothing here waits for it.
pub async fn fetch_netdir(
    circ: &Circuit,
    certs: &[AuthCert],
    scratch: &mut dyn Scratch,
    guard_seed: &[u8; 32],
    make_queries: &mut dyn FnMut(&ConsensusMeta) -> Vec<RingQuery>,
    turn: &mut DirTurn,
) -> Result<(NetDir, Vec<RingQuery>)> {
    let started = Instant::now();
    scratch.reset()?;
    let mut parser = ConsensusParser::new();
    let mut guards = Reservoir::new(GUARD_CANDIDATES);
    let mut pool = Reservoir::new(POOL_SIZE);
    let mut hsdirs = 0u32;
    let mut scratch_error = None;

    room_for_document().await?;
    let yield_to_tunnels = turn.yield_to_tunnels;
    let mut wire_bytes = dir_get_with(
        circ,
        "/tor/status-vote/current/consensus-microdesc",
        turn.inflater.as_mut(),
        &mut |chunk| {
            if yield_to_tunnels && crate::rt::tunnel_traffic_within(TUNNELS_BUSY_WINDOW) {
                return Err(TUNNELS_BUSY);
            }
            parser.feed(chunk, &mut |entry| {
                if has(entry.flags, GUARD_FLAGS) {
                    // A fixed pseudo-random draw per relay keeps the guard choice stable.
                    let h = sha256(&[guard_seed, &entry.rsa_id]);
                    let draw = u64::from_be_bytes(h[..8].try_into().unwrap()) >> 11;
                    guards.offer((draw as f64 + 1.0) / (1u64 << 53) as f64, entry);
                }
                if has(entry.flags, POOL_FLAGS) {
                    pool.offer(rand_unit(), entry);
                }
                if has(entry.flags, HSDIR_FLAGS) {
                    hsdirs += 1;
                    if let Err(e) = scratch.append(&entry.to_record()) {
                        scratch_error.get_or_insert(e);
                    }
                }
            })
        },
    )
    .await?;
    if let Some(e) = scratch_error {
        return Err(e);
    }
    scratch.seal()?;
    verify_consensus(&parser, certs, now_unix())?;
    let meta = parser.meta.clone();
    drop(parser);
    log::info!(
        "consensus valid-after {} with {} relays, {} hsdirs ({} KB on the wire, {}, {:?})",
        meta.valid_after,
        meta.relays,
        hsdirs,
        wire_bytes / 1024,
        if turn.inflater.is_some() {
            "deflate"
        } else {
            "uncompressed"
        },
        started.elapsed()
    );

    // Microdescriptors for the sampled relays: ntor keys and ed25519 identities. What both
    // microdescriptor passes keep (the sample, one request path, one batch of records) is
    // allocated here, right after the memory check, with no wait in between.
    turn.between_documents().await?;
    let guard_entries = guards.into_sorted();
    let guard_count = guard_entries.len();
    let mut sampled: Vec<(RouterEntry, Option<RelayInfo>)> = guard_entries
        .into_iter()
        .chain(pool.into_sorted())
        .map(|e| (e, None))
        .collect();
    let mut batch: Vec<RouterEntry> = Vec::with_capacity(MD_BATCH);
    let mut path = String::with_capacity(14 + MD_BATCH * 44);
    for at in (0..sampled.len()).step_by(MD_BATCH) {
        let end = (at + MD_BATCH).min(sampled.len());
        md_path_into(
            &mut path,
            sampled[at..end].iter().map(|(e, _)| &e.md_digest),
        );
        turn.between_documents().await?;
        wire_bytes += fetch_microdescs(circ, &path, turn.inflater.as_mut(), &mut |md| {
            for (entry, info) in sampled.iter_mut().filter(|(e, _)| e.md_digest == md.digest) {
                *info = complete(entry, &md);
            }
        })
        .await?;
    }
    let mut sampled = sampled.into_iter();
    let guards: Vec<RelayInfo> = sampled
        .by_ref()
        .take(guard_count)
        .filter_map(|(_, info)| info)
        .collect();
    let pool: Vec<Relay> = sampled
        .filter_map(|(entry, info)| {
            Some(Relay {
                info: info?,
                flags: entry.flags,
            })
        })
        .collect();
    if guards.is_empty() || pool.len() < 3 {
        return Err(Error::Unavailable("consensus sample is too small"));
    }

    // Second pass: every HSDir's ed25519 identity, to place it on the ring.
    let periods = meta.hs_periods();
    let mut queries = make_queries(&meta);
    let mut placed = 0u32;
    if !queries.is_empty() {
        let total = scratch.len() / ROUTER_RECORD_LEN;
        let mut at = 0;
        while at < total {
            batch.clear();
            while at < total && batch.len() < MD_BATCH {
                let mut record = [0u8; ROUTER_RECORD_LEN];
                scratch.read(at * ROUTER_RECORD_LEN, &mut record)?;
                batch.push(RouterEntry::from_record(&record));
                at += 1;
            }
            md_path_into(&mut path, batch.iter().map(|e| &e.md_digest));
            turn.between_documents().await?;
            wire_bytes += fetch_microdescs(circ, &path, turn.inflater.as_mut(), &mut |md| {
                let Some(entry) = batch.iter().find(|e| e.md_digest == md.digest) else {
                    return;
                };
                let Some(info) = complete(entry, &md) else {
                    return;
                };
                let ed_id = info.ed_id.unwrap_or_default();
                placed += 1;
                let index: [[u8; 32]; 2] = [0, 1].map(|i| {
                    hs_relay_index(
                        &ed_id,
                        &periods.pairs[i].1,
                        periods.pairs[i].0,
                        periods.length,
                    )
                });
                for q in queries.iter_mut() {
                    q.offer(&index[q.pair], &info);
                }
            })
            .await?;
        }
    }
    log::info!(
        "network view ready: {} guard candidates, {} pool relays, {} of {} hsdirs placed, {} KB total, {:?}",
        guards.len(),
        pool.len(),
        placed,
        hsdirs,
        wire_bytes / 1024,
        started.elapsed()
    );
    Ok((
        NetDir {
            meta,
            guards,
            pool,
            hsdirs,
            fetched: Instant::now(),
            wire_bytes,
        },
        queries,
    ))
}

/// How long to wait before retrying something that failed `attempt` times.
pub fn backoff(attempt: u32) -> Duration {
    Duration::from_secs((2u64 << attempt.min(6)).min(120))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta_at(valid_after: u64) -> ConsensusMeta {
        ConsensusMeta {
            valid_after,
            hsdir_interval: 1440,
            srv_current: Some([2; 32]),
            srv_previous: Some([1; 32]),
            ..Default::default()
        }
    }

    /// rend-spec-v3 2.2.4: at 13:00 a service publishes for the previous and the current
    /// period; at 01:00 for the current and the next.
    #[test]
    fn periods_follow_the_spec_segments() {
        let day = 20_000u64 * 86_400;
        let afternoon = meta_at(day + 13 * 3600).hs_periods();
        // Minutes since the epoch minus the 12-hour offset, in days.
        let period = (day / 60 + 13 * 60 - 720) / 1440;
        assert_eq!(afternoon.pairs[0], (period - 1, [1; 32]));
        assert_eq!(afternoon.pairs[1], (period, [2; 32]));
        assert_eq!(afternoon.fetch, 1);

        let night = meta_at(day + 3600).hs_periods();
        let period = (day / 60 + 60 - 720) / 1440;
        assert_eq!(night.pairs[0], (period, [1; 32]));
        assert_eq!(night.pairs[1], (period + 1, [2; 32]));
        assert_eq!(night.fetch, 0);
    }

    #[test]
    fn ring_keeps_the_nearest_clockwise() {
        let relay = |n: u8| RelayInfo {
            rsa_id: [n; 20],
            ed_id: Some([n; 32]),
            ntor_key: [n; 32],
            addr: "10.0.0.1:9001".parse().unwrap(),
        };
        let mut q = RingQuery::new(0, [0x80; 32], 2);
        for (n, first) in [(1u8, 0x70u8), (2, 0x81), (3, 0xf0), (4, 0x90), (5, 0x10)] {
            let mut index = [0u8; 32];
            index[0] = first;
            q.offer(&index, &relay(n));
        }
        // Clockwise from 0x8080..: 0x81, 0x90, 0xf0, then wrapping to 0x10 and 0x70.
        let got: Vec<u8> = q.relays().map(|r| r.rsa_id[0]).collect();
        assert_eq!(got, vec![2, 4]);
    }

    /// The inflater goes before the next document whenever anything else wants memory, and
    /// a waiting proof check is reason enough on its own.
    #[test]
    fn the_inflater_goes_when_anything_else_wants_memory() {
        let plenty = (60 * 1024, 40 * 1024);
        assert_eq!(inflater_must_go(plenty.0, plenty.1, false, false), None);
        assert_eq!(
            inflater_must_go(plenty.0, plenty.1, false, true),
            Some("a proof check is waiting")
        );
        assert_eq!(
            inflater_must_go(plenty.0, plenty.1, true, false),
            Some("tunnels are moving data")
        );
        // The case that restarted the node: 37 KB free, but in pieces of 11.5 KB at most.
        assert_eq!(
            inflater_must_go(37_564, 11_776, false, false),
            Some("memory is short")
        );
        assert_eq!(
            inflater_must_go(DOCUMENT_FREE - 1, plenty.1, false, false),
            Some("memory is short")
        );
        assert_eq!(
            inflater_must_go(DOCUMENT_FREE, DOCUMENT_BLOCK, false, false),
            None
        );
    }

    /// The microdescriptor request path is the same as before for every batch, written into
    /// one reused string.
    #[test]
    fn one_path_string_serves_every_batch() {
        let digests: Vec<[u8; 32]> = (0..MD_BATCH as u8).map(|n| [n; 32]).collect();
        let mut path = String::with_capacity(14 + MD_BATCH * 44);
        let capacity = path.capacity();
        for batch in [&digests[..], &digests[..3], &digests[5..6]] {
            md_path_into(&mut path, batch.iter());
            let expected = format!(
                "/tor/micro/d/{}",
                batch
                    .iter()
                    .map(|d| b64_encode(d, false))
                    .collect::<Vec<_>>()
                    .join("-")
            );
            assert_eq!(path, expected);
            assert_eq!(path.capacity(), capacity, "the path grew");
        }
        assert_eq!(
            path,
            format!("/tor/micro/d/{}", b64_encode(&[5u8; 32], false))
        );
    }

    #[test]
    fn distance_wraps() {
        let mut a = [0u8; 32];
        a[31] = 1;
        let b = [0xffu8; 32];
        let mut two = [0u8; 32];
        two[31] = 2;
        assert_eq!(ring_distance(&a, &b), two);
    }
}
