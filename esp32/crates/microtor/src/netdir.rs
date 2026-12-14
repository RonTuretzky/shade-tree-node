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
    Decode, Inflater, Microdesc, MicrodescParser, RouterEntry, SmallInflater, ROUTER_RECORD_LEN,
    WINDOW_TOO_LARGE,
};
use crate::util::{b64_encode, try_string, try_vec};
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
    /// Let go of any write buffer, discarding records not yet sealed: the refresh writing
    /// them has ended without sealing (it failed, stopped, or was dropped).
    fn release(&mut self) {}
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

/// Bytes in a flash sector, the unit of erase.
pub const SECTOR: usize = 4096;

/// Raw NOR flash in sectors: a sector is erased before it is written again.
pub trait Sectors {
    /// Bytes in all, a whole number of sectors.
    fn size(&self) -> usize;
    fn erase_sector(&mut self, offset: usize) -> Result<()>;
    fn write(&mut self, offset: usize, data: &[u8]) -> Result<()>;
    fn read(&self, offset: usize, buf: &mut [u8]) -> Result<()>;
}

/// [`Scratch`] on raw flash that spreads its wear. A refresh writes one record per HSDir,
/// about 300 KB, and erases each sector just before it writes it. Starting every refresh at
/// offset 0 erased the first sectors on every attempt, finished or stopped (a refresh stopped
/// by tunnels again and again erased them up to 2,300 times a day). Each refresh starts
/// where the last one stopped instead and wraps round the partition, so every sector is
/// erased about as often as any other: once per 1.5 MB / 300 KB, about five refreshes, here.
pub struct SectorScratch<S: Sectors> {
    flash: S,
    page: Vec<u8>,
    /// Where this refresh's records begin.
    start: usize,
    /// Bytes of them already written to flash.
    flushed: usize,
    /// Sectors erased since boot.
    pub erases: u64,
}

impl<S: Sectors> SectorScratch<S> {
    /// `page`, the one-sector write buffer, is held only while a refresh writes records:
    /// taken (fallibly) when one starts, given back once they are all in flash. From
    /// hudsonhrh's 36292d4; it used to be held from boot, 4 KB less for everything else.
    pub fn new(flash: S) -> Self {
        Self {
            flash,
            page: Vec::new(),
            start: 0,
            flushed: 0,
            erases: 0,
        }
    }

    fn capacity(&self) -> usize {
        self.flash.size() / SECTOR * SECTOR
    }

    /// The flash underneath (for tests that count its erases).
    pub fn flash_mut(&mut self) -> &mut S {
        &mut self.flash
    }

    fn flush(&mut self) -> Result<()> {
        if self.page.is_empty() {
            return Ok(());
        }
        if self.flushed + SECTOR > self.capacity() {
            return Err(Error::Unavailable("scratch partition is full"));
        }
        let at = (self.start + self.flushed) % self.capacity();
        self.flash.erase_sector(at)?;
        self.erases += 1;
        self.flash.write(at, &self.page)?;
        self.flushed += self.page.len();
        self.page.clear();
        Ok(())
    }
}

impl<S: Sectors> Scratch for SectorScratch<S> {
    fn reset(&mut self) -> Result<()> {
        let used = self.flushed.div_ceil(SECTOR) * SECTOR;
        self.start = (self.start + used) % self.capacity().max(SECTOR);
        self.flushed = 0;
        self.page.clear();
        crate::util::try_reserve_exact(&mut self.page, SECTOR)
    }

    fn append(&mut self, record: &[u8]) -> Result<()> {
        let room = SECTOR.saturating_sub(self.page.len());
        crate::util::try_reserve_exact(&mut self.page, room)?;
        // Records are 64 bytes, so a sector always fills exactly.
        self.page.extend_from_slice(record);
        if self.page.len() >= SECTOR {
            self.flush()?;
        }
        Ok(())
    }

    fn seal(&mut self) -> Result<()> {
        self.flush()?;
        // The second pass only reads.
        self.page = Vec::new();
        Ok(())
    }

    fn release(&mut self) {
        self.page = Vec::new();
    }

    fn read(&mut self, offset: usize, buf: &mut [u8]) -> Result<()> {
        let capacity = self.capacity();
        let at = (self.start + offset) % capacity;
        let first = buf.len().min(capacity - at);
        self.flash.read(at, &mut buf[..first])?;
        if first < buf.len() {
            self.flash.read(0, &mut buf[first..])?;
        }
        Ok(())
    }

    fn len(&self) -> usize {
        self.flushed + self.page.len()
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
    /// The consensus's size, decoded: watched against [`CONSENSUS_MAX`].
    pub consensus_bytes: usize,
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

/// Free heap, and the largest block, a directory document needs: the stream's receive buffer
/// (up to 8 KB in one piece: a loop turn reads at most sixteen cells), the 2 KB read buffer,
/// the request path (4 KB for a microdescriptor batch), the parser's line and the response
/// head. Every one of those is allocated fallibly; this check keeps a document from starting
/// when they would fail, and leaves the rest of the node its margin.
pub(crate) const DOCUMENT_FREE: usize = 24 * 1024;
const DOCUMENT_BLOCK: usize = 12 * 1024;
/// How long a document waits for that memory before the refresh gives up and is retried
/// later. Busy tunnels give memory back within a second or two as their buffers drain.
const DOCUMENT_WAIT: Duration = Duration::from_secs(5);
/// Between two documents, a yielding refresh waits while tunnels have carried bulk traffic
/// (see [`crate::rt::BULK_BYTES`]) this recently.
const DOCUMENT_QUIET: Duration = Duration::from_secs(5);
/// The longest a refresh may take, waits included. It runs on the service's task, which
/// publishes nothing meanwhile; past this it fails and is retried later.
pub const REFRESH_DEADLINE: Duration = Duration::from_secs(15 * 60);
/// The longest the consensus download may take. Uncompressed through this board's guard it
/// took 107 to 122 s (3.3 MB at about 29 KB/s); a directory that trickles bytes no longer
/// holds the refresh for ever.
const CONSENSUS_DEADLINE: Duration = Duration::from_secs(8 * 60);
/// The largest consensus accepted, decoded: 3,434,990 bytes on 2026-11-30 (9,588 relays),
/// with room for the network to grow by three quarters.
pub const CONSENSUS_MAX: usize = 6 * 1024 * 1024;

/// Why a refresh gave up: it ran past [`REFRESH_DEADLINE`].
pub const REFRESH_TOO_LONG: Error = Error::Timeout("refresh deadline");
/// Why a consensus was refused part way: it is larger than [`CONSENSUS_MAX`].
pub const CONSENSUS_TOO_LARGE: Error = Error::Parse("consensus larger than this device accepts");

/// Why a refresh that gives way to tunnels stopped: tunnels moved data at more than 3 KB/s
/// while the consensus was arriving (see [`crate::rt::BULK_BYTES`]). Directory cells and a download's cells share the one link to the
/// guard, the guard sends the directory's as fast as the link takes them, and the client's
/// SENDMEs wait behind them: on the board a 10 MB download that started while an uncompressed
/// consensus arrived moved 6 KB/s until it was in, then 110 KB/s, and the client gave up at
/// 180 s. The consensus takes two minutes uncompressed, so the refresh stops and is tried
/// again later (see `hs::RefreshSchedule`); microdescriptor batches are small and let finish.
pub const TUNNELS_BUSY: Error = Error::Unavailable("directory fetch stopped for busy tunnels");

/// Tunnel traffic this recent stops a consensus download that yields to tunnels.
const TUNNELS_BUSY_WINDOW: Duration = Duration::from_secs(2);

/// Whether a document may start with this much free heap and this large a block.
fn document_room(free: usize, largest: usize) -> bool {
    free >= DOCUMENT_FREE && largest >= DOCUMENT_BLOCK
}

/// Wait, up to `wait`, until the next document's memory is there (see [`DOCUMENT_FREE`]); a
/// refresh that cannot have it fails here, before allocating, and is tried again later.
async fn room_for_document(wait: Duration) -> Result<()> {
    room_for_document_and(0, wait).await
}

/// [`room_for_document`] for a document that also takes `extra` bytes of its own as soon as it
/// starts (the consensus: the scratch partition's sector buffer).
async fn room_for_document_and(extra: usize, wait: Duration) -> Result<()> {
    let started = Instant::now();
    loop {
        let free = crate::rt::free_heap().unwrap_or(usize::MAX);
        let largest = crate::rt::largest_free().unwrap_or(usize::MAX);
        if document_room(free.saturating_sub(extra), largest) {
            return Ok(());
        }
        if started.elapsed() >= wait {
            log::info!(
                "directory fetch short of memory: {free} bytes free, largest block {largest}"
            );
            return Err(Error::Unavailable("short of memory for a directory fetch"));
        }
        crate::rt::sleep(Duration::from_millis(100)).await;
    }
}

/// What a consensus download does with the next chunk: stop for tunnels (a yielding refresh,
/// bulk traffic just now), stop because it is too large, or go on.
fn consensus_chunk(yielding: bool, bulk: bool, decoded: usize) -> Result<()> {
    if yielding && bulk {
        Err(TUNNELS_BUSY)
    } else if decoded > CONSENSUS_MAX {
        Err(CONSENSUS_TOO_LARGE)
    } else {
        Ok(())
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
    } else if !document_room(free, largest) {
        Some("memory is short")
    } else {
        None
    }
}

/// Let go of the inflater between two documents when something else wants the memory (see
/// [`inflater_must_go`]). Its heavy slot and, if held, the background slot go with it.
fn shed_inflater(turn: &mut DirTurn) {
    if turn.inflater.is_none() {
        return;
    }
    let free = crate::rt::free_heap().unwrap_or(usize::MAX);
    let largest = crate::rt::largest_free().unwrap_or(usize::MAX);
    let why = inflater_must_go(
        free,
        largest,
        crate::rt::tunnels_bulk_within(DOCUMENT_QUIET),
        crate::rt::heavy_wanted() || crate::rt::memory_wanted_within(MEMORY_WANTED_WINDOW),
    );
    if let Some(why) = why {
        log::info!(
            "directory fetch: letting the inflater go ({why}; {free} bytes free, largest block {largest}), the rest with the small one"
        );
        turn.inflater = None;
        turn.background = None;
    }
}

/// Where a refresh's documents come from: a circuit to a directory, or canned answers in a
/// test, which is how the refresh's wiring (deadlines, the stop for tunnels, the second try
/// uncompressed) is tested without a network.
pub trait DocSource {
    /// `GET path`, decoded as `decode` says, the body fed to `sink`; the bytes on the wire.
    fn get<'a>(
        &'a self,
        path: &'a str,
        decode: Decode<'a>,
        sink: &'a mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> impl core::future::Future<Output = Result<usize>> + 'a;
}

impl DocSource for Circuit {
    fn get<'a>(
        &'a self,
        path: &'a str,
        decode: Decode<'a>,
        sink: &'a mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> impl core::future::Future<Output = Result<usize>> + 'a {
        dir_get_with(self, path, decode, sink)
    }
}

/// A job that could not have its memory said so this recently (see
/// [`crate::rt::note_memory_wanted`]): a refresh lets its inflaters go and waits.
const MEMORY_WANTED_WINDOW: Duration = Duration::from_secs(2);

/// What a refresh holds while it fetches, given back as it goes.
pub struct DirTurn {
    /// The 43 KB inflater, while there is one: the boot refresh, or one asked for compressed.
    pub inflater: Option<Inflater>,
    /// The 12.5 KB inflater for the documents other than the consensus, made the first time
    /// one is fetched; without it (no memory) they come uncompressed.
    pub small: Option<SmallInflater>,
    /// Whether making the small inflater has been tried already this refresh.
    pub small_tried: bool,
    /// The background-job slot. Only a refresh holding the 43 KB inflater takes it: the jobs
    /// that take turns in it would find 43 KB less than they reckon on. An uncompressed
    /// consensus holds a few kilobytes for two minutes, and a chain read that waited for it
    /// let the accepted roots come within a minute of going stale.
    pub background: Option<crate::rt::Background>,
    /// Give the guard link back to tunnels: stop the consensus download as soon as tunnels
    /// move data at 3 KB/s (see [`TUNNELS_BUSY`]), and wait between documents while they
    /// carry bulk traffic.
    pub yield_to_tunnels: bool,
    /// When the whole refresh must be done (see [`REFRESH_DEADLINE`]).
    pub deadline: Instant,
    /// Refuse a consensus whose `valid-after` is before this one, or equal to it unless the
    /// flag says otherwise (see [`crate::dir::ConsensusParser::newer_than`]).
    pub floor: Option<(u64, bool)>,
}

impl Default for DirTurn {
    fn default() -> Self {
        Self {
            inflater: None,
            small: None,
            small_tried: false,
            background: None,
            yield_to_tunnels: false,
            deadline: Instant::now() + REFRESH_DEADLINE,
            floor: None,
        }
    }
}

impl DirTurn {
    /// How long until the deadline, or [`REFRESH_TOO_LONG`] once it has passed.
    fn left(&self) -> Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(REFRESH_TOO_LONG)
        } else {
            Ok(left)
        }
    }

    /// How the next document is decoded: the consensus with the 43 KB inflater or not at all,
    /// the others with whichever inflater there is, the small one made on first use.
    fn decode(&mut self, consensus: bool) -> Decode<'_> {
        if !consensus && self.inflater.is_none() && !self.small_tried {
            self.small_tried = true;
            match SmallInflater::try_new() {
                Ok(small) => self.small = Some(small),
                Err(e) => log::info!("directory fetch: no small inflater ({e}); uncompressed"),
            }
        }
        match (&mut self.inflater, &mut self.small) {
            (Some(inflater), _) => Decode::Inflate(inflater),
            (None, Some(small)) if !consensus => Decode::Small(small),
            _ => Decode::Identity,
        }
    }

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

    /// Between two documents: let the inflater go if something else wants the memory; if the
    /// refresh yields to tunnels, wait while they carry bulk traffic (until the deadline);
    /// give way to a waiting job; then wait for the next document's memory. What the next
    /// document allocates first comes right after this, with no wait in between.
    async fn between_documents(&mut self) -> Result<()> {
        shed_inflater(self);
        self.wait_while_memory_wanted().await?;
        let waiting = Instant::now();
        let mut logged = false;
        while self.yield_to_tunnels && crate::rt::tunnels_bulk_within(DOCUMENT_QUIET) {
            self.left()?;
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
        room_for_document(DOCUMENT_WAIT.min(self.left()?)).await
    }

    /// While a job says it cannot have its memory (a proof check retrying its 32 KB stack,
    /// with a client waiting on it): let both inflaters go and fetch nothing, until it has it
    /// or the deadline passes. On the board a proof check waited 8 s for its stack while a
    /// refresh held the small inflater, half the client's 15 s acknowledgement window. The
    /// small inflater is made again for the next document.
    async fn wait_while_memory_wanted(&mut self) -> Result<()> {
        if !crate::rt::memory_wanted_within(MEMORY_WANTED_WINDOW) {
            return Ok(());
        }
        let waiting = Instant::now();
        self.inflater = None;
        self.background = None;
        self.small = None;
        while crate::rt::memory_wanted_within(MEMORY_WANTED_WINDOW) {
            self.left()?;
            crate::rt::sleep(Duration::from_millis(250)).await;
        }
        self.small_tried = false;
        log::info!(
            "directory fetch: waited {} ms for a job short of memory",
            waiting.elapsed().as_millis()
        );
        Ok(())
    }

    /// Fetch a document other than the consensus: compressed if there is an inflater, and
    /// again uncompressed if the directory answered with a window the small one cannot take.
    async fn fetch<S: DocSource>(
        &mut self,
        src: &S,
        path: &str,
        sink: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<usize> {
        let left = self.left()?;
        let decode = self.decode(false);
        match crate::rt::timeout(left, "directory document", src.get(path, decode, sink)).await {
            Err(WINDOW_TOO_LARGE) => {
                log::info!(
                    "directory fetch: a window over 2 KB; fetching that document uncompressed"
                );
                let left = self.left()?;
                crate::rt::timeout(
                    left,
                    "directory document",
                    src.get(path, Decode::Identity, sink),
                )
                .await
            }
            other => other,
        }
    }
}

/// Fetch the microdescriptors at `path` (see [`md_path_into`]). A refusal of the small
/// inflater comes at the first byte of the body, before the parser has seen anything, so the
/// second try starts from a clean parser.
async fn fetch_microdescs<S: DocSource>(
    src: &S,
    path: &str,
    turn: &mut DirTurn,
    on_md: &mut dyn FnMut(Microdesc),
) -> Result<usize> {
    let mut parser = MicrodescParser::new();
    let bytes = turn
        .fetch(src, path, &mut |chunk| {
            parser.feed(chunk, on_md);
            Ok(())
        })
        .await?;
    parser.finish(on_md);
    Ok(bytes)
}

fn complete(entry: &RouterEntry, md: &Microdesc) -> Option<RelayInfo> {
    Some(RelayInfo {
        rsa_id: entry.rsa_id,
        ed_id: Some(md.ed_id?),
        ntor_key: md.ntor_key?,
        addr: entry.addr,
    })
}

/// Fetch authority certificates over `circ` (see [`DirTurn::fetch`]).
pub async fn fetch_certs<S: DocSource>(src: &S, turn: &mut DirTurn) -> Result<Vec<AuthCert>> {
    room_for_document(DOCUMENT_WAIT.min(turn.left()?)).await?;
    let mut parser = AuthCertParser::new(now_unix());
    turn.fetch(src, "/tor/keys/all", &mut |chunk| parser.feed(chunk))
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
/// The consensus comes compressed only with the turn's 43 KB inflater (the boot refresh);
/// otherwise uncompressed, 3.3 MB of the refresh's 3.9 MB. The microdescriptors come
/// compressed with whichever inflater there is (see [`DirTurn::decode`]). The caller takes
/// the heavy-job slot for the 43 KB inflater if it wants one (see [`Inflater::hold`]).
pub async fn fetch_netdir<S: DocSource>(
    circ: &S,
    certs: &[AuthCert],
    scratch: &mut dyn Scratch,
    guard_seed: &[u8; 32],
    make_queries: &mut dyn FnMut(&ConsensusMeta) -> Vec<RingQuery>,
    turn: &mut DirTurn,
) -> Result<(NetDir, Vec<RingQuery>)> {
    let started = Instant::now();
    // The sector buffer is taken right after the memory check that counts it, and given back
    // however the refresh ends (see `ScratchPage`).
    room_for_document_and(SECTOR, DOCUMENT_WAIT.min(turn.left()?)).await?;
    let mut scratch = ScratchPage(scratch);
    scratch.reset()?;
    let mut parser = ConsensusParser::new();
    if let Some((valid_after, allow_equal)) = turn.floor {
        parser = parser.newer_than(valid_after, allow_equal);
    }
    let mut guards = Reservoir::new(GUARD_CANDIDATES);
    let mut pool = Reservoir::new(POOL_SIZE);
    let mut hsdirs = 0u32;
    let mut scratch_error = None;

    let yielding = turn.yield_to_tunnels;
    let deflate = turn.inflater.is_some();
    let mut decoded = 0usize;
    let left = CONSENSUS_DEADLINE.min(turn.left()?);
    let mut wire_bytes = crate::rt::timeout(
        left,
        "consensus download",
        circ.get(
            "/tor/status-vote/current/consensus-microdesc",
            turn.decode(true),
            &mut |chunk| {
                decoded += chunk.len();
                consensus_chunk(
                    yielding,
                    yielding && crate::rt::tunnels_bulk_within(TUNNELS_BUSY_WINDOW),
                    decoded,
                )?;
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
        ),
    )
    .await?;
    if let Some(e) = scratch_error {
        return Err(e);
    }
    scratch.seal()?;
    verify_consensus(&parser, certs, now_unix())?;
    let meta = parser.meta.clone();
    drop(parser);
    if decoded > CONSENSUS_MAX / 4 * 3 {
        log::warn!(
            "the consensus is {decoded} bytes, {}% of the {CONSENSUS_MAX} this device accepts",
            decoded * 100 / CONSENSUS_MAX
        );
    }
    log::info!(
        "consensus valid-after {} with {} relays, {} hsdirs ({} KB on the wire, {}, {:?})",
        meta.valid_after,
        meta.relays,
        hsdirs,
        wire_bytes / 1024,
        if deflate { "deflate" } else { "uncompressed" },
        started.elapsed()
    );

    // Microdescriptors for the sampled relays: ntor keys and ed25519 identities. What both
    // microdescriptor passes keep (the sample, one request path, one batch of records) is
    // allocated here, right after the memory check, with no wait in between, and fallibly.
    turn.between_documents().await?;
    let consensus_wire = wire_bytes;
    let guard_entries = guards.into_sorted();
    let guard_count = guard_entries.len();
    let mut sampled: Vec<(RouterEntry, Option<RelayInfo>)> = try_vec(guard_count + POOL_SIZE)?;
    sampled.extend(
        guard_entries
            .into_iter()
            .chain(pool.into_sorted())
            .map(|e| (e, None)),
    );
    let mut batch: Vec<RouterEntry> = try_vec(MD_BATCH)?;
    let mut path = try_string(14 + MD_BATCH * 44)?;
    let md_started = Instant::now();
    for at in (0..sampled.len()).step_by(MD_BATCH) {
        let end = (at + MD_BATCH).min(sampled.len());
        md_path_into(
            &mut path,
            sampled[at..end].iter().map(|(e, _)| &e.md_digest),
        );
        turn.between_documents().await?;
        wire_bytes += fetch_microdescs(circ, &path, turn, &mut |md| {
            for (entry, info) in sampled.iter_mut().filter(|(e, _)| e.md_digest == md.digest) {
                *info = complete(entry, &md);
            }
        })
        .await?;
    }
    // What the network view keeps (2.3 KB for the pool), allocated fallibly like the rest.
    let mut guards: Vec<RelayInfo> = try_vec(guard_count)?;
    let mut pool: Vec<Relay> = try_vec(sampled.len().saturating_sub(guard_count))?;
    let mut sampled = sampled.into_iter();
    guards.extend(
        sampled
            .by_ref()
            .take(guard_count)
            .filter_map(|(_, info)| info),
    );
    pool.extend(sampled.filter_map(|(entry, info)| {
        Some(Relay {
            info: info?,
            flags: entry.flags,
        })
    }));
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
            wire_bytes += fetch_microdescs(circ, &path, turn, &mut |md| {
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
        "microdescriptors: {} KB on the wire ({}), {:?}",
        (wire_bytes - consensus_wire) / 1024,
        match (deflate, &turn.small) {
            (true, _) => "deflate",
            (false, Some(_)) => "2 KB window",
            (false, None) => "uncompressed",
        },
        md_started.elapsed()
    );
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
            consensus_bytes: decoded,
        },
        queries,
    ))
}

/// The scratch storage while one refresh writes it: its write buffer goes when the refresh
/// ends, failed, stopped for tunnels or dropped as well as sealed. It used to stay until the
/// next refresh's start, 4 KB held for nothing.
struct ScratchPage<'a>(&'a mut dyn Scratch);

impl Drop for ScratchPage<'_> {
    fn drop(&mut self) {
        self.0.release();
    }
}

impl<'a> core::ops::Deref for ScratchPage<'a> {
    type Target = dyn Scratch + 'a;
    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}

impl core::ops::DerefMut for ScratchPage<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut *self.0
    }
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

    fn run<T: 'static>(fut: impl core::future::Future<Output = T> + 'static) -> T {
        let out = std::rc::Rc::new(std::cell::RefCell::new(None));
        let o = out.clone();
        crate::rt::spawn(async move {
            *o.borrow_mut() = Some(fut.await);
        });
        let mut exec = crate::rt::Executor::new();
        while exec.turn() > 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        let value = out.borrow_mut().take();
        value.expect("finished")
    }

    /// Run `fut` on a fresh executor for `limit` at most: a test of a deadline must not hang
    /// when the deadline is broken.
    fn run_within<T: 'static>(
        limit: Duration,
        fut: impl core::future::Future<Output = T> + 'static,
    ) -> Option<T> {
        let out = std::rc::Rc::new(std::cell::RefCell::new(None));
        let o = out.clone();
        crate::rt::spawn(async move {
            *o.borrow_mut() = Some(fut.await);
        });
        let mut exec = crate::rt::Executor::new();
        let started = Instant::now();
        while out.borrow().is_none() && started.elapsed() < limit {
            exec.turn();
            std::thread::sleep(Duration::from_millis(1));
        }
        let value = out.borrow_mut().take();
        value
    }

    /// One canned answer.
    enum Answer {
        Body(Vec<u8>),
        Fail(Error),
        Never,
    }

    /// Canned answers in place of a directory, with what each request offered.
    #[derive(Default)]
    struct Canned {
        answers: std::cell::RefCell<std::collections::VecDeque<Answer>>,
        offered_deflate: std::cell::RefCell<Vec<bool>>,
    }

    impl Canned {
        fn with(answers: Vec<Answer>) -> std::rc::Rc<Self> {
            std::rc::Rc::new(Self {
                answers: std::cell::RefCell::new(answers.into()),
                ..Default::default()
            })
        }
    }

    impl DocSource for std::rc::Rc<Canned> {
        fn get<'a>(
            &'a self,
            _path: &'a str,
            decode: Decode<'a>,
            sink: &'a mut dyn FnMut(&[u8]) -> Result<()>,
        ) -> impl core::future::Future<Output = Result<usize>> + 'a {
            self.offered_deflate
                .borrow_mut()
                .push(!matches!(decode, Decode::Identity));
            let answer = self.answers.borrow_mut().pop_front();
            async move {
                match answer {
                    Some(Answer::Body(body)) => {
                        for chunk in body.chunks(498) {
                            sink(chunk)?;
                            crate::rt::yield_now().await;
                        }
                        Ok(body.len())
                    }
                    Some(Answer::Fail(e)) => Err(e),
                    Some(Answer::Never) | None => {
                        core::future::pending::<()>().await;
                        unreachable!()
                    }
                }
            }
        }
    }

    fn consensus_text() -> Vec<u8> {
        let mut text = String::from(
            "network-status-version 3 microdesc\nvalid-after 2026-11-27 15:00:00\nfresh-until 2026-11-27 16:00:00\nvalid-until 2026-11-27 18:00:00\n",
        );
        for i in 0..200 {
            text += &format!("r relay{i} AAAAAAAAAAAAAAAAAAAAAAAAAAA 2026-11-27 01:02:03 10.1.2.3 9001 0\nm AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM\ns Fast Running Valid\nw Bandwidth=7\n");
        }
        text.into_bytes()
    }

    fn netdir_with(
        src: std::rc::Rc<Canned>,
        mut turn: DirTurn,
    ) -> Option<Result<(NetDir, Vec<RingQuery>)>> {
        run_within(Duration::from_secs(5), async move {
            let mut scratch = MemScratch::default();
            fetch_netdir(
                &src,
                &[],
                &mut scratch,
                &[1; 32],
                &mut |_| Vec::new(),
                &mut turn,
            )
            .await
        })
    }

    /// The consensus download is wired to the traffic meter: a yielding refresh stops at the
    /// first chunk once tunnels carry traffic, a refresh that does not yield goes on.
    #[test]
    fn the_consensus_download_stops_for_tunnels_only_when_yielding() {
        let _bulk = crate::rt::set_test_bulk(true);
        let src = Canned::with(vec![Answer::Body(consensus_text())]);
        let turn = DirTurn {
            yield_to_tunnels: true,
            ..Default::default()
        };
        assert_eq!(netdir_with(src, turn).unwrap().err(), Some(TUNNELS_BUSY));
        let src = Canned::with(vec![Answer::Body(consensus_text())]);
        let err = netdir_with(src, DirTurn::default()).unwrap().err();
        assert_ne!(err, Some(TUNNELS_BUSY));
        assert_eq!(err, Some(Error::Proto("consensus has no signatures")));
    }

    /// A directory that never finishes the consensus is given up on at the deadline.
    #[test]
    fn a_consensus_that_never_ends_meets_the_deadline() {
        let src = Canned::with(vec![Answer::Never]);
        let turn = DirTurn {
            deadline: Instant::now() + Duration::from_millis(50),
            ..Default::default()
        };
        assert_eq!(
            netdir_with(src, turn)
                .expect("the deadline did not end it")
                .err(),
            Some(Error::Timeout("consensus download"))
        );
    }

    /// Waiting between documents for tunnels ends at the refresh's deadline.
    #[test]
    fn waiting_between_documents_ends_at_the_deadline() {
        let got = run_within(Duration::from_secs(5), async {
            let _bulk = crate::rt::set_test_bulk(true);
            let mut turn = DirTurn {
                yield_to_tunnels: true,
                deadline: Instant::now() + Duration::from_millis(50),
                ..Default::default()
            };
            turn.between_documents().await
        });
        assert_eq!(
            got.expect("waited past the deadline"),
            Err(REFRESH_TOO_LONG)
        );
    }

    /// A document answered with a window over 2 KB is fetched again, offering no compression.
    #[test]
    fn a_too_large_window_is_fetched_again_uncompressed() {
        let src = Canned::with(vec![
            Answer::Fail(WINDOW_TOO_LARGE),
            Answer::Body(b"onion-key\n".to_vec()),
        ]);
        let s2 = src.clone();
        let got = run_within(Duration::from_secs(5), async move {
            let mut turn = DirTurn::default();
            let mut body = Vec::new();
            let r = turn
                .fetch(&s2, "/tor/micro/d/x", &mut |c| {
                    body.extend_from_slice(c);
                    Ok(())
                })
                .await;
            (r, body)
        })
        .unwrap();
        assert_eq!(got, (Ok(10), b"onion-key\n".to_vec()));
        assert_eq!(*src.offered_deflate.borrow(), [true, false]);
    }

    /// While a job says it is short of memory, the refresh lets its inflaters go and fetches
    /// nothing; once it is not, it goes on and makes the small inflater again.
    #[test]
    fn a_job_short_of_memory_holds_the_refresh() {
        let got = run_within(Duration::from_secs(5), async {
            let wanted = std::rc::Rc::new(std::cell::RefCell::new(Some(
                crate::rt::set_test_memory_wanted(true),
            )));
            let w = wanted.clone();
            let mut turn = DirTurn::default();
            assert!(matches!(turn.decode(false), Decode::Small(_)));
            // The job has its memory a few turns later.
            crate::rt::spawn(async move {
                for _ in 0..20 {
                    crate::rt::yield_now().await;
                }
                w.borrow_mut().take();
            });
            let started = Instant::now();
            turn.wait_while_memory_wanted().await.unwrap();
            let held = turn.small.is_none() && started.elapsed() >= Duration::from_millis(10);
            (held, matches!(turn.decode(false), Decode::Small(_)))
        });
        assert_eq!(got, Some((true, true)));
    }

    /// A partition of two sectors takes exactly two sectors of records, and refuses a third.
    #[test]
    fn the_scratch_is_full_at_its_last_sector() {
        let mut scratch = SectorScratch::new(Wear {
            bytes: vec![0; 2 * SECTOR],
            erases: vec![0; 2],
        });
        for _ in 0..2 * SECTOR / ROUTER_RECORD_LEN {
            scratch.append(&[1u8; ROUTER_RECORD_LEN]).unwrap();
        }
        scratch.append(&[1u8; ROUTER_RECORD_LEN]).unwrap();
        assert_eq!(
            scratch.seal(),
            Err(Error::Unavailable("scratch partition is full"))
        );
    }

    /// The sector buffer is held only while records are written, and a refresh that cannot
    /// have it fails at its start instead of aborting.
    #[test]
    fn the_scratch_page_is_held_only_while_writing() {
        let mut scratch = SectorScratch::new(Wear {
            bytes: vec![0; 4 * SECTOR],
            erases: vec![0; 4],
        });
        assert_eq!(scratch.page.capacity(), 0);
        {
            let _limit = crate::util::fail_allocations_above(1024);
            assert_eq!(scratch.reset(), Err(crate::util::OUT_OF_MEMORY));
        }
        scratch.reset().unwrap();
        assert_eq!(scratch.page.capacity(), SECTOR);
        for _ in 0..SECTOR / ROUTER_RECORD_LEN + 1 {
            scratch.append(&[1u8; ROUTER_RECORD_LEN]).unwrap();
        }
        assert_eq!(scratch.page.capacity(), SECTOR);
        scratch.seal().unwrap();
        assert_eq!(scratch.page.capacity(), 0);
        assert_eq!(scratch.len(), SECTOR + ROUTER_RECORD_LEN);
        let mut record = [0u8; ROUTER_RECORD_LEN];
        scratch.read(SECTOR, &mut record).unwrap();
        assert_eq!(record, [1u8; ROUTER_RECORD_LEN]);
    }

    /// The consensus's sector buffer is taken only after a memory check that counts it, and
    /// given back however the refresh ends: short of memory, stopped for tunnels, failed part
    /// way, or dropped. It used to be taken before the check and kept until the next refresh.
    #[test]
    fn the_scratch_page_is_given_back_however_a_refresh_ends() {
        use std::cell::RefCell;
        use std::rc::Rc;
        type Shared = Rc<RefCell<SectorScratch<Wear>>>;
        /// The flash scratch, still in reach once the refresh using it is gone.
        struct Observed(Shared);
        impl Scratch for Observed {
            fn reset(&mut self) -> Result<()> {
                self.0.borrow_mut().reset()
            }
            fn append(&mut self, record: &[u8]) -> Result<()> {
                self.0.borrow_mut().append(record)
            }
            fn seal(&mut self) -> Result<()> {
                self.0.borrow_mut().seal()
            }
            fn release(&mut self) {
                self.0.borrow_mut().release()
            }
            fn read(&mut self, offset: usize, buf: &mut [u8]) -> Result<()> {
                self.0.borrow_mut().read(offset, buf)
            }
            fn len(&self) -> usize {
                self.0.borrow().len()
            }
        }
        let scratch = || -> Shared {
            Rc::new(RefCell::new(SectorScratch::new(Wear {
                bytes: vec![0; 8 * SECTOR],
                erases: vec![0; 8],
            })))
        };
        let refresh = |scratch: &Shared, answer: Answer, mut turn: DirTurn, limit: Duration| {
            let (scratch, src) = (scratch.clone(), Canned::with(vec![answer]));
            run_within(limit, async move {
                let mut scratch = Observed(scratch);
                fetch_netdir(
                    &src,
                    &[],
                    &mut scratch,
                    &[1; 32],
                    &mut |_| Vec::new(),
                    &mut turn,
                )
                .await
                .err()
            })
        };
        let soon = || DirTurn {
            deadline: Instant::now() + Duration::from_millis(100),
            ..Default::default()
        };

        // Enough for a document, not for the buffer as well: refused before taking it.
        let s = scratch();
        {
            let _gauges = crate::rt::set_test_gauges(DOCUMENT_FREE + SECTOR - 1, usize::MAX);
            let got = refresh(
                &s,
                Answer::Body(consensus_text()),
                soon(),
                Duration::from_secs(5),
            );
            assert_eq!(
                got,
                Some(Some(Error::Unavailable(
                    "short of memory for a directory fetch"
                )))
            );
        }
        assert_eq!(s.borrow().page.capacity(), 0);

        // Stopped for tunnels at the first chunk.
        let s = scratch();
        {
            let _bulk = crate::rt::set_test_bulk(true);
            let turn = DirTurn {
                yield_to_tunnels: true,
                ..Default::default()
            };
            let got = refresh(
                &s,
                Answer::Body(consensus_text()),
                turn,
                Duration::from_secs(5),
            );
            assert_eq!(got, Some(Some(TUNNELS_BUSY)));
        }
        assert_eq!(s.borrow().page.capacity(), 0);

        // The directory failed part way.
        let s = scratch();
        let reset = Error::Io(std::io::ErrorKind::ConnectionReset);
        let got = refresh(
            &s,
            Answer::Fail(reset.clone()),
            DirTurn::default(),
            Duration::from_secs(5),
        );
        assert_eq!(got, Some(Some(reset)));
        assert_eq!(s.borrow().page.capacity(), 0);

        // Dropped while the consensus is arriving.
        let s = scratch();
        let got = refresh(
            &s,
            Answer::Never,
            DirTurn::default(),
            Duration::from_millis(50),
        );
        assert_eq!(got, None, "the refresh ended by itself");
        assert_eq!(s.borrow().page.capacity(), 0);
    }

    /// A document starts only with 24 KB free and a 12 KB block; short of either it waits,
    /// then fails before allocating anything.
    #[test]
    fn a_document_waits_for_its_memory_then_fails_cleanly() {
        assert!(document_room(DOCUMENT_FREE, DOCUMENT_BLOCK));
        assert!(!document_room(DOCUMENT_FREE - 1, DOCUMENT_BLOCK));
        assert!(!document_room(usize::MAX, DOCUMENT_BLOCK - 1));
        let short = run(async {
            let _g = crate::rt::set_test_gauges(30_000, 8_192);
            room_for_document(Duration::from_millis(30)).await
        });
        assert_eq!(
            short,
            Err(Error::Unavailable("short of memory for a directory fetch"))
        );
        let fine = run(async {
            let _g = crate::rt::set_test_gauges(60_000, 30_000);
            room_for_document(Duration::from_millis(30)).await
        });
        assert_eq!(fine, Ok(()));
    }

    /// The consensus download stops for bulk traffic only when the refresh yields, and for a
    /// consensus larger than any real one whatever it does.
    #[test]
    fn what_stops_a_consensus_download() {
        assert_eq!(consensus_chunk(true, true, 1), Err(TUNNELS_BUSY));
        assert_eq!(consensus_chunk(false, true, 1), Ok(()));
        assert_eq!(consensus_chunk(true, false, 1), Ok(()));
        assert_eq!(consensus_chunk(false, false, CONSENSUS_MAX), Ok(()));
        assert_eq!(
            consensus_chunk(false, false, CONSENSUS_MAX + 1),
            Err(CONSENSUS_TOO_LARGE)
        );
    }

    /// Between documents the inflater goes when the gauges say memory is short, and stays
    /// when they do not; with it goes the background slot.
    #[test]
    fn the_inflater_is_shed_when_memory_is_short() {
        run(async {
            let mut turn = DirTurn {
                inflater: Some(Inflater::try_new().unwrap()),
                background: Some(crate::rt::background().await),
                ..Default::default()
            };
            {
                let _g = crate::rt::set_test_gauges(80_000, 40_000);
                shed_inflater(&mut turn);
            }
            assert!(turn.inflater.is_some() && turn.background.is_some());
            {
                let _g = crate::rt::set_test_gauges(20_000, 40_000);
                shed_inflater(&mut turn);
            }
            assert!(turn.inflater.is_none() && turn.background.is_none());
        });
    }

    /// With the 43 KB inflater held, a refresh keeps the background slot however long a job
    /// waits for it; without, it hands the slot over.
    #[test]
    fn a_refresh_gives_way_only_without_the_inflater() {
        let handed = run(async {
            let mut turn = DirTurn {
                inflater: Some(Inflater::try_new().unwrap()),
                background: Some(crate::rt::background().await),
                ..Default::default()
            };
            let got = std::rc::Rc::new(std::cell::Cell::new(false));
            let g = got.clone();
            crate::rt::spawn(async move {
                let _slot = crate::rt::background().await;
                g.set(true);
            });
            // Two turns: the waiter is queued, then polled and waiting.
            crate::rt::yield_now().await;
            crate::rt::yield_now().await;
            assert!(crate::rt::background_wanted());
            turn.give_way().await;
            let with_inflater = got.get();
            turn.inflater = None;
            turn.give_way().await;
            (with_inflater, got.get())
        });
        assert_eq!(handed, (false, true));
    }

    /// The small inflater is made on the first document that is not the consensus; the
    /// consensus itself is never inflated by it; and when it cannot be had, the documents
    /// come uncompressed.
    #[test]
    fn documents_are_decoded_with_what_the_turn_has() {
        let mut turn = DirTurn::default();
        assert!(matches!(turn.decode(true), Decode::Identity));
        assert!(matches!(turn.decode(false), Decode::Small(_)));
        assert!(matches!(turn.decode(true), Decode::Identity));
        let mut turn = DirTurn {
            inflater: Some(Inflater::try_new().unwrap()),
            ..Default::default()
        };
        assert!(matches!(turn.decode(true), Decode::Inflate(_)));
        assert!(matches!(turn.decode(false), Decode::Inflate(_)));
        let mut turn = DirTurn::default();
        {
            let _limit = crate::util::fail_allocations_above(4096);
            assert!(matches!(turn.decode(false), Decode::Identity));
        }
        assert!(
            matches!(turn.decode(false), Decode::Identity),
            "tried once only"
        );
    }

    /// Flash that counts erases per sector.
    struct Wear {
        bytes: Vec<u8>,
        erases: Vec<u32>,
    }

    impl Sectors for Wear {
        fn size(&self) -> usize {
            self.bytes.len()
        }
        fn erase_sector(&mut self, offset: usize) -> Result<()> {
            self.erases[offset / SECTOR] += 1;
            Ok(())
        }
        fn write(&mut self, offset: usize, data: &[u8]) -> Result<()> {
            self.bytes[offset..offset + data.len()].copy_from_slice(data);
            Ok(())
        }
        fn read(&self, offset: usize, buf: &mut [u8]) -> Result<()> {
            buf.copy_from_slice(&self.bytes[offset..offset + buf.len()]);
            Ok(())
        }
    }

    /// 2,300 refreshes stopped after 10 sectors each (the worst day the reviewer counted):
    /// starting at offset 0 every time put all 2,300 erases on the first sectors; starting
    /// where the last one stopped spreads them to about 63 per sector of the 368. A full
    /// refresh's records read back the same across the wrap.
    #[test]
    fn stopped_refreshes_spread_their_erases() {
        let sectors = 0x170000 / SECTOR;
        let mut scratch = SectorScratch::new(Wear {
            bytes: vec![0; 0x170000],
            erases: vec![0; sectors],
        });
        for _ in 0..2300 {
            scratch.reset().unwrap();
            for _ in 0..10 * SECTOR / ROUTER_RECORD_LEN {
                scratch.append(&[1u8; ROUTER_RECORD_LEN]).unwrap();
            }
        }
        let worst = *scratch.flash_mut().erases.iter().max().unwrap();
        assert!(worst <= 2300 * 10 / sectors as u32 + 1, "{worst}");
        assert_eq!(scratch.erases, 23_000);
        // A full refresh (4,745 records) after that, wrapping round the end.
        scratch.reset().unwrap();
        for i in 0..4745u32 {
            let mut record = [0u8; ROUTER_RECORD_LEN];
            record[..4].copy_from_slice(&i.to_be_bytes());
            scratch.append(&record).unwrap();
        }
        scratch.seal().unwrap();
        for i in (0..4745u32).step_by(97) {
            let mut record = [0u8; ROUTER_RECORD_LEN];
            scratch
                .read(i as usize * ROUTER_RECORD_LEN, &mut record)
                .unwrap();
            assert_eq!(record[..4], i.to_be_bytes());
        }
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
