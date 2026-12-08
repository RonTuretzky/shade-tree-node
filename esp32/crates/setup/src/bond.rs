//! The bond: reading the registry and the wallet, and (only with the owner's stored consent)
//! sending `register()` with exactly `BOND`, following it to a receipt, replacing it if it
//! sticks, and storing the operator authorization once the address is staked.
//!
//! Each [`Setup::poll`] makes at most one JSON-RPC request, to one endpoint. [`Chain::plan`]
//! picks it from the state, [`Setup::chain_step`] makes it and records the answer. Rules:
//!
//! - Nothing is signed without [`KEY_CONSENT`] in the store, checked at the moment of signing
//!   ([`Setup::signer`] is the only way to a signing wallet).
//! - The fee a transaction may spend (gas limit times fee cap) never exceeds
//!   [`network::FEE_CEILING_WEI`].
//! - A transaction is saved ([`KEY_BOND_TX`]) before it is broadcast, and the saved record is
//!   loaded by [`crate::Setup::new`], so a bond in flight is known before any network.
//! - Staked wins over anything else. But without a receipt of its own, the board believes
//!   "already staked" only when a second endpoint says so too.
//! - What the page says is only what the evidence supports. A transaction no endpoint knows
//!   is "not seen yet" and is broadcast again (same nonce, same fee, so the same transaction).
//!   A bond "did not happen" only when the account's nonce has moved past it, two complete
//!   sweeps of every attempt on every endpoint, at least a minute apart, found no receipt, and
//!   the address is not staked; the board then starts again at a fresh nonce under the same
//!   consent. Only a reverted receipt is a failure that needs the owner.

use std::time::Duration;

use num_bigint::BigUint;
use serde_json::{json, Value};
use shadenode::chain::{self, format_eth, Fees, Receipt, Rpc, Wallet};

use crate::network;
use crate::platform::{
    Platform, KEY_BOND_FAILS, KEY_BOND_TX, KEY_CONSENT, KEY_DEFERRED, KEY_FIELD_BOOTS,
    KEY_IN_PROGRESS,
};
use crate::setup::{conflict, Setup, State, WalletState};

/// How often the receipt of the transaction in flight is read.
const RECEIPT_EVERY: Duration = Duration::from_secs(6);
/// How often staked / exiting are read again while waiting for ETH or a receipt.
const STAKE_EVERY: Duration = Duration::from_secs(30);
/// ... and before the owner agreed, or after a failure.
const STAKE_IDLE: Duration = Duration::from_secs(300);
const BALANCE_ACTIVE: Duration = Duration::from_secs(10);
const BALANCE_IDLE: Duration = Duration::from_secs(60);
const PAGE_ACTIVE: Duration = Duration::from_secs(60);
const FEES_EVERY: Duration = Duration::from_secs(60);
/// No receipt this long after the last broadcast: look at the account's nonce, and sweep.
const LOOK_AFTER: Duration = Duration::from_secs(120);
/// No receipt this long after the last broadcast: replace it at a higher fee.
const REPLACE_AFTER: Duration = Duration::from_secs(300);
/// A preparation older than this starts over (its nonce may be stale).
const PREP_LIFE: Duration = Duration::from_secs(60);
/// Complete receipt sweeps, a minute or more apart, that must all come back empty before a
/// bond whose nonce was used by something else is given up.
const EMPTY_SWEEPS: u32 = 2;

const ENDPOINTS: usize = network::RPC_URLS.len();
/// Endpoints that must agree, or answer a whole sweep, before the board acts on it.
const QUORUM: usize = 2;
/// The most attempts (one per fee) at one nonce. With 12.5 % steps from the 0.1 gwei tip
/// floor to the fee ceiling that is never reached; it bounds the saved record (see
/// [`crate::platform::MAX_VALUE_BYTES`]).
pub(crate) const MAX_ATTEMPTS: usize = 32;
/// Bonds tried in all after consent, counting reverted ones (the first and two automatic
/// retries). A revert is usually deterministic (the registry refuses this address), so
/// retrying forever would only spend the wallet on fees; the count is kept in flash
/// (`bond_fails`), so a power cycle does not reset it.
pub(crate) const MAX_BOND_TRIES: u32 = 3;
/// The wait before a reverted bond is tried again by itself (fees or the registry may have
/// changed meanwhile).
pub(crate) const REVERT_RETRY_AFTER: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Call {
    Bond,
    Fees,
    Staked,
    /// `isStaked` on another endpoint, to confirm a "yes" the board has no receipt for.
    Confirm,
    Exiting,
    Balance,
    /// The fee quote the transaction will be signed with, read during the preparation.
    PrepFees,
    PrepStaked,
    PrepExiting,
    ChainId,
    NonceLatest,
    NoncePending,
    Estimate,
    Send,
    Replace,
    Rebroadcast,
    Receipt(usize),
    /// The account's mined nonce, from this endpoint.
    MinedNonce(usize),
    /// `stakes(address)` on another endpoint, to confirm an exit before believing it.
    ExitConfirm,
    /// Step of a sweep over every (attempt, endpoint) pair.
    Sweep(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SweepKind {
    /// `eth_getTransactionByHash`: does any endpoint know any attempt?
    Known,
    /// `eth_getTransactionReceipt`: was any attempt mined?
    Receipt,
}

#[derive(Default)]
pub(crate) struct Prep {
    pub(crate) started: Option<Duration>,
    /// Endpoints that said "not staked" during this preparation (two must).
    not_staked: Vec<usize>,
    exit_checked: bool,
    fees_checked: bool,
    latest: Option<u64>,
    pending_ok: bool,
    /// The gas limit to sign with: the larger of two endpoints' estimates plus the margin,
    /// within the floor and the cap.
    estimated: Option<BigUint>,
    /// Estimates so far in this preparation: (endpoint, gas). Two different endpoints.
    estimates: Vec<(usize, BigUint)>,
}

/// The bond in flight: one nonce, one or more attempts at it.
pub(crate) struct Sent {
    pub nonce: u64,
    /// The gas limit every attempt at this nonce is signed with.
    pub gas: BigUint,
    pub max_fee: BigUint,
    pub priority: BigUint,
    pub hashes: Vec<String>,
    pub first_at: Duration,
    /// When the current attempt was first broadcast (re-sending it does not move this).
    pub attempt_at: Duration,
    pub last_at: Duration,
    pub receipt_at: Duration,
    pub next_hash: usize,
    /// A receipt of its own says it succeeded; waiting for `isStaked` to agree.
    pub succeeded: bool,
    /// A receipt says it reverted; confirming with `isStaked` before saying so.
    pub reverted: bool,
    /// The next fee would pass the ceiling: no more replacements.
    pub capped: bool,
    /// [`MAX_ATTEMPTS`] attempts were made: no more replacements.
    pub attempts_capped: bool,
    /// The account's mined nonce as (endpoint, nonce, when) from each endpoint asked.
    pub nonce_votes: Vec<(usize, u64, Duration)>,
    /// Two endpoints agree the nonce was used (`Some(true)`) or not (`Some(false)`).
    pub nonce_used: Option<bool>,
    /// The last two endpoints asked about the nonce disagreed.
    pub nonce_disagree: bool,
    /// A sweep in progress: kind, step, and the endpoints that did not answer (a bit each).
    pub sweep: Option<(SweepKind, usize, u8)>,
    /// Endpoints that did not answer during the last sweep.
    pub silent: Vec<usize>,
    pub swept_at: Option<Duration>,
    /// The last complete sweep found no endpoint that knows any attempt.
    pub unseen: bool,
    /// Complete receipt sweeps that found nothing after the nonce was used.
    pub empty_sweeps: u32,
    /// The empty sweeps are enough; one more `isStaked` decides.
    pub verdict: bool,
    pub rebroadcast: bool,
    /// The last broadcast's reply was an error (it may have gone out anyway).
    pub unsure: bool,
}

impl Sent {
    fn new(nonce: u64, gas: BigUint, fees: &Fees, hashes: Vec<String>, now: Duration) -> Sent {
        Sent {
            nonce,
            gas,
            max_fee: fees.max_fee.clone(),
            priority: fees.priority.clone(),
            hashes,
            first_at: now,
            attempt_at: now,
            last_at: now,
            receipt_at: now,
            next_hash: 0,
            succeeded: false,
            reverted: false,
            capped: false,
            attempts_capped: false,
            nonce_votes: Vec::new(),
            nonce_used: None,
            nonce_disagree: false,
            sweep: None,
            silent: Vec::new(),
            swept_at: None,
            unseen: false,
            empty_sweeps: 0,
            verdict: false,
            rebroadcast: false,
            unsure: false,
        }
    }

    fn record(&self) -> String {
        format!(
            "{} {} {} g{} {}",
            self.nonce,
            self.max_fee,
            self.priority,
            self.gas,
            self.hashes.join(" ")
        )
    }

    /// The saved record, or `None` if it is not one this code wrote.
    pub fn parse(text: &str, now: Duration) -> Option<Sent> {
        let mut words = text.split_whitespace();
        let nonce = words.next()?.parse().ok()?;
        let number = |w: &str| (w.len() <= 40).then(|| w.parse::<u128>().ok()).flatten();
        let max_fee = BigUint::from(number(words.next()?)?);
        let priority = BigUint::from(number(words.next()?)?);
        let mut words = words.peekable();
        // `g<gas>`; a record without it was signed with the old fixed limit.
        let gas = match words.peek() {
            Some(w) if w.starts_with('g') => {
                let gas = w[1..].parse::<u64>().ok()?;
                words.next();
                if !(network::BOND_GAS_FLOOR..=network::BOND_GAS_CAP).contains(&gas) {
                    return None;
                }
                gas
            }
            _ => network::OLD_BOND_GAS_LIMIT,
        };
        let hashes: Vec<String> = words.map(str::to_owned).collect();
        let is_hash = |h: &String| {
            h.len() == 66 && h.starts_with("0x") && h[2..].bytes().all(|b| b.is_ascii_hexdigit())
        };
        if hashes.is_empty() || hashes.len() > MAX_ATTEMPTS || !hashes.iter().all(is_hash) {
            return None;
        }
        let fees = Fees { max_fee, priority };
        Some(Sent {
            receipt_at: Duration::ZERO,
            ..Sent::new(nonce, BigUint::from(gas), &fees, hashes, now)
        })
    }
}

#[derive(Default)]
pub(crate) struct Chain {
    pub endpoint: usize,
    pub chain_ok: [bool; ENDPOINTS],
    pub bond_wei: Option<BigUint>,
    pub staked: Option<(bool, Duration)>,
    /// An endpoint said staked and the board holds no receipt: which one, how many other
    /// endpoints have been tried, and how many of those said no. Two of the three decide.
    pub confirm: Option<(usize, usize, usize)>,
    /// Turns `isStaked` reads across the endpoints, so one that is wrong cannot hide the truth.
    pub staked_turn: usize,
    /// An endpoint said the address is exiting: which one, and how many others were tried.
    pub exit_confirm: Option<(usize, usize)>,
    pub exiting: Option<(bool, Duration)>,
    pub balance: Option<(BigUint, Duration)>,
    pub fees: Option<(Fees, Duration)>,
    pub prep: Prep,
    pub sent: Option<Sent>,
    pub failed: Option<(String, Option<String>)>,
    /// The saved bond record is unreadable: nothing is sent this session.
    pub record_broken: Option<String>,
    /// The registry's `BOND()` is not the compiled [`network::BOND_WEI`]: nothing is signed.
    pub bond_refused: Option<String>,
    /// The last gas estimates were refused (under the floor, over the cap): why.
    pub gas_refused: Option<String>,
    /// Something the owner should know that is not an error (a bond that did not happen and
    /// is being sent again).
    pub notice: Option<String>,
    /// The last thing that went wrong, and the kind of request it came from. It stays shown
    /// until that kind of request succeeds.
    pub error: Option<(std::mem::Discriminant<Call>, String)>,
    pub failures: u32,
    pub next_at: Duration,
    /// When a reverted bond is tried again by itself (`None`: not scheduled).
    pub retry_at: Option<Duration>,
}

fn ceiling() -> BigUint {
    BigUint::from(network::FEE_CEILING_WEI)
}

fn gas_cap() -> BigUint {
    BigUint::from(network::BOND_GAS_CAP)
}

/// The gas limit for an estimate: the margin over it, or `None` under the floor or above the
/// cap.
pub(crate) fn gas_for(estimate: &BigUint) -> Option<BigUint> {
    let gas = estimate * network::BOND_GAS_MARGIN_QUARTERS / 4u32;
    (gas <= gas_cap() && *estimate >= BigUint::from(network::BOND_GAS_FLOOR)).then_some(gas)
}

/// The fee caps for the next attempt: the current quote, but at least 12.5 % over the last
/// attempt's (nodes want 10 % to replace), with the fee cap never below the tip.
fn bumped(quote: &Fees, last: Option<&Sent>) -> Fees {
    let raise = |old: &BigUint| old * 9u32 / 8u32 + 1u32;
    let (mut max_fee, mut priority) = (quote.max_fee.clone(), quote.priority.clone());
    if let Some(last) = last {
        max_fee = max_fee.max(raise(&last.max_fee));
        priority = priority.max(raise(&last.priority));
    }
    Fees {
        max_fee: max_fee.max(priority.clone()),
        priority,
    }
}

impl Chain {
    /// The chain side as the saved record leaves it, before any network.
    pub fn from_record(record: Option<&str>, now: Duration) -> Chain {
        let mut chain = Chain::default();
        if let Some(record) = record {
            match Sent::parse(record, now) {
                Some(sent) => chain.sent = Some(sent),
                None => chain.record_broken = Some(
                    "The saved record of this board's bond transaction (the bond_tx setting) is unreadable, so the board will not send another bond. Remove it over the serial console (unset bond_tx) only once you have checked the wallet on a block explorer.".into(),
                ),
            }
        }
        chain
    }

    /// A bond may be on its way: the owner can no longer call it back.
    pub fn in_flight(&self) -> bool {
        self.sent.is_some() || self.record_broken.is_some()
    }

    pub fn blocked_reason(&self) -> Option<String> {
        if let Some(reason) = &self.record_broken {
            return Some(reason.clone());
        }
        if let Some(reason) = &self.bond_refused {
            return Some(reason.clone());
        }
        (self.exiting.as_ref().is_some_and(|(e, _)| *e) && !self.staked())
            .then(|| "This address is leaving the gateway registry (an exit was started), so it cannot post a new bond until the old one is withdrawn with the backup key.".into())
    }

    /// The wallet holds the bond plus the fee at today's quote, under the ceiling: a bond is
    /// about to be sent.
    pub fn can_pay(&self) -> bool {
        let (Some((balance, _)), Some(fee), Some(bond)) =
            (&self.balance, self.fee_now(), &self.bond_wei)
        else {
            return false;
        };
        fee <= ceiling() && *balance >= bond + fee
    }

    /// A bond is being prepared (the checks before signing have begun).
    pub fn prep_started(&self) -> bool {
        self.prep.started.is_some()
    }

    pub fn staked(&self) -> bool {
        self.staked.as_ref().is_some_and(|(s, _)| *s)
    }

    fn age(at: Option<Duration>, now: Duration) -> Duration {
        at.map_or(Duration::MAX, |at| now.saturating_sub(at))
    }

    /// The gas limit the next transaction is signed with: its nonce's, the estimate's, or
    /// (before an estimate) the cap.
    fn gas_limit(&self) -> BigUint {
        if let Some(sent) = &self.sent {
            return sent.gas.clone();
        }
        self.prep.estimated.clone().unwrap_or_else(gas_cap)
    }

    /// The fee the next transaction would be allowed to spend at the current quote.
    fn fee_now(&self) -> Option<BigUint> {
        self.fees
            .as_ref()
            .map(|(fees, _)| bumped(fees, self.sent.as_ref()).max_fee * self.gas_limit())
    }

    /// What the owner is asked to send in all: the bond plus the most the board will ever
    /// let the transaction spend on fees.
    fn needed(&self) -> Option<BigUint> {
        Some(self.bond_wei.as_ref()? + ceiling())
    }

    /// The endpoint a call goes to.
    fn endpoint_for(&self, call: Call) -> usize {
        let other =
            |(said, tried): (usize, usize)| (said + 1 + tried % (ENDPOINTS - 1)) % ENDPOINTS;
        match call {
            Call::Sweep(index) => index % ENDPOINTS,
            Call::MinedNonce(endpoint) => endpoint % ENDPOINTS,
            Call::Confirm => self
                .confirm
                .map_or(self.endpoint, |(said, tried, _)| other((said, tried))),
            Call::Staked => (self.endpoint + self.staked_turn) % ENDPOINTS,
            Call::ExitConfirm => self.exit_confirm.map_or(self.endpoint, other),
            // A second "not staked" must come from another endpoint.
            // The second estimate comes from another endpoint than the first.
            Call::Estimate => (0..ENDPOINTS)
                .map(|i| (self.endpoint + i) % ENDPOINTS)
                .find(|e| !self.prep.estimates.iter().any(|(said, _)| said == e))
                .unwrap_or(self.endpoint),
            Call::PrepStaked => (0..ENDPOINTS)
                .map(|i| (self.endpoint + i) % ENDPOINTS)
                .find(|e| !self.prep.not_staked.contains(e))
                .unwrap_or(self.endpoint),
            _ => self.endpoint,
        }
    }

    /// The one request to make next, if any.
    pub(crate) fn plan(&self, s: &State, now: Duration) -> Option<Call> {
        let consent = s.saved.consented();
        let age = |at: Option<Duration>| Self::age(at, now);
        let active = now.saturating_sub(s.page_seen) < PAGE_ACTIVE;
        let fees_age = age(self.fees.as_ref().map(|f| f.1));
        if s.saved.operator_done() || s.authorized.is_some() {
            // Bonded: nothing to do (the page shows no balance).
            return None;
        }
        if !consent && !self.in_flight() && s.saved.bond_tx.is_none() {
            // Nothing to register (a Wi-Fi-only board): no request at all.
            return None;
        }
        // Needs no wallet: the owner sees real numbers before agreeing.
        if self.bond_wei.is_none() {
            return Some(Call::Bond);
        }
        if self.fees.is_none() {
            return Some(Call::Fees);
        }
        if !matches!(s.wallet, WalletState::Ready { .. }) {
            return (!consent && active && fees_age >= FEES_EVERY).then_some(Call::Fees);
        }
        if self.confirm.is_some() {
            return Some(Call::Confirm);
        }
        if self.exit_confirm.is_some() {
            return Some(Call::ExitConfirm);
        }
        let staked_age = age(self.staked.as_ref().map(|x| x.1));
        if self.staked.is_none() {
            return Some(Call::Staked);
        }
        if self.staked() {
            return (staked_age >= STAKE_IDLE).then_some(Call::Staked);
        }
        if let Some(sent) = &self.sent {
            if sent.reverted || sent.verdict {
                return Some(Call::Staked);
            }
            if let Some((_, index, _)) = sent.sweep {
                return Some(Call::Sweep(index));
            }
            if sent.rebroadcast {
                return Some(Call::Rebroadcast);
            }
            if sent.succeeded {
                return (staked_age >= RECEIPT_EVERY).then_some(Call::Staked);
            }
            if staked_age >= STAKE_EVERY {
                return Some(Call::Staked);
            }
            let quiet = now.saturating_sub(sent.last_at);
            if quiet >= LOOK_AFTER {
                // Ask endpoints that have no recent answer until two have one.
                let fresh: Vec<usize> = sent
                    .nonce_votes
                    .iter()
                    .filter(|(_, _, at)| now.saturating_sub(*at) < LOOK_AFTER)
                    .map(|(e, _, _)| *e)
                    .collect();
                if fresh.len() < QUORUM {
                    let endpoint = (0..ENDPOINTS)
                        .map(|i| (self.endpoint + i) % ENDPOINTS)
                        .find(|e| !fresh.contains(e))
                        .unwrap_or(self.endpoint);
                    return Some(Call::MinedNonce(endpoint));
                }
            }
            let nonce_used = sent.nonce_used == Some(true);
            let attempt_age = now.saturating_sub(sent.attempt_at);
            if attempt_age >= REPLACE_AFTER && !sent.capped && !sent.attempts_capped && !nonce_used
            {
                return Some(if fees_age > RECEIPT_EVERY {
                    Call::Fees
                } else {
                    Call::Replace
                });
            }
            if age(Some(sent.receipt_at)) >= RECEIPT_EVERY {
                return Some(Call::Receipt(sent.next_hash));
            }
            return None;
        }
        if self.failed.is_some() || self.record_broken.is_some() {
            return (staked_age >= STAKE_IDLE).then_some(Call::Staked);
        }
        let exiting_age = age(self.exiting.as_ref().map(|x| x.1));
        if self.exiting.is_none() {
            return Some(Call::Exiting);
        }
        let reread = if consent { STAKE_EVERY } else { STAKE_IDLE };
        if staked_age >= reread {
            return Some(Call::Staked);
        }
        if exiting_age >= reread {
            return Some(Call::Exiting);
        }
        if self.blocked_reason().is_some() {
            return None;
        }
        let balance_age = age(self.balance.as_ref().map(|b| b.1));
        if !consent {
            if self.balance.is_none() {
                return Some(Call::Balance);
            }
            return (active && fees_age >= FEES_EVERY).then_some(Call::Fees);
        }
        if conflict(s).is_some() {
            return None;
        }
        let preparing = self.prep.started.is_some();
        let balance_every = if active { BALANCE_ACTIVE } else { BALANCE_IDLE };
        if !preparing && balance_age >= balance_every {
            return Some(Call::Balance);
        }
        if !preparing && fees_age >= FEES_EVERY {
            return Some(Call::Fees);
        }
        let (Some((balance, _)), Some(fee)) = (&self.balance, self.fee_now()) else {
            return None;
        };
        if fee > ceiling() || *balance < self.bond_wei.clone()? + fee {
            return None;
        }
        let p = &self.prep;
        Some(if !p.fees_checked {
            Call::PrepFees
        } else if p.not_staked.len() < QUORUM {
            Call::PrepStaked
        } else if !p.exit_checked {
            Call::PrepExiting
        } else if !self.chain_ok[self.endpoint] {
            Call::ChainId
        } else if p.latest.is_none() {
            Call::NonceLatest
        } else if !p.pending_ok {
            Call::NoncePending
        } else if p.estimated.is_none() {
            Call::Estimate
        } else {
            Call::Send
        })
    }
}

enum Outcome {
    Next,
    Wait(Duration),
}

impl<P: Platform> Setup<P> {
    fn endpoint_rpc(&self, endpoint: usize) -> Rpc {
        Rpc::new(
            self.platform.http(),
            vec![network::RPC_URLS[endpoint % ENDPOINTS].to_string()],
        )
    }

    /// The only way to a wallet that signs: the owner's consent must be in the store now.
    pub(crate) fn signer(&self, secret: &[u8; 32]) -> Result<Wallet, String> {
        match self.platform.get(KEY_CONSENT) {
            Ok(Some(_)) => Wallet::from_secret(secret),
            Ok(None) => Err("The owner has not agreed to bond, so nothing was signed.".into()),
            Err(e) => Err(format!(
                "The board could not read the bond_ok setting ({e}), so nothing was signed."
            )),
        }
    }

    /// Whether the worker has chain work to do now (only asked while on Wi-Fi).
    pub(crate) fn chain_due(&self, s: &State, now: Duration) -> bool {
        // A bonded board still reads its balance ([`Chain::plan`] asks for nothing else then).
        s.fault.is_none()
            && (s.chain.retry_at.is_some_and(|at| now >= at)
                || now >= s.chain.next_at
                    && (self.authorize_due(s) || s.chain.plan(s, now).is_some()))
    }

    fn authorize_due(&self, s: &State) -> bool {
        s.chain.staked()
            && s.saved.consented()
            && s.authorized.is_none()
            && conflict(s).is_none()
            && matches!(s.wallet, WalletState::Ready { .. })
    }

    pub(crate) fn chain_step(&self, now: Duration) {
        let mut s = self.lock();
        if s.chain.retry_at.is_some_and(|at| now >= at) {
            // The automatic retry after a revert (bounded by `MAX_BOND_TRIES`).
            s.chain.retry_at = None;
            if s.chain.failed.take().is_some() {
                log::info!(
                    "setup: bond retry {} of {} after a revert",
                    s.saved.bond_fails,
                    MAX_BOND_TRIES - 1
                );
                s.chain.prep = Prep::default();
                s.chain.next_at = now;
            }
            return;
        }
        if s.chain
            .prep
            .started
            .is_some_and(|at| now.saturating_sub(at) > PREP_LIFE)
        {
            s.chain.prep = Prep::default();
        }
        let wallet = match &s.wallet {
            WalletState::Ready { secret, address } => Some((*secret, address.clone())),
            _ => None,
        };
        if self.authorize_due(&s) {
            drop(s);
            if let Some((secret, _)) = wallet {
                self.authorize(&secret, now);
            }
            return;
        }
        let Some(call) = s.chain.plan(&s, now) else {
            return;
        };
        let endpoint = s.chain.endpoint_for(call);
        if call == Call::Staked {
            // The next read goes to the next endpoint, whatever this one answers.
            s.chain.staked_turn = s.chain.staked_turn.wrapping_add(1);
        }
        drop(s);
        let rpc = self.endpoint_rpc(endpoint);
        let result = self.make(call, &rpc, endpoint, wallet.as_ref(), now);
        let mut s = self.lock();
        let kind = std::mem::discriminant(&call);
        match result {
            Ok(outcome) => {
                if s.chain.error.as_ref().is_some_and(|(k, _)| *k == kind) || s.chain.staked() {
                    s.chain.error = None;
                }
                s.chain.failures = 0;
                s.chain.next_at = match outcome {
                    Outcome::Next => now,
                    Outcome::Wait(wait) => now + wait,
                };
            }
            Err(e) => {
                log::warn!("setup: chain: {e}");
                let c = &mut s.chain;
                c.error = Some((kind, e));
                c.failures += 1;
                // The next request goes to the next endpoint.
                c.endpoint = (endpoint + 1) % ENDPOINTS;
                c.prep = Prep::default();
                if let Some((_, tried, _)) = &mut c.confirm {
                    *tried += 1;
                }
                if let Some((_, tried)) = &mut c.exit_confirm {
                    *tried += 1;
                }
                let wait = 2u64 << c.failures.min(4);
                c.next_at = now + Duration::from_secs(wait.min(30));
            }
        }
    }

    /// Make one request and record what it says.
    fn make(
        &self,
        call: Call,
        rpc: &Rpc,
        endpoint: usize,
        wallet: Option<&([u8; 32], String)>,
        now: Duration,
    ) -> Result<Outcome, String> {
        let registry = network::GATEWAY_REGISTRY;
        let next = Ok(Outcome::Next);
        match call {
            Call::Bond => {
                let bond = chain::registry_bond(rpc, registry)?;
                let mut s = self.lock();
                if bond != BigUint::from(network::BOND_WEI) {
                    let reason = format!(
                        "The gateway registry asks for a bond of {} ETH, not the {} ETH this board is built for; it will not bond.",
                        chain::format_eth(&bond, 6),
                        chain::format_eth(&BigUint::from(network::BOND_WEI), 6)
                    );
                    s.chain.bond_refused = Some(reason.clone());
                    return Err(reason);
                }
                s.chain.bond_refused = None;
                s.chain.bond_wei = Some(bond);
                return next;
            }
            Call::Fees | Call::PrepFees => {
                let fees = chain::fee_quote(rpc)?;
                let mut s = self.lock();
                s.chain.fees = Some((fees, now));
                if s.chain.fee_now().is_some_and(|fee| fee > ceiling()) {
                    s.chain.prep = Prep::default();
                } else if call == Call::PrepFees {
                    s.chain.prep.fees_checked = true;
                    s.chain.prep.started.get_or_insert(now);
                }
                return next;
            }
            _ => {}
        }
        let Some((secret, address)) = wallet else {
            return next;
        };
        match call {
            Call::Bond | Call::Fees | Call::PrepFees => next,
            Call::Staked | Call::PrepStaked | Call::Confirm => {
                let staked = chain::is_staked(rpc, registry, address)?;
                self.record_staked(call, staked, endpoint, now);
                next
            }
            Call::Exiting | Call::PrepExiting | Call::ExitConfirm => {
                // The registry's own exit field, never inferred from a held stake.
                let (bond, exit_at) = chain::registry_exit(rpc, registry, address)?;
                let exiting = bond != BigUint::default() && exit_at != BigUint::default();
                let mut s = self.lock();
                let c = &mut s.chain;
                if exiting {
                    let confirmed = call == Call::ExitConfirm
                        && c.exit_confirm.is_some_and(|(said, _)| said != endpoint);
                    if !confirmed {
                        c.exit_confirm = Some((endpoint, 0));
                        c.prep = Prep::default();
                        return next;
                    }
                    c.exit_confirm = None;
                    c.exiting = Some((true, now));
                    c.prep = Prep::default();
                    return next;
                }
                if call == Call::ExitConfirm {
                    c.endpoint = endpoint % ENDPOINTS;
                    c.error = Some((
                        std::mem::discriminant(&Call::ExitConfirm),
                        "The endpoints disagree about whether this address is leaving the gateway registry; checking again.".into(),
                    ));
                }
                c.exit_confirm = None;
                c.exiting = Some((false, now));
                if call == Call::PrepExiting {
                    c.prep.exit_checked = true;
                }
                next
            }
            Call::Balance => {
                let balance = chain::balance(rpc, address)?;
                self.lock().chain.balance = Some((balance, now));
                next
            }
            Call::ChainId => {
                let id = rpc.call("eth_chainId", json!([]))?;
                let mut s = self.lock();
                if id.as_str() != Some(format!("0x{:x}", network::CHAIN_ID).as_str()) {
                    s.chain.prep = Prep::default();
                    return Err(format!(
                        "{} is not a Sepolia endpoint; trying another.",
                        network::RPC_URLS[endpoint % ENDPOINTS]
                    ));
                }
                s.chain.chain_ok[endpoint % ENDPOINTS] = true;
                next
            }
            Call::NonceLatest => {
                let nonce = u64::try_from(chain::nonce(rpc, address, "latest")?)
                    .map_err(|_| "nonce out of range")?;
                let mut s = self.lock();
                s.chain.prep.latest = Some(nonce);
                s.chain.prep.started.get_or_insert(now);
                next
            }
            Call::NoncePending => {
                let pending = chain::nonce(rpc, address, "pending")?;
                let mut s = self.lock();
                let latest = s.chain.prep.latest.unwrap_or(u64::MAX);
                if pending > BigUint::from(latest) {
                    s.chain.prep = Prep::default();
                    return Err("A transaction from this board is still waiting to be mined; the board waits for it before sending the bond.".into());
                }
                s.chain.prep.pending_ok = true;
                next
            }
            Call::Estimate => {
                let bond = self.lock().chain.bond_wei.clone().unwrap_or_default();
                let gas = chain::estimate_gas(
                    rpc,
                    address,
                    registry,
                    &chain::register_calldata(),
                    &bond,
                )?;
                let mut s = self.lock();
                s.chain.prep.estimates.push((endpoint, gas));
                if s.chain.prep.estimates.len() < 2 {
                    return next;
                }
                let all: Vec<String> = s
                    .chain
                    .prep
                    .estimates
                    .iter()
                    .map(|(_, g)| g.to_string())
                    .collect();
                let gas = s
                    .chain
                    .prep
                    .estimates
                    .iter()
                    .map(|(_, g)| g.clone())
                    .max()
                    .unwrap_or_default();
                let low = s
                    .chain
                    .prep
                    .estimates
                    .iter()
                    .map(|(_, g)| g.clone())
                    .min()
                    .unwrap_or_default();
                let refused = if low < BigUint::from(network::BOND_GAS_FLOOR) {
                    Some(format!(
                        "An endpoint estimated the bond at {low} gas, below the {} that registering can need; the board does not trust it and waits.",
                        network::BOND_GAS_FLOOR
                    ))
                } else if gas_for(&gas).is_none() {
                    Some(format!(
                        "The bond would need {gas} gas, more than the board allows with its margin (at most {}); not sent.",
                        network::BOND_GAS_CAP
                    ))
                } else {
                    None
                };
                if let Some(reason) = refused {
                    log::warn!("setup: bond gas estimates {} refused", all.join(", "));
                    s.chain.prep = Prep::default();
                    s.chain.gas_refused = Some(reason.clone());
                    return Err(reason);
                }
                let limit = gas_for(&gas).unwrap_or_else(gas_cap);
                log::info!(
                    "setup: bond gas estimates {}; signing with a limit of {limit}",
                    all.join(", ")
                );
                s.chain.gas_refused = None;
                s.chain.prep.estimated = Some(limit);
                // With the real gas limit, the fee may now be over the ceiling: wait then.
                if s.chain.fee_now().is_some_and(|fee| fee > ceiling()) {
                    s.chain.prep = Prep::default();
                    return Ok(Outcome::Wait(FEES_EVERY));
                }
                next
            }
            Call::Send | Call::Replace | Call::Rebroadcast => self.send(call, rpc, secret, now),
            Call::Receipt(index) => {
                let Some(hash) = self.attempt(index) else {
                    return next;
                };
                let receipt = chain::receipt(rpc, &hash)?;
                let mut s = self.lock();
                let Some(sent) = &mut s.chain.sent else {
                    return next;
                };
                sent.receipt_at = now;
                sent.next_hash = (index + 1) % sent.hashes.len();
                note_receipt(sent, receipt);
                next
            }
            Call::MinedNonce(_) => {
                let mined = u64::try_from(chain::nonce(rpc, address, "latest")?)
                    .map_err(|_| "nonce out of range")?;
                let mut s = self.lock();
                let Some(sent) = &mut s.chain.sent else {
                    return next;
                };
                let endpoint = endpoint % ENDPOINTS;
                sent.nonce_votes
                    .retain(|(e, _, at)| *e != endpoint && now.saturating_sub(*at) < LOOK_AFTER);
                sent.nonce_votes.push((endpoint, mined, now));
                if sent.nonce_votes.len() < QUORUM {
                    return next;
                }
                // Two endpoints: act only when they agree.
                let used: Vec<bool> = sent
                    .nonce_votes
                    .iter()
                    .map(|(_, n, _)| *n > sent.nonce)
                    .collect();
                if used.iter().any(|u| *u != used[0]) {
                    sent.nonce_disagree = true;
                    sent.nonce_used = None;
                    return next;
                }
                sent.nonce_disagree = false;
                sent.nonce_used = Some(used[0]);
                if !used[0] {
                    // Two endpoints say the nonce is free again: earlier empty sweeps no
                    // longer count toward "did not happen".
                    sent.empty_sweeps = 0;
                }
                if Chain::age(sent.swept_at, now) >= LOOK_AFTER {
                    // Not included: does anyone know it? Included (by this or something
                    // else): was any attempt mined?
                    let kind = if used[0] {
                        SweepKind::Receipt
                    } else {
                        SweepKind::Known
                    };
                    sent.sweep = Some((kind, 0, 0));
                }
                next
            }
            Call::Sweep(index) => {
                let (kind, hash, count) = {
                    let s = self.lock();
                    let Some(sent) = &s.chain.sent else {
                        return next;
                    };
                    let Some((kind, _, _)) = sent.sweep else {
                        return next;
                    };
                    let hash = sent.hashes[(index / ENDPOINTS) % sent.hashes.len()].clone();
                    (kind, hash, sent.hashes.len())
                };
                let answer = match kind {
                    SweepKind::Known => chain::transaction_known(rpc, &hash),
                    SweepKind::Receipt => chain::receipt(rpc, &hash).map(|receipt| {
                        let found = receipt != Receipt::Pending;
                        if let Some(sent) = &mut self.lock().chain.sent {
                            note_receipt(sent, receipt);
                        }
                        found
                    }),
                };
                let mut s = self.lock();
                let Some(sent) = &mut s.chain.sent else {
                    return next;
                };
                let Some((_, _, mut silent)) = sent.sweep else {
                    return next;
                };
                let found = match answer {
                    Ok(found) => found,
                    // Tried and not answering: the rest of this sweep skips it.
                    Err(_) => {
                        silent |= 1 << (endpoint % ENDPOINTS);
                        false
                    }
                };
                if found {
                    // A receipt ends the sweeping (the bond succeeded or reverted); a known
                    // transaction means it is still on its way.
                    sent.sweep = None;
                    sent.swept_at = Some(now);
                    sent.unseen = false;
                    sent.silent.clear();
                    return next;
                }
                let mut step = index + 1;
                while step < count * ENDPOINTS && silent & (1 << (step % ENDPOINTS)) != 0 {
                    step += 1;
                }
                if step < count * ENDPOINTS {
                    sent.sweep = Some((kind, step, silent));
                    return next;
                }
                sent.sweep = None;
                sent.swept_at = Some(now);
                sent.silent = (0..ENDPOINTS).filter(|e| silent & (1 << e) != 0).collect();
                // It counts only if enough endpoints answered every question in it.
                if ENDPOINTS - sent.silent.len() < QUORUM {
                    return next;
                }
                match kind {
                    SweepKind::Known => {
                        // Not seen anywhere and its nonce is unused: send the same
                        // transaction again (same nonce and fee, so the same hash).
                        sent.unseen = true;
                        sent.rebroadcast = true;
                    }
                    SweepKind::Receipt => {
                        sent.empty_sweeps += 1;
                        sent.verdict = sent.empty_sweeps >= EMPTY_SWEEPS;
                    }
                }
                next
            }
        }
    }

    fn attempt(&self, index: usize) -> Option<String> {
        let s = self.lock();
        let sent = s.chain.sent.as_ref()?;
        Some(sent.hashes[index % sent.hashes.len()].clone())
    }

    /// Record an `isStaked` answer. Staked wins, but without a receipt of its own the board
    /// needs a second endpoint to agree.
    fn record_staked(&self, call: Call, staked: bool, endpoint: usize, now: Duration) {
        let mut s = self.lock();
        let c = &mut s.chain;
        if staked {
            let own_receipt = c.sent.as_ref().is_some_and(|sent| sent.succeeded);
            let confirmed =
                call == Call::Confirm && c.confirm.is_some_and(|(said, _, _)| said != endpoint);
            if !own_receipt && !confirmed {
                if !c.prep.not_staked.is_empty() {
                    c.error = Some((
                        std::mem::discriminant(&Call::Confirm),
                        "The endpoints disagree about whether this address is already bonded; checking again.".into(),
                    ));
                }
                c.confirm = Some((endpoint, 0, 0));
                c.prep = Prep::default();
                return;
            }
            c.confirm = None;
            c.staked = Some((true, now));
            c.failed = None;
            c.prep = Prep::default();
            if c.sent.take().is_some() {
                // The bond reached its end: the record has done its job.
                log::info!("setup: bond confirmed");
                s.saved.bond_tx = None;
                drop(s);
                let _ = self.platform.remove(KEY_BOND_TX);
            }
            return;
        }
        if call == Call::Confirm {
            c.error = Some((
                std::mem::discriminant(&Call::Confirm),
                "The endpoints disagree about whether this address is already bonded; checking again.".into(),
            ));
            if let Some((_, tried, no)) = &mut c.confirm {
                *no += 1;
                *tried += 1;
                if !c.prep.not_staked.contains(&endpoint) {
                    c.prep.not_staked.push(endpoint);
                }
                if *no < ENDPOINTS - 1 {
                    // One yes, one no: the third decides.
                    return;
                }
            }
        }
        c.confirm = None;
        c.staked = Some((false, now));
        if call == Call::PrepStaked && !c.prep.not_staked.contains(&endpoint) {
            c.prep.not_staked.push(endpoint);
        }
        let Some(sent) = &mut c.sent else { return };
        if sent.reverted {
            let tx = sent.hashes.last().cloned();
            c.sent = None;
            let tries = s.saved.bond_fails.saturating_add(1);
            s.saved.bond_fails = tries;
            // Counted before the record goes: a power cut between the two counts this revert
            // again on the next boot (one try fewer), never one try more.
            let counted = self.platform.set(KEY_BOND_FAILS, &tries.to_string());
            let terminal = tries >= MAX_BOND_TRIES || counted.is_err();
            let c = &mut s.chain;
            c.failed = Some((revert_reason(tries, terminal), tx));
            c.retry_at = (!terminal).then_some(now + REVERT_RETRY_AFTER);
            log::warn!(
                "setup: bond reverted (attempt {tries} of {MAX_BOND_TRIES}); {}",
                if terminal {
                    "no more automatic retries"
                } else {
                    "trying again in 10 minutes"
                }
            );
            s.saved.bond_tx = None;
            drop(s);
            let _ = self.platform.remove(KEY_BOND_TX);
        } else if sent.verdict {
            c.sent = None;
            c.notice = Some("Another transaction from this board's wallet took the bond's place in line, so the bond did not happen and nothing was locked. The board is sending it again.".into());
            log::info!("setup: bond nonce used by another transaction; sending again");
            s.saved.bond_tx = None;
            drop(s);
            let _ = self.platform.remove(KEY_BOND_TX);
        }
    }

    /// Sign a bond, a replacement at the same nonce, or the same transaction again; save it,
    /// then broadcast it.
    fn send(
        &self,
        call: Call,
        rpc: &Rpc,
        secret: &[u8; 32],
        now: Duration,
    ) -> Result<Outcome, String> {
        let (nonce, gas, fees, bond, previous) = {
            let mut s = self.lock();
            let c = &mut s.chain;
            let bond = c.bond_wei.clone().ok_or("no bond amount")?;
            if bond != BigUint::from(network::BOND_WEI) {
                return Err("the bond amount is not the one this board is built for".into());
            }
            let gas = match (&c.sent, call) {
                (Some(sent), _) => sent.gas.clone(),
                (None, Call::Send) => c.prep.estimated.clone().ok_or("no gas estimate")?,
                _ => return Ok(Outcome::Next),
            };
            let (nonce, fees) = match (&c.sent, call) {
                (Some(sent), Call::Rebroadcast) => (
                    sent.nonce,
                    Fees {
                        max_fee: sent.max_fee.clone(),
                        priority: sent.priority.clone(),
                    },
                ),
                (Some(sent), Call::Replace) => {
                    let (quote, _) = c.fees.clone().ok_or("no fee quote")?;
                    (sent.nonce, bumped(&quote, Some(sent)))
                }
                (None, Call::Send) => {
                    let (quote, _) = c.fees.clone().ok_or("no fee quote")?;
                    (c.prep.latest.ok_or("no nonce")?, bumped(&quote, None))
                }
                _ => return Ok(Outcome::Next),
            };
            if &fees.max_fee * &gas > ceiling() {
                if let Some(sent) = &mut c.sent {
                    sent.capped = true;
                }
                c.prep = Prep::default();
                return Ok(Outcome::Wait(FEES_EVERY));
            }
            let previous = c
                .sent
                .as_ref()
                .map(|sent| sent.hashes.clone())
                .unwrap_or_default();
            if call == Call::Replace && previous.len() >= MAX_ATTEMPTS {
                if let Some(sent) = &mut c.sent {
                    sent.attempts_capped = true;
                }
                return Ok(Outcome::Wait(FEES_EVERY));
            }
            (nonce, gas, fees, bond, previous)
        };
        if call == Call::Send {
            // A new bond: never past the bound, whatever the state in memory says.
            let fails = match self.platform.get(KEY_BOND_FAILS) {
                Ok(None) => 0,
                Ok(Some(n)) => n.trim().parse::<u32>().unwrap_or(u32::MAX),
                Err(_) => u32::MAX,
            };
            if fails >= MAX_BOND_TRIES {
                self.lock().chain.prep = Prep::default();
                return Err(format!(
                    "{fails} bonds reverted already (bond_fails); no new bond is sent."
                ));
            }
        }
        let wallet = self.signer(secret)?;
        let raw = wallet.sign_value(
            &BigUint::from(network::CHAIN_ID),
            &BigUint::from(nonce),
            &fees.priority,
            &fees.max_fee,
            &gas,
            &microtor::util::hex_fixed::<20>(network::GATEWAY_REGISTRY.trim_start_matches("0x"))
                .map_err(|_| "registry address")?,
            &bond,
            &chain::register_calldata(),
        )?;
        let tx = chain::SignedTransaction {
            hash: format!("0x{}", microtor::util::hex_encode(&chain::keccak256(&raw))),
            max_cost: &bond + &fees.max_fee * &gas,
            raw,
        };
        let mut hashes = previous;
        if !hashes.contains(&tx.hash) {
            hashes.push(tx.hash.clone());
        }
        let (first_at, attempt_at) = self.lock().chain.sent.as_ref().map_or((now, now), |old| {
            // Sending the same transaction again does not restart its replacement timer.
            let attempt_at = if call == Call::Rebroadcast {
                old.attempt_at
            } else {
                now
            };
            (old.first_at, attempt_at)
        });
        let mut sent = Sent {
            first_at,
            attempt_at,
            ..Sent::new(nonce, gas, &fees, hashes, now)
        };
        // What is known about the nonce carries over to a new attempt at the same nonce.
        if let Some(old) = self
            .lock()
            .chain
            .sent
            .as_ref()
            .filter(|old| old.nonce == nonce)
        {
            sent.nonce_votes = old.nonce_votes.clone();
            sent.nonce_used = old.nonce_used;
            sent.empty_sweeps = old.empty_sweeps;
            sent.swept_at = old.swept_at;
        }
        // Saved before it is broadcast: after a power cut the board looks for it instead of
        // sending a second one.
        self.platform
            .set(KEY_BOND_TX, &sent.record())
            .map_err(|e| format!("Could not save the bond transaction ({e}); nothing was sent."))?;
        {
            let mut s = self.lock();
            s.saved.bond_tx = Some(sent.record());
            s.chain.prep = Prep::default();
            let unseen =
                s.chain.sent.as_ref().is_some_and(|old| old.unseen) && call == Call::Rebroadcast;
            s.chain.sent = Some(Sent { unseen, ..sent });
        }
        let broadcast = chain::broadcast(rpc, &tx);
        log::info!(
            "setup: bond {} tx={}",
            match call {
                Call::Replace => "replaced",
                Call::Rebroadcast => "sent again",
                _ => "sent",
            },
            tx.hash
        );
        match &broadcast {
            // The endpoint already has it: that is what was wanted.
            Err(e) if e.contains("already known") || e.contains("known transaction") => {
                return Ok(Outcome::Wait(RECEIPT_EVERY));
            }
            _ => {}
        }
        if let Err(e) = broadcast {
            // It may have gone out anyway ("already known", "nonce too low", a lost reply):
            // look for it rather than forget it.
            if let Some(sent) = &mut self.lock().chain.sent {
                sent.unsure = true;
            }
            return Err(format!(
                "The network's reply to the bond was an error ({e}); the board is checking whether it went out."
            ));
        }
        Ok(Outcome::Wait(RECEIPT_EVERY))
    }

    /// Sign the operator authorization and store what the node needs, writing only settings
    /// that are missing, between the in-progress marker's write and its removal. Consent is
    /// removed last, so a power cut anywhere leaves `setup_needed` saying so.
    fn authorize(&self, secret: &[u8; 32], now: Duration) {
        let result = (|| -> Result<String, String> {
            let wallet = self.signer(secret)?;
            let onion = self.platform.onion()?;
            let signature = wallet.operator_signature(&onion)?;
            let operator = wallet.address_hex();
            let p = &self.platform;
            p.set(KEY_IN_PROGRESS, "1")?;
            self.lock().saved.in_progress = true;
            let mut wanted: Vec<(&str, String)> = network::node_settings().into_iter().collect();
            wanted.push(("operator", operator.clone()));
            wanted.push(("operator_sig", signature));
            let mut written = Vec::new();
            for (key, value) in &wanted {
                match p.get(key)? {
                    None => {
                        p.set(key, value)?;
                        written.push(*key);
                    }
                    Some(existing) => {
                        let agrees = match *key {
                            "contract" | "operator" => existing.trim().eq_ignore_ascii_case(value),
                            "epoch" | "operator_sig" => existing.trim() == value,
                            // Their own endpoints and Elders are kept.
                            _ => true,
                        };
                        if !agrees {
                            return Err(format!(
                                "the {key} setting already holds a different value; setup will not change it"
                            ));
                        }
                    }
                }
            }
            // Everything written must read back as written before the marker goes.
            for (key, value) in wanted.iter().filter(|(k, _)| written.contains(k)) {
                if p.get(key)?.as_deref() != Some(value.as_str()) {
                    return Err(format!("{key} read back differently"));
                }
            }
            p.remove(KEY_BOND_TX)?;
            p.remove(KEY_IN_PROGRESS)?;
            // The revert count and any old deferral go with the registration, whatever the
            // memory says (a hand-written count is removed too).
            p.remove(KEY_BOND_FAILS)?;
            p.remove(KEY_DEFERRED)?;
            p.remove(KEY_FIELD_BOOTS)?;
            p.remove(KEY_CONSENT)?;
            log::info!("setup: operator authorization stored for {onion}");
            Ok(operator)
        })();
        let check = crate::setup::operator_check(&self.platform);
        let mut s = self.lock();
        s.operator_check = check;
        match result {
            Ok(operator) => {
                let saved = &mut s.saved;
                saved.in_progress = false;
                saved.consent = false;
                saved.bond_tx = None;
                saved.bond_fails = 0;
                saved
                    .contract
                    .get_or_insert(network::STAKING_CONTRACT.into());
                saved
                    .epoch
                    .get_or_insert(network::EPOCH_SECONDS.to_string());
                saved.operator = Some(operator.clone());
                saved.operator_sig = Some("set".into());
                s.chain.sent = None;
                s.chain.notice = None;
                s.settings_error = None;
                s.authorized = Some(operator);
            }
            Err(e) => {
                s.settings_error = Some(format!(
                    "The board could not save its node settings ({e}). It will try again; it stays in setup mode until they are saved."
                ));
                s.chain.next_at = now + Duration::from_secs(10);
            }
        }
    }

    pub(crate) fn chain_json(&self, s: &State, now: Duration) -> Value {
        let c = &s.chain;
        let eth = |v: &BigUint| format_eth(v, 6);
        let status = if s.authorized.is_some() {
            "authorized"
        } else if c.staked() {
            "staked"
        } else if let Some(reason) = c.blocked_reason() {
            return json!({"status": "blocked", "reason": reason, "error": c.error.as_ref().map(|e| &e.1), "bond": c.bond_wei.as_ref().map(eth)});
        } else if let Some(sent) = &c.sent {
            if sent.succeeded {
                "confirming"
            } else {
                "pending"
            }
        } else if c.failed.is_some() {
            "failed"
        } else if c.bond_wei.is_none() {
            "checking"
        } else if !s.saved.consented() {
            "ready"
        } else if c.staked.is_none() || c.confirm.is_some() {
            "checking"
        } else if c.fee_now().is_some_and(|fee| fee > ceiling()) {
            "fees_high"
        } else if c.prep.started.is_some() {
            "sending"
        } else {
            "funding"
        };
        let mut out = json!({
            "status": status,
            "error": c.error.as_ref().map(|e| &e.1),
            "notice": c.notice,
            "bond": c.bond_wei.as_ref().map(eth),
            "balance": c.balance.as_ref().map(|b| eth(&b.0)),
            "ceiling": eth(&ceiling()),
            "fee": c.fee_now().map(|f| eth(&f)),
        });
        if let Some(needed) = c.needed() {
            out["needed"] = json!(eth(&needed));
            if let Some((balance, _)) = &c.balance {
                let more = if *balance >= needed {
                    BigUint::default()
                } else {
                    needed - balance
                };
                out["more"] = json!(eth(&more));
            }
        }
        if let Some(sent) = &c.sent {
            out["tx"] = json!(sent.hashes.last());
            out["attempts"] = json!(sent.hashes.len());
            out["pending_seconds"] = json!(now.saturating_sub(sent.first_at).as_secs());
            out["capped"] = json!(sent.capped || sent.attempts_capped);
            out["silent"] = json!(sent
                .silent
                .iter()
                .map(|e| network::RPC_URLS[*e % ENDPOINTS])
                .collect::<Vec<_>>());
            out["nonce_disagree"] = json!(sent.nonce_disagree);
            out["unsure"] = json!(sent.unsure);
            out["unseen"] = json!(sent.unseen);
        }
        if let Some((reason, tx)) = &c.failed {
            out["reason"] = json!(reason);
            out["tx"] = json!(tx);
        }
        out
    }
}

/// What the state and the log say about a reverted bond.
pub(crate) fn revert_reason(tries: u32, terminal: bool) -> String {
    if terminal {
        format!("The gateway registry refused the bond {tries} times (the transaction reverted; only the fee was spent each time). The board does not try again by itself.")
    } else {
        format!("The gateway registry refused the bond (the transaction reverted; only the fee was spent). Attempt {tries} of {MAX_BOND_TRIES}; the board tries again by itself in 10 minutes.")
    }
}

fn note_receipt(sent: &mut Sent, receipt: Receipt) {
    match receipt {
        Receipt::Pending => {}
        Receipt::Succeeded { .. } => sent.succeeded = true,
        // One attempt at this nonce was mined and reverted, so none of the others can be.
        // Confirm with isStaked (which wins) before saying so.
        Receipt::Reverted { .. } => sent.reverted = true,
    }
}
