//! The node's view of the chain: the staking contract's current root, and the one
//! transaction a node ever sends, a slash.
//!
//! The platform supplies HTTPS (`Http`); everything here is blocking code that runs on a
//! helper thread, plus the tasks that start it without stalling the event loop.

use std::sync::Arc;
use std::time::{Duration, Instant};

use ark_bn254::Fr;
use k256::ecdsa::SigningKey;
use microtor::rt::{sleep, spawn};
use num_bigint::BigUint;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};

use crate::node::{Node, OverSpend};
use crate::rln::{fr_to_dec, rate_commitment, recover_secret};

/// Tries per over-spend before giving up on the transaction.
const SLASH_ATTEMPTS: u32 = 4;

/// Storage slot of `currentRoot` in the staking contract.
const ROOT_SLOT: &str = "0x3";

/// A blocking HTTP client. Implementations verify TLS certificates.
pub trait Http: Send + Sync + 'static {
    /// POST a JSON body, return the response body.
    fn post_json(&self, url: &str, body: &str) -> Result<String, String>;
    /// GET a page; return the status and whether a `cf-mitigated` header was present.
    fn get_status(&self, url: &str) -> Result<(u16, bool), String>;
}

/// JSON-RPC over a list of endpoints, tried in order from the last one that worked.
#[derive(Clone)]
pub struct Rpc {
    http: Arc<dyn Http>,
    urls: Arc<Vec<String>>,
}

impl Rpc {
    pub fn new(http: Arc<dyn Http>, urls: Vec<String>) -> Self {
        Self {
            http,
            urls: Arc::new(urls),
        }
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body =
            json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let mut last = "no RPC endpoint configured".to_string();
        for url in self.urls.iter() {
            let reply = match self.http.post_json(url, &body) {
                Ok(reply) => reply,
                Err(e) => {
                    last = format!("{method}: {e}");
                    continue;
                }
            };
            // The parser recurses once per level (352 bytes of stack each, measured), and on
            // the device this runs on a 12 KB stack: a reply nested 30 deep would overflow it.
            if crate::proto::too_deep(reply.as_bytes(), MAX_REPLY_DEPTH).is_some() {
                last = format!("{method}: reply nested too deep");
                continue;
            }
            let parsed: Value = match serde_json::from_str(&reply) {
                Ok(v) => v,
                Err(_) => {
                    last = format!("{method}: reply is not JSON");
                    continue;
                }
            };
            if let Some(error) = parsed.get("error").filter(|e| !e.is_null()) {
                // The endpoint answered: a JSON-RPC error is the answer, not a reason to ask
                // another one.
                let message = error["message"].as_str().unwrap_or("error");
                return Err(format!(
                    "{method}: {}",
                    message.chars().take(120).collect::<String>()
                ));
            }
            return Ok(parsed["result"].clone());
        }
        Err(last)
    }

    fn quantity(&self, method: &str, params: Value) -> Result<BigUint, String> {
        let value = self.call(method, params)?;
        value
            .as_str()
            .and_then(from_quantity)
            .ok_or_else(|| format!("{method}: not a quantity"))
    }
}

/// Deepest nesting of arrays and objects accepted in a JSON-RPC reply. The replies this
/// node asks for go 5 deep at most (a receipt: reply, result, logs, log, topics).
const MAX_REPLY_DEPTH: usize = 8;

fn from_quantity(text: &str) -> Option<BigUint> {
    let hex = text.strip_prefix("0x")?;
    if hex.is_empty() {
        return Some(BigUint::default());
    }
    BigUint::parse_bytes(hex.as_bytes(), 16)
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

fn hex(data: &[u8]) -> String {
    format!("0x{}", microtor::util::hex_encode(data))
}

fn selector(signature: &str) -> [u8; 4] {
    keccak256(signature.as_bytes())[..4].try_into().unwrap()
}

fn word(value: &BigUint) -> [u8; 32] {
    let bytes = value.to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - bytes.len().min(32)..].copy_from_slice(&bytes[bytes.len().saturating_sub(32)..]);
    out
}

fn fr_word(value: &Fr) -> [u8; 32] {
    word(&BigUint::parse_bytes(fr_to_dec(value).as_bytes(), 10).unwrap_or_default())
}

/// Read the staking contract's current root at a block tag. `None` means the set is empty.
pub fn read_root(rpc: &Rpc, contract: &str, tag: &str) -> Result<Option<String>, String> {
    let value = rpc.quantity("eth_getStorageAt", json!([contract, ROOT_SLOT, tag]))?;
    Ok((value != BigUint::default()).then(|| value.to_str_radix(10)))
}

/// The roots a node accepts from one on-chain set: the current one, plus each root it
/// superseded for one freshness window, so a client proving against the previous root just
/// as a registration lands is not refused.
pub struct RootRing {
    current: Option<String>,
    retired: Vec<(String, Instant)>,
    last_ok: Option<Instant>,
    window: Duration,
    /// How long the source may stay silent before its roots stop counting.
    stale_after: Duration,
}

impl RootRing {
    /// `window` is how long a superseded root stays accepted; `poll` is how often the source
    /// is read. The source counts as silent after three windows or two missed polls,
    /// whichever is longer.
    pub fn new(window: Duration, poll: Duration) -> Self {
        Self {
            current: None,
            retired: Vec::new(),
            last_ok: None,
            window,
            stale_after: (window * 3).max(poll * 5 / 2),
        }
    }

    pub fn observe(&mut self, root: Option<String>, now: Instant) {
        // A gap longer than the window means roots may have come and gone unseen.
        if self
            .last_ok
            .is_some_and(|t| now.duration_since(t) > self.stale_after)
        {
            self.retired.clear();
        }
        if root != self.current {
            if let Some(old) = self.current.take() {
                self.retired.push((old, now));
            }
            self.current = root;
        }
        self.last_ok = Some(now);
    }

    /// Accepted roots right now. A source that has gone silent contributes nothing: better to refuse than to admit against a set that may have changed.
    pub fn roots(&mut self, now: Instant) -> Vec<String> {
        let window = self.window;
        self.retired
            .retain(|(_, at)| now.duration_since(*at) <= window);
        match self.last_ok {
            Some(t) if now.duration_since(t) <= self.stale_after => self
                .current
                .iter()
                .cloned()
                .chain(self.retired.iter().map(|(r, _)| r.clone()))
                .collect(),
            _ => Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Transactions

fn rlp_bytes(data: &[u8], out: &mut Vec<u8>) {
    if data.len() == 1 && data[0] < 0x80 {
        out.push(data[0]);
    } else {
        rlp_length(data.len(), 0x80, out);
        out.extend_from_slice(data);
    }
}

fn rlp_length(len: usize, offset: u8, out: &mut Vec<u8>) {
    if len < 56 {
        out.push(offset + len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(offset + 55 + (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

fn rlp_uint(value: &BigUint, out: &mut Vec<u8>) {
    if *value == BigUint::default() {
        out.push(0x80);
    } else {
        rlp_bytes(&value.to_bytes_be(), out);
    }
}

fn rlp_list(items: &[u8], out: &mut Vec<u8>) {
    rlp_length(items.len(), 0xc0, out);
    out.extend_from_slice(items);
}

/// A secp256k1 key that signs EIP-1559 transactions.
pub struct Wallet {
    key: SigningKey,
    pub address: [u8; 20],
}

impl Wallet {
    pub fn from_secret(secret: &[u8; 32]) -> Result<Self, String> {
        let key =
            SigningKey::from_slice(secret).map_err(|_| "not a valid secp256k1 key".to_string())?;
        let public = key.verifying_key().to_encoded_point(false);
        let address: [u8; 20] = keccak256(&public.as_bytes()[1..])[12..].try_into().unwrap();
        Ok(Self { key, address })
    }

    pub fn address_hex(&self) -> String {
        hex(&self.address)
    }

    /// The raw signed type-2 transaction.
    #[allow(clippy::too_many_arguments)]
    fn sign(
        &self,
        chain_id: &BigUint,
        nonce: &BigUint,
        max_priority_fee: &BigUint,
        max_fee: &BigUint,
        gas: &BigUint,
        to: &[u8; 20],
        data: &[u8],
    ) -> Result<Vec<u8>, String> {
        let mut fields = Vec::with_capacity(160 + data.len());
        rlp_uint(chain_id, &mut fields);
        rlp_uint(nonce, &mut fields);
        rlp_uint(max_priority_fee, &mut fields);
        rlp_uint(max_fee, &mut fields);
        rlp_uint(gas, &mut fields);
        rlp_bytes(to, &mut fields);
        rlp_uint(&BigUint::default(), &mut fields); // value
        rlp_bytes(data, &mut fields);
        rlp_list(&[], &mut fields); // access list
        let mut unsigned = vec![0x02];
        rlp_list(&fields, &mut unsigned);
        let (signature, recovery) = self
            .key
            .sign_prehash_recoverable(&keccak256(&unsigned))
            .map_err(|_| "signing failed".to_string())?;
        let bytes = signature.to_bytes();
        rlp_uint(&BigUint::from(recovery.to_byte()), &mut fields);
        rlp_uint(&BigUint::from_bytes_be(&bytes[..32]), &mut fields);
        rlp_uint(&BigUint::from_bytes_be(&bytes[32..]), &mut fields);
        let mut raw = vec![0x02];
        rlp_list(&fields, &mut raw);
        Ok(raw)
    }
}

fn parse_address(text: &str) -> Result<[u8; 20], String> {
    text.strip_prefix("0x")
        .and_then(|h| microtor::util::hex_fixed::<20>(h).ok())
        .ok_or_else(|| "not a 0x address".to_string())
}

/// Estimate, price, sign and broadcast a call to `to`. Returns the transaction hash. Errors
/// never carry the calldata.
fn send_transaction(rpc: &Rpc, wallet: &Wallet, to: &str, data: &[u8]) -> Result<String, String> {
    let from = wallet.address_hex();
    let chain_id = rpc.quantity("eth_chainId", json!([]))?;
    let estimated = rpc.quantity(
        "eth_estimateGas",
        json!([{"from": from, "to": to, "data": hex(data)}]),
    )?;
    let gas = estimated * 120u32 / 100u32;
    let nonce = rpc.quantity("eth_getTransactionCount", json!([from, "pending"]))?;
    let gas_price = rpc.quantity("eth_gasPrice", json!([]))?;
    // The next block's base fee. `eth_feeHistory` answers in a few hundred bytes, where a
    // whole block (which also carries the field) can run to tens of kilobytes.
    let history = rpc.call("eth_feeHistory", json!(["0x1", "latest", []]))?;
    let base_fee = history["baseFeePerGas"]
        .as_array()
        .and_then(|fees| fees.last())
        .and_then(Value::as_str)
        .and_then(from_quantity)
        .ok_or("eth_feeHistory returned no base fee")?;
    let priority = rpc
        .quantity("eth_maxPriorityFeePerGas", json!([]))
        .ok()
        .or_else(|| (gas_price > base_fee).then(|| &gas_price - &base_fee))
        .unwrap_or_else(|| gas_price.clone().min(BigUint::from(1_000_000_000u64)));
    let max_fee = (&base_fee * 2u32 + &priority).max(gas_price);
    let raw = wallet.sign(
        &chain_id,
        &nonce,
        &priority,
        &max_fee,
        &gas,
        &parse_address(to)?,
        data,
    )?;
    let hash = hex(&keccak256(&raw));
    rpc.call("eth_sendRawTransaction", json!([hex(&raw)]))?;
    Ok(hash)
}

/// Slash the member behind an over-spend: recover the secret, find which tier's leaf is
/// bonded, and send `slash(commitment, secret, limit, receiver)`. Without a wallet this is a
/// dry run that only reports the leaf. Returns a line for the log; the secret is never in it.
pub fn slash(
    rpc: &Rpc,
    contract: &str,
    wallet: Option<&Wallet>,
    tiers: &[u64],
    over_spend: &OverSpend,
) -> Result<String, String> {
    let secret = recover_secret(
        (&over_spend.first.0, &over_spend.first.1),
        (&over_spend.second.0, &over_spend.second.1),
    )?;
    let limit_of = selector("limitOf(uint256)");
    let mut found = None;
    for &limit in tiers {
        let leaf = rate_commitment(secret, limit);
        let mut data = limit_of.to_vec();
        data.extend_from_slice(&fr_word(&leaf));
        let bonded = rpc.quantity(
            "eth_call",
            json!([{"to": contract, "data": hex(&data)}, "latest"]),
        )?;
        if bonded == BigUint::from(limit) {
            found = Some((leaf, limit));
            break;
        }
    }
    let Some((leaf, limit)) = found else {
        return Ok(
            "over-spend by a member with no live bond in this set (nothing to slash)".into(),
        );
    };
    let Some(wallet) = wallet else {
        return Ok(format!(
            "SLASH (dry-run) leaf={} limit={limit}: no slash key configured",
            fr_to_dec(&leaf)
        ));
    };
    let mut data = selector("slash(uint256,uint256,uint256,address)").to_vec();
    data.extend_from_slice(&fr_word(&leaf));
    data.extend_from_slice(&fr_word(&secret));
    data.extend_from_slice(&word(&BigUint::from(limit)));
    data.extend_from_slice(&[0u8; 12]);
    data.extend_from_slice(&wallet.address);
    let hash = send_transaction(rpc, wallet, contract, &data)?;
    Ok(format!(
        "SLASH sent leaf={} limit={limit} tx={hash}",
        fr_to_dec(&leaf)
    ))
}

// ---------------------------------------------------------------------------------------------
// Operator setup: the reads and the one payable transaction a board makes to bond itself as
// an operator in the gateway registry, and the operator authorization it signs. Errors never
// carry calldata or keys, like everything above.

/// Fee caps for an EIP-1559 transaction, in wei per gas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fees {
    pub max_fee: BigUint,
    pub priority: BigUint,
}

/// The fee caps `send_transaction` uses: twice the next block's base fee plus the priority fee
/// the endpoint suggests, never below the plain gas price.
pub fn fees(rpc: &Rpc) -> Result<Fees, String> {
    let gas_price = rpc.quantity("eth_gasPrice", json!([]))?;
    let history = rpc.call("eth_feeHistory", json!(["0x1", "latest", []]))?;
    let base_fee = history["baseFeePerGas"]
        .as_array()
        .and_then(|fees| fees.last())
        .and_then(Value::as_str)
        .and_then(from_quantity)
        .ok_or("eth_feeHistory returned no base fee")?;
    let priority = rpc
        .quantity("eth_maxPriorityFeePerGas", json!([]))
        .ok()
        .or_else(|| (gas_price > base_fee).then(|| &gas_price - &base_fee))
        .unwrap_or_else(|| gas_price.clone().min(BigUint::from(1_000_000_000u64)));
    let max_fee = (&base_fee * 2u32 + &priority).max(gas_price);
    Ok(Fees { max_fee, priority })
}

/// The smallest priority fee [`fee_quote`] offers: 0.1 gwei. An empty latest block reports a
/// median tip of zero, and a transaction with no tip may never be included.
pub const MIN_PRIORITY_FEE: u64 = 100_000_000;

/// Fee caps from a single `eth_feeHistory` call (for callers that make one request at a time):
/// twice the next block's base fee plus the latest block's median priority fee, at least
/// [`MIN_PRIORITY_FEE`] (also when the endpoint reports no tips).
pub fn fee_quote(rpc: &Rpc) -> Result<Fees, String> {
    let history = rpc.call("eth_feeHistory", json!(["0x1", "latest", [50]]))?;
    let base_fee = history["baseFeePerGas"]
        .as_array()
        .and_then(|fees| fees.last())
        .and_then(Value::as_str)
        .and_then(from_quantity)
        .ok_or("eth_feeHistory returned no base fee")?;
    let priority = history["reward"]
        .as_array()
        .and_then(|blocks| blocks.last())
        .and_then(|block| block.as_array()?.first()?.as_str())
        .and_then(from_quantity)
        .unwrap_or_default()
        .max(BigUint::from(MIN_PRIORITY_FEE));
    Ok(Fees {
        max_fee: &base_fee * 2u32 + &priority,
        priority,
    })
}

/// The balance of `address` in wei at the latest block.
pub fn balance(rpc: &Rpc, address: &str) -> Result<BigUint, String> {
    rpc.quantity("eth_getBalance", json!([address, "latest"]))
}

/// The transaction count of `address` at a block tag (`latest` counts mined transactions,
/// `pending` also those the endpoint has seen but not mined).
pub fn nonce(rpc: &Rpc, address: &str, tag: &str) -> Result<BigUint, String> {
    rpc.quantity("eth_getTransactionCount", json!([address, tag]))
}

/// The first 32-byte word an `eth_call` returns, as a number.
fn call_word(rpc: &Rpc, to: &str, data: &[u8]) -> Result<BigUint, String> {
    let value = rpc.call("eth_call", json!([{"to": to, "data": hex(data)}, "latest"]))?;
    let text = value
        .as_str()
        .and_then(|t| t.strip_prefix("0x"))
        .ok_or("eth_call: not a hex result")?;
    if text.len() < 64 {
        return Err("eth_call: empty result (is this the right contract?)".into());
    }
    BigUint::parse_bytes(&text.as_bytes()[..64], 16).ok_or_else(|| "eth_call: not hex".into())
}

fn address_call(signature: &str, address: &str) -> Result<Vec<u8>, String> {
    let mut data = selector(signature).to_vec();
    data.extend_from_slice(&[0u8; 12]);
    data.extend_from_slice(&parse_address(address)?);
    Ok(data)
}

/// The gateway registry's fixed bond, `BOND()`, in wei.
pub fn registry_bond(rpc: &Rpc, registry: &str) -> Result<BigUint, String> {
    call_word(rpc, registry, &selector("BOND()"))
}

/// `isStaked(address)`: bonded and not exiting.
pub fn is_staked(rpc: &Rpc, registry: &str, operator: &str) -> Result<bool, String> {
    Ok(
        call_word(rpc, registry, &address_call("isStaked(address)", operator)?)?
            != BigUint::default(),
    )
}

/// The bond the registry holds for `operator` (`stakes(address).bond`). Non-zero while
/// `isStaked` is false means the operator is exiting, and `register()` would revert.
pub fn registry_stake(rpc: &Rpc, registry: &str, operator: &str) -> Result<BigUint, String> {
    call_word(rpc, registry, &address_call("stakes(address)", operator)?)
}

/// `stakes(address)` as `(bond, exitInitiatedAt)`: the registry's own record of whether the
/// operator started an exit (non-zero `exitInitiatedAt` with a bond still held).
pub fn registry_exit(
    rpc: &Rpc,
    registry: &str,
    operator: &str,
) -> Result<(BigUint, BigUint), String> {
    let value = rpc.call(
        "eth_call",
        json!([{"to": registry, "data": hex(&address_call("stakes(address)", operator)?)}, "latest"]),
    )?;
    let text = value
        .as_str()
        .and_then(|t| t.strip_prefix("0x"))
        .ok_or("eth_call: not a hex result")?;
    let word = |i: usize| {
        text.get(i * 64..(i + 1) * 64)
            .and_then(|w| BigUint::parse_bytes(w.as_bytes(), 16))
            .ok_or_else(|| "stakes(address): short or not hex".to_string())
    };
    Ok((word(0)?, word(2)?))
}

/// Calldata of `GatewayRegistry.register()`.
pub fn register_calldata() -> [u8; 4] {
    selector("register()")
}

/// What a transaction receipt says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Receipt {
    /// No receipt yet: not mined, or unknown to the endpoint.
    Pending,
    Succeeded {
        block: u64,
    },
    Reverted {
        block: u64,
    },
}

pub fn receipt(rpc: &Rpc, hash: &str) -> Result<Receipt, String> {
    let value = rpc.call("eth_getTransactionReceipt", json!([hash]))?;
    if value.is_null() {
        return Ok(Receipt::Pending);
    }
    let block = value["blockNumber"]
        .as_str()
        .and_then(from_quantity)
        .and_then(|b| u64::try_from(b).ok())
        .ok_or("eth_getTransactionReceipt: no block number")?;
    match value["status"].as_str() {
        Some("0x1") => Ok(Receipt::Succeeded { block }),
        Some("0x0") => Ok(Receipt::Reverted { block }),
        _ => Err("eth_getTransactionReceipt: no status".into()),
    }
}

/// Whether the endpoint knows the transaction at all (mined or waiting). A transaction that
/// is neither has been dropped and will not be mined.
pub fn transaction_known(rpc: &Rpc, hash: &str) -> Result<bool, String> {
    Ok(!rpc
        .call("eth_getTransactionByHash", json!([hash]))?
        .is_null())
}

/// Gas to estimate a call with value, for a transaction from `from`.
pub fn estimate_gas(
    rpc: &Rpc,
    from: &str,
    to: &str,
    data: &[u8],
    value: &BigUint,
) -> Result<BigUint, String> {
    rpc.quantity(
        "eth_estimateGas",
        json!([{"from": from, "to": to, "data": hex(data), "value": format!("0x{}", value.to_str_radix(16))}]),
    )
}

/// A signed transaction that has not been broadcast yet.
pub struct SignedTransaction {
    pub raw: Vec<u8>,
    /// `0x` hash, known before broadcast so it can be saved first.
    pub hash: String,
    /// The most the transaction can cost the sender: value plus gas limit times fee cap.
    pub max_cost: BigUint,
}

/// Prepare a transaction carrying `value` wei: check the endpoint is on `chain_id`, estimate
/// gas (with 20 % headroom), price it with [`fees`] and sign it at the `pending` nonce.
/// Nothing is sent.
pub fn prepare_value_transaction(
    rpc: &Rpc,
    wallet: &Wallet,
    chain_id: u64,
    to: &str,
    data: &[u8],
    value: &BigUint,
) -> Result<SignedTransaction, String> {
    let reported = rpc.quantity("eth_chainId", json!([]))?;
    if reported != BigUint::from(chain_id) {
        return Err(format!(
            "the RPC endpoint is on chain {reported}, not {chain_id}"
        ));
    }
    let from = wallet.address_hex();
    let gas = estimate_gas(rpc, &from, to, data, value)? * 120u32 / 100u32;
    let nonce = nonce(rpc, &from, "pending")?;
    let fees = fees(rpc)?;
    let raw = wallet.sign_value(
        &BigUint::from(chain_id),
        &nonce,
        &fees.priority,
        &fees.max_fee,
        &gas,
        &parse_address(to)?,
        value,
        data,
    )?;
    Ok(SignedTransaction {
        hash: hex(&keccak256(&raw)),
        max_cost: value + &gas * &fees.max_fee,
        raw,
    })
}

/// Broadcast a prepared transaction.
pub fn broadcast(rpc: &Rpc, tx: &SignedTransaction) -> Result<(), String> {
    rpc.call("eth_sendRawTransaction", json!([hex(&tx.raw)]))
        .map(|_| ())
}

impl Wallet {
    /// The raw signed type-2 transaction, carrying `value` wei. With a value of zero the
    /// bytes are the same as `sign` makes (checked in the tests).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_value(
        &self,
        chain_id: &BigUint,
        nonce: &BigUint,
        max_priority_fee: &BigUint,
        max_fee: &BigUint,
        gas: &BigUint,
        to: &[u8; 20],
        value: &BigUint,
        data: &[u8],
    ) -> Result<Vec<u8>, String> {
        let mut fields = Vec::with_capacity(160 + data.len());
        rlp_uint(chain_id, &mut fields);
        rlp_uint(nonce, &mut fields);
        rlp_uint(max_priority_fee, &mut fields);
        rlp_uint(max_fee, &mut fields);
        rlp_uint(gas, &mut fields);
        rlp_bytes(to, &mut fields);
        rlp_uint(value, &mut fields);
        rlp_bytes(data, &mut fields);
        rlp_list(&[], &mut fields); // access list
        let mut unsigned = vec![0x02];
        rlp_list(&fields, &mut unsigned);
        let (signature, recovery) = self
            .key
            .sign_prehash_recoverable(&keccak256(&unsigned))
            .map_err(|_| "signing failed".to_string())?;
        let bytes = signature.to_bytes();
        rlp_uint(&BigUint::from(recovery.to_byte()), &mut fields);
        rlp_uint(&BigUint::from_bytes_be(&bytes[..32]), &mut fields);
        rlp_uint(&BigUint::from_bytes_be(&bytes[32..]), &mut fields);
        let mut raw = vec![0x02];
        rlp_list(&fields, &mut raw);
        Ok(raw)
    }

    /// EIP-191 `personal_sign`: the 65-byte `r || s || v` signature (v = 27 or 28) over
    /// `"\x19Ethereum Signed Message:\n" + len + message`.
    pub fn personal_sign(&self, message: &[u8]) -> Result<[u8; 65], String> {
        let mut prefixed = format!("\x19Ethereum Signed Message:\n{}", message.len()).into_bytes();
        prefixed.extend_from_slice(message);
        let (signature, recovery) = self
            .key
            .sign_prehash_recoverable(&keccak256(&prefixed))
            .map_err(|_| "signing failed".to_string())?;
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&signature.to_bytes());
        out[64] = 27 + recovery.to_byte();
        Ok(out)
    }

    /// The `operator_sig` setting for this wallet as the operator of `onion`: `0x` and 130
    /// hex digits.
    pub fn operator_signature(&self, onion: &str) -> Result<String, String> {
        let message = crate::heartbeat::operator_auth_message(onion, &self.address_hex());
        Ok(hex(&self.personal_sign(message.as_bytes())?))
    }
}

/// A decimal ETH amount for people: `wei` divided by 10^18, at most `decimals` places, trailing
/// zeros dropped, rounded up so that "send this much" is never short.
pub fn format_eth(wei: &BigUint, decimals: u32) -> String {
    let unit = BigUint::from(10u32).pow(18 - decimals.min(18));
    let scaled = (wei + &unit - 1u32) / &unit;
    let scale = BigUint::from(10u32).pow(decimals.min(18));
    let whole = &scaled / &scale;
    let frac = (&scaled % &scale).to_str_radix(10);
    let frac = format!("{frac:0>width$}", width = decimals.min(18) as usize);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() {
        whole.to_str_radix(10)
    } else {
        format!("{whole}.{frac}")
    }
}

// ---------------------------------------------------------------------------------------------
// Tasks

#[derive(Clone)]
pub struct ChainConfig {
    pub http: Arc<dyn Http>,
    pub rpc_urls: Vec<String>,
    /// The staking contract (`0x` address).
    pub contract: String,
    /// Block tag roots are read at. Clients of the public network prove against `finalized`.
    pub block_tag: String,
    pub poll: Duration,
    /// How long a superseded root stays accepted (the record's `rootFreshnessSeconds`).
    pub freshness: Duration,
    /// Key that signs slash transactions and receives the reward; `None` is a dry run.
    pub slash_key: Option<[u8; 32]>,
    /// Tier limits a member's leaf may have been staked at.
    pub tiers: Vec<u64>,
    /// Take the heavy-job slot around each request (a TLS handshake is one on a small device).
    pub exclusive: bool,
}

impl Node {
    /// Track the staking contract's root and slash over-spenders, for as long as the node
    /// runs.
    pub fn start_chain(&self, config: ChainConfig) {
        let rpc = Rpc::new(config.http.clone(), config.rpc_urls.clone());

        let node = self.clone();
        let roots_config = config.clone();
        let roots_rpc = rpc.clone();
        spawn(async move {
            let mut ring = RootRing::new(roots_config.freshness, roots_config.poll);
            let mut failures = 0u32;
            loop {
                let (rpc, contract, tag) = (
                    roots_rpc.clone(),
                    roots_config.contract.clone(),
                    roots_config.block_tag.clone(),
                );
                let read = {
                    let _heavy = if roots_config.exclusive {
                        Some((
                            microtor::rt::background().await,
                            microtor::rt::heavy().await,
                        ))
                    } else {
                        None
                    };
                    node.http_job(move || read_root(&rpc, &contract, &tag))
                        .await
                };
                match read.and_then(|r| r) {
                    Ok(root) => {
                        if failures > 0 {
                            log::info!("chain root source is answering again");
                        }
                        failures = 0;
                        ring.observe(root, Instant::now());
                    }
                    Err(e) => {
                        failures += 1;
                        if failures == 1 || failures.is_multiple_of(10) {
                            log::warn!("chain root read failed ({failures}): {e}");
                        }
                    }
                }
                let roots = ring.roots(Instant::now());
                if node.set_chain_roots(roots.clone()) {
                    log::info!("accepted on-chain roots: {}", roots.len());
                }
                sleep(roots_config.poll).await;
            }
        });

        let node = self.clone();
        spawn(async move {
            let wallet = match config.slash_key.as_ref().map(Wallet::from_secret) {
                Some(Ok(wallet)) => Some(Arc::new(wallet)),
                Some(Err(e)) => {
                    log::warn!("slash key unusable ({e}); slashing is a dry run");
                    None
                }
                None => None,
            };
            // Over-spends waiting to be slashed, with the attempts made so far.
            let mut pending: Vec<(OverSpend, u32)> = Vec::new();
            loop {
                sleep(Duration::from_secs(if pending.is_empty() { 1 } else { 20 })).await;
                pending.extend(node.take_over_spends().into_iter().map(|o| (o, 0)));
                let mut retry = Vec::new();
                for (over_spend, attempts) in pending.drain(..) {
                    let (rpc, contract, tiers, wallet, shares) = (
                        rpc.clone(),
                        config.contract.clone(),
                        config.tiers.clone(),
                        wallet.clone(),
                        over_spend.clone(),
                    );
                    let _heavy = if config.exclusive {
                        Some((
                            microtor::rt::background().await,
                            microtor::rt::heavy().await,
                        ))
                    } else {
                        None
                    };
                    let outcome = node
                        .heavy_https_job(move || {
                            slash(&rpc, &contract, wallet.as_deref(), &tiers, &shares)
                        })
                        .await;
                    match outcome.and_then(|r| r) {
                        Ok(line) => log::warn!("{line}"),
                        Err(e) if attempts < SLASH_ATTEMPTS => {
                            log::warn!("slash attempt {} failed: {e}", attempts + 1);
                            retry.push((over_spend, attempts + 1));
                        }
                        Err(e) => log::warn!("slash abandoned: {e}"),
                    }
                }
                pending = retry;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers every request with one fixed body.
    struct Canned(String);

    impl Http for Canned {
        fn post_json(&self, _url: &str, _body: &str) -> Result<String, String> {
            Ok(self.0.clone())
        }
        fn get_status(&self, _url: &str) -> Result<(u16, bool), String> {
            Ok((200, false))
        }
    }

    #[test]
    fn real_replies_pass_the_nesting_check() {
        // The shapes of every reply this node asks for, at their deepest.
        let replies = [
            r#"{"jsonrpc":"2.0","id":1,"result":"0x1d4c"}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"oldestBlock":"0x10","baseFeePerGas":["0x1","0x2"],"gasUsedRatio":[0.5],"reward":[["0x1","0x2"]]}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"status":"0x1","logs":[{"address":"0xab","topics":["0x01","0x02"],"data":"0x"}],"logsBloom":"0x00"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":3,"message":"execution reverted: [x]","data":{"cause":{"detail":["a"]}}}}"#,
        ];
        for reply in replies {
            assert!(
                crate::proto::too_deep(reply.as_bytes(), MAX_REPLY_DEPTH).is_none(),
                "{reply}"
            );
        }
    }

    #[test]
    fn a_reply_nested_too_deep_is_refused_before_parsing() {
        let deep = format!("{{\"result\":{}0{}}}", "[".repeat(60), "]".repeat(60));
        let rpc = Rpc::new(Arc::new(Canned(deep)), vec!["https://rpc.invalid".into()]);
        let err = rpc.call("eth_chainId", json!([])).unwrap_err();
        assert!(err.contains("nested too deep"), "{err}");
        let fine = Rpc::new(
            Arc::new(Canned(r#"{"jsonrpc":"2.0","id":1,"result":"0x2a"}"#.into())),
            vec!["https://rpc.invalid".into()],
        );
        assert_eq!(fine.call("eth_chainId", json!([])).unwrap(), json!("0x2a"));
    }

    #[test]
    fn selectors_and_words() {
        assert_eq!(
            selector("slash(uint256,uint256,uint256,address)"),
            [0xbd, 0xa8, 0x96, 0xf4]
        );
        assert_eq!(selector("limitOf(uint256)"), [0xd5, 0x7b, 0x50, 0xe7]);
        assert_eq!(word(&BigUint::from(8u32))[31], 8);
        assert_eq!(from_quantity("0x"), Some(BigUint::default()));
        assert_eq!(from_quantity("0x1a"), Some(BigUint::from(26u32)));
        assert_eq!(from_quantity("26"), None);
    }

    #[test]
    fn rlp_encodings() {
        let enc = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut out = Vec::new();
            f(&mut out);
            out
        };
        assert_eq!(enc(&|o| rlp_uint(&BigUint::default(), o)), [0x80]);
        assert_eq!(enc(&|o| rlp_uint(&BigUint::from(0x7fu32), o)), [0x7f]);
        assert_eq!(enc(&|o| rlp_uint(&BigUint::from(0x80u32), o)), [0x81, 0x80]);
        assert_eq!(
            enc(&|o| rlp_uint(&BigUint::from(1024u32), o)),
            [0x82, 0x04, 0x00]
        );
        assert_eq!(enc(&|o| rlp_bytes(b"dog", o)), [0x83, b'd', b'o', b'g']);
        assert_eq!(enc(&|o| rlp_list(&[], o)), [0xc0]);
        let long = vec![7u8; 60];
        let encoded = enc(&|o| rlp_bytes(&long, o));
        assert_eq!(&encoded[..2], &[0xb8, 60]);
    }

    /// The well-known test key 0x01: its address, and that a signed transaction recovers to it.
    #[test]
    fn wallet_address_and_signature() {
        let mut secret = [0u8; 32];
        secret[31] = 1;
        let wallet = Wallet::from_secret(&secret).unwrap();
        assert_eq!(
            wallet.address_hex(),
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
        let raw = wallet
            .sign(
                &BigUint::from(11_155_111u32),
                &BigUint::from(3u32),
                &BigUint::from(1_000_000_000u64),
                &BigUint::from(2_000_000_000u64),
                &BigUint::from(100_000u32),
                &[0x11; 20],
                &[1, 2, 3],
            )
            .unwrap();
        assert_eq!(raw[0], 0x02);
        // Re-derive the signing hash from the raw transaction's first nine fields and check
        // the signature recovers to the wallet.
        use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
        let body = &raw[3..]; // 0x02, 0xf8, len
        let sig_len = 1 + 33 + 33;
        let fields = &body[..body.len() - sig_len];
        let mut unsigned = vec![0x02];
        rlp_list(fields, &mut unsigned);
        let tail = &body[body.len() - sig_len..];
        let recovery = RecoveryId::from_byte(if tail[0] == 0x80 { 0 } else { tail[0] }).unwrap();
        let signature = Signature::from_slice(&[&tail[2..34], &tail[35..67]].concat()).unwrap();
        let recovered =
            VerifyingKey::recover_from_prehash(&keccak256(&unsigned), &signature, recovery)
                .unwrap();
        assert_eq!(recovered, *wallet.key.verifying_key());
    }

    /// The `operatorAnnounce` golden vector: a fixed test-only key signs the operator
    /// authorization byte for byte as the reference does.
    #[test]
    fn operator_signature_matches_the_golden_vector() {
        let vectors: Value =
            serde_json::from_str(include_str!("../../../../testdata/vectors.json")).unwrap();
        let v = &vectors["operatorAnnounce"];
        let secret: [u8; 32] =
            microtor::util::hex_fixed(v["operatorPriv"].as_str().unwrap().trim_start_matches("0x"))
                .unwrap();
        let wallet = Wallet::from_secret(&secret).unwrap();
        let operator = v["operator"].as_str().unwrap();
        assert_eq!(wallet.address_hex(), operator.to_ascii_lowercase());
        let message = v["operatorAuthMessage"].as_str().unwrap();
        let onion = message
            .lines()
            .find_map(|l| l.strip_prefix("onion="))
            .unwrap();
        assert_eq!(
            crate::heartbeat::operator_auth_message(onion, operator),
            message
        );
        let expected = v["operatorSig"].as_str().unwrap();
        assert_eq!(
            hex(&wallet.personal_sign(message.as_bytes()).unwrap()),
            expected
        );
        assert_eq!(wallet.operator_signature(onion).unwrap(), expected);
    }

    #[test]
    fn value_transactions() {
        let mut secret = [0u8; 32];
        secret[31] = 1;
        let wallet = Wallet::from_secret(&secret).unwrap();
        let n = |v: u64| BigUint::from(v);
        let args = (
            n(11_155_111),
            n(3),
            n(1_000_000_000),
            n(2_000_000_000),
            n(100_000),
        );
        let plain = wallet
            .sign(
                &args.0,
                &args.1,
                &args.2,
                &args.3,
                &args.4,
                &[0x11; 20],
                &[1, 2, 3],
            )
            .unwrap();
        let zero = wallet
            .sign_value(
                &args.0,
                &args.1,
                &args.2,
                &args.3,
                &args.4,
                &[0x11; 20],
                &n(0),
                &[1, 2, 3],
            )
            .unwrap();
        assert_eq!(plain, zero, "value 0 signs the same bytes as `sign`");
        let bond = n(1_000_000_000_000_000);
        let paid = wallet
            .sign_value(
                &args.0,
                &args.1,
                &args.2,
                &args.3,
                &args.4,
                &[0x11; 20],
                &bond,
                &register_calldata(),
            )
            .unwrap();
        // chain id, nonce, fees and gas encode the same way; then `to` (0x94 + 20 bytes), then
        // the value as a minimal big-endian integer.
        let to = paid
            .windows(21)
            .position(|w| w[0] == 0x94 && w[1..] == [0x11; 20])
            .unwrap();
        let mut value = Vec::new();
        rlp_uint(&bond, &mut value);
        assert_eq!(&paid[to + 21..to + 21 + value.len()], &value[..]);
        assert_eq!(register_calldata(), selector("register()"));
    }

    #[test]
    fn eth_amounts_for_people() {
        let wei = |s: &str| BigUint::parse_bytes(s.as_bytes(), 10).unwrap();
        assert_eq!(format_eth(&wei("1000000000000000"), 6), "0.001");
        assert_eq!(format_eth(&wei("0"), 6), "0");
        assert_eq!(format_eth(&wei("2000000000000000000"), 6), "2");
        // Rounded up: never tells someone to send too little.
        assert_eq!(format_eth(&wei("1000000000000001"), 6), "0.001001");
        assert_eq!(format_eth(&wei("123456789012345678"), 6), "0.123457");
    }

    /// An endpoint that answers every method from a table.
    struct CannedByMethod(Vec<(&'static str, &'static str)>);
    impl Http for CannedByMethod {
        fn post_json(&self, _url: &str, body: &str) -> Result<String, String> {
            let request: Value = serde_json::from_str(body).unwrap();
            let method = request["method"].as_str().unwrap();
            let result = self
                .0
                .iter()
                .find(|(m, _)| *m == method)
                .map(|(_, r)| *r)
                .ok_or("no such method")?;
            Ok(format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{result}}}"
            ))
        }
        fn get_status(&self, _url: &str) -> Result<(u16, bool), String> {
            Err("unused".into())
        }
    }

    #[test]
    fn registry_reads_and_receipts() {
        let rpc = |table| {
            Rpc::new(
                Arc::new(CannedByMethod(table)),
                vec!["https://rpc.test".into()],
            )
        };
        let registry = "0x94eced0c1c7a8793a5c901c8c1995c8e7039a868";
        let operator = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf";
        let r = rpc(vec![(
            "eth_call",
            "\"0x00000000000000000000000000000000000000000000000000038d7ea4c68000\"",
        )]);
        assert_eq!(
            registry_bond(&r, registry).unwrap(),
            BigUint::from(1_000_000_000_000_000u64)
        );
        let r = rpc(vec![(
            "eth_call",
            "\"0x0000000000000000000000000000000000000000000000000000000000000001\"",
        )]);
        assert!(is_staked(&r, registry, operator).unwrap());
        assert!(is_staked(&r, registry, "not an address").is_err());
        // No code at the address answers `0x`.
        let r = rpc(vec![("eth_call", "\"0x\"")]);
        assert!(registry_bond(&r, registry).is_err());
        let r = rpc(vec![("eth_getTransactionReceipt", "null")]);
        assert_eq!(receipt(&r, "0xab").unwrap(), Receipt::Pending);
        let r = rpc(vec![(
            "eth_getTransactionReceipt",
            "{\"status\":\"0x1\",\"blockNumber\":\"0x10\"}",
        )]);
        assert_eq!(
            receipt(&r, "0xab").unwrap(),
            Receipt::Succeeded { block: 16 }
        );
        let r = rpc(vec![(
            "eth_getTransactionReceipt",
            "{\"status\":\"0x0\",\"blockNumber\":\"0x11\"}",
        )]);
        assert_eq!(
            receipt(&r, "0xab").unwrap(),
            Receipt::Reverted { block: 17 }
        );
        // A transaction is never signed for an endpoint on another chain.
        let mut secret = [0u8; 32];
        secret[31] = 1;
        let wallet = Wallet::from_secret(&secret).unwrap();
        let r = rpc(vec![("eth_chainId", "\"0x1\"")]);
        let err = prepare_value_transaction(
            &r,
            &wallet,
            11_155_111,
            registry,
            &register_calldata(),
            &BigUint::from(1u32),
        )
        .err()
        .unwrap();
        assert!(err.contains("chain 1"), "{err}");
    }

    #[test]
    fn fee_quotes_have_a_tip_floor() {
        let rpc = |history: &'static str| {
            Rpc::new(
                Arc::new(CannedByMethod(vec![("eth_feeHistory", history)])),
                vec!["https://rpc.test".into()],
            )
        };
        let gwei = |n: u64| BigUint::from(n * 1_000_000_000);
        let floor = BigUint::from(MIN_PRIORITY_FEE);
        // An empty block: a zero median tip.
        let quote = fee_quote(&rpc(
            r#"{"baseFeePerGas":["0x3b9aca00","0x3b9aca00"],"reward":[["0x0"]]}"#,
        ))
        .unwrap();
        assert_eq!(quote.priority, floor);
        assert_eq!(quote.max_fee, gwei(2) + &floor);
        // No reward field at all.
        let quote = fee_quote(&rpc(r#"{"baseFeePerGas":["0x3b9aca00"]}"#)).unwrap();
        assert_eq!(quote.priority, floor);
        let quote = fee_quote(&rpc(
            r#"{"baseFeePerGas":["0x1"],"reward":[["0x77359400"]]}"#,
        ))
        .unwrap();
        assert_eq!(quote.priority, gwei(2));
        assert!(fee_quote(&rpc(r#"{"baseFeePerGas":"0x1"}"#)).is_err());
    }

    #[test]
    fn root_ring_keeps_superseded_roots_for_one_window() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let mut ring = RootRing::new(s(60), s(12));
        assert!(ring.roots(t0).is_empty());
        ring.observe(Some("a".into()), t0);
        assert_eq!(ring.roots(t0), vec!["a"]);
        ring.observe(Some("b".into()), t0 + s(20));
        assert_eq!(ring.roots(t0 + s(30)), vec!["b", "a"]);
        ring.observe(Some("b".into()), t0 + s(70));
        assert_eq!(ring.roots(t0 + s(81)), vec!["b"]);
        // An empty set contributes no root; a silent source contributes nothing at all.
        ring.observe(None, t0 + s(90));
        assert_eq!(ring.roots(t0 + s(91)), vec!["b"]);
        assert!(ring.roots(t0 + s(90 + 181)).is_empty());
    }
}
