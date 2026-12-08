//! The public Sepolia network a board sets itself up for. Every constant names the record it
//! comes from; change them here and nowhere else.

/// Sepolia. `network/sepolia/deployment.json`, `admission.roots.staked.chainId`.
pub const CHAIN_ID: u64 = 11_155_111;

/// The staking contract whose root the node admits (`contract` setting).
/// `network/sepolia/deployment.json`, `admission.roots.staked.contract` (the set redeployed on
/// 2026-10-05); also the address in `esp32/README.md`, "Run it on the board".
pub const STAKING_CONTRACT: &str = "0x789967f0bdd7f3a96fb60f6d315e93f103b5680b";

/// The gateway registry the operator bond goes to (`register()`, `isStaked(address)`).
/// `network/sepolia/deployment.json`, `elders[].gatewayRegistry` (both Elders name it), deployed
/// in `network/sepolia/contracts.json`, `contracts.gatewayRegistry`; the Elder's own stake check
/// uses it in `crates/shadenet-elder/src/stake.rs`. Its `BOND` is read from the contract, not
/// assumed (0.001 ETH at deploy, `contracts.json` `gatewayRegistry.bondWei`).
pub const GATEWAY_REGISTRY: &str = "0x94eced0c1c7a8793a5c901c8c1995c8e7039a868";

/// JSON-RPC endpoints, tried in this order (`rpc` setting). The first is the one the board was
/// measured with (`esp32/README.md`, "Run it on the board"); the other two are the record's
/// failover list, `network/sepolia/deployment.json`, `admission.roots.staked.rpcUrls`.
pub const RPC_URLS: [&str; 3] = [
    "https://ethereum-sepolia-rpc.publicnode.com",
    "https://rpc.sepolia.ethpandaops.io",
    "https://sepolia.gateway.tenderly.co",
];

/// The Elder Trees to announce to (`elders` setting). `network/sepolia/deployment.json`,
/// `elders[].onion`.
pub const ELDERS: [&str; 2] = [
    "a4xt55gef66pifqebadjobjpy2drsoa63bdok4toisvenmyehslaz4id.onion",
    "k54vz4zu7l76qcqjclbfsd276j7uvtggpoyfxelusmpof2qizngxgrid.onion",
];

/// RLN epoch length in seconds (`epoch` setting). `network/sepolia/deployment.json`,
/// `ratePolicy.epochSeconds`; `esp32/README.md` ("60 on the public network").
pub const EPOCH_SECONDS: u64 = 60;

/// The bond transaction's gas limit follows the endpoint's estimate times this margin (in
/// quarters: 5/4, so 25 % over). `register()` was estimated at 268,137 to 271,432 gas on two
/// Sepolia endpoints on 2026-12-07 (it had been about 80,000), so the limit signed is about
/// 337,500. Unused gas is not charged.
pub const BOND_GAS_MARGIN_QUARTERS: u64 = 5;

/// The highest gas limit the board signs a bond with: about 1.5 times the measured figure.
/// An estimate whose margin would pass it is refused and no bond is sent, so an endpoint that
/// lies about the estimate cannot stretch the fee the board may spend: the per-gas fee cap is
/// [`FEE_CEILING_WEI`] divided by the gas limit. Before an estimate is in hand (to decide
/// whether a funded board can pay at all) the board plans with this cap, which is
/// conservative.
pub const BOND_GAS_CAP: u64 = 400_000;

/// The lowest gas estimate for `register()` the board accepts. Both boards' bonds used 268,137
/// gas on Sepolia on 2026-12-07; an estimate a quarter below that is wrong, and a bond signed
/// for it would fail out of gas and cost a try (an estimate of 21,000 once led to three such
/// bonds). Below this the board refuses to bond and says why. Stored bond records with an
/// explicit gas limit below it are unreadable (a record without one predates the estimate and
/// was signed with [`OLD_BOND_GAS_LIMIT`], which a rebroadcast must reproduce).
pub const BOND_GAS_FLOOR: u64 = 200_000;

/// The bond this firmware is built for (the registry's `BOND()` on 2026-12-07): 0.001 ETH. A
/// registry that answers anything else is refused; no other value is ever signed.
pub const BOND_WEI: u64 = 1_000_000_000_000_000;

/// The gas limit a bond record written before the limit followed the estimate was signed
/// with: a rebroadcast of such a record must use it to reproduce the same transaction.
pub const OLD_BOND_GAS_LIMIT: u64 = 120_000;

/// The most the board will ever let the bond transaction spend on fees: gas limit times fee
/// cap, 0.0005 ETH. The fee cap the board would sign is twice the next base fee plus the tip
/// (at least 0.1 gwei); it waits, and says why, while that times the gas limit is over this.
/// At the usual 337,500 gas that is a fee cap of 1.48 gwei, so the board waits while the base
/// fee is over about 0.69 gwei (0.575 gwei at the 400,000 cap, which is what it plans with
/// before the estimate); Sepolia's base fee was 0.00066 gwei on 2026-12-07. It does not sign
/// a lower fee cap than that formula gives: a replacement must outbid its predecessor by
/// 10 %, which a clamped cap could not promise. With three tries a board holds the bond plus
/// three times this, 0.0025 ETH (`tools/prefund.py`'s default).
pub const FEE_CEILING_WEI: u64 = 500_000_000_000_000;

/// The settings the authorize step writes when they are missing (it never overwrites one),
/// apart from `operator` and `operator_sig`. These are
/// exactly what `firmware/src/node.rs` reads to admit the staked set (`epoch`, `contract`,
/// `rpc`) and to announce (`elders`); `slash_key` is already written, and `weight`,
/// `region` and the egress settings keep the node's defaults.
pub fn node_settings() -> [(&'static str, String); 4] {
    [
        ("epoch", EPOCH_SECONDS.to_string()),
        ("contract", STAKING_CONTRACT.to_string()),
        ("rpc", RPC_URLS.join(",")),
        ("elders", ELDERS.join(",")),
    ]
}
