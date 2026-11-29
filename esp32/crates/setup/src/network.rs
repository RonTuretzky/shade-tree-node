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

/// Gas limit of the bond transaction. `register()` writes two new storage slots and bumps
/// two counters, about 80,000 gas; the endpoint's estimate must come in under this or nothing
/// is sent. Unused gas is not charged.
pub const BOND_GAS_LIMIT: u64 = 120_000;

/// The most the board will ever let the bond transaction spend on fees: gas limit times fee
/// cap, 0.0005 ETH. At 120,000 gas that allows a fee cap of about 4.2 gwei, which is twice
/// the next base fee plus the tip; Sepolia's base fee normally sits well under 1 gwei, so the
/// ceiling only bites in a fee spike or with an endpoint quoting nonsense, and then the board
/// waits and says why. Replacements of a stuck transaction stay under it too.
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
