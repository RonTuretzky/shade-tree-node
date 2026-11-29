# A Shade Tree node on an ESP32

A second implementation of the Shade Tree node that runs on an ESP32: a proof-gated Tor
egress node on a $5 microcontroller with 4 MB of flash and no external RAM.

The reference node ([`crates/shadenet-node`](../crates/shadenet-node)) is a Rust binary built
on tokio that launches the C Tor daemon as a child process. Neither exists on
a microcontroller, so this project replaces both: `microtor` is a minimal Tor client and v3
onion-service host written for a 200 KB heap, and `shadenode` is the node logic on top of it.
The wire protocol is unchanged. An unmodified ShadeNet client cannot tell the difference.

## What has been shown to work

Measured on 2026-11-27 on an ESP32-D0WD-V3 rev 3.1 (2 cores, 240 MHz, 4 MB flash, no PSRAM)
over home Wi-Fi, against the live Tor network and Sepolia, with the unmodified released
client (`shadenet` 0.7.5, embedded Arti):

| | |
|---|---|
| HTTPS fetch through the board, invited member, one proof per tunnel | HTTP 200 |
| HTTPS fetch through the board, **staked** member proving against the live on-chain set, **session tickets** | book opened, ticket accepted, HTTP 200 |
| Listed in the public canopy | both Sepolia Elders answered `staked=true`; the signed directory carries the board's entry; the client verifies that directory |
| Double-spend of one proof slot | refused `over-spend-slashed`; the board recovered the secret, signed and sent the slash; confirmed on Sepolia (`0xcc3ee338…da55f4`) |
| RLN Groth16 proof check on the board (parse + pairing) | 1.1 s |
| Boot to published onion service | 56 to 57 s (140 to 239 s before Wi-Fi power save was turned off) |
| Time for a stock Tor client to connect, new rendezvous each time | median 2.1 s, 1.6 to 2.8 s over 13 tries; a desktop node on the same network measured 1.5 to 1.8 s median |
| Rendezvous on the board, introduction received to joined | 0.35 to 0.8 s (1.2 to 1.4 s before the spare circuit) |
| Tor consensus verified on the board | 9 of 9 directory-authority signatures, 9,600 relays |
| Download through the board, 1 / 4 / 10 MB (2026-11-29, final build: 4 / 3 / 3 runs, all byte-exact) | 78 to 97 / 85 to 94 / 80 to 98 KB/s; lowest free heap 29.6 KB during downloads, 22 KB during 600 KB uploads |
| Free heap idle / with four rendezvous circuits held open / lowest during boot | about 105 KB / 64 KB, largest block 43 KB / 29 KB |
| Firmware image | 1.88 MB, 72 % of the 2.5 MB app partition |

The same crates run on a desktop (`crates/host`), where the onion service was also reached by a
stock C Tor client.

## Layout

```
crates/microtor    Tor client + v3 onion-service host and client, no async runtime, no C
crates/shadenode   the Shade Tree node: envelope checks, RLN verifier, sessions, spent set,
                   egress, heartbeat, chain roots, slashing, canary
crates/host        the same stack as a desktop process (development and interop tests)
firmware/          ESP-IDF std firmware: Wi-Fi, NVS keys and settings, flash scratch, console
tools/             generator for the directory-authority table
```

`firmware/README.md` covers the toolchain, build and flash commands and the on-device
benchmarks of the verifier.

## How it fits in 200 KB

- **One TLS link, one thread, no runtime.** All circuits ride one link to a guard. Tasks are
  plain futures polled in a loop; there are no wakers, timers or I/O driver.
- **Streaming directory parsing.** The 2.7 MB consensus is inflated and parsed a line at a
  time. Only about thirty relays are kept in RAM.
- **Flash as scratch space.** Finding the onion service's directories needs the ed25519
  identity of every HSDir (about 5,100). Their consensus entries go to a raw flash partition
  during the first pass and are read back in batches for the second.
- **Line tables in flash, not RAM.** arkworks precomputes about 50 KB of line tables per
  verification key and 24 KB per proof. The two tables that belong to the built-in key
  (`-gamma`, `-delta`), a comb for its `IC` points and `e(alpha, beta)` are compiled into
  flash instead (`crates/shadenode/src/rln/fixed_key.rs`, generated from the key file and
  checked against it by a test). The proof's own `B` has each line computed as the Miller
  loop needs it (same arithmetic, checked against arkworks in the tests), so a verification
  allocates almost nothing. Another key still works; its lines are computed on the fly.
  The node logs each check's phases: `proof check: valid verify_ms=... parse_ms=...
  checks_ms=... inputs_ms=... vk_x_ms=... miller_ms=... final_exp_ms=... job_ms=...`.
- **Fixed-width Poseidon.** The reference crate links constants for every width; this links
  two.
- **Heavy jobs take turns.** A directory refresh, a descriptor build or fetch, an HTTPS
  request and a proof check never overlap.
- **Wi-Fi power save is off.** The ESP-IDF default lets the access point hold every packet
  for the station until its next DTIM beacon (205 ms here). Each circuit round trip cost
  about 330 ms with it on, the consensus download took 35 s or more instead of 13 s, and
  boot to reachable took two to four minutes instead of one.
- **One circuit is built ahead of time.** A curve operation takes 22 ms on this chip and a
  circuit needs nine, plus three round trips. A two-hop spare is kept ready, so meeting a
  client at its rendezvous point is one handshake and one round trip.
- **Idle connections give way.** A rendezvous build stuck on an unresponsive relay is
  abandoned after a few seconds and tried another way. When all rendezvous slots are taken,
  a circuit with no stream for 5 s is closed for the new client instead of the new client
  being dropped. When a proof check cannot get its 32 KB stack, idle circuits and the spare
  are closed to make room. A relay hop's cipher state is 392 bytes (it was 1,120): its AES
  state is the key and a counter, not an expanded key schedule.
- **Background jobs take turns too.** A directory refresh, a descriptor publish (its uploads
  included), an announce to an Elder and an HTTPS request each hold tens of kilobytes for
  seconds. One runs at a time; a proof check does not queue behind them. Before this, a
  chain poll that landed in the middle of the uploads ran the heap out during boot.
- **Writing to the link never blocks the loop.** When the TCP send buffer to the guard is
  full, finished TLS records wait in a small outbox and stream data waits for room. The loop
  used to wait inside the write instead. Unread segments then held all of the Wi-Fi driver's
  receive buffers, the driver dropped the guard's ACKs that the write was waiting for, and
  after 20 s the link timed out with every circuit on it: large downloads failed partway.
  While more than one record waits, the loop also stops reading the link (and reads at most
  four cells a turn while anything waits), and the replies tasks make that can wait (a
  CONNECTED, an END) queue in the core instead, so a peer cannot make it queue replies
  faster than they leave: a flood of BEGINs on four or six circuits, answered in bursts,
  left at most 8 KB in the outbox. SENDMEs, DESTROYs and circuit handshakes still go at
  once. Reading can
  still block: once a TLS record has started to arrive the loop waits up to 20 s for the rest
  of it (one desktop run logged a 367 ms wait). That is survivable because received frames
  are copied out of the driver (`CONFIG_LWIP_L2_TO_L3_COPY`), so unread data waits in lwIP's
  receive windows and never holds the driver's buffers.
- **Relay-cell AES runs on the chip's accelerator** (`platform::aes_ctr_hw`): the four layers
  of an outgoing cell cost 0.88 ms instead of 2.73 ms. The TLS record layer (0.9 ms per cell,
  over half of it GHASH) is still software; it is not what limits a download (see below).
- **A download runs at the link's send buffer per round trip to the guard.** 17,280 bytes
  every ~0.25 s here, 60 to 98 KB/s across runs; at 11,520 bytes it was 46 KB/s. The event
  loop idles about half the time during a download, so the CPU is not the limit. A bigger
  buffer would be faster and costs heap while it is full. A nearer guard would be too: the
  candidates were 54 to 206 ms away, but from this home network the four nearer than the one
  in use (134 ms) answer the TLS handshake with garbage, so it is already the nearest usable.
- **Jobs that need memory at once ask tunnels to pause** (`microtor::rt::make_room`). A
  chain read's TLS handshake and request take 11 to 28 KB. One that landed in the middle of
  a download ran the heap down to 6 KB, and both the request and the tunnel's radio
  transmissions failed. While a download runs its buffers swing by tens of kilobytes (free
  heap at a request's start ranged from 26 to 64 KB), so a request made while tunnels are
  moving data first pauses them: they stop reading from either side, their buffers drain (26
  KB free became 56 KB within 0.15 s), and the request starts once 48 KB is free, or is
  refused before any handshake if that does not happen within 1.5 s. A pause lasts at most 6
  s and ends with the job, however many requests the job makes; after one, tunnels run for
  at least 4 s before the next. With tunnels idle and 48 KB free nothing pauses. Fetching an
  Elder's descriptor for an announce waits for 36 KB the same way (checking a 14 KB
  descriptor takes 15 KB in all, the download included, because it is decoded in place);
  four fetches that landed in two 10 MB downloads paused them 1.4 to 1.6 s each. A slash is
  the costly case: seven RPC requests, two to a pause, so on a node whose tunnels are busy
  about four pauses (up to 6 s each, 4 s apart), roughly 35 s with the proof-check slot
  held, during which proofs wait and tunnels are paused for about 20 s in all, never more
  than 6 s at a time.
- **Deep-stack jobs get a FreeRTOS task each, not a `std::thread`.** A proof check needs
  18.6 KB of stack and an HTTPS request blocks, so both leave the event loop. A proof check
  gets 32 KB of stack, an HTTPS request 12 KB (it uses at most 4.7 KB). On this ESP-IDF
  and Rust combination every finished `std::thread` leaves about 177 bytes behind (measured
  on the board), which drained the heap by roughly 4 KB every ten minutes of polling; a raw
  task leaves nothing. If the 32 KB stack cannot be had at that moment the job waits and
  tries again for up to 8 s instead of refusing the proof.

## Run it on a desktop

```sh
cd esp32
cargo build -p shadenode-host
# a private node for an invited member set
target/debug/shadenode-host --state ./state --members members.json --epoch-seconds 120
# a node for the public Sepolia staking set
target/debug/shadenode-host --state ./state --epoch-seconds 60 \
    --contract 0x789967F0bDD7f3a96fb60F6D315e93F103b5680b \
    --rpc https://ethereum-sepolia-rpc.publicnode.com
```

It prints the onion address, then `ready: <onion>` once the descriptor is published. With the
`shadenet` client:

```sh
shadenet enroll --limit 8 --out identity.json --members members.json
shadenet fetch --onion <onion>:80 --identity identity.json --members members.json https://example.com/
```

`--epoch-seconds 120` matches what the client assumes when it is given `--members` and a
pinned node; the public network uses 60. A node refuses proofs for the epoch it booted in
(see below), so the first request can need a minute's patience.

## Run it on the board

```sh
cd esp32/firmware
. <path>/export-esp.sh                 # from `espup install`
cargo build --release
tools/flash.sh release
uv run --with pyserial tools/provision.py --set epoch=60 \
    --set contract=0x789967f0bdd7f3a96fb60f6d315e93f103b5680b \
    --set rpc=https://ethereum-sepolia-rpc.publicnode.com      # then prompts for Wi-Fi
```

The board prints `NODE onion=...` at boot and `NODE state=published` when clients can reach
it, then a `STATUS` line every 30 s. Settings live in NVS and are changed from the serial
console (`set <key> <value>`, `get`, `unset`), followed by `reboot`:

| Key | Meaning |
|---|---|
| `epoch` | RLN epoch length in seconds (60 on the public network) |
| `members`, `roots` | invited leaves (comma list); extra accepted roots |
| `contract`, `rpc` | staking contract and JSON-RPC endpoints: admit the on-chain set |
| `slash_key` | hex key that signs slashes and receives the reward (absent: dry run) |
| `elders`, `operator`, `operator_sig`, `weight`, `region` | announce to these Elder onions as this bonded operator |
| `allow`, `deny`, `bandwidth`, `conns` | egress policy, bytes per second, tunnels at once |
| `sessions`, `receipts`, `canary` | `off`/`on` switches (sessions default on, the others off) |

`drain on` / `drain off` asks clients to prefer other nodes without a reboot.

To be listed, the operator address needs the 0.001 ETH bond in the gateway registry
(`register()`), and `operator_sig` is its EIP-191 signature over
`Shade Tree gateway operator authorization\nonion=<onion>\noperator=<address>`.

## What matches the reference node

Checked byte for byte against the golden vectors ([`testdata/vectors.json`](../testdata/vectors.json)): onion
addresses, canonical announce and capability bytes (including the rate, session, sets and
draining fields) and their ed25519 signatures, the request and session signal hashes, ticket
commitments, book and spend digests, the session policy echo, receipts, and artifact ids.
Checked against a real proof made by the `shadenet-rln` prover: the verification order and every
refusal string of the envelope gate. Checked against the chain: the tree code reproduces the
staking contract's live root from its event log.

Implemented:

- the v4 envelope and reply lines, the version gate, target grammar and allow/deny policy,
  the public-address filter with every blocked range;
- invited member sets (root computed on the device) and the on-chain staked set;
- session tickets (`research-v1`, `research-v2`): books, the ticket state machine, per-book
  shaping, lifetimes and idle timeouts;
- the spent set with the 5 s exact-retry rule, over-spend detection and slashing on chain;
- the per-slot 40 MiB byte budget, per-nullifier and total tunnel caps, a global bandwidth
  cap;
- the Elder heartbeat with signed capabilities and operator authorization, the drain flag,
  and the reputation canary;
- signed liveness receipts.

## Where it still differs

- **On-chain roots are read, not replayed or proven.** The node reads the contract's
  `currentRoot` slot at the `finalized` tag every 120 s (12 s on a desktop) and keeps a superseded root for one
  freshness window. That is the reference node's `storageat` light mode: it trusts the RPC
  endpoint (over authenticated TLS). The default reference mode replays the event log and
  so also accepts every intermediate root between two polls; the `eth_getProof` mode
  verifies the read against the state root. Neither is implemented.
- **No spent-set file.** The reference node persists the spent set across restarts. This
  one refuses proofs for the epoch it booted in instead, which closes the same replay
  window without wearing flash; it means no tunnels for up to one epoch after a reboot.
- **Settings instead of the deployment record.** The reference front door downloads
  `deployment.json` and derives its settings; here they are set key by key.
- **Optional reference subsystems that are off by default and absent here:** the
  paid admission set and its 402 registrar, the fleet-wide nullifier tally, relay telemetry,
  the Prometheus endpoint (the `STATUS` line stands in), alert webhooks, the deny-list file
  and Tor's onion-service proof-of-work defence.
- **Relay TLS certificates are not checked.** Every hop is authenticated by the ntor handshake
  against a key from the signed consensus. The exception is the first directory fetch, which
  uses an unauthenticated one-hop circuit and only carries documents that are then verified.
- **Simplified path selection.** Middle hops and introduction points come from a
  bandwidth-weighted sample of 24 relays; there are no vanguards, family checks or guard
  rotation. That is weaker service-side anonymity than C Tor, on a node whose address every
  destination sees anyway.
- **Smaller limits on the device**: 3 tunnels, 4 ticket books, 8 KiB envelopes (64 KiB in
  the reference node), 256 remembered nullifiers. A full spent set refuses new proofs (`busy`) instead
  of forgetting old ones.
- **Proofs wait during a directory refresh.** About once an hour the consensus download holds
  the heavy-job slot for roughly a minute; a proof that arrives then is checked afterwards,
  which can exceed the client's 15 s acknowledgement timeout and send it to another node.

## Known weak spots

- **Memory is the tight resource.** Free heap has been seen as low as 10 KB (during a
  slash, before background jobs took turns; not measured since) and 29 KB (during boot). An
  allocation failure restarts the node, which costs a few minutes of reachability. Three
  busy tunnels at once have not been tried.
- **No long soak.** The longest continuous run so far is tens of minutes, not days; the
  hourly consensus refresh while serving has not been observed on the board.
- **A fast client can time out before it reaches any node.** The reference client's embedded
  Arti saves a learned circuit-build timeout (`arti/state/circuit_timeouts.json` in its
  state directory). After a few hundred circuits on a fast connection that settled at
  425 ms here, and every descriptor fetch then failed with `tor operation timed out` before
  an introduction was sent. Deleting that file restored it. `examples/intro_probe` in
  `microtor` dials a service through each introduction point in turn, which tells this
  apart from a node that is not answering.
- **The canary's drain transition** is unit-tested; a real challenge has not been seen.
- **`research-v1` books idle out after 15 s**, and Tor sometimes takes longer than that to
  carry the first ticket; the client then proves again. That is the protocol's timing, but a
  slow node feels it more.

Research preview, like the network it talks to: unaudited, Sepolia testnet, not for real
funds or sensitive traffic. A listed node carries strangers' HTTPS connections out of its own
internet connection, and that connection's address is what destinations see; read
[`docs/HOME-NODE.md`](../docs/HOME-NODE.md) first.

## Licence

MIT, like the rest of the repository. The Miller loop in `shadenode::rln` follows `ark-ec`'s
BN model (MIT/Apache-2.0).
