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
crates/setup       phone setup (hotspot, captive page, wallet and bond, mDNS name), host-tested;
                   the firmware's setup mode runs it. `cargo run -p shadenode-setup --example simulator`
firmware/          ESP-IDF std firmware: Wi-Fi, NVS keys and settings, flash scratch, console
tools/             generator for the directory-authority table
firmware/tools/    flash, provision, capture, and sticker.py (the setup sticker)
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
  during the first pass, through a 4 KB sector buffer held only for that pass, and are read
  back in batches for the second.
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
- **The consensus refresh fits beside a serving node** (`hs::OnionService::refresh`).
  - *When.* As Tor clients do (dir-spec 5.1): at a random time between 105 and 170 minutes
    after the consensus's `valid-after`, when the caches have a newer one and well before it
    expires; about 13.6 refreshes a day. A consensus that is not newer than the one in hand is
    refused at its header, before the rest is downloaded.
  - *What it costs.* The consensus comes uncompressed: 3.3 MB, about two minutes through this
    guard. Inflating it needs a 32 KB window, and that inflater (43 KB in one block) is more
    than a serving node can count on: a compressed refresh took 86 KB of the 108 KB free at
    idle, and a client that arrived during one restarted the node. Only the boot refresh,
    with 126 KB or more free, is compressed. Everything else comes compressed through a
    12.5 KB inflater with a 2 KB window, the window Tor's caches use for certificates and
    microdescriptors (49 caches surveyed; an answer with a larger window is fetched again
    uncompressed): 0.55 MB instead of 2.2 MB. On the board a serving node's refresh is 3.9 MB
    on the wire and takes 160 to 175 s (5.5 MB and 205 to 260 s with everything
    uncompressed); the boot refresh, compressed, 1.35 MB in 25 to 61 s.
  - *Memory.* Every document checks for 24 KB free and a 12 KB block first, and every buffer
    of a few kilobytes on the refresh, publish and link paths is allocated fallibly
    (`util::try_reserve`): a refresh, a publish or a link that cannot have its memory fails
    and is tried again, where an aborted allocation restarted the node. The first hourly
    refresh used to restart it, 77 minutes into serving, for want of a second 43 KB block.
  - *Tunnels first.* Directory cells and a download's cells share the one link to the
    guard, and the client's SENDMEs wait behind the directory's: a download that started
    while an uncompressed consensus was arriving moved 6 KB/s until it was in. So a refresh
    gives way to tunnels moving 3 KB/s or more (12 KB in 4 s; a keep-alive or a small page
    does not count; the rate had to be under that 6 KB/s, or a transfer held back by the
    consensus would never be seen). It waits for them before it starts, stops the consensus
    download when one starts, waits between documents, and backs off a minute, doubling,
    after each stop. After three stops, or 30 minutes after it came due (and at the latest
    10 minutes before the consensus in hand expires), it goes ahead without stopping. It also
    lets its inflaters go and waits while a proof check cannot have its 32 KB stack (one
    waited 8 s on the board). An uncompressed refresh never takes the background slot, so
    chain reads keep their two-minute cadence (accepted roots go stale after 300 s without
    one).
  - *Failures.* A refresh has 15 minutes in all (8 for the consensus). A failure is retried
    after a minute, doubling to 30; a consensus over the 6 MB this device takes (3.4 MB in
    November 2026; `consensus_bytes` in the STATUS line, and a warning past 75 %) after six
    hours, since the next one will not be smaller. Meanwhile descriptors are still published
    with the consensus in hand. The flash scratch partition is written from where the last
    refresh stopped, wrapping round, so stopped refreshes do not wear its first sectors. The
    console's `refresh` starts one now.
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
  at least 4 s, and until every open tunnel has moved data, before the next (a tunnel
  silent for 15 s, or none open, owes nothing). With tunnels idle and 48 KB free nothing pauses.
  Fetching an Elder's descriptor for an announce waits for 36 KB the same way (checking a
  14 KB descriptor takes 17 KB in all, the 16 KB download buffer included, because it is
  decoded in place; a descriptor over 16 KB, nine or more introduction points, is refused);
  four fetches that landed in two 10 MB downloads paused them 1.4 to 1.6 s each. A fetch
  that cannot have its memory gives up at once rather than trying every directory, and a
  descriptor fetch offers no compression and refuses a compressed answer (the inflater
  alone is about 43 KB). A slash is
  the costly case: seven RPC requests, two to a pause, so on a node whose tunnels are busy
  about four pauses (up to 6 s each, 4 s apart), roughly 35 s with the proof-check slot
  held, during which proofs wait and tunnels are paused for about 20 s in all, never more
  than 6 s at a time.
- **Losing the network is noticed within 5 s, and the service comes back.** The node checks
  the station every 5 s, and checks that it is associated and has an address (association
  alone, which it used to check, is also true while DHCP has not answered). While the network
  is down the loop sleeps instead of turning, and rejoins: a station still associated waits
  for its address rather than leaving, and one attempt blocks the loop for 23 s at most. A
  board whose network dropped again during the SNTP wait at boot starts the node, which
  reconnects; it used to wait there for good. Only after 10 minutes in a row without the
  network does a board give up on its loop and restart into setup mode, its saved network
  kept, which tries the network again every minute and restarts as a node once it is back and
  the page has gone unused for 2 minutes (firmware/README.md, "Setup mode"). The links need no
  help to fail: when the station leaves the network ESP-IDF takes its address away, and lwIP
  (ESP-IDF v5.5.5's) aborts every TCP connection bound to the old address then, as it does
  when the address changes, so each link fails at its next read or write and every circuit on
  it with it. The node drops them all as soon as it sees the loss anyway
  (`Tor::reset_transport`), which only makes that
  happen then rather than at the first pump after reconnecting. The consensus and the guard
  stay; once the network is back the introduction points are rebuilt and the descriptor is
  published again under the same onion address (once all are back, or 10 s after the first,
  so that one descriptor covers them rather than one for each). Until it is, the service does not count as
  published: no announce goes to an Elder, and `NODE state=published` is printed again when it
  is. (The service counts as published while at least one introduction point named in the
  last descriptor that landed is up, so the same holds when the points go without the
  network going: a failed guard link, say.) The guard in use is tried first, with as long as
  any candidate gets until it has failed a search and half that afterwards, and another takes its place only if one answers while it does not: a
  search in which no guard answers (the access point back before the network behind it) keeps
  it. The other candidates are tried from where the last search stopped, so silent ones at the
  head of the list cannot use up every search; that goes back to the head when a guard is
  reached, with a new consensus and when the transport is reset. The guard in use takes its address and
  keys from each new consensus (a relay that moved or rotated its onion key is still reached),
  and one the consensus no longer lists is given up once its link is down. A refresh whose
  circuit through the guard fails goes through a directory mirror instead (one such attempt
  blocks the loop for 16 s at most too, and the next goes on to other mirrors), so a guard that
  refuses CREATE2 (one whose onion key rotated) cannot keep the node from the consensus that
  would fix it. A mirror's link takes about 25 KB beside the guard's, so a refresh takes that
  way only after two in a row failed through the guard, while no tunnel is open, and when the
  heap holds the link on top of what the refresh needs, the large inflater given back first. A search blocks the loop
  for 16 s at most, the TLS and link handshakes included (a relay that accepts and then says
  nothing no longer holds each handshake for its own 20 s), and one that found no guard is not repeated for 10 s. A bootstrap makes 16 attempts
  at most, and a search or a bootstrap stops at once when a connect says the station has no
  network (unreachable, no address) rather than that a relay is down. All told, one pass of the
  loop can block for a guard search, a bootstrap and a reconnect, 16 + 16 + 23 = 55 s, and on
  top of that for the 20 s an established link may wait for the rest of a TLS record (see
  above). A network that goes
  away behind a station that stays associated is another matter, and TCP takes minutes to
  notice that: a CREATE2 that the guard does not answer while nothing at all arrives on its
  link drops that link. (From pull request #1 on the fork, which measured on a board: Wi-Fi
  back 3.5 s after a forced disconnect, the same onion published again.)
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

`drain on` / `drain off` asks clients to prefer other nodes without a reboot. `refresh`
fetches a new consensus now, as the scheduled refresh would (it waits while tunnels carry
bulk traffic and gives way to them); `refresh deflate` or `refresh identity` starts one at
once, the consensus compressed if the 43 KB inflater can be had or uncompressed. A refresh
asked for from the console accepts a consensus as old as the one in hand; the scheduled one
does not. Each refresh logs one `consensus refresh done` (or `stopped`, or `failed`) line
with how long it took, its bytes on the wire, and the free heap and largest block before,
the lowest free heap during and both after; `next consensus refresh in N s` says when the
scheduled one is due.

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
- **Proofs wait during the boot refresh.** The inflater and a proof check do not fit
  together, so a compressed refresh holds the heavy-job slot for its minute. Only the boot
  refresh is compressed (or one asked for with `refresh deflate`), and the service is not
  published yet then. The hourly refresh leaves the slot alone, and a proof that arrives
  during it is checked at once.

## Known weak spots

- **Memory is the tight resource.** Free heap has been seen as low as 10 KB (during a
  slash, before background jobs took turns; not measured since) and 29 KB (during boot). On
  2026-11-30 the loop saw 23 KB when a proof check overlapped a descriptor publish and a
  chain read (ESP-IDF's sum of per-region minimums: 11 KB). An allocation failure restarts
  the node, which costs a few minutes of reachability. Three busy tunnels at once have not
  been tried. Building a descriptor needs a 10 KB and a 14.5 KB block and a link 16.6 KB;
  all three are allocated fallibly, and with memory held back on purpose (a diagnostics
  build's `hog`) a publish and a link rebuild each failed and were retried until it was
  given back, without a restart.
- **The heap fragments, then levels off.** All dynamic memory lives in one 111 KB region;
  the 157 KB one is full from boot (`heap-regions`). Free heap at idle comes back to 95 to
  108 KB after every transfer, so nothing leaks. But a few medium blocks (the 14.5 KB
  descriptor while it is published, a 9.5 KB block that moves about, a link's 16.6 KB
  receive buffer) land in the middle of the region. The largest block then drops from 78
  to 110 KB after boot to 44 to 57 KB after the first downloads and stays there for hours
  (`heap-blocks` shows the layout). Anything that needs one large block has to expect that.
- **No long soak.** The longest continuous run so far is about three hours, not days. The
  scheduled refresh has been seen while serving (2026-11-30): due 108 minutes after the
  boot consensus's `valid-after`, it started on the second, fetched the next hour's
  consensus uncompressed in 212 s (3.9 MB on the wire, free heap no lower than 22 KB), and
  the node carried on serving; chain reads kept their two-minute cadence through it.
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
  slow node feels it more. An uncompressed consensus download (about two minutes) shares the
  guard link with everything else. The scheduled refresh stops it for bulk traffic, but not
  for a session being set up. One client whose ticket arrived 18 s after its book
  opened, during such a download, was refused `session-unknown`. The 0.7.5 client then
  reported `session-lost` without proving again; it did the same three times when no
  refresh was running and its ticket connection took 40 s to arrive.

Research preview, like the network it talks to: unaudited, Sepolia testnet, not for real
funds or sensitive traffic. A listed node carries strangers' HTTPS connections out of its own
internet connection, and that connection's address is what destinations see; read
[`docs/HOME-NODE.md`](../docs/HOME-NODE.md) first.

## Licence

MIT, like the rest of the repository. The Miller loop in `shadenode::rln` follows `ark-ec`'s
BN model (MIT/Apache-2.0).
