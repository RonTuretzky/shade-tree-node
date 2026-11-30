# shadenet-esp32 firmware

ESP-IDF `std` Rust firmware that runs a ShadeNet "Shade Tree node" on an ESP32. It supplies the
device platform (boot, heap accounting, Wi-Fi station, NVS keys and settings, serial console,
raw flash partition) and runs the portable node (`../crates/microtor`, `../crates/shadenode`)
on it; `src/node.rs` is the glue. The project README one level up describes the node and what
has been verified end to end.

The rest of this file documents the platform and the on-device benchmark of the stock
arkworks Groth16 verifier, which is behind the `bench` cargo feature
(`cargo build --release --features bench`). Those numbers were taken before the node was
integrated; the node itself uses its own pairing (`shadenode::rln`) that keeps the key's line
tables in flash and computes only the proof's on the fly, for roughly 110 KB less heap. Its
image size is to be re-measured: the tables added about 39.5 KB of read-only data to the
1.56 MB measured before them. Its per-phase times are in the `proof check:` log line; they have not
been measured on the board with the flash tables yet.

Everything below was measured on one board: ESP32-D0WD-V3 rev 3.1, 2 cores at 240 MHz, 4 MB
flash, no PSRAM, CP2102 USB bridge on `/dev/cu.usbserial-0001`, macOS host.

## Benchmark results (stock arkworks verifier, `--features bench`)

| | |
|---|---|
| Groth16 RLN verification, 240 MHz, `opt-level = "s"` | **862 ms** (median of 5, spread < 1 ms) |
| ... the same with the Wi-Fi driver started | 862 ms |
| ... the same at `opt-level = 3` | 4783 ms (5.5x slower, see below) |
| Proof parsing (JSON + curve/subgroup checks), per request | 96 ms |
| Verification key parse + prepare, once at boot | 798 ms |
| Free heap at boot / largest block | 243.9 KB / 114.7 KB |
| Free heap with Wi-Fi started (STA, not connected) / largest block | 195.6 KB / 110.6 KB |
| Heap held by the prepared verification key | 33.8 KB (49.6 KB before `shrink_to_fit`) |
| Extra heap during one verification | 58.3 KB |
| Lowest free heap seen while verifying beside the radio | 85.3 KB |
| Main-task stack used by key preparation + verification | 21.7 KB of 32 KB |
| Application image | 1,047,392 bytes = 40.0 % of the 2.5 MB factory partition |

Verification fits beside the radio with room to spare, and `opt-level = "s"` is both the
fastest and (bar `"z"`) the smallest build.

## Layout

```
Cargo.toml            standalone project (own empty [workspace]); features: bench, diag (both off)
.cargo/config.toml    target xtensa-esp32-espidf, build-std, ESP-IDF version, cargo runner
rust-toolchain.toml   channel = "esp"
build.rs              embuild glue; exports the cargo profile name to the firmware
sdkconfig.defaults    every non-default ESP-IDF option, with the reason for each
partitions.csv        4 MB partition table
src/main.rs           boot sequence: setup mode (setup::run) or the node (node::run)
src/mode.rs           which mode a boot is, the setup_boot marker, the BOOT button watch
src/setup.rs          setup mode: the setup core on ESP-IDF (AP+STA Wi-Fi, HTTP, DNS, mDNS)
src/node.rs           the node on the device: NVS keys and settings, flash scratch, status line
src/http.rs           HTTPS for chain reads and the canary (ESP-IDF client, certificate bundle)
src/platform.rs       heap/stack helpers, chip info, Wi-Fi STA, NVS credentials, SNTP,
                      UART0 console, Scratch partition, counting allocator, AES-CTR on
                      the AES accelerator (relay-cell crypto)
src/bench.rs          verifier benchmark                         (feature "bench")
src/rln_verify.rs     vendored upstream verify.rs, MIT           (feature "bench")
fixtures/             proof.json, envelope.json, gen/ (host generator)
tools/flash.sh        flash a build (also the cargo runner)
tools/check_stack_realign.py
                      refuse an ELF in which a function realigns its stack (flash.sh runs it)
tools/capture.py      reset the board and capture UART0 to a file
tools/provision.py    store Wi-Fi credentials and node settings over the serial console
tools/sticker.py      the setup sticker; with --port it first writes its password to the board
tools/setup_client.py drive the setup page over the home network (login, state), for tests
```

## Toolchain

| Component | Version |
|---|---|
| Rust | `esp` toolchain from espup: rustc 1.97.0-nightly (8ea53bcd7 2026-07-08), LLVM 21.1.3 |
| Target | `xtensa-esp32-espidf`, `-Z build-std=std,panic_abort` |
| ESP-IDF | v5.5.5, fetched by embuild into `./.embuild` (4.3 GB) with its own gcc `esp-14.2.0_20260121`, cmake 3.30.2, ninja 1.12.1 |
| Python for the IDF tooling | Homebrew 3.14 worked as is (`idf5.5_py3.14_env`); no uv-provided interpreter was needed |
| esp-idf-svc / esp-idf-hal / esp-idf-sys | 0.54.2 / 0.48.0 / 0.39.0 |
| embedded-svc / embuild | 0.29.0 / 0.33.7 |
| ark-groth16 / ark-bn254 / ark-ec / ark-ff | 0.5.0 each, `default-features = false` |
| num-bigint / serde_json / thiserror / anyhow | 0.4.8 / 1.0.154 / 2.0.21 / 1.0.105 |
| ldproxy | 0.3.5 (`cargo +stable install ldproxy`) |
| espflash | 4.7.0 |

The arkworks crates built for Xtensa unchanged. They are used without the `parallel` (rayon)
and `asm` (x86-64 only) features, which is also how upstream uses `ark-groth16`.

## Build, flash, capture

All commands run from this directory, with `espflash` (4.x) and `ldproxy` on `PATH` and the
`esp` Rust toolchain installed by `espup install --targets esp32`.

```sh
# once per shell: LIBCLANG_PATH + the Xtensa gcc on PATH (written by `espup install`)
. ~/export-esp.sh

# build (the first build clones ESP-IDF v5.5.5 into ./.embuild; 3.5 min here, 40 s afterwards
# whenever sdkconfig.defaults changes, 5 s for Rust-only changes)
cargo build --release

# flash: IDF-built bootloader + partitions.csv + app; NVS and scratch are left alone
tools/flash.sh release
# ... which checks the ELF with tools/check_stack_realign.py (do the same before flashing any
# other way), then runs:
#   espflash flash --chip esp32 --port /dev/cu.usbserial-0001 --baud 460800 \
#     --non-interactive --skip-update-check --flash-size 4mb --flash-mode dio --flash-freq 80mhz \
#     --bootloader target/xtensa-esp32-espidf/release/bootloader.bin \
#     --partition-table partitions.csv target/xtensa-esp32-espidf/release/shadenet-esp32
# `cargo run --release` does build + flash in one step (same script as the cargo runner).

# reset the board and capture its output until the DONE marker (about 20 s)
uv run --with pyserial tools/capture.py --port /dev/cu.usbserial-0001 \
    --out release.log --timeout 90

# the same, also driving the console
uv run --with pyserial tools/capture.py --out release.log --timeout 90 \
    --send heap --send-after "CONSOLE ready" --send help --send-after DONE
```

Image size: `espflash flash` prints `App/part. size: 1,047,392/2,621,440 bytes, 39.95%`
(`espflash save-image --chip esp32 <elf> app.bin` gives the same number without a board).

Other profiles: `cargo build --profile release-o3` / `--profile release-crypto3`, then
`tools/flash.sh release-o3`. Opt-levels without a profile of their own were built with
`CARGO_PROFILE_RELEASE_O3_OPT_LEVEL=z cargo build --profile release-o3`.

`capture.py` resets the chip by pulsing EN through RTS, starts the log at the ROM banner and
replaces MAC addresses with `xx:xx:xx:xx:xx:xx`. `espflash monitor --non-interactive` was not
tried.

## Partition table (4 MB)

| Name | Type | Subtype | Offset | Size |
|---|---|---|---|---|
| (bootloader) | | | 0x1000 | |
| (partition table) | | | 0x8000 | 0x1000 |
| `nvs` | data | nvs | 0x9000 | 0x6000 (24 KB) |
| `phy_init` | data | phy | 0xf000 | 0x1000 (4 KB) |
| `factory` | app | factory | 0x10000 | 0x280000 (2560 KB) |
| `scratch` | data | undefined (0x06) | 0x290000 | 0x170000 (1472 KB) |

No OTA. `scratch` is raw NOR flash (no filesystem, no wear levelling), found by name.

Two things differ from what one might expect:

* `scratch` uses the `undefined` data subtype, not a numeric one such as `0x40`. espflash 4.7.0
  panics on a numeric subtype for a `data` partition (`esp-idf-part` only accepts the named
  ones); ESP-IDF's own `gen_esp32part.py` accepts both. `undefined` is ESP-IDF's subtype for
  data in no particular format.
* The table reaches the device through `espflash --partition-table`, not through sdkconfig.
  esp-idf-sys builds ESP-IDF in `target/`, where a relative
  `CONFIG_PARTITION_TABLE_CUSTOM_FILENAME` does not resolve, so sdkconfig keeps the stock
  single-app table. That only affects an unused `partition-table.bin`; the bootloader and the
  application read the table from flash at run time.

## Serial output

UART0, 115200 8N1. ESP-IDF log lines (`I (123) tag: ...`) are interleaved with single-line
`MARKER key=value ...` records:

| Marker | Meaning |
|---|---|
| `BOOT` | firmware name/version, cargo profile, opt-level, whether `bench` is on |
| `CHIP` | model, revision, cores, CPU MHz (reported and measured), flash size |
| `HEAP tag=...` | free heap, largest free block, IDF low-water mark, at a named point |
| `THREAD` | spawn + join of one `std::thread` (stack use, heap not returned) |
| `SCRATCH` | scratch partition self-test timings |
| `BENCH_ROUND` | one verification: time, heap dip |
| `BENCH phase=...` | timings of one benchmark pass (`verify_ms` is the median) |
| `BENCH_MEM phase=...` | heap and stack figures of that pass, in bytes |
| `WIFI state=...` | `started`, `scanned`, `no_credentials`, `connected`, `connect_failed`; while serving `lost`, `reconnected`, `reconnect_failed` |
| `SNTP` | whether the clock was set (only after a successful connect) |
| `STACK` | never-used stack bytes of the main task and the two idle tasks |
| `CONSOLE` | console replies |
| `HEAPMAP` | `heap-blocks` (diagnostics build): one region's blocks in address order, `u<bytes>` in use and `f<bytes>` free for blocks of 1 KB or more, `u<count>:<bytes>` / `f<count>:<bytes>` for runs of smaller ones |
| `MODE` | which mode this boot is (`mode=node`, `mode=setup reason=...`), BOOT button presses and holds, a restart into setup mode (`next=setup reason=...`) |
| `SETUP` | setup mode: the hotspot's name and address, listeners, joins, scans, JSON-RPC requests (with the lowest free heap during each) |
| `SETUP_STATUS` | setup mode, every 30 s: the two interface names, heap, and the never-used stack of the worker, each server thread and the system event and timer tasks |
| `FAIL` / `FATAL` | a step failed / start-up aborted |
| `DONE` | end of the boot sequence |

Console commands (one line each): `wifi <ssid> [password]` stores credentials in NVS namespace
`shadenet` (keys `ssid`, `pass`) and reboots; `wifi-clear`; `set <key> <value>`, `get <key>`
and `unset <key>` for the node settings listed in the project README and the setup keys
(`ap_pass`, secret like `slash_key`: `get` prints only its length; `bond_ok`, `bond_tx`,
`setup_wip`, `setup_boot`, `setup_try`); `drain on|off`;
`refresh [deflate|identity]` fetches a new consensus now (plain `refresh` decides as the
scheduled refresh does and waits while tunnels carry bulk traffic; `deflate` and `identity`
start at once, the consensus compressed if the 43 KB inflater can be had or uncompressed;
the result is one `consensus refresh done`, `stopped` or `failed` log line); `heap`;
`heap-regions` prints ESP-IDF's per-region summary (size, free, largest free block,
allocated and free block counts); `setup [unreachable]` restarts into setup mode (see "Setup
mode"); `reboot`; `help`. Built with `--features diag` (a test
image, not one to leave serving) the console also has `heap-blocks`, which prints `HEAPMAP`
lines, the block layout of each region that has a free block of 2 KB or more; `hog <KB>
[<piece KB>]`, which holds that much heap (in pieces of the given size, else one block;
fallible allocations, so it takes what it can) until `hog 0`; `publish`, which publishes the
descriptor again now; `link-drop`, which drops the link to the guard so it is rebuilt; and
`wifi-reconnect`, which leaves the Wi-Fi network once so the node's recovery can be watched
(`WIFI state=lost tor_transport=reset`, then `WIFI state=reconnected`, the introduction points
again and a publish under the same onion; `uptime_s` in STATUS keeps counting);
`proof-probe`, which checks the fixture proof (`fixtures/proof.json`) with the live verifier
while the node serves (`PROOF_PROBE valid=1 elapsed_ms=...`); and `heap-probe`, which runs
twelve empty jobs on job tasks one after another and logs the free heap after each
(`HEAP_PROBE task=N free=...`; a steady fall would be a leaking task, as every finished
`std::thread` was), then the heap before and after each of the next six RPC calls.
With those, a publish and a link rebuild were shown to fail cleanly and recover when memory
was held back. The console has its own thread and answers while the main task is busy, in
both modes; `refresh`, `publish`, `link-drop`, `wifi-reconnect`, `proof-probe` and `heap-probe`
act on the node and do nothing in setup mode.

A board with Wi-Fi credentials but none of `operator_sig`, `contract` and `members` boots into
setup mode, every time, until one of them is set: there is nothing for a node to admit. (Before
setup mode existed it ran as a node that refused every proof.) When provisioning by hand over
the console, set those first, or expect `MODE mode=setup reason=NotConfigured` at the next boot.

Opening a serial monitor can look like a BOOT hold. On the usual auto-reset circuit an adapter
that asserts DTR (without RTS) pulls GPIO0 low; a monitor that opens the port that way and closes
it 3 to 10 s later looks exactly like a hold and restarts the board into setup mode.
`tools/capture.py` and `tools/provision.py` release DTR before opening the port and do not. A
hold longer than 10 s counts for nothing, so a monitor left open for longer does not either.

## Setup mode

A separate boot (`src/mode.rs`): it never starts Tor or the node, and node mode never starts
the access point, its DHCP and DNS servers, the web server or mDNS. A boot is setup mode when

| Why | `setup_reason()` | How a set-up board ends it by itself |
|---|---|---|
| no Wi-Fi credentials | `NoCredentials` | (not set up: only the owner, on the page) |
| the settings are not complete (`setup_needed_by`) | `NotConfigured` | (not set up: only the owner) |
| BOOT held for 3 to 10 s and released, at boot or while the node runs | `Button` | 15 minutes without use of the page |
| console `setup` | `Console` (not counted as a press for the backup key) | 15 minutes without use |
| node mode could not join the saved network for 10 minutes (at boot or later), console `setup unreachable`, or a marker that cannot be read or is unknown | `NetworkUnreachable` | 2 minutes without use once it is back on its network; 15 minutes otherwise |

"Use" is an authenticated request from the page (any over the hotspot, or one with a session on
the home network). A board that is not set up cannot run as a node and stays in setup mode.

The last three rows are kept in the `setup_boot` NVS marker, which setup mode removes when it
restarts the board as a node: a reset in the middle of setup mode comes back to setup mode with
the same reason. To leave by hand: `unset setup_boot`, then `reboot` (the node starts if the
settings are complete).

Ways out if setup mode misbehaves, for a set-up board:

* It cannot serve (the access point does not start, the two interfaces do not come up with
  the names `ap<n>` and `st<n>` within 10 s, a listener cannot be bound, the home-network
  listener cannot be bound for 10 s, the access point stops, or an interface's name changes
  under its sockets later, which is what an interface that stopped and started again looks
  like): `FATAL msg="setup mode cannot serve: ..."`, the marker is removed and the board
  restarts as a node. A board that is not set up restarts into setup mode a minute later
  instead, and keeps trying.
* It never reaches `SETUP state=serving`, three setup-mode boots in a row, whatever ended
  them: the next boot is a node. This catches what the crash count cannot, a reset that reads
  as power-on (a supply that collapses when the access point starts; on the ESP32 the EN pin
  reads as power-on too). It costs two NVS writes per setup-mode boot of a set-up board and
  none in node mode: `setup_try` is written (the count plus one) when setup mode starts and
  removed when it serves.
* The worker stops returning from `Setup::poll` for 3 minutes (the longest a poll blocks is
  one 15 s HTTPS request): the BOOT button's timer, outside the worker, aborts, which resets
  the board as a panic, so the crash count sees it.
* It crashes (panic or abort, a watchdog, a brownout) three setup-mode boots in a row: the next
  boot is a node and the marker is removed (`MODE setup_marker=cleared reason=setup_crashes`).
  The count lives in RTC slow memory (`.rtc_noinit`, 12 bytes: a magic word, the last boot's
  mode, the count), written once per boot and never to flash; a power-on clears it, and so
  does any boot that is not a crashed setup mode. Every boot logs
  `MODE reset=<reason> setup_crashes=<n>`; a node boot that gives up on setup mode logs
  `MODE setup_marker=cleared setup_crashes=<n> setup_unserved=<n>`.
* The 15-minute return above.

The BOOT button (GPIO0) is sampled every 50 ms by an `esp_timer` whose callback only updates
atomics; the main loop of either mode logs and acts (within a few seconds in node mode, up to
about half a minute while it is still trying to join its network at boot). GPIO0 held during a
reset starts the ROM bootloader, so the restart comes after the release.

What `src/setup.rs` runs, against one `shadenode_setup::Setup` (see
`crates/setup/src/platform.rs` for the contract):

* Wi-Fi in AP+STA mode. The radio starts in station mode first and only then is `Setup::new`
  called, because it draws the login secret (and a missing hotspot password) from
  `esp_fill_random`, and ESP-IDF documents the ESP32's generator as a true random source only
  while Wi-Fi or Bluetooth is enabled (or the bootloader's entropy source is), and as
  pseudo-random otherwise. Then the driver is stopped, the hotspot is configured, and the
  driver started again: esp-idf-svc sets the AP+STA mode before the access point's
  configuration, so on a running driver the access point could come up for a moment with
  the driver's previous (possibly open) configuration; stopped, it transmits nothing until
  WPA2 is in place. The hotspot is (WPA2, `ShadeNode-XXXX` from `ap_pass`,
  channel 6 until the station joins a network, 4 clients) at 10.231.83.1/24, whose DHCP
  server names the board as the DNS server. Joins set only the station's configuration, so
  the hotspot stays up; each join makes three association attempts and turns the driver's
  reason codes into the page's explanations; no DHCP lease within 20 s is `NoAddress`.
* HTTP on port 80, one listener per interface, each bound to its interface's address **and**
  to the interface itself with `SO_BINDTODEVICE` (lwIP checks the receiving netif for
  listening and connected PCBs, `tcp_in.c`, and UDP ones, `udp.c`), so a packet for the
  hotspot address that arrives over the home network finds no listener. ESP-IDF only adds an
  interface to lwIP when the interface starts; before that a name lookup gives the loopback's
  name (`lo0`) or none, and an empty name unbinds. So the names are read only after the access
  point has started, and setup mode does not serve unless they are `ap<n>` and `st<n>`
  (`device::check_interface_names`). The home-network listener is bound while the station
  holds a lease and rebound when the address changes. One request at a time per listener,
  2 s read timeout, 5 s per request.
* DNS on UDP 53 of the hotspot interface (`dns::reply`, 3 KB stack), mDNS on UDP 5353 of the
  station interface (`mdns::reply`, 6 KB stack; implemented in the setup crate: only the
  board's own name, `A` answered, `AAAA` answered with an `NSEC`; announced twice when the
  address is new). ESP-IDF's mDNS component is a managed component that this build does not
  fetch, and the responder needed is under 200 lines.
* The worker: `Setup::poll` on the main task (32 KB stack, so no extra heap). It also logs
  what the Wi-Fi event handler noted: the handler runs on the 4 KB system event task and only
  moves the join along and counts.

The decisions that need no hardware (boot mode from the marker, the settings and the crash
count; what BOOT samples mean; which interface names may be bound to; how a join's attempts
end; the 10-minute offline timer) are in `crates/setup/src/device.rs` and tested on a desktop;
`src/mode.rs` and `src/setup.rs` only feed them the hardware's answers.

Cost to node mode (measured on the board, same NVS, before and after): about 0.9 KB of heap.
That is 200 bytes of static RAM, plus 668 bytes for the AP netif that esp-idf-svc's `EspWifi`
always makes once soft-AP is compiled in; it stays idle in node mode. Free heap at
`node_ready` went from 179,748 to 178,832. That was measured on an earlier base and before the
review fixes (the button's atomics and the RTC count since add a few dozen bytes of static
memory); it is to be measured again on this base. The image is 2,220,592 bytes (85 % of the
app partition; 2,224,368 with `--features diag`); setup mode (the setup core, its page and
soft-AP) accounts for about 250 KB of it.

### Testing setup mode on the hardware

Not yet done on the board: setup mode has been built and linked, never run. Node mode with
setup mode's changes was seen to publish, announce (both Elders `staked=true`) and serve a
fetch on an earlier base; on this base, which changed the node's consensus refresh (a refresh
due 105 to 170 minutes after the consensus's valid-after, uncompressed while serving, about
4 MB and up to 15 minutes, and giving way to busy tunnels), node mode with setup mode's
changes has not run on the board either. Each step says what to look for; `SETUP`, `MODE` and `SETUP_STATUS` are the serial
markers above. Never send the board's wallet any ETH during these tests. Keep
`tools/capture.py --until ZZZ_NEVER --timeout 3000` running in a second terminal for the
serial log, and stop it before any `espflash`, `provision.py` or `sticker.py --port` command
(one program at a time on the port; opening it resets the board).

Before you start:

1. Back up NVS: `espflash read-flash --chip esp32 0x9000 0x6000 nvs-backup.bin`, then read it
   again into a second file with `--after no-reset --before no-reset` on both reads (so the
   board does not boot, and rewrite its NVS, in between) and compare the two with `cmp`. They
   must be identical, 24,576 bytes and not all `0xFF`. Only then check that you can write it
   back (`espflash write-bin --chip esp32 0x9000 nvs-backup.bin`) and that the node comes back
   with the same onion. Keep it private (Wi-Fi password, keys). A restore brings back whatever
   hotspot password the board had when the backup was made: write the sticker's again
   afterwards (step 34).
2. Make the sticker and give the board its password before the first setup-mode boot (a board
   without `ap_pass` makes up one that nobody knows):
   `uv run --with segno --with pyserial tools/sticker.py --random-password --save-password ap_pass.txt --port /dev/cu.usbserial-0001 --out sticker.png --svg sticker.svg`.
   Expect "stored on the board as ap_pass".

The first five checks; do them before anything else:

3. From the serial log only, enter setup mode (console `setup`) and watch the first minute.
   `SETUP state=hotspot ... ap_netif=ap<n> sta_netif=st<n>` must name two different interfaces
   (never `lo0`, never empty), and there must be no panic, `Guru Meditation`, `Brownout
   detector` or reset. The first `SETUP state=hotspot` is the first time the access point
   transmits; a reset right there points at the supply. Also expect `MODE mode=setup
   reason=Console`, `SETUP state=serving`, `SETUP wifi=joining`, `SETUP http=listening
   side=lan ip=<LAN IP>` and `SETUP mdns=up`, and no `NODE` line: Tor must not start.
4. The way out: console `unset setup_boot`, then `reboot`. Expect `MODE mode=node`, the same
   `NODE onion=...`, `NODE state=published`, both Elders `staked=true`, a fetch through the
   node, and `STATUS` lines with `refresh_failed=0` and a `consensus_left_s` counting down.
   Then `setup` again for the next steps.
5. Each listener answers on its own side: from a computer on the home network,
   `curl -s http://<LAN IP>/api/state` gives `{"login":true,...}` (401); from a phone joined
   to the hotspot, `http://10.231.83.1/api/state` gives the state without a login.
6. The hotspot listener does not answer from the home network (step 7 is the full test with
   a forged address).
7. The listener rule, with a second computer on the home network that can take an address
   inside the hotspot's subnet (Linux, for example):
   `sudo ip addr add 10.231.83.77/24 dev wlan0; sudo ip route replace 10.231.83.1/32 via <board LAN IP>`,
   then `curl -m5 http://10.231.83.1/api/state`. It must fail (connection refused or a
   timeout), never return JSON, and the serial log must not show `SETUP http=dropped`: that
   line would mean the listener accepted the connection and only the address check stopped
   it. `dig @10.231.83.1 example.com +time=2` must time out as well. Undo it with
   `sudo ip addr del 10.231.83.77/24 dev wlan0`.
8. The idle return, timed: take every phone off the hotspot and close the page everywhere
   first (an open page asks for the state every 2 s, and each request over the hotspot counts
   as use), then leave it unused after step 3 and note the time from
   `SETUP state=serving` to `SETUP state=restarting next=node`. Expect 15 minutes (console
   reason). Then `setup unreachable`: expect about 2 minutes from `SETUP http=listening
   side=lan`. After each, `get setup_boot` says `unset=1` and the node publishes.

Setup mode from the home network (a computer on the same Wi-Fi; `setup_client.py` drives the
API the way the page's JS does, and refuses to talk to the hotspot side):

9. The hotspot shows in a Wi-Fi scan with the sticker's name, as a secured (WPA2) network from
   its very first appearance: watch the phone's list while setup mode starts; it must never
   show as open, even for a few seconds (a phone's Wi-Fi list; on macOS a CoreWLAN
   `scanForNetworks` script; `system_profiler` hides names).
10. `dns-sd -G v4 shadenode-xxxx.local` (macOS) or `avahi-resolve -n4 shadenode-xxxx.local`
   gives the LAN IP; `dns-sd -G v6` gets no address (the board says there is none).
11. `python3 tools/setup_client.py --host <LAN IP> --password-file ap_pass.txt anon`: `/` 200
    (the page); `/api/state`, `/wallet.svg`, `scan`, `start`, `backup` and `finish` 401;
    challenge 200; a foreign `Host` 421; a POST without `X-Shade-Setup` 403. Repeat with
    `--host shadenode-xxxx.local`.
12. `... badlogin login`: a wrong password gives 401 ("4 tries left"), then the sticker password
    gives 200 with a session cookie; replaying the same proof gives 401.
13. `... login state`: `"via": "lan"`, `"step": "configured"`, the wallet `ready` with its
    address, `chain.balance` read from Sepolia within a few seconds, and `restart_in` counting
    down from 900. In a browser, the page at the LAN IP and at `.local`: log in, "already set
    up", the wallet address with QR and its balance, and Finish says to take the backup key
    first.
14. `... login backup`: 403 ("only shown on the board's own Wi-Fi network").
15. DNS is not on the home side: `dig @<LAN IP> example.com +time=2 +tries=1` times out.
16. Hold a connection open on the home network while a phone uses the hotspot:
    `nc <LAN IP> 80` (send nothing), and at once load the page on the phone over the
    hotspot. The phone's page must load (the listeners are separate), and the idle
    connection must be closed by the board within about 5 s. The other way round needs a
    second device on the hotspot running `nc 10.231.83.1 80` while the computer loads the
    page at the LAN IP.
17. From the serial log: `SETUP rpc ... heap_low=` (the lowest free heap during each Sepolia
    request) and `SETUP scan ... heap_low=`; each `SETUP_STATUS` line's `heap_free` at idle,
    `worker_stack_free` (of 32 KB), `http_ap_stack_free` and `http_lan_stack_free` (of 8 KB),
    `dns_stack_free` (of 3 KB), `mdns_stack_free` (of 6 KB), `event_stack_free` (the 4 KB
    system event task) and `timer_stack_free` (the 3.5 KB timer task). Record them in
    `crates/setup/src/platform.rs` ("Memory", "Threads and stacks"). Under 1 KB free means
    that thread needs more. `ap_netif=` and `sta_netif=` in every `SETUP_STATUS` line must be
    the names step 3 showed (setup mode stops if they change, so a change shows as a
    `FATAL ... changed under its sockets`).
18. Reset in the middle (replug without touching BOOT): it must come back as setup mode with
    the same reason and the same hotspot, and `MODE reset=poweron setup_crashes=0`.

The BOOT button and the serial port (a person at the board):

19. Node mode: hold BOOT for 3 to 10 s. Expect `MODE button=held ...`, then after the release
    `MODE next=setup reason=button` and a normal boot into setup mode. The boot log must say
    `boot:0x13 (SPI_FAST_FLASH_BOOT)`, never `DOWNLOAD_BOOT`. Then `button_recent: true` in
    `/api/state` for 3 minutes.
20. A short press in node mode does nothing; a hold of over 10 s prints
    `MODE button=held_too_long action=none` and does nothing on release.
21. At power-up: power the board, then press and hold BOOT (pressing it before power-up starts
    the ROM bootloader instead; that is the chip, not the firmware) for 3 to 10 s and release.
    Expect setup mode as in 19.
22. In setup mode, a press prints `MODE button=pressed`.
23. Open and close a serial monitor in node mode the way you normally do (`espflash monitor`,
    `screen`, the IDE's): no `MODE button=held` and no restart into setup mode. If it does
    restart, that monitor asserts DTR: see the note under "Serial output".

The hotspot side (a phone; a computer that joins the hotspot loses its own network):

24. Scan the sticker's QR code with the phone camera and join. The captive-portal sheet should
    open by itself within about 10 s (iOS: a "Log In" sheet; Android: a "Sign in to Wi-Fi
    network" notification). Note what happened, and on which phone. If nothing opens, open
    `http://10.231.83.1/` by hand; that working without the sheet means the DNS or redirect
    part failed.
25. The page needs no login on the hotspot and lists the networks the board can see. After the
    board has joined the home network (`SETUP http=listening side=lan`), the page must still
    load over the hotspot.
26. Wrong home-network password: within about 30 s the page says the network refused the
    password (three attempts); a name that does not exist says it cannot see it. The hotspot
    stays up throughout (the phone may drop for a moment when the board changes channel).
27. Backup key: tap Show backup key without pressing BOOT (it is refused: "Press the BOOT
    button"). Then press BOOT, tick the box and tap again: the key is shown. Hide it, and do
    not photograph it.
28. Before Finish, switch the phone to the home Wi-Fi and open `http://shadenode-xxxx.local/`
    (some Android versions cannot resolve `.local`) and the IP the page showed, logging in
    with the sticker password. Then Finish ("Restart the board as a node") from either side:
    the hotspot disappears and the node publishes within about a minute.

A fresh board, up to "waiting for funds". **Spare board only**: these steps remove a wallet
key, and on the live node that key holds the bonded operator identity. Do them on a second
board (flashed with this firmware, any Wi-Fi), never on a bonded node. Never fund it.

29. Spare board: `erase-parts` its `nvs` partition or start from a new one. Its first boot is
    setup mode with a hotspot password it made up and nobody knows, so at once give it the
    sticker's: step 2's command (with its own `--save-password` file), then
    `wifi <ssid> <password>`, which reboots. Expect `MODE mode=setup reason=NotConfigured` and
    the hotspot under the sticker's name.
30. On the home network, logged in: the page shows the bond amount and the fee read from
    Sepolia, and "Set this board up as a node".
31. Tap it (or `setup_client.py ... --allow-changes login start`). Expect `setup: wallet 0x...`
    in the log; the page shows the new address with its QR, "Send at least ...", and a balance
    of 0 read from Sepolia every 10 s. Note the `SETUP rpc` heap figures.
32. Reset now (the consent step): it comes back in setup mode with the same wallet address and
    still waiting for funds (`bond_ok` keeps it there), and does not leave by itself (it is not
    set up).
33. Crash loop (spare board, set up as a node by hand with `members`): `setup`, then make it
    crash three times in setup mode (a firmware built with a deliberate panic after
    `SETUP state=serving`, for example). The fourth boot must be a node with
    `MODE setup_marker=cleared reason=setup_crashes`.

Finally, on the live board:

34. Write the sticker's password back after any restore:
    `uv run --with segno --with pyserial tools/sticker.py --password-file ap_pass.txt --port /dev/cu.usbserial-0001 --out sticker.png`
    (the same password gives the same label). Check the node: the same onion, both Elders
    `staked=true`, a fetch through it, and the `STATUS` lines. Compare idle `heap_free`,
    `heap_largest` and `heap_min` with the same base's node without setup mode (setup mode
    should cost it about 1 KB; figures on an earlier base were about 105 KB and 33 KB), and
    leave it running through one scheduled consensus refresh: expect `consensus refresh
    done`, `refreshes` up by one, `refresh_failed=0` and `consensus_bytes` near 4 MB, with no
    restart and no `MODE next=setup`. A refresh that fails is the node's own business, not
    setup mode's; it must not restart the board into setup mode (only a network that cannot
    be joined for 10 minutes does).

## Results

Final configuration unless stated: `release` profile (`opt-level = "s"`, fat LTO, 1 codegen
unit, `panic = "abort"`), flash at 80 MHz QIO.

### Verifier timing

| Step | Without radio | Wi-Fi started |
|---|---|---|
| Verify one proof (median of 5; min to max) | 862.2 ms (862.2 to 862.2) | 862.4 ms (862.2 to 862.9) |
| Reject a proof with a tampered public input | 803.0 ms | 803.2 ms |
| Parse the proof and public signals (per request) | 96.2 ms | 96.2 ms |
| Parse + prepare the verification key (once) | 797.7 ms | 796.1 ms |
| ... of which JSON parsing | 1.8 ms | 1.8 ms |
| Build one G2 line-coefficient table | 59.9 ms | 59.9 ms |

A request therefore costs about 0.96 s of one core (parse + verify). The reported CPU
frequency is 240 MHz, and counting CPU cycles against the microsecond timer gives 240.0 MHz.

### opt-level trade-off

Same source, same sdkconfig, flash at 80 MHz QIO:

| Build | Verify | Proof parse | Key prepare | Image bytes | Of factory | Log |
|---|---|---|---|---|---|---|
| `release`: `"s"` | **862 ms** | 96 ms | 798 ms | 1,047,392 | 40.0 % | `release.log` |
| `"z"` | 973 ms | 98 ms | 806 ms | 1,006,512 | 38.4 % | `opt-z.log` |
| `release-crypto3`: `"s"`, arkworks crates at 3 | 1475 ms | 273 ms | 1679 ms | 1,225,648 | 46.8 % | `release-crypto3.log` |
| 2 | 2054 ms | 154 ms | 1927 ms | 1,428,976 | 54.5 % | `opt-2.log` |
| `release-o3`: 3 | 4783 ms | 351 ms | 4021 ms | 1,680,112 | 64.1 % | `release-o3.log` |

The same three profiles with the flash at the default 40 MHz DIO:

| Build | Verify | Proof parse | Key prepare | Log |
|---|---|---|---|---|
| `"s"` | 905 ms | 106 ms | 843 ms | `dio40-release.log` |
| `"s"`, arkworks crates at 3 | 3013 ms | 709 ms | 3833 ms | `dio40-release-crypto3.log` |
| 3 | 13854 ms | 946 ms | 11528 ms | `dio40-release-o3.log` |

Higher optimisation levels are slower here, and the slowdown tracks flash read speed:
speeding up flash reads alone makes the `opt-level = 3` build 2.9x faster but the `"s"` build
only 5 % faster. The likely cause (inferred from that, not profiled) is the ESP32's 32 KB
flash cache: all code executes from SPI flash through it, the inlined and unrolled field
arithmetic of the bigger builds no longer fits, and every miss is a flash read. Keep
`opt-level = "s"` for the whole firmware; do not raise it for the crypto crates.

### Heap

The ESP32 heap is several separate regions (here 6 KB, 157 KB, 14 KB and 111 KB), so the
largest possible allocation is far below the free total.

| Point | Free | Largest block |
|---|---|---|
| Boot (before `main` does anything) | 243,904 | 114,688 |
| + system event loop | 238,000 | 110,592 |
| + NVS | 236,072 | 110,592 |
| + console (UART driver, 4 KB thread) | 228,544 | 110,592 |
| + Wi-Fi driver initialised and started, STA, not connected (costs 32,752) | 195,580 | 110,592 |
| ... after one scan (26 to 36 access points seen across runs) | 195,556 | 110,592 |
| ... holding the prepared verification key | 161,728 | 110,592 |
| ... lowest during a verification (worst seen) | 85,256 | |

The 32 KB main-task stack is already taken out of the boot figure.

| Verifier memory | Bytes |
|---|---|
| Prepared key as arkworks builds it | 49,584 |
| Prepared key after `shrink_to_fit` on its vectors | 33,840 |
| `serde_json::Value` of the key file (dropped right after parsing) | 6,294 |
| Peak Rust heap while building the key (JSON tree still alive) | 56,454 |
| Extra Rust heap during one verification | 58,336 |
| Free-heap dip during one verification, whole system, no radio | 58,352 |
| Free-heap dip during one verification, Wi-Fi started (typical; worst) | 59,728; 76,436 |
| Main-task stack used (key preparation + verification) | 21,716 of 32,768 |

What helps steady-state RAM:

* `shrink_to_fit` returns 15.7 KB. The two G2 line-coefficient tables hold 87 entries of
  192 bytes each, but arkworks grows them by pushing, which leaves a capacity of 128.
* Dropping the JSON `Value` before the pairing work lowers the start-up peak by 6.3 KB; it
  does not change the steady state.
* The 58 KB needed per verification is two clones of those tables (arkworks' Miller loop takes
  them by value) plus the table for the proof's own G2 point. Avoiding it means not using
  `Groth16::verify_proof`. Not done.
* Not measured, only derived: a node could keep just the 1 KB unprepared key and rebuild both
  tables per verification. That would free 33 KB of steady-state heap for about 120 ms more
  per verification (2 x 59.9 ms).

Two caveats on the numbers. `esp_get_minimum_free_heap_size()` (the `min_free` fields) is the
sum of each region's own low-water mark; the regions need not bottom out at the same moment,
so it overstates peak use. The `heap_dip` fields use ESP-IDF's resettable low-water marks
around one operation and are tighter, but still an upper bound for the same reason. The
"Rust heap" rows come from a counting `#[global_allocator]` and are exact for Rust
allocations.

### sdkconfig choices that were measured

| Change | Effect | Log |
|---|---|---|
| Flash 40 MHz DIO to 80 MHz QIO | verify 905 to 862 ms; 64 KB scratch read 19.0 to 13.5 ms | `dio40-release.log` |
| Wi-Fi static RX buffers 10 to 4 (with the dynamic limits and BA window) | 10.1 KB more free heap with the driver started (cost 42,836 to 32,752) | `exp-wifi-buffers-idf-default.log` |
| No soft-AP, no WPA-Enterprise | 53.3 KB less flash, 0.8 KB more heap | `exp-softap-enterprise-on.log` |
| Idle task stacks 4096 (template value) to 2048 | 4 KB more heap; 0.6 KB of each is used | `initial-config.log` |

The two `exp-*` control builds were made by appending a file with the overriding lines:
`ESP_IDF_SDKCONFIG_DEFAULTS="sdkconfig.defaults;/abs/path/overrides" cargo build ...`.

The dynamic RX/TX buffer limits (32 to 16) and the block-ack window (6 to 4) only matter
under traffic and could not be measured without a connection. `initial-config.log` is the very
first working configuration (flash at 40 MHz DIO, soft-AP compiled in, 4 KB idle stacks):
boot heap 239,648, Wi-Fi started 190,924, verify 915 ms, image 1,100,032 bytes.

### Scratch partition

64 KB at offset 0: erase 100.2 ms, write 143.1 ms, read back 13.5 ms, contents verified.

## What had to change along the way

Nothing crashed: no panic, stack overflow, out-of-memory or watchdog reset in any run, and the
initial 32 KB main stack was enough. The adjustments were about tooling and measurement:

1. `partitions.csv`: `data, 0x40` to `data, undefined` (espflash panic, see above).
2. `esp_chip_info()` and `esp_clk_cpu_freq()` are not in the esp-idf-sys bindings; `platform.rs`
   declares them itself.
3. Blocking line input on stdin needs the UART driver (`uart_driver_install` +
   `uart_vfs_dev_use_driver`); without it reads return immediately.
4. espflash rewrites the image header's flash frequency to 40 MHz unless `--flash-freq 80mhz`
   is passed, whatever sdkconfig says. Check the boot log for `SPI Speed : 80MHz`.
5. The task watchdog stays at its 5 s default. The slow opt-level 2 and 3 variants (up to 14 s
   per verification, about 26 s without yielding) were run with
   `CONFIG_ESP_TASK_WDT_TIMEOUT_S=30`.
6. Serial capture on macOS with the CP210x driver: `tcflush` made later reads repeat the last
   received chunk, so the script drains by reading. The first capture right after flashing can
   still show a garbled line in the ROM banner; the firmware's own lines were never affected.

## Not verified

* Setup mode on the board: built and linked, never run (the review fixes included). See "Testing setup mode on the
  hardware" for what remains (hotspot, DHCP and captive sheet, joins, both listeners and their
  per-interface binding, DNS, mDNS, the BOOT button, its heap and stacks).
* A successful Wi-Fi connection, DHCP and SNTP: no credentials were available. That code is
  compiled and the connect path ran up to a timeout against a non-existent SSID.
* Heap with an associated station and traffic. All "Wi-Fi" figures are for a started,
  unassociated driver.
* The cache explanation for the opt-level results is an inference from the flash-speed
  comparison.

## The node

`src/main.rs` brings up the platform, joins Wi-Fi (retrying until it succeeds), starts SNTP
and calls `node::run`, which does not return. `src/node.rs` builds the portable node with the
device's limits, with keys and settings from NVS and the `scratch` partition as the Tor
directory's working storage, then runs the event loop and prints a `STATUS` line every 30 s.
The benchmarks, the vendored arkworks verifier and the counting allocator are only compiled
with `--features bench`.

## Testing on a 32-bit target

The verifier's flash tables are built by the compiler for the target, so it is worth running
`shadenode`'s tests on a 32-bit little-endian target like the ESP32's. The host cannot run
Xtensa code, but `wasm32-wasip1` under Node's WASI works (from `esp32/`, with
`rustup target add wasm32-wasip1` done once):

```sh
cargo test --target wasm32-wasip1 -p shadenode --lib --no-run   # prints the .wasm path
node --no-warnings run-wasi.mjs target/wasm32-wasip1/debug/deps/shadenode-<hash>.wasm \
    --test-threads=1 rln::
```

where `run-wasi.mjs` is:

```js
import { readFile } from 'node:fs/promises';
import { WASI } from 'node:wasi';
import { argv, env, exit } from 'node:process';
const wasi = new WASI({ version: 'preview1', args: argv.slice(2), env, preopens: {}, returnOnExit: true });
const module = await WebAssembly.compile(await readFile(argv[2]));
exit(wasi.start(await WebAssembly.instantiate(module, wasi.getImportObject())));
```

`--test-threads=1` because wasip1 has no threads; for the same reason `worker::tests` abort
there and are not meaningful on this target.

## Fixtures

* `fixtures/verification_key.json`: copy of upstream `circuits/rln/verification_key.json`
  (sha256 `ae43614cd02ebe95...`, artifact id `rln-ae43614cd02ebe95`).
* `fixtures/proof.json`: `{proof, publicSignals}` in snarkjs form plus `publicInputsOrder`
  (`y, root, nullifier, x, externalNullifier`), for identity secret 111, message limit 8, a
  depth-20 tree with one member, target `example.com:443`, epoch 7, RLN identifier 1.
* `fixtures/envelope.json`: the same proof framed as a v4 wire envelope, one line, as the
  upstream client sends it.

`fixtures/gen` builds the proof with the `shadenet-rln` prover and checks it with the
`shadenet-rln` verifier (valid proof accepted, tampered `x` rejected) before writing. It is a
host tool (stable Rust 1.98, compiles wasmer, about 3 minutes and 1.3 GB of build output):

```sh
cd fixtures/gen && CARGO_TARGET_DIR=/some/scratch/dir cargo run -- ..
```

Groth16 proofs are randomised, so a regenerated `proof.json` differs from the committed one.

## Licence

MIT. `src/rln_verify.rs` is vendored from ShadeNet's `crates/shadenet-rln/src/verify.rs`
(MIT, copyright 2026 dmarzzz); the header of that file lists the changes.
