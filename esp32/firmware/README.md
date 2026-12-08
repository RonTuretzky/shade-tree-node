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
.cargo/config.toml    default target xtensa-esp32-espidf (+ xtensa-esp32s3-espidf), build-std,
                      ESP-IDF version, cargo runner
rust-toolchain.toml   channel = "esp"
build.rs              embuild glue; exports the cargo profile name to the firmware
sdkconfig.defaults    every non-default ESP-IDF option shared by both boards, with the reason
sdkconfig.defaults.esp32    ESP32 board only: 4 MB flash, console on UART0
sdkconfig.defaults.esp32s3  Heltec V4 only: 16 MB flash, console on USB Serial/JTAG
partitions.csv        4 MB partition table (ESP32 board)
partitions-esp32s3.csv      16 MB partition table (Heltec V4)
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
tools/flash.sh        flash a build (also the cargo runner); the chip from the path, CHIP and the bootloader image, which must agree
tools/check_stack_realign.py
                      refuse an ELF in which a function realigns its stack (flash.sh runs it)
tools/capture.py      reset the board and capture its console to a file (--board)
tools/provision.py    store Wi-Fi credentials and node settings over the serial console (--board)
tools/sticker.py      the setup sticker; with --port it first writes its password to the board (--board)
tools/setup_client.py drive the core's home-network API (login, state); unused now that the page is hotspot-only
tools/prefund.py      bench: consent, wallet address, funding, wait for registration, ledger (test_prefund.py)
tools/board.py        per-board port, reset and download-mode handling for the tools above
```

## Two boards, one source tree

The firmware builds for two boards, chosen by the cargo target triple and nothing else:

| | ESP32 board (default) | Heltec WiFi LoRa 32 V4 |
|---|---|---|
| Chip | ESP32-D0WD-V3 | ESP32-S3R2 (rev v0.2), 2 MB in-package PSRAM |
| Flash | 4 MB | 16 MB |
| Target | `xtensa-esp32-espidf` | `xtensa-esp32s3-espidf` |
| sdkconfig | `sdkconfig.defaults` + `.esp32` | `sdkconfig.defaults` + `.esp32s3` |
| Partition table | `partitions.csv` | `partitions-esp32s3.csv` |
| Bootloader at | 0x1000 | 0x0 |
| Console | UART0 through a CP2102 bridge, 115200 | USB Serial/JTAG controller (USB 303a:1001) |
| Port | `/dev/cu.usbserial-0001` | found by USB id (`tools/board.py`) |

esp-idf-sys takes the MCU from the triple (`.cargo/config.toml` sets no `MCU`) and, for each
file in `ESP_IDF_SDKCONFIG_DEFAULTS`, also reads `<file>.<chip>` after it if it exists
(`esp-idf-sys` 0.39 `build/common.rs`, `list_specific_sdkconfigs`). The only chip-dependent
Rust is the console driver in `src/platform.rs`, chosen by the sdkconfig's console option
(`cfg(esp_idf_esp_console_uart)` / `cfg(esp_idf_esp_console_usb_serial_jtag)`).
`crates/microtor` and `crates/shadenode` are unchanged.

The Heltec board's LoRa radio, OLED, GNSS connector, LED, Vext switch and battery sense are
not used: the firmware configures no GPIO, so they stay as reset leaves them. (Pins, from
the Arduino and Meshtastic board definitions: SX1262 on 8 to 14, OLED 17/18/21, Vext 36,
LED 35, user button 0, battery sense 1 and 37, LoRa front end 2/5/7/46, GNSS 34/38 to 42.)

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

### The Heltec WiFi LoRa 32 V4 (ESP32-S3)

Same toolchain; `espup install --targets esp32,esp32s3` if the `esp` toolchain was installed
for the ESP32 only. The first build for the S3 compiles ESP-IDF for it.

```sh
cargo build --release --target xtensa-esp32s3-espidf            # node
cargo build --release --target xtensa-esp32s3-espidf --features bench

# flash (espflash, then esptool's watchdog reset through uv; see "Download-mode latch")
CHIP=esp32s3 tools/flash.sh release
# or: cargo run --release --target xtensa-esp32s3-espidf

# reset and capture the console (USB Serial/JTAG; the port is found by its USB id)
uv run --with pyserial tools/capture.py --board esp32s3 --out s3.log --timeout 90 \
    --send heap --send-after "CONSOLE ready"

# node settings, then Wi-Fi
uv run --with pyserial tools/provision.py --board esp32s3 --no-wifi --set epoch=60 \
    --set contract=0x789967f0bdd7f3a96fb60f6d315e93f103b5680b \
    --set rpc=https://ethereum-sepolia-rpc.publicnode.com
uv run --with pyserial tools/provision.py --board esp32s3      # prompts for the network
```

Wiping the board (once, before the first flash; it erases NVS, so keys and settings too):
`uv run --with esptool python3 -m esptool --chip esp32s3 --port <port> --before no-reset
--after no-reset erase-flash` with the chip already in the loader (as done on 2026-12-07,
after a verified 16 MB backup with `read-flash 0 0x1000000` and `verify-flash`).

**Ports.** The S3's USB Serial/JTAG controller enumerates as `USB JTAG/serial debug unit`
(303a:1001) whether the ROM loader or this firmware runs, here as `/dev/cu.usbmodem101`.
Other firmware may present something else (the Heltec factory firmware is a TinyUSB device,
303a:0002, `heltec_wifi_lora_32 v4 ...`). The tools look the port up by USB id and refuse to
guess when there is none or more than one; pass `--port` / `PORT=` to choose.

**Download-mode latch.** After the chip has been put in download mode over USB, every reset
the controller can make (espflash's hard reset, an RTS pulse) brings it back in
`boot:0x... (DOWNLOAD(USB/UART0))`. esptool's watchdog reset gets it out:
`uv run --with esptool python3 -m esptool --chip esp32s3 --port <port> --before no-reset
--after watchdog-reset chip-id` (`python3 tools/board.py run-app <port>` runs exactly that);
espflash 4.7.0's own `--after watchdog-reset` did not. `tools/flash.sh` ends with it, and
`tools/capture.py --board esp32s3` does it by itself when the boot line says DOWNLOAD.

**Line state** (seen on the board, macOS). Opening the port with DTR and RTS both raised
(`tools/board.py`, `open_port`) does not reset the chip: a capture opened mid-benchmark
read on from there and the console answered. An RTS pulse with DTR low resets it
(`rst:0x15 (USB_UART_CHIP_RESET),boot:0x9 (SPI_FAST_FLASH_BOOT)`) into the application once
the latch above has been cleared, and the USB device does not re-enumerate across that
reset (the same port reads on; the reopen path in `capture.py` was never needed). The
download-mode latch is the only case where an RTS reset does not run the application.

**Choosing the board.** `tools/flash.sh` takes the chip from the ELF's path, `CHIP` and the chip
id in the bootloader image next to it (byte 12 of the ESP image header), refuses unless all
agree, and checks that the port's USB device is the kind that chip's board has (CP210x
`10c4:ea60` for the ESP32, `303a:1001` for the S3) before espflash touches anything.
`tools/board.py` uses the ESP32 default port only when exactly one CP210x is attached (every
bridge here reports serial `0001`), pins the S3 by USB serial number when `BOARD_SERIAL` is set,
and prints which device it chose. The other tools check an explicit `--port` the same way.
`board.py` needs pyserial: `uv run --with pyserial python3 tools/board.py ...`. The esptool
watchdog reset is pinned to esptool 5.7.0 and its failure is reported, not swallowed.

**Not yet tested on the S3:** a boot on power alone with no USB data connection (console output
should be dropped without blocking: ESP-IDF's driver, not observed); a USB host attached but
not reading (one 50 ms stall, then drops: not observed); whether the console drops a line now
and then (a suspected one-tick false disconnect at a 1 kHz tick: none seen in the logs of
2026-12-07, which is not proof); the BOOT/PRG button (GPIO0) for setup mode; the changed
`reset_s3` line sequence (ends with DTR and RTS low) beyond the runs listed in this file.

### Heltec V4 measurements (2026-12-07)

ESP32-S3 rev v0.2, 240 MHz, flash 80 MHz QIO, `release` (`opt-level = "s"`), PSRAM off,
32 KB instruction / 64 KB data cache, Wi-Fi started and not connected (no credentials
here), against the ESP32 figures above. Logs: `.context/run/s3/logs/`.

| | ESP32 | S3, default 16/32 KB caches | S3, 32/64 KB caches (shipped) |
|---|---|---|---|
| Verify one proof, stock arkworks (`bench`) | 862 ms | 2639 ms | 742 ms |
| Proof parse / key prepare | 96 / 798 ms | 113 / 893 ms | 82 / 682 ms |
| Free heap / largest block at boot | 243,904 / 114,688 | 306,092 / 245,760 | 257,752 / 229,376 |
| ... after console | 228,544 / 110,592 | 288,236 / 245,760 | 239,640 / 229,376 |
| ... Wi-Fi started (driver cost) | 195,580 / 110,592 (32,752) | 252,616 / 208,896 (35,040) | 204,828 / 196,608 (34,812) |
| Main stack used by the benchmark | 21.7 KB of 32 KB | 22.3 KB | |
| AES-CTR, one 509-byte cell, accelerator / software (AES-128) | 101 / 525 us | 43 / 868 us | 38 / 866 us |
| ... AES-256 | / 686 us | 40 / 1174 us | 40 / 1174 us |
| x25519 key generation / shared secret | 22 ms per operation | 19.4 / 20.2 ms | |
| Release image / app partition | 1,966,912 of 2.5 MB (75 %) | 1,946,224 of 4 MB (46.4 %) | 1,946,160 (46.4 %) |
| Scratch 64 KB erase / write / read | 100.2 / 143.1 / 13.5 ms | 143.2 / 95.8 / 9.6 ms | |
| Access points seen in one scan | 26 to 36 | 24 | 28 (PSRAM run) |

The accelerator's self-test passes (`BENCH_AES ... hw_selftest=1`). On the S3 ESP-IDF drives
it through GDMA rather than register by register, and it is about 20 times faster than
software for a cell. The default caches make the verifier three times slower than on the
ESP32; the larger ones make it faster than the ESP32, for 48 KB of internal RAM, and the
S3 still has more free heap than the ESP32 had. opt-level `"s"` was kept and not re-measured
at other levels on this chip.

**PSRAM is off.** Measured with `CONFIG_SPIRAM=y` (quad, 80 MHz, ESP-IDF defaults: malloc may
use it for allocations over 16 KB, 32 KB of internal RAM reserved, memory test at boot,
Wi-Fi and lwIP buffers stay internal, task stacks stay internal since pthread and
`xTaskCreate` stacks are allocated with `MALLOC_CAP_INTERNAL`): verify 2660 ms (no faster),
internal free heap about 4 KB lower, start-up 245 ms longer (PSRAM init and memory test), and
`heap_free()` / `heap_largest()` then report 2.3 MB free and a 2 MB block. The node's memory
policy reads those gauges, so with PSRAM every wait for free heap would be satisfied by
external RAM while internal RAM (Wi-Fi buffers, DMA, task stacks) could still run out. Using
it needs gauges on `MALLOC_CAP_INTERNAL` first.

Thresholds that are now pointlessly conservative here (not retuned): the compressed-refresh
cutoff (126 KB free at boot, a 43 KB inflater block for a serving node's refresh, where the
largest block here is 190 KB or more); 24 KB free and a 12 KB block per document; 48 KB
before an HTTPS request (`HANDSHAKE_FREE`) and 36 KB before a descriptor fetch, with the
tunnel pauses that buys; the 32 KB proof-check stack being waited for up to 8 s and idle
circuits closed to make room for it; `Limits::SMALL` (3 tunnels, 4 ticket books, 8 KiB
envelopes, 256 nullifiers, 4 rendezvous); the Wi-Fi buffer caps (4 static RX, 8/8 dynamic)
and the 2048-byte mbedTLS output buffer.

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
the access point, its DHCP and DNS servers or the web server. A boot is setup mode when

| Why | `setup_reason()` | How a set-up board ends it by itself |
|---|---|---|
| no Wi-Fi credentials | `NoCredentials` | (not set up: only a Wi-Fi join on the page) |
| the settings are not complete, or consent is stored and registration is unfinished (`setup_needed_by`) | `NotConfigured` | (not set up) |
| BOOT held for 3 to 10 s and released, at boot or while the node runs | `Button` | 15 minutes without use of the page |
| console `setup` | `Console` (not counted as a press for the backup key) | 15 minutes without use |
| node mode could not join the saved network for 10 minutes (at boot or later), console `setup unreachable`, or a marker that cannot be read or is unknown | `NetworkUnreachable` | 2 minutes without use once it is back on its network; 15 minutes otherwise |

"Use" is any request from the page over the hotspot. The marker (`setup_boot`) and the
self-rescue paths (three setup-mode boots that never served, three crashes in a row, the
worker watchdog, a "cannot serve" return) are as before: a set-up board falls back to node mode,
a board that is not set up retries setup mode a minute later. Every boot logs
`MODE reset=<reason> setup_crashes=<n>`. To leave by hand: `unset setup_boot`, then `reboot`.

### What a recipient does (the whole setup is the captive-portal sheet)

Boards are prepared on the bench (below) and handed out with only the sticker. The page is
served **on the hotspot only**: there is no listener on the home network and no `.local` name,
so no login over a shared network either (the core's login and session code, which only the
home-network side used, is still compiled and tested but cannot be reached on the device:
dead code to prune).

1. Scan the sticker's QR code with the phone camera and join `ShadeNode-XXXX`. The sign-in
   sheet opens by itself (if not, open `http://10.231.83.1/`).
2. Choose the Wi-Fi network from the list (or type its name) and enter its password. Before
   the join the page says what is about to happen: the phone may drop off the hotspot for a
   moment (the access point follows the home network's channel), and if the sheet closes,
   wait a minute: when `ShadeNode-XXXX` disappears from the phone's Wi-Fi list the board is
   set up; if it is still there, join it again to see what went wrong.
3. Joined and saved, the board checks that the network reaches the internet (one HTTPS
   `eth_chainId` to an RPC endpoint, the others tried in turn, again every 30 s). If none
   answers, the page says "joined <network>, but this network does not seem to reach the
   internet" and offers another network or "Keep this network anyway" (`POST /api/keep`,
   hotspot only, writes nothing). Then: "Connected to <network>. This board is now set up and
   will restart as a node in a moment", with how to change the Wi-Fi later. The board restarts
   5 s after a page has fetched that state (`FINISH_SHOWN`), or 90 s after it was reached if no
   page fetched it (`FINISH_CAP`). The hotspot disappears and the phone returns to its own Wi-Fi.
4. A failed join stays on the sheet with the reason in words and the form ready again.
5. If a board went out with consent stored but not yet registered, the page says it is
   finishing its registration, that there is nothing to do and the page may be closed, and that
   it takes a few minutes and at most about an hour. See "Bench and field" below for the bounds.
   A failure that stops registration says so plainly (not their fault, the board will run on
   their Wi-Fi, tell whoever gave them the board); the technical reason goes to the serial log
   and console `status` only.

Changing Wi-Fi later is the same sheet: hold BOOT for 3 to 10 s, the hotspot comes back, scan
the sticker again; the page says "This board is set up and on <network>. To move it, choose
another network below."

### Registration (bonding) is unattended

**Bench and field.** Where a board is is stored, never inferred: the bench tool sets `bench=1`
over the console while it works on a board and removes it when it finishes or gives up.
Without the mark every setup-mode session is the field, and in the field no state waits
forever. The bound runs from the first connection of each boot (`online_since`, restarted on
each boot, so a power cycle cannot reset it into "wait forever": the giving-up is stored).
At 20 minutes online (`FIELD_REGISTRATION_DEADLINE`) the board gives registration up unless the
wallet can pay or a bond is on its way (funding that arrives just in time wins); at 60 minutes
(`FIELD_HARD_DEADLINE`) it gives up whatever the state; a registration that cannot go on
without the bench gives up at once. Giving up writes one key, `reg_deferred`: `bond_ok`,
`bond_tx`, `bond_fails` and the wallet key stay as they are, the board runs as an unlisted
node, nothing is signed (the engine does not run while deferred), and a bond already sent is
left on chain to be followed on the bench: `set bench 1` and a reboot bring the board back into
setup mode, where the record is followed to its end and the deferral removed.

**Routes the page uses** (hotspot only): `GET /`, `GET /api/state` (adds `contact`, the build-time
`SHADENET_SETUP_CONTACT` line, or null), `POST /api/scan`, `POST /api/wifi` (409 while a join
from the page is under way), `POST /api/keep` (keep a network without internet), `POST /api/stay`
(a set-up board being moved: keep its saved network and finish; refused on a first run, during a
join, and on the home side). Build with a contact line:
`SHADENET_SETUP_CONTACT="Ana, ana@example.org" cargo build --release --features brand-decentralpark`.

Nothing reachable over HTTP creates a wallet, gives or withdraws consent, starts, stops or
retries a bond, or restarts the board: `/api/start`, `/api/cancel`, `/api/retry`,
`/api/finish` and `/wallet.svg` are gone. Consent is the stored `bond_ok=1`, set on the bench
over the serial console (`tools/prefund.py`); a board without it re-reads it every 5 s. With
consent stored, the board makes its wallet key, waits for funds, bonds and signs the operator
authorization by itself, under the same rules as before (stored consent at signing, the fee
ceiling, one nonce per bond, endpoint agreement, the in-progress marker, conflicts, a bond
record followed to its end). A reverted bond is retried automatically at most twice, 10
minutes apart (`MAX_BOND_TRIES` = 3, `REVERT_RETRY_AFTER`; the count is the `bond_fails`
setting, written before the bond record is removed, so a power cut never adds a try); then it
is a terminal failure. `isStaked` still wins over any failure. A board without consent and
without operator settings makes no chain requests at all and finishes as an unlisted node.

The serial log carries `setup: bond status=<status> ("<words>") balance=.. needed=.. tx=..
reason=..` at each change, `setup: wallet created address=0x..` (public), and the console's
`status` command prints `mode=.. onion=.. wallet=<address> registration=none|running|failed|done
consent=.. bond_fails=..` (never the key).

**Gas on Sepolia (measured 2026-12-07).** `register()` with the 0.001 ETH bond estimated at
268,137 to 271,432 gas on two endpoints, and a plain transfer to a brand-new address at 204,600 to
207,391 (21,000 to an address that already exists): far above the roughly 90,000 and the classic
21,000 this code was first written for. The cause was not established. Nothing assumes a fixed
figure now: the board's bond gas limit is the estimate x 1.25, at most 400,000
(`BOND_GAS_CAP`; an estimate above 320,000 is refused), and it signs at most its 0.0005 ETH
ceiling per try, i.e. about 1.48 gwei per gas at 337,500 gas: it waits ("fees_high") while the
base fee is above about 0.69 gwei. A board must hold 0.0015 ETH to bond and 0.0025 ETH for its
three tries. The bond record carries its gas limit (`g<gas>`), so a replacement signs with the
same. The board takes the larger of two endpoints' estimates and refuses to bond if either is
under 200,000 (`BOND_GAS_FLOOR`, about 25 % under the 268,137 `register()` used) or the result is
over the cap; stored records with a lower gas limit are unreadable. The bond's value is pinned at
0.001 ETH (`BOND_WEI`): a registry answering anything else is refused. `prefund.py` estimates the
funding transfer on both endpoints, takes the larger plus 20 %,
at most 300,000 gas and 0.0002 ETH in fees (it waits above a base fee of about 0.28 gwei).

**Marks that lapse.** The `bench` mark counts setup-mode boots: it lapses after 10 boots, or 12
hours after it was last set or seen at boot (a fresh `set bench 1` restarts both; the board
acknowledges it by rewriting the count as 2), so a board left marked does not stay in setup
mode for ever in someone's home. `field_boots` counts field setup-mode sessions that got online
with registration unfinished (a boot that never joined a network does not count): the fourth
defers registration at once, so a board power-cycled every 15 minutes cannot dodge the
20-minute deadline. Both are logged when they act.

**Operator signature.** At boot (node mode before the radio, setup mode when setup starts) the
firmware checks that the stored `operator_sig` recovers the stored `operator` for this board's
onion. `status` shows `operator=<address|none> operator_sig=ok|bad|none` in both modes, and in
setup mode `blocked="<reason>"` when registration cannot go on without help, or `waiting="fees
high"`. A node with a bad signature logs `NODE warning="operator_sig does not match operator for
this onion; ..."` and announces as before. `prefund.py` requires `operator` = wallet and
`operator_sig=ok`.

**Wi-Fi writes.** The pair is written as `wifi_wip=1`, `pass`, `ssid`, then `wifi_wip` removed
(by the page and by the console's `wifi`); while `wifi_wip` is present the board has no
credentials and boots into setup mode with its hotspot at once. `wifi-clear` removes `ssid`
first.

**The holder can take the bond.** Whoever holds a board can read its wallet key: through the
backup route below (BOOT press plus the hotspot), or by dumping its flash. A shipped board's
bond and remaining ETH are therefore recoverable by its holder. Accepted for the testnet.

**Backup key (operator tool, not on the page).** The wallet key exists only on the board and is
the only way to reclaim a bond. `POST /api/backup` with `{"confirm": ...}` (see
`BACKUP_CONFIRM`) and header `X-Shade-Setup: 1`, over the hotspot only, within 3 minutes of a
BOOT press, returns it. Do it from a laptop or phone joined to the hotspot; never over a network.

### Bench procedure (preparing a board)

```sh
B=esp32s3 P=/dev/cu.usbmodem101            # or B=esp32 P=/dev/cu.usbserial-<n>
# 1. flash (the chip, image and port must agree, tools/flash.sh refuses otherwise)
CHIP=$B PORT=$P tools/flash.sh release
# 2. sticker: a random hotspot password written to the board, then the label
uv run --with segno --with pyserial tools/sticker.py --board $B --port $P --random-password \
    --save-password ap_pass.txt --out sticker.png --svg sticker.svg
# 3. bench Wi-Fi (the board reboots; with consent stored it stays in setup mode)
uv run --with pyserial tools/provision.py --board $B --port $P --no-wifi --set bond_ok=1
uv run --with pyserial tools/provision.py --board $B --port $P --ssid "<bench ssid>" --password-env WIFI_PASS
# 4. bench mark, consent, address, funding, wait for registration
#    (without --fund it prints the address and the shortfall)
uv run --with pyserial --with eth-account tools/prefund.py --board $B --port $P --label <name> \
    --fund --key-file <funding.json>
# 5. ready to ship only when prefund says `ready_to_ship`: registration=done, consent=0,
#    bench=0, deferred=0, isStaked on two endpoints; otherwise it says what is missing
# 6. ship in hotspot mode: remove only the bench Wi-Fi, then reboot
uv run --with pyserial tools/capture.py --board $B --port $P --out bench.log --timeout 60 \
    --until ZZZ --send wifi-clear --send-after "CONSOLE ready" --send reboot --send-after "cmd=wifi-clear"
```

`wifi-clear` removes only `ssid` and `pass`. The operator settings (`operator`,
`operator_sig`, `contract`, `epoch`, `rpc`, `elders`), the wallet key, the onion identity and
the hotspot password stay, so the board boots into setup mode (`NoCredentials`) with the
sticker's hotspot and, once the recipient has joined a network, runs as a listed node.
`prefund.py` asks both endpoints everything that decides a transfer (the larger balance, latest
or pending; every recorded transfer, stopping if they disagree), confirms from the board that the
bench mark took and the board is not deferring before anything is sent, stops at once on the
board's `blocked=` reason, and ends every run that is not READY TO SHIP with the board's state
read at that moment. It refuses unless two different endpoints (hosts) agree on the chain (11155111) and on the
registry's bond (0.001 ETH, compiled in), never sends more than 0.01 ETH, reads the receipt of
its transfer (a failed one ends the run: "funding transfer failed on chain: out of gas", and the
next run sends anew), checks recorded transfers to the address from any funding wallet, waits
for a balance read that includes a mined transfer, refuses the zero address, the registry and an
exiting operator, and exits non-zero with the board's state on every ending except `READY TO
SHIP`. It is safe to re-run at any point. The amount defaults to the registry's bond plus
three times the board's fee ceiling (0.0025 ETH today: enough for the three tries a revert may
cost, so one revert does not strand a board); above twice that it needs `--allow-amount` with
the same figure. Only the shortfall against the on-chain balance is sent, so a board a revert
left short is topped up. One transfer's fee is capped at 0.0001 ETH. The signed transfer's hash
and nonce are written to `~/.shadenet-prefund/intents.jsonl` before the broadcast, every run
looks recorded transfers up on chain first (pending: nothing more; never seen: signed again at
the same nonce, so at most one can be mined), refuses while the funding wallet has pending
transactions, and holds a lock per funding wallet. The key file must be mode 0600.

### On the device

What `src/setup.rs` runs, against one `shadenode_setup::Setup` (see
`crates/setup/src/platform.rs` for the contract):

* Wi-Fi in AP+STA mode, started station-only first (so `Setup::new` draws its randomness with
  the radio on), then stopped, configured with the WPA2 hotspot and started again, so the
  access point never transmits open. Hotspot: `ShadeNode-XXXX` from `ap_pass`, channel 6 until
  the station joins, 4 clients, 10.231.83.1/24, DHCP naming the board as DNS server.
* HTTP on port 80 of the hotspot only, bound to its address and with `SO_BINDTODEVICE` to its
  interface; DNS on UDP 53 of the hotspot interface. Setup mode refuses to serve unless the
  interfaces come up as `ap<n>`/`st<n>` within 10 s, and stops (`FATAL ... changed under its
  sockets`) if a name changes later.
* The worker (`Setup::poll`) on the main task's 32 KB stack. Log lines: `SETUP hotspot=client_joined`
  / `client_left` / `clients now=..`, `SETUP http=request via=hotspot path=.. status=..` (state
  polls once per 30 s with a count), `SETUP wifi=joining`, `SETUP wifi=join_failed failure=..
  msg=".."`, `SETUP wifi=joined ip=.. gateway=..`, `SETUP rpc host=.. ms=.. heap_low=..`, and
  every 30 s `SETUP_STATUS` with heap and stack figures.

### Measured on the boards (2026-12-07, first runs on hardware)

| | ESP32 (rev v1.1) | ESP32-S3 (Heltec V4) |
|---|---|---|
| Free heap at `setup_start` | 223,548 | 238,636 |
| ... once the hotspot is up | 182,168 | 195,340 |
| ... idle, serving (largest block) | 148,468 (110,592) | 161,688 (151,552) |
| Lowest during the first scan | 144,528 | 156,428 |
| Lowest during a Sepolia HTTPS request (AP+STA) | about 100 KB (owner's phone run) | 136,428 |
| Worker stack free (of 32 KB) | 24,948 | 20,836 |
| System event task free (of 4 KB) | 3,600 | 2,368 |
| Timer task free (of 3.5 KB) | 3,368 | 3,148 |

Interfaces came up as `ap3`/`st2` on both, within the 10 s, and stayed so after the station
joined. No brownout, panic or restart loop.

**Phone runs (2026-12-07, a Pixel over the Heltec's hotspot, a 2.4 GHz mesh of two access
points on channels 1 and 6).** The phone joined the hotspot in 7 s and Android raised "Sign in
to Wi-Fi network" with the page; with the right password the board joined in about 7 s
(associated 0.5 s, address 1.8 s later), the internet check took 1.3 s, the page was handed the
finished state 0.3 s later and the board restarted 5.9 s after that; the phone returned to its
own Wi-Fi by itself and the node published 97 s after the restart. With a wrong password the
station associated and the 4-way handshake timed out (reason 15) about nine times, alternating
between the two access points, and the hotspot changed channel with every attempt: the phone
stayed on the hotspot through all nine hops, so the page's warning that it may drop off is
conservative. That run also showed a defect: the driver raises one disconnect event only after
trying every access point of the name (ESP-IDF wifi.rst), so three attempts outlasted the
page's 45 s timeout and the page blamed distance instead of the password. Joins now use a
fast scan, one access point per attempt, starting on the channel where the last scan saw the
name strongest; each attempt's reason is logged (`SETUP wifi=attempt_ended reason=..`). Not yet
re-run on hardware.

**Moving a set-up board (classic ESP32, same day).** Off its saved network for 10 minutes, the
node restarted into setup mode (`NetworkUnreachable`). New credentials over the console: it
joined 8 s after the reboot (the setup marker keeps it in setup mode), left setup mode by the
2-minute back-home rule, and as a node synced in 4 s, had the consensus at 35 s, refreshed it
by 73 s (lowest heap 57,284) and published at 109 s; a fetch through it returned HTTP 200 in
13 s.

### Testing setup mode on the hardware

Done on both boards: the hotspot comes up secured (a CoreWLAN scan from a Mac shows no open
network at any time; macOS hides the names without location permission), the serial evidence
above, a phone join through the sign-in sheet with a Wi-Fi join from the page (ESP32), and
Sepolia reads in setup mode on both. Still to do with a phone, per release:

1. Scan the sticker, check the sheet opens, choose Wi-Fi with a wrong password (the reason in
   words, form ready), then the right one: the finished state, the restart, the hotspot gone,
   `MODE mode=node` and `NODE state=published` in the log.
2. Hold BOOT 3 to 10 s on the node: the hotspot returns and the page shows the set-up arrival.
3. A board with consent stored and no funds: after the join, the registration line; 20
   minutes later it drops consent and finishes unlisted.
4. Reset in the middle of setup mode: it comes back in setup mode with the same reason.
5. The listener rule (a home-network host with an address inside 10.231.83.0/24 and a route to
   10.231.83.1 via the board must not reach the hotspot listener): needs a host where routes
   can be added; not done.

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
