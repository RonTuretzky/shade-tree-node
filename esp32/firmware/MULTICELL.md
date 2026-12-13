# Multicell: one ShadeNet node per cellular modem

`cargo` feature `multicell` (off by default). One ESP32-S3 board with two cellular modems runs
two ShadeNet nodes, one per modem, and each node's traffic leaves through its own modem only.
No Wi-Fi, no setup mode. The ESP32 and Heltec V4 builds are not affected (see "Other builds").

Status: **compiles and links; never run on hardware.** Nothing has been flashed. Everything
below about behaviour on the board is design, not observation.

## What it is

| Piece | Where | What |
|---|---|---|
| Modem bring-up (C) | `components/shadenet_multicell/` | the bench firmware's UART and USB modem code (`~/Documents/ChatGPT/grove/esp32-dualcell`), cut down to a small C API (`include/shadenet_multicell.h`); parameters from NVS at run time, not Kconfig |
| esp_modem fix | `components/shadenet_multicell/tools/patch_modem_netif.py` | the bench's SHA-guarded patch: esp_modem 2.1.0's netif glue reacts to every PPP netif's events, so the USB link going up/down would drive the UART netif. A patched copy of `esp_modem_netif.cpp` is written into the build directory and replaces the original in esp_modem's target; the downloaded component and the shared ESP-IDF are not edited |
| iot_usbh_modem fix | `components/shadenet_multicell/tools/patch_usbh_modem.py` | same mechanism (SHA-256 of the 2.2.0 `src/usbh_modem.c` pinned, build fails if it differs): `usbh_modem_ppp_stop` no longer blocks forever nor leaves `usbh_modem_ppp_start` unable to start, and a new `shadenet_usbh_modem_redial()` + `STAGE_REDIAL` let the supervisor dial again with the dongle attached, out of a dead link or `STAGE_ERROR` (see "USB lane: driver stages") |
| Component list | `components/multicell.toml` | the extra component plus the managed deps pinned with `==` to the bench's `dependencies.lock` (esp_modem 2.1.0, iot_usbh_modem 2.2.0, iot_usbh_cdc 3.1.1, iot_eth 1.1.0, modem_at 0.1.0, cmake_utilities 0.5.3) |
| Board sdkconfig | `sdkconfig.defaults.multicell` | octal PSRAM + malloc policy, UART0 console, 16 MB flash, lwIP PPP with LCP echo, per-netif DNS, lwIP buffers and mbedTLS in PSRAM, 32 sockets |
| Lane logic (host-tested) | `lanes/` (crate `shadenet-lanes`, no dependencies) | per-lane settings and namespaces, public/private decision, modem parameter validation, link watch, clock floor, SNTP packet build/parse, URL split, console line split |
| Firmware | `src/multicell/` | boot (`mod.rs`), modem FFI + live `Via` (`cell.rs`), lane-bound HTTPS (`http.rs`), lane-bound SNTP (`sntp.rs`), per-lane NVS (`store.rs`), per-lane node (`node.rs`), console (`console.rs`) |
| Build | `tools/build-multicell.sh` | the one-line build |

### Lanes

Lane 0 = onboard SIM7670G on UART1 (netif `CELL_UART`), lane 1 = the external USB PPP modem
(netif `CELL_USB`). Fixed by the board. Per lane, on its own thread (32 KB stack):

1. wait for the lane's own PPP link (nothing of the lane runs before);
2. set the wall clock by SNTP through the lane, unless another lane already has;
3. run the lane's node: own Tor (`Tor::with_lane`, own onion identity `id_seed`, own guard
   seed `guard_seed`, own half of the `scratch` partition), own `shadenode::Node`
   (`NodeConfig.lane` = the lane, so egress DNS + TCP are bound), own spent/replay state,
   own settings namespace.

`microtor::net::Lane::bound("lane<n>-<uart|usb>", provider)`: the provider reads esp_netif
live on every call (`cell::via`): netif impl name (`ppN`), IPv4 address, the PPP-negotiated
DNS servers of that netif (main + backup); `Err` when the netif is missing, down, or has no
address. Everything the node opens goes through it: guard/directory links (SO_BINDTODEVICE +
bind to the lane's address), egress DNS (bound UDP to the lane's own DNS servers) and TCP,
chain/canary HTTPS, SNTP.

A lane whose modem drops: its provider errs, microtor drops the guard link with all its
circuits, every dial fails `ENETDOWN`, the node keeps running and reconnects when the link is
back (an address change also drops the guard link). Nothing falls back to the other modem and
no lane restarts the board. The UART supervisor redials after 90 s down; the USB supervisor
asks the (patched) driver to redial after 180 s down, and again every 180 s while it stays
down; with the dongle absent it does nothing and the driver's daemon dials on attach.

A link counts as down when its PPP netif is down or has no address. LCP echo (every 30 s, 4
misses, `sdkconfig.defaults.multicell`) is what turns a modem that left data mode without an
LCP terminate into a down netif (~2 min); without it the netif stayed up with a stale address
and neither supervisor redialled. PPP runs between the ESP32 and the modem, so echo only shows
that the modem still speaks PPP. **A radio bearer that silently stops carrying data while the
modem keeps answering LCP is not detected**: the netif stays up, the lane's dials time out,
and nothing redials. Open risk.

#### What the lanes share

Per lane (per thread): microtor's job slots (heavy: proof checks, inflater; background:
refreshes, publishes, HTTPS jobs) and its small-device limits. A lane's jobs take turns with
each other only, so a lane whose link is up but carries nothing (16 x 8 s guard connects, a
stalled download) does not hold the other lane's proof checks or background jobs. Nothing
pauses tunnels: no heap gauge is registered (see "Memory budget"), so microtor's
`make_room*` returns at once and `pause_tunnels` is never asked for.

Still process-wide (microtor statics, ESP-IDF, the build):

* **The clock** (one wall clock, set by whichever lane's SNTP answers first; see "Time source").
* **The traffic meter** (`note_tunnel_bytes`, read by `tunnels_bulk_within`/
  `tunnels_last_bulk`): bulk traffic on either lane's tunnels delays the other lane's
  directory refresh, makes it fetch uncompressed, makes it drop its inflater between
  documents, or stops a yielding consensus download. Neither lane's tunnels are slowed by it.
* **"Memory wanted"** (`note_memory_wanted`): a lane whose 32 KB proof-check stack cannot be
  allocated (internal RAM, shared by both lanes) makes a refresh running on either lane let
  its inflater go and wait. Internal RAM is genuinely shared, so this one is on purpose.
* **The NVS partition** (24 KB, both namespaces; see "Known limits").
* **The hardware AES lock**: both lanes' relay-cell AES (`platform::aes_ctr_hw`) and both
  lanes' mbedTLS take turns on ESP-IDF's one AES driver lock (microseconds per cell).
* **`panic = "abort"`** (and `CONFIG_ESP_SYSTEM_PANIC_PRINT_REBOOT`): a panic on either lane's
  thread reboots the board, taking both lanes down.

### Settings namespace

Lane 0 keeps the single-node firmware's NVS namespace `shadenet`: on a board that ran the
single node, lane 0 keeps that onion identity, guard seed and node settings. Lane 1 uses
`shadenet1` with the same key names (its own identity is generated on first boot). Lane-only
keys, in each lane's own namespace:

| Key | Lane | Meaning |
|---|---|---|
| `cell` | both | `on` starts the lane's modem; anything else = lane off (default) |
| `apn` | both | 1-100 chars of `[A-Za-z0-9._-]`, from the provider |
| `usb_vid`, `usb_pid` | 1 | hex, read from the dongle's own descriptors |
| `usb_itf` | 1 | the PPP interface number from the descriptors |
| `usb_ok` | 1 | `1` = "I read these from this dongle's descriptors" (the bench's checkbox) |
| `public` | both | `1` asks for a public node (see below) |
| `node` | both | `off` stops the lane at its modem and clock (first power-on test); default on |

No key holds a SIM PIN or an eSIM activation code and nothing reads one. A SIM that wants a
PIN puts the UART lane in state `blocked` (rechecked every 60 s); the PIN is never entered.

**Private by default.** A lane is public only with `public=1` **and** its own `elders`,
`operator`, `operator_sig`, `contract`, `rpc` (each lane its own operator identity). Asked for
but incomplete = private, and `status` says what is missing. In a private lane the public-only
keys (`elders operator operator_sig weight region contract rpc slash_key canary`) are ignored
even when present, so a board whose `shadenet` namespace still holds a single node's public
settings comes up private on lane 0. The public path (operator check, chain, canary,
heartbeat, lane-bound HTTPS) is wired but has never been exercised.

### Time source

Each lane, before its node starts and only if the clock is not yet plausible (after
2026-12-01, within 30 years), asks `pool.ntp.org` then `time.cloudflare.com`: name resolved
through the lane's own DNS, request from a UDP socket bound to the lane's netif and address,
answer accepted only if it echoes the request's random 64-bit nonce, mode 4, stratum 1-15,
not "unsynchronised". The first lane to get an answer sets the board's clock.

Weakness: NTP is unauthenticated; the carrier (anyone on the path) can set the clock, and the
clock is shared by both lanes. Tor's consensus validity window bounds the damage (a large error
stops both nodes rather than misleading them). Not used: ESP-IDF's SNTP client (unbound
socket, global resolver: its packets would leave through whichever modem lwIP picks) and the
modem's NITZ/`AT+CCLK` (equally unauthenticated, often absent, needs the AT channel while PPP
holds the UART).

### HTTPS binding and the DNS leak

`esp_http_client` resolves a host name with `getaddrinfo`, i.e. lwIP's global resolver, which
sends through the default netif: whichever modem lwIP made default, not the lane's. So
`http.rs` never gives it a name: it resolves the host through the lane (`Lane::resolve`, the
lane's own PPP DNS over a bound socket), connects to the IP literal, binds the socket to the
lane's netif (`if_name` -> esp-tls `SO_BINDTODEVICE`; a failed bind aborts the request),
sends `Host: <name>`, and sets `common_name = <name>` so mbedTLS still checks the certificate
against the name (and sends it as SNI). The certificate bundle is kept. Redirects are off.

What is still not lane-bound: anything that calls the global resolver or opens an unbound
socket. In this firmware nothing does (ESP-IDF's SNTP client is not started). Per-netif DNS
(`CONFIG_ESP_NETIF_SET_DNS_PER_DEFAULT_NETIF`) also keeps one modem's DNS servers out of the
other lane's view.

### USB lane: driver stages (read from source, not run)

iot_usbh_modem 2.2.0's daemon (`src/usbh_modem.c`) waits on `MODEM_NEW_STAGE_BIT`, handles
`modem_stage`, and at the top of every handled stage sets `MODEM_IDLE_BIT` if the stage is
`STAGE_IDLE` and clears it otherwise. It blocks (until the next stage is posted) in
`DTE_LOSS`, `IDLE`, `RUNNING` and `ERROR`; `SYNC`, `STOP_PPP`, `START_PPP` post the next stage
themselves. Attach: callback sets `SYNC`. Detach: callback sets `STOP_PPP` if `RUNNING`, else
`DTE_LOSS`, and resets the DTE's flags (`ppp_connected=false`, port mode unknown).
Auto-connect is on and the firmware never turns it off.

Upstream defects (2.2.0), confirmed in the source:

* `usbh_modem_ppp_stop()` waits for `MODEM_IDLE_BIT` with clear-on-exit and no timeout. The
  daemon sets the bit once (handling `IDLE`) and blocks, so the `usbh_modem_ppp_start()` that
  follows (it waits for the same bit) always times out and the daemon stays in `IDLE`. If the
  stop ends in `ERROR` (hang-up failed) or `DTE_LOSS` (dongle gone), the bit is never set and
  stop never returns.
* `ERROR` is left only by a detach (callback -> `DTE_LOSS`) and attach. It is reached from
  `SYNC` (no AT answer), `START_PPP` (SIM not ready, signal below threshold or registration
  missing after the driver's 5 x 2 s retries; PDP setup, `ATD` or `iot_eth_start` failed) and
  `STOP_PPP` (`ATH` failed). After an `ATH` failure or a failed `iot_eth_start` the DTE still
  has `ppp_connected=true`, so a plain `START_PPP` would fail again at dial-up.
* The stop path's "+++" escape is compiled out (`#ifdef CONFIG_MOEDM_EXIT_PPP_WITH_AT_CMD`, a
  misspelt option), so a modem still in data mode never gets an escape before `ATH`. Left as
  is in the stop path (fixing it would send "+++" to a modem already in command mode and fail
  there); the redial path below escapes only when `AT` gets no answer.

The patch (`tools/patch_usbh_modem.py`, 6 hunks): stop waits without clearing the bit and gives
up after 30 s (`ESP_ERR_TIMEOUT`); new `STAGE_REDIAL`; new `shadenet_usbh_modem_redial()`
(returns at once: `ESP_OK` queued from `RUNNING`, `IDLE` or `ERROR`; `ESP_ERR_NOT_FOUND` in
`DTE_LOSS`; `ESP_ERR_INVALID_STATE` while the daemon is busy). `STAGE_REDIAL`: dongle gone ->
`STOP_PPP` (its own not-connected path: link down, `DTE_LOSS`); else `iot_eth_stop`, then back
to command mode whatever the flags say (port mode to command if `ppp_connected`; `AT`, and if
it gets no answer the "+++" escape with 1 s guard times and `AT` again; then `ATH`, through
`esp_modem_dte_hang_up` when `ppp_connected` so the flag clears), then `START_PPP`; any failure
-> `ERROR`. Traces:

| Case | Trace |
|---|---|
| (a) stop then start, dongle attached (API, not used by the supervisor) | `RUNNING` -stop-> `STOP_PPP` -> `IDLE` (bit set, stop returns `ESP_OK`, bit stays) -start-> `START_PPP` -> `RUNNING` |
| (b) stop that cannot finish | `STOP_PPP` -> `ERROR` or `DTE_LOSS`: stop returns `ESP_ERR_TIMEOUT` after 30 s |
| link dead (LCP echo), dongle attached | driver still `RUNNING`; after 180 s down the supervisor calls redial: `REDIAL` -> `START_PPP` -> `RUNNING` (new address possible) |
| (c) out of `ERROR` without a replug | 180 s down -> redial: `ERROR` -> `REDIAL` -> `START_PPP` -> `RUNNING`; still failing -> `ERROR`, and the supervisor tries again 180 s later (no SIM: forever, every 180 s) |
| (d) unplug / replug | `RUNNING` -detach-> `STOP_PPP` -> `DTE_LOSS`; -attach-> `SYNC` -> `START_PPP` -> `RUNNING` (unchanged upstream path). From `ERROR`: detach -> `DTE_LOSS`, attach as above |
| dongle absent | `DTE_LOSS`: redial returns `ESP_ERR_NOT_FOUND`, the supervisor logs `state=no_device` once and waits for the attach path |
| unplug during a redial | AT retries stop on the detach flag -> `ERROR` (may overwrite the callback's `DTE_LOSS`, an upstream race also present in `SYNC`); attach -> `SYNC` recovers, and a redial meanwhile finds the dongle gone and goes `STOP_PPP` -> `DTE_LOSS` |
| redial racing a callback | the supervisor reads `RUNNING`/`ERROR` then writes `REDIAL`; if a detach landed in between, `REDIAL` sees the dongle gone and takes the `STOP_PPP` path; if an attach landed (`SYNC`), `REDIAL` does the AT sync itself and dials |

`modem_stage` is a plain field written by the daemon, the USB callbacks and API callers alike
(upstream's design); the redial call writes it only while the daemon is blocked or about to
block, as `usbh_modem_ppp_start` does.

## Hardware assumptions (from the bench README)

* LILYGO T-SIM7670G-S3, the original **H707** (ESP32-S3 N16R8: 16 MB flash, 8 MB octal PSRAM).
  Not the "Standard" 2 MB-PSRAM board. Antennas on before the radios are powered.
* Onboard SIM7670G: ESP TX GPIO11, RX GPIO10, DTR GPIO9, RESET GPIO17, PWRKEY GPIO18. The
  start code deasserts reset and pulses PWRKEY (100 ms, LILYGO's value) only after AT sync
  fails three times.
* External modem on the **S3's USB-C** (native USB, D- GPIO19 / D+ GPIO20) in host mode. The
  micro-USB port belongs to the onboard modem. The dongle needs a powered 5 V VBUS with common
  ground; the board's battery path is not a 5 V supply. Size the supply for both modems' peak
  current (the board's documented 2 A minimum is not a verified two-modem budget).
* Console: **UART0 at 115200** through a 3.3 V USB-UART adapter (the native USB port is taken).
* One already-provisioned, active SIM/eUICC per modem. Two profiles on one card are not two
  radios.

## Build

```sh
. <your export-esp.sh>
esp32/firmware/tools/build-multicell.sh            # extra cargo args are passed through
```

It renders `components/multicell.toml` (absolute component path) into the target directory,
points `ESP_IDF_SYS_EXTRA_COMPONENTS_FILE` at it, sets
`ESP_IDF_SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.multicell"` and runs
`cargo build --release --target xtensa-esp32s3-espidf --features multicell`. esp-idf-sys also
reads `sdkconfig.defaults.esp32s3` (it appends the chip suffix), so the order is: shared file,
Heltec S3 file, multicell file (last wins). The component manager downloads the pinned deps on
the first build. A `--features multicell` build without the script stops with a
`compile_error!` (missing component or missing board sdkconfig).

Partition table: the same `partitions-esp32s3.csv` as the Heltec (nvs 24 KB, factory 4 MB,
scratch 4 MB = 2 MB per lane). As for the other boards it reaches the device through
`espflash --partition-table`, not through sdkconfig. `tools/flash.sh` is written for the
Heltec's console port and was not checked against this board; a manual command (not run):

```sh
espflash flash --chip esp32s3 --port <verified port> --flash-size 16mb --flash-mode dio \
  --flash-freq 80mhz --bootloader <target>/xtensa-esp32s3-espidf/release/bootloader.bin \
  --partition-table partitions-esp32s3.csv <target>/xtensa-esp32s3-espidf/release/shadenet-esp32
```

## Provisioning (console, UART0)

Settings take effect at the next boot.

```
lane 0 set cell on
lane 0 set apn <apn from the provider>
lane 1 set cell on
lane 1 set apn <apn>
lane 1 set usb_vid <hex>     # read from the dongle's descriptors on a host, not a product page
lane 1 set usb_pid <hex>
lane 1 set usb_itf <n>       # the PPP interface
lane 1 set usb_ok 1
lane <n> set members ...     # node settings, as for the single node, per lane
reboot
```

Other commands: `status` (per lane: modem, `cell` setting, modem state, redials, iface, IP,
DNS, phase, mode, next-boot mode and what a public lane lacks, onion, published, tunnels,
link losses, address changes, operator), `lane <n> get|unset <key>`,
`lane <n> drain on|off`, `lane <n> refresh [deflate|identity]`, `heap` (total, internal,
PSRAM), `heap-regions`, `reboot`, `help`. Bare `set`/`get` are refused (settings are per
lane). `slash_key` is never printed.

Log lines: `LANE lane=<n> ...` (modem start, link up/lost/back, clock, node start/stop, a
`warning=` when the lane's address is also the other lane's), `LANE_STATUS lane=<n> ...` every
30 s (with `internal_free`, `internal_largest`, `psram_free`), `HEAP tag=... internal_free=...
psram_free=...`; from the C component `multicell: slot=usb state=redial|no_device|...`.

## First power-on test plan (in this order; stop at the first failure)

1. **Modems only.** Both lanes `cell=on` with APNs and `node=off`. Check `LANE ... link=up`
   for each lane, distinct `ppN` names, an IP and DNS servers per lane in `status`, UART and
   USB state `data`, one `clock=set` (lane-bound SNTP). A SIM asking for a PIN must show
   `blocked` and nothing else. Unplug/replug the dongle and watch `link=lost`/`link=back`.
2. **One private node per lane.** `lane <n> unset node`, members set per lane. Each lane: clock set (only one lane
   should ask), onion printed, `published`; the two onions differ. Reach each onion from a
   member client. Compare the two lanes' observed public IPs at a test endpoint you control
   (identical IPs do not prove failure: carrier NAT).
3. **Lane-drop isolation.** Unplug the USB dongle: lane 1 logs `link=lost`, its dials fail,
   lane 0 keeps serving (its tunnels survive), nothing of lane 1 appears on the UART modem
   (check its traffic counter / carrier usage). Plug back: lane 1 relinks and republishes.
   Repeat with the onboard modem's data turned off (its supported controls), and with a modem
   in a no-signal enclosure. Reboot between runs if a USB re-attach misbehaves. With the
   dongle attached, make it drop its data call by its own means: expect `link=lost` within
   ~2 min (LCP echo), `slot=usb state=redial` 180 s later, then `link=back`. Boot lane 1 with
   no SIM in the dongle: expect the driver's `ERROR` stage and a redial every 180 s, lane 0
   unaffected.
4. **Memory headroom.** Both lanes serving: `heap` and `heap-regions` at idle, during a
   directory refresh, during a proof check, with three tunnels on each lane. Watch
   `internal_free` and the IDF low-water mark; compare with the estimate below. Run hours.
5. **Only then public**, one lane at a time, with that lane's own operator identity and chain
   settings, on a testnet.

## Sizes (build machine)

| Image | App image bytes (`espflash save-image`) | IRAM text / `.data` / `.bss` |
|---|---|---|
| multicell (`tools/build-multicell.sh`), 2026-12-13 | 1,883,440 (44.9 % of the 4 MB factory partition) | 61,975 / 12,320 / 8,648 |
| default S3 (Heltec), whole worktree, 2026-12-13 | 2,230,832 | |
| default S3 (Heltec), before these changes (30313ac) | 2,213,584 | 82,359 / 18,156 / 17,760 |

The multicell image is smaller because Wi-Fi and the setup mode are never called, so they are not linked.

## Verified / not verified

Verified (build machine only):

* `tools/build-multicell.sh` compiles and links. Build output shows the component
  manager resolving iot_eth 1.1.0, iot_usbh_cdc 3.1.1, modem_at 0.1.0, iot_usbh_modem 2.2.0
  (+ esp_modem 2.1.0, cmake_utilities 0.5.3), `shadenet_multicell: esp_modem_netif.cpp replaced
  by .../shadenet_multicell_esp_modem_netif.cpp` and `shadenet_multicell: usbh_modem.c replaced
  by .../shadenet_multicell_usbh_modem.c`, and compiling `cell.c`, `uart_modem.c`,
  `usb_modem.c`, the patched netif `.cpp` (not the original), esp_modem, iot_usbh_cdc,
  iot_usbh_modem (its archive holds the patched `usbh_modem.c` object, not the original),
  modem_at, iot_eth; no compiler diagnostics from the component or the patched files.
* The ELF contains `sn_cell_start_uart`, `sn_cell_start_usb`, `esp_modem_new_dev`,
  `esp_modem_set_mode`, `usbh_modem_install`, `usbh_cdc_driver_install`, the multicell node,
  HTTP, SNTP and console code, `microtor::net::sys::bind_device`, `Lane::connect`,
  `Lane::resolve`, the bound DNS client, `esp_http_client_init`, `lwip_setsockopt`,
  `esp_netif_get_dns_info`, `shadenet_usbh_modem_redial`; no `esp_wifi_init`, no
  `esp_event_loop_delete_default`.
* Resolved sdkconfig has the values above (octal PSRAM, malloc policy, UART0 console, PPP,
  per-netif DNS, 16 MB, 32 sockets, `CONFIG_LWIP_ENABLE_LCP_ECHO=y` with interval 30 and 4
  failures, `CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC=y`).
* `lanes/` host tests pass (29). `firmware/.cargo/config.toml` (Xtensa target, build-std) and
  `firmware/rust-toolchain.toml` (the esp toolchain) apply to any cargo run from inside
  `firmware/`, so plain `cargo test` in `firmware/lanes` fails. Run it from outside `firmware/`
  (cargo reads both files from the working directory up, not from the manifest's):

  ```sh
  (cd "$(mktemp -d)" && cargo test --manifest-path <repo>/esp32/firmware/lanes/Cargo.toml)
  ```

  with an absolute `<repo>` path (add `+stable` if your default toolchain is the esp one).
* Default S3 build with these changes: same code as before (see "Other builds").

Not verified: everything on hardware. Modem bring-up on this board, the SIM7670G's generic AT
dialing, the dongle's descriptors and PPP firmware, two carriers at once, the esp_modem
patch's isolation, SO_BINDTODEVICE routing on PPP netifs, the bound DNS and SNTP, HTTPS by IP
literal with `common_name` against real servers, mbedTLS with PSRAM buffers on the board, LCP
echo against the two modems, the patched USB driver's stop/redial/error paths (traced from
source only, see "USB lane: driver stages"), PSRAM at 80 MHz, the memory budget, power.

## Memory budget (estimate, not measured)

Static: the multicell image has 62 KB IRAM text, 12 KB `.data`, 9 KB `.bss` (Heltec single
node: 82 / 18 / 18 KB; Wi-Fi is not linked), so internal heap starts ~35 KB lower. From the
Heltec's measured 306 KB free at boot (32 KB main stack taken), minus ~4 KB for PSRAM init,
plus the 16 KB smaller main stack: **~350 KB internal free at boot** (estimate).

| Internal RAM, peak | Estimate |
|---|---|
| Fixed: event loop, NVS, console (UART driver + 6 KB thread), lwIP thread, esp_modem DTE task + UART1 buffers, `cell_uart` 4 KB, `cell_usb` 3 KB, USB host + CDC tasks + DMA transfer buffers, iot_usbh_modem daemon | ~70 KB |
| Two lane threads, 32 KB stacks | 64 KB |
| Small (<= 4 KB) allocations of two serving nodes (cells, circuit/stream state, maps) | 2 x 20-40 KB |
| Two proof-check stacks, 32 KB each: the job slots are per lane now, so one per lane can run at once | 64 KB |
| Two HTTPS helper stacks, 12 KB each (public lanes only: chain reads, canary), likewise one per lane at once | 24 KB |
| mbedTLS sessions of those HTTPS jobs: in PSRAM (`CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC`; 16 KB in + 2 KB out + context, ~30-40 KB each); internal only the AES/SHA DMA descriptors | ~0 |
| **Total** | **~260-300 KB of ~350 KB** (two private lanes, no HTTPS: ~240-280) |

`CONFIG_SPIRAM_MALLOC_RESERVE_INTERNAL=65536` keeps 64 KB of that for allocations that ask for
internal RAM explicitly (task stacks, DMA); malloc() cannot take it. Every row is an estimate,
nothing is measured; the worst case (both lanes in a proof check and an HTTPS job at once) is
tight. Step 4 of the test plan is what decides. Before this change the slots were shared, so
at most one proof-check stack and one internal TLS session (~30 KB) existed at once.

PSRAM (8 MB): everything over 4 KB (verifier's prepared key 34 KB + 58 KB per verification,
link receive buffers ~17 KB each, the 43 KB inflater, 24 KB directory documents, TLS records
of the Tor links), all of mbedTLS (up to two HTTPS sessions at once), plus all lwIP buffers
(`CONFIG_SPIRAM_TRY_ALLOCATE_WIFI_LWIP`: TCP send queues of up to 32 sockets, PPP input pbufs,
PCBs). Estimated well under 1 MB per node. The directory itself is in flash (2 MB scratch half
per lane). Without flash encryption PSRAM is not encrypted (TLS session keys sit there).

No heap gauge is registered (`microtor::rt::set_free_heap`/`set_largest_free`). With one,
microtor's wait for memory (`make_room*`, before an HTTPS request or a descriptor fetch)
pauses every tunnel in the process, the other lane's included, for up to 6 s whenever any
tunnel moved data in the last 2 s; and malloc's view (internal + PSRAM, megabytes free) says
nothing about internal RAM anyway. Without a gauge every consumer in microtor and shadenode
treats memory as plentiful (`free_heap()`/`largest_free()` are `None`, read as `usize::MAX`
where a decision is made, 0 only in log lines): `make_room*` returns at once, no pause is ever
requested, a refresh may use the 43 KB inflater (PSRAM), a document never waits for room.
Internal exhaustion would show as a failed small allocation or a helper thread that cannot
get its stack (the node then closes idle rendezvous circuits and retries); that is the main
reason for step 4. Internal RAM and PSRAM are logged in `HEAP` and `LANE_STATUS` lines.

## Other builds

* Default (Heltec V4 / ESP32-S3) build, no feature: changed files outside `src/multicell/` are
  `Cargo.toml` (optional dependency + feature), `build.rs` (four `rustc-check-cfg` names),
  `src/main.rs` (`cfg(feature = "multicell")` only). Default S3 build of pristine 30313ac
  crates with this `firmware/` at a path of the same length: no warnings, every named symbol
  in the ELF has the same size as in the 30313ac build, the image is 2,213,536 bytes against
  2,213,584 (48 bytes of unnamed padding/literal layout; likely because the crate hash changes with
  the new feature list, which reorders code). With the crate changes of the portable half as
  well (whole worktree): 2,231,824 bytes on 2026-12-12; 2,230,832 bytes on 2026-12-13 (crates
  with per-thread job slots again; no warnings).
* ESP32 build: same three files, same gating; `sdkconfig.defaults.multicell` and the component
  are only read by `tools/build-multicell.sh`. Not rebuilt for the classic ESP32.

## Known limits and open risks

* **Same address on both links.** When a netif's address goes away (or changes), lwIP aborts
  every TCP connection whose local address is the old one, whichever netif it is bound to
  (`tcp_netif_ip_addr_changed`). If both carriers hand out the same private IPv4 address, one
  lane's link drop also resets the other lane's connections (Tor guard link, tunnels). Not
  fixable in this firmware; a lane whose link comes up or back with the other lane's current
  address logs `LANE lane=<n> warning="address ... is also lane <m>'s ..."`.
* **Silent bearer loss** (see "Lanes"): LCP echo detects a modem that left data mode, not a
  bearer that stopped carrying data while the modem still answers PPP. Not detected.
* **USB driver recovery** is a build-time patch of iot_usbh_modem 2.2.0 (see "USB lane: driver
  stages"), traced from source and never run. A SIM that is never ready keeps lane 1 in
  `ERROR`, with a redial attempt every 180 s.
* **A panic on either lane reboots the board** (`panic = "abort"`), taking the other lane down.
* **SIM7670G via esp_modem's generic DCE**: the onboard modem is dialed with generic AT
  commands; LILYGO's examples use vendor-specific steps not reproduced. Untested.
* **Shared process state** (see "What the lanes share"): the clock, the traffic meter (one
  lane's bulk traffic delays the other's directory refresh), "memory wanted", the NVS
  partition, the AES driver lock.
* **Unauthenticated time** (see Time source).
* **Default netif**: lwIP still has one default netif (the modem that came up last). Any code
  path that opens an unbound socket or uses `getaddrinfo` would use it. None known in this
  firmware; a future dependency could add one.
* **NVS space**: two namespaces of node settings (members, roots, elders...) share the 24 KB
  `nvs` partition. Long settings on both lanes could fill it.
* **Memory** (see above): estimate only; nothing in the node watches internal RAM, it is
  only logged.
* **Power**: two modems' peak currents on one board's supply, not budgeted.
* **Lane 0 inherits** a single-node board's identity and settings (by design); a board that
  was public as a single node comes up private until `public=1` is set on lane 0.
* **flash.sh** not checked for this board; the USB-C port is both the flash port and the
  dongle's host port.
