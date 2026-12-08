#!/bin/sh
# Flash the firmware to the board.
#
#   tools/flash.sh [profile | path/to/elf] [extra espflash args...]
#
# With a cargo profile name (default: release) it flashes that profile's build. It is also the
# cargo runner (.cargo/config.toml), in which case cargo passes the ELF path:
#   cargo run --release                                  # ESP32: build + flash
#   cargo run --release -- --monitor                     # ESP32: + espflash's serial monitor
#   cargo run --release --target xtensa-esp32s3-espidf   # ESP32-S3 (Heltec V4): build + flash
#
# The chip is the build's: an ELF path names its target directory (xtensa-esp32-espidf or
# xtensa-esp32s3-espidf); with a profile name it is CHIP (default esp32). Builds are looked
# for under CARGO_TARGET_DIR (default: target).
#
# Environment: ESPFLASH (default: espflash on PATH), CHIP (esp32 or esp32s3), PORT (ESP32
# default: /dev/cu.usbserial-0001; ESP32-S3 default: the one USB Serial/JTAG device, found by
# tools/board.py), BAUD (default: 460800; the S3's USB port ignores it).
#
# The image header says DIO/80 MHz: the ROM loads the bootloader in dual I/O, and the bootloader
# (built with CONFIG_ESPTOOLPY_FLASHMODE_QIO) then switches the flash to quad I/O. Without
# --flash-freq, espflash rewrites the header to its 40 MHz default.
#
# Writes the ESP-IDF bootloader that the build produced (so it matches sdkconfig.defaults),
# the chip's partition table and the application. Nothing else on the flash is touched: NVS
# and the scratch partition keep their contents.
#
# ESP32-S3 only: the board has no USB bridge. espflash enters download mode through the USB
# Serial/JTAG controller, and the chip then stays in download mode across every reset the
# controller can make (RTS), so espflash leaves it in the loader (--after no-reset) and
# tools/board.py ends the session with esptool's watchdog reset (through `uv`), which boots
# the application. Check that it runs with tools/capture.py (README.md).
#
# Before anything is written, tools/check_stack_realign.py reads the ELF and refuses a build
# in which a function realigns its stack (a miscompilation that corrupts stack frames; see
# that file).
set -eu
cd "$(dirname "$0")/.."
target="${1:-release}"
[ $# -gt 0 ] && shift
if [ -f "$target" ]; then
    elf="$target"
    out="$(dirname "$target")"
    case "$elf" in
    *xtensa-esp32s3-espidf*) path_chip=esp32s3 ;;
    *xtensa-esp32-espidf*) path_chip=esp32 ;;
    *) path_chip= ;;
    esac
    chip="${CHIP:-$path_chip}"
else
    chip="${CHIP:-esp32}"
    path_chip="$chip"
    out="${CARGO_TARGET_DIR:-target}/xtensa-$chip-espidf/$target"
    elf="$out/shadenet-esp32"
fi

# Which chip the build is for, from the bootloader image next to the ELF: the ESP image
# header's chip_id, a little-endian u16 at byte 12 (esp_image_header_t in ESP-IDF's
# bootloader_support/include/esp_app_format.h: magic 0xE9, segment count, SPI mode, SPI
# speed/size, entry address (4), WP pin, SPI pin drive (3), chip_id). ESP_CHIP_ID_ESP32 = 0x0000,
# ESP_CHIP_ID_ESP32S3 = 0x0009. Every source of the chip must agree before anything touches a
# board: the path, CHIP, the bootloader image and (below) the USB device on the port.
fail() { echo "flash.sh: $*; nothing flashed" >&2; exit 2; }
[ -f "$out/bootloader.bin" ] || fail "no bootloader.bin next to $elf"
header="$(od -An -tx1 -N14 "$out/bootloader.bin" | tr -d ' \n')"
[ "${header%"${header#??}"}" = e9 ] || fail "$out/bootloader.bin is not an ESP image"
case "${header#????????????????????????}" in
0000) image_chip=esp32 ;;
0900) image_chip=esp32s3 ;;
*) fail "$out/bootloader.bin is for chip id ${header#????????????????????????}, not esp32/esp32s3" ;;
esac
[ -n "$path_chip" ] || path_chip="$image_chip"
[ -n "$chip" ] || chip="$image_chip"
[ "$chip" = "$path_chip" ] && [ "$chip" = "$image_chip" ] ||
    fail "the chip does not agree: CHIP/argument says $chip, the path says $path_chip, the bootloader image says $image_chip"

python3 tools/check_stack_realign.py "$elf" >&2 || fail "the build realigns a stack"

# The port: named, or found by tools/board.py (which refuses to guess between several
# boards), then checked to be the kind of USB device this chip's board has.
board_py() { uv run --quiet --with pyserial python3 tools/board.py "$@"; }
port="${PORT:-$(board_py port "$chip")}" || fail "no port"
board_py check "$chip" "$port" || fail "wrong device on $port"
echo "flash.sh: $chip image from $out -> $port" >&2

case "$chip" in
esp32)
    exec "${ESPFLASH:-espflash}" flash \
        --chip esp32 \
        --port "$port" \
        --baud "${BAUD:-460800}" \
        --non-interactive \
        --skip-update-check \
        --flash-size 4mb \
        --flash-mode dio \
        --flash-freq 80mhz \
        --bootloader "$out/bootloader.bin" \
        --partition-table partitions.csv \
        "$@" \
        "$elf"
    ;;
esp32s3)
    "${ESPFLASH:-espflash}" flash \
        --chip esp32s3 \
        --port "$port" \
        --baud "${BAUD:-460800}" \
        --before usb-reset \
        --after no-reset \
        --non-interactive \
        --skip-update-check \
        --flash-size 16mb \
        --flash-mode dio \
        --flash-freq 80mhz \
        --bootloader "$out/bootloader.bin" \
        --partition-table partitions-esp32s3.csv \
        "$@" \
        "$elf"
    echo "flash.sh: watchdog reset through esptool, to leave download mode" >&2
    board_py run-app "$port" || { echo "flash.sh: flashed, but the watchdog reset failed: the chip may still be in download mode" >&2; exit 1; }
    ;;
*)
    echo "flash.sh: unknown CHIP '$chip' (esp32 or esp32s3)" >&2
    exit 2
    ;;
esac
