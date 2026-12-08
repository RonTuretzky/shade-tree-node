#!/usr/bin/env python3
"""Reset the board and capture its console output to a log file.

Usage (pyserial is pulled in by uv; nothing to install):

    uv run --with pyserial tools/capture.py --port /dev/cu.usbserial-0001 \
        --out bench-logs/run.log --timeout 90
    uv run --with pyserial tools/capture.py --board esp32s3 --out s3.log --timeout 90

`--board esp32` (the default): the ESP32 dev board, UART0 through its USB bridge. The board is
reset by pulsing EN through RTS (DTR stays released so the chip boots the application, not
the ROM serial bootloader).
`--board esp32s3`: the Heltec WiFi LoRa 32 V4, console on the S3's USB Serial/JTAG controller;
the port defaults to the one such device (tools/board.py). The controller resets the chip
on an RTS pulse with DTR low. If the chip comes up in download mode instead (it does after
every flash, until a watchdog reset), the capture leaves it with esptool's watchdog reset
(through `uv`) and goes on. If the USB device disappears and comes back across a reset, the
port is opened again.

Reading stops at the first line that starts with the `--until` marker (default `DONE`), or
after `--timeout` seconds.

`--send TEXT` writes TEXT + newline to the board; with `--send-after MARKER` it is sent when a
line containing MARKER has been seen (otherwise right after reset). May be given several times;
commands are sent in order, each waiting for its own marker. After the last command the capture
keeps reading for `--linger` seconds.

MAC addresses in the output (the Wi-Fi driver logs the station MAC) are replaced with
xx:xx:xx:xx:xx:xx before anything is written, so logs can be shared; `--keep-mac` disables that.
"""
import argparse
import os
import re
import sys
import time

import serial

import board as boards


MAC = re.compile(rb"\b[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}\b")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--board", choices=sorted(boards.BOARDS), default="esp32")
    ap.add_argument("--port", help="default: /dev/cu.usbserial-0001 (esp32), found by USB id (esp32s3)")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--out", required=True, help="log file to write")
    ap.add_argument("--timeout", type=float, default=90.0, help="overall limit in seconds")
    ap.add_argument("--until", default="DONE", help="stop at the first line starting with this")
    ap.add_argument("--no-reset", action="store_true", help="do not pulse EN before reading")
    ap.add_argument("--send", action="append", default=[], help="console line to send")
    ap.add_argument("--send-after", action="append", default=[],
                    help="marker to wait for before the matching --send (same position)")
    ap.add_argument("--keep-mac", action="store_true", help="do not redact MAC addresses")
    ap.add_argument("--input-fifo", metavar="PATH",
                    help="also send every line written to this FIFO (made if missing) to the "
                    "console, so a long capture can drive the board without a second program "
                    "opening the port: echo heap > PATH")
    ap.add_argument("--linger", type=float, default=3.0,
                    help="seconds to keep reading after the stop marker / last command")
    args = ap.parse_args()
    if args.port is None:
        args.port = boards.find_port(args.board)
    boards.check_port(args.board, args.port)
    usj = boards.BOARDS[args.board]["usj"]

    # Set the control lines before opening so that opening the port does not itself reset the
    # chip into the bootloader (DTR low = GPIO0 low on the usual auto-reset circuit; on the S3
    # see board.open_port).
    port = boards.open_port(args.board, args.port, args.baud)

    if usj and not args.no_reset:
        boards.reset_s3(port)
    elif not args.no_reset:
        port.dtr = False
        port.rts = True   # EN low
        # Drain whatever arrived before the reset by reading it. (Do not use
        # reset_input_buffer() here: with the macOS CP210x driver, tcflush made the next reads
        # return the last received chunk over and over.)
        drain_until = time.monotonic() + 0.3
        while time.monotonic() < drain_until:
            port.read(4096)
        port.rts = False  # EN high: boot the app
    fifo = None
    if args.input_fifo:
        if not os.path.exists(args.input_fifo):
            os.mkfifo(args.input_fifo, 0o600)
        # Read-write, so the FIFO never reports end-of-file when a writer closes it.
        fifo = os.open(args.input_fifo, os.O_RDWR | os.O_NONBLOCK)
        fifo_buf = b""
    sends = list(zip(args.send, args.send_after + [None] * len(args.send)))
    started = time.monotonic()
    stop_at = None
    seen_marker = False
    buf = b""
    # The first bytes read after the reset can be leftovers: stale junk from the USB bridge
    # (right after flashing at a higher baud rate) or the start of a boot that opening the port
    # triggered and our reset then cut short. Hold output back for a moment, then start the log
    # at the last ROM banner seen.
    banner = boards.BOARDS[args.board]["banner"]
    left_download = False
    settle = 0.6
    pending = b"" if not args.no_reset else None
    with open(args.out, "wb") as log:
        while True:
            now = time.monotonic()
            if now - started > args.timeout:
                print(f"[capture] timeout after {args.timeout:.0f}s", file=sys.stderr)
                break
            if stop_at is not None and now > stop_at:
                break
            if fifo is not None:
                try:
                    fifo_buf += os.read(fifo, 4096)
                except BlockingIOError:
                    pass
                while b"\n" in fifo_buf:
                    cmd, fifo_buf = fifo_buf.split(b"\n", 1)
                    port.write(cmd.strip() + b"\n")
                    port.flush()
            try:
                chunk = port.read(4096)
            except (serial.SerialException, OSError):
                if not usj:
                    raise
                # The USB device went away (a reset re-enumerated it): open it again.
                print("[capture] port went away; reopening", file=sys.stderr)
                port.close()
                if not boards.wait_for_port(args.port, 10):
                    print(f"[capture] {args.port} did not come back", file=sys.stderr)
                    break
                time.sleep(0.3)
                port = boards.open_port(args.board, args.port, args.baud)
                continue
            if pending is not None:
                pending += chunk
                if now - started < settle:
                    continue
                at = pending.rfind(banner)
                if at >= 0:
                    chunk, pending = pending[at:], None
                elif now - started > 3.0:
                    chunk, pending = pending, None
                else:
                    continue
            if not chunk:
                continue
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if not args.keep_mac:
                    line = MAC.sub(b"xx:xx:xx:xx:xx:xx", line)
                log.write(line + b"\n")
                log.flush()
                sys.stdout.write(line.decode("utf-8", "replace") + "\n")
                sys.stdout.flush()
                text = line.decode("utf-8", "replace").strip()
                if usj and "(DOWNLOAD" in text and not left_download:
                    # The ROM's `rst:... boot:0x... (DOWNLOAD(USB/UART0))`: stuck in download
                    # mode. Leave it once, then keep reading the application's boot.
                    left_download = True
                    print("[capture] chip is in download mode; watchdog reset through esptool",
                          file=sys.stderr)
                    port.close()
                    if boards.leave_download_mode(args.port) != 0:
                        print("[capture] the watchdog reset failed (esptool's error above); "
                              "the chip may still be in download mode", file=sys.stderr)
                    boards.wait_for_port(args.port, 10)
                    time.sleep(0.3)
                    port = boards.open_port(args.board, args.port, args.baud)
                    buf = b""
                    break
                if sends and (sends[0][1] is None or sends[0][1] in text):
                    cmd, _ = sends.pop(0)
                    time.sleep(0.2)
                    port.write(cmd.encode() + b"\n")
                    port.flush()
                    if not sends and seen_marker:
                        stop_at = time.monotonic() + args.linger
                if text.startswith(args.until):
                    seen_marker = True
                    if not sends:
                        stop_at = time.monotonic() + args.linger
        if buf:  # an unterminated last line
            log.write(buf if args.keep_mac else MAC.sub(b"xx:xx:xx:xx:xx:xx", buf))
    port.close()
    return 0 if seen_marker else 1


if __name__ == "__main__":
    sys.exit(main())
