"""What the host tools need to know about each board: its port, how to reset it, its ROM banner.

`esp32`   ESP32-D0WD-V3 dev board: CP2102 USB-UART bridge on UART0 at /dev/cu.usbserial-0001.
          RTS drives EN and DTR drives GPIO0 through the usual auto-reset circuit.
`esp32s3` Heltec WiFi LoRa 32 V4: no bridge; the console is the S3's USB Serial/JTAG
          controller (USB 303a:1001, "USB JTAG/serial debug unit"), the same device whether
          the ROM bootloader or the application is running. The controller resets the chip
          when the host raises RTS while DTR is low, and selects download mode when DTR is
          high as that reset ends. Its port name is found by its USB ids, never guessed.

Only pyserial is needed (`uv run --with pyserial ...`). `leave_download_mode` also runs
esptool through `uv`.
"""
import glob
import os
import subprocess
import sys
import tempfile
import time

import serial
import serial.tools.list_ports

# Espressif's USB Serial/JTAG controller.
USJ_VID, USJ_PID = 0x303A, 0x1001
# Silicon Labs CP210x USB-UART bridge (the ESP32 dev board's).
CP210X_VID, CP210X_PID = 0x10C4, 0xEA60
# The esptool release whose watchdog reset `leave_download_mode` relies on (seen working).
ESPTOOL = "esptool==5.7.0"

BOARDS = {
    "esp32": {"port": "/dev/cu.usbserial-0001", "usj": False, "banner": b"ets "},
    "esp32s3": {"port": None, "usj": True, "banner": b"ESP-ROM:"},
}


def usb_ids(path):
    """(vid, pid, serial number) of the USB device behind `path`, or None."""
    for p in serial.tools.list_ports.comports():
        if p.device == path:
            return (p.vid, p.pid, p.serial_number) if p.vid else None
    return None


def check_port(board, path):
    """Refuse a port whose USB device is not the kind `board` has: a CP210x bridge for the
    ESP32, the USB Serial/JTAG controller for the S3. Nothing is opened."""
    ids = usb_ids(path)
    want = (USJ_VID, USJ_PID) if BOARDS[board]["usj"] else (CP210X_VID, CP210X_PID)
    if ids is None or ids[:2] != want:
        got = "not present" if ids is None else f"{ids[0]:04x}:{ids[1]:04x}"
        raise SystemExit(f"{path} is {got}, not the {want[0]:04x}:{want[1]:04x} device a "
                         f"{board} board has; refusing")


def find_port(board, serial_number=None):
    """The board's serial port, printed to stderr before anyone acts on it.

    ESP32: the default /dev/cu.usbserial-0001 only when exactly one CP210x bridge is attached
    (every such bridge here reports serial 0001, so the name says nothing about which board it
    is). S3: the USB Serial/JTAG device whose serial number is `serial_number` (or
    $BOARD_SERIAL) when one is given, otherwise the only one attached. Any other case is an
    error: name the port."""
    serial_number = serial_number or os.environ.get("BOARD_SERIAL")
    ports = serial.tools.list_ports.comports()
    fixed = BOARDS[board]["port"]
    if fixed:
        bridges = [p for p in ports if (p.vid, p.pid) == (CP210X_VID, CP210X_PID)]
        if len(bridges) != 1 or bridges[0].device != fixed:
            raise SystemExit(f"{len(bridges)} CP210x bridge(s) attached "
                             f"({', '.join(p.device for p in bridges) or 'none'}): "
                             "pass the ESP32's port explicitly (--port / PORT=)")
        print(f"board.py: {board} -> {fixed} (the only CP210x)", file=sys.stderr)
        return fixed
    found = [p for p in ports if (p.vid, p.pid) == (USJ_VID, USJ_PID)]
    if serial_number:
        found = [p for p in found if p.serial_number == serial_number]
    if len(found) == 1:
        print(f"board.py: {board} -> {found[0].device} (USB Serial/JTAG, serial "
              f"{found[0].serial_number})", file=sys.stderr)
        return found[0].device
    others = [f"{p.device} ({p.product or '?'}, {p.vid or 0:04x}:{p.pid or 0:04x})"
              for p in serial.tools.list_ports.comports() if p.vid]
    if not found:
        raise SystemExit(
            "no USB Serial/JTAG device (303a:1001) found; USB serial ports present: "
            + (", ".join(others) or "none")
            + ". A board running other firmware (e.g. TinyUSB, 303a:0002) must be put in "
            "download mode first; see README.md.")
    raise SystemExit("more than one USB Serial/JTAG device; pass --port: "
                     + ", ".join(p.device for p in found))


def wait_for_port(path, timeout):
    """Wait until `path` exists (a USB device re-enumerating after a reset)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return True
        time.sleep(0.1)
    return False


def open_port(board, path, baud=115200):
    """Open the port without resetting the chip where that can be helped.

    ESP32: DTR and RTS are released before opening (as the tools always did), so the bridge's
    auto-reset circuit leaves EN and GPIO0 alone.
    S3: DTR and RTS are both raised. The controller resets the chip when RTS is high while DTR
    is low; pyserial applies DTR before RTS, so releasing both on open would pass through
    exactly that state (and holding DTR high through a reset would select download mode).
    Raising both passes through DTR-only, which does nothing."""
    port = serial.Serial()
    port.port = path
    port.baudrate = baud
    port.timeout = 0.2
    if BOARDS[board]["usj"]:
        port.dtr = True
        port.rts = True
    else:
        port.dtr = False
        port.rts = False
    port.open()
    return port


def reset_s3(port):
    """Reset the S3 into its application through the USB Serial/JTAG controller: DTR low,
    then an RTS pulse. Assumes DTR and RTS are both high (see `open_port`).

    Ends with both lines low and leaves them so: raising DTR again would pass through
    (DTR, RTS) = (1, 0), the state Espressif's reset logic reads as the download-mode
    request. Closing the port (macOS drops both) changes nothing from (0, 0)."""
    port.dtr = False  # (DTR, RTS) = (0, 1): reset asserted, DTR low = normal boot
    time.sleep(0.1)
    port.rts = False  # (0, 0): released, the chip boots


def leave_download_mode(path):
    """Run the application on an S3 that sits in the ROM's download mode.

    After a download over USB the chip comes back from an RTS reset into download mode again
    (`boot:0x... (DOWNLOAD(USB/UART0))`) every time. esptool's watchdog reset (it arms the RTC
    watchdog through the loader) gets it out; espflash 4.7.0's own `--after watchdog-reset`
    did not. Returns esptool's exit status."""
    cmd = ["uv", "run", "--quiet", "--with", ESPTOOL, "python3", "-m", "esptool",
           "--chip", "esp32s3", "--port", path, "--before", "no-reset",
           "--after", "watchdog-reset", "chip-id"]
    # From an empty directory, so uv does not pick up a project file on the way.
    with tempfile.TemporaryDirectory() as empty:
        done = subprocess.run(cmd, cwd=empty, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    if done.returncode != 0:
        print(f"board.py: esptool watchdog reset failed (exit {done.returncode}): "
              f"{done.stderr.decode(errors='replace').strip()[-400:]}", file=sys.stderr)
    return done.returncode


def main():
    """`uv run --with pyserial python3 tools/board.py port <board>`: print the board's port.
    `... board.py check <board> <port>`: refuse unless the port's USB device fits the board.
    `... board.py run-app <port>`: leave download mode (S3), then wait for the port."""
    if len(sys.argv) == 3 and sys.argv[1] == "port":
        print(find_port(sys.argv[2]))
        return 0
    if len(sys.argv) == 4 and sys.argv[1] == "check":
        check_port(sys.argv[2], sys.argv[3])
        return 0
    if len(sys.argv) == 3 and sys.argv[1] == "run-app":
        status = leave_download_mode(sys.argv[2])
        wait_for_port(sys.argv[2], 10)
        return status
    print(main.__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
