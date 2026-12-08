#!/usr/bin/env python3
"""Make the setup sticker for a board: a Wi-Fi QR code for its setup hotspot, the network name,
the password in text, and one line of instructions.

    uv run --with segno --with pyserial tools/sticker.py --random-password --port /dev/cu.usbserial-0001 \
        --out label.png --svg label.svg
    uv run --with segno tools/sticker.py --password-file ap_pass.txt --out label.png --svg label.svg
    uv run --with segno --with pyserial tools/sticker.py --board esp32s3 --port auto --random-password ...

The password is the board's `ap_pass` setting (see `crates/setup/src/platform.rs`). The
hotspot's name is derived from it, `ShadeNode-` plus the first two bytes of
SHA-256("ShadeNode hotspot name\\n" + password) in upper-case hex, so a sticker made from the
password alone always names the network the board opens (`hotspot_ssid` in
`crates/setup/src/setup.rs`; `--self-test` checks both agree on a fixed pair). The board's
name on the home network, `shadenode-xxxx.local`, is the same in lower case (no longer served:
the page is on the hotspot only).

Those 16 bits let anyone who sees the network name test password guesses offline without
capturing a WPA2 handshake. That is harmless for a long random password and not for a
short chosen one, so passwords under 16 characters are refused unless made here.

With `--port`, the password is first written to the board over its serial console (`set
ap_pass <password>`, through `provision.py`'s `send()`), read back by length, and only then is
the label drawn: a label is never made for a password the board does not have. A board that
already had a hotspot password gets the new one (the old sticker stops working); a board in
setup mode uses it from its next boot. The password is never printed to the terminal; keep a
copy with `--save-password` if you want one besides the label.

The PNG is drawn here at 300 dpi with a built-in 5x7 pixel font (no imaging library); the SVG
uses the printer's fonts and is the better choice where it can be printed.
"""
import argparse
import hashlib
import os
import secrets
import struct
import sys
import time
import zlib

import segno

PREFIX = "ShadeNode-"
# No 0/o, 1/l/i: the password is typed by hand on the home network's login page.
ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
INSTRUCTIONS = "Scan with your phone camera to join this network, then follow the page that opens."
# Android shows a notification ("Sign in to Wi-Fi network") rather than opening the page by
# itself (seen on a Pixel, 2026-12-07); iOS opens a sheet.
SIGN_IN = 'If your phone shows "Sign in to network", tap it. If no page opens, open {url} in the browser.'
# The page is served on the hotspot only, so changing the Wi-Fi later is the same sheet again.
LATER = "To change the Wi-Fi later, hold the {button} button for about 5 seconds and scan this code again."
# The board's hotspot address (`Config::default().hotspot_ip` in crates/setup/src/setup.rs).
HOTSPOT_URL = "http://10.231.83.1/"
MIN_CHOSEN = 16

# The pair `the_hotspot_name_comes_from_the_password` in crates/setup/src/tests.rs checks.
SELF_TEST = ("correct horse battery staple", "ShadeNode-EBD2")


def hotspot_ssid(password: str) -> str:
    digest = hashlib.sha256(f"ShadeNode hotspot name\n{password}".encode()).digest()
    return PREFIX + digest[:2].hex().upper()


def random_password() -> str:
    """20 characters (about 99 bits) in four groups of five, as the board makes its own."""
    groups = ["".join(secrets.choice(ALPHABET) for _ in range(5)) for _ in range(4)]
    return "-".join(groups)


def local_name(password: str) -> str:
    return hotspot_ssid(password).lower() + ".local"


def valid_wpa_password(password: str) -> bool:
    return 8 <= len(password) <= 63 and all(0x20 <= ord(c) < 0x7F for c in password)


def wifi_qr_text(ssid: str, password: str) -> str:
    """The standard Wi-Fi QR payload, with the characters it reserves escaped."""
    def escape(text):
        return "".join("\\" + c if c in '\\;,:"' else c for c in text)
    return f"WIFI:T:WPA;S:{escape(ssid)};P:{escape(password)};;"


# ---------------------------------------------------------------------------------------------
# PNG

# The classic 5x7 font for ASCII 0x20..0x7E: five columns per character, bit 0 at the top.
FONT = bytes.fromhex(
    "0000000000" "00005f0000" "0007000700" "147f147f14" "242a7f2a12" "2313086462" "3649552250"
    "0005030000" "001c224100" "0041221c00" "082a1c2a08" "08083e0808" "0050300000" "0808080808"
    "0060600000" "2010080402" "3e5149453e" "00427f4000" "4261514946" "2141454b31" "1814127f10"
    "2745454539" "3c4a494930" "0171090503" "3649494936" "064949291e" "0036360000" "0056360000"
    "0008142241" "1414141414" "4122140800" "0201510906" "324979413e" "7e1111117e" "7f49494936"
    "3e41414122" "7f4141221c" "7f49494941" "7f09090101" "3e41415132" "7f0808087f" "00417f4100"
    "2040413f01" "7f08142241" "7f40404040" "7f0204027f" "7f0408107f" "3e4141413e" "7f09090906"
    "3e4151215e" "7f09192946" "4649494931" "01017f0101" "3f4040403f" "1f2040201f" "7f2018207f"
    "6314081463" "0304780403" "6151494543" "00007f4141" "0204081020" "41417f0000" "0402010204"
    "4040404040" "0001020400" "2054545478" "7f48444438" "3844444420" "384444487f" "3854545418"
    "087e090102" "081454543c" "7f08040478" "00447d4000" "2040443d00" "007f102844" "00417f4000"
    "7c04180478" "7c08040478" "3844444438" "7c14141408" "081414187c" "7c08040408" "4854545420"
    "043f444020" "3c4040207c" "1c2040201c" "3c4030403c" "4428102844" "0c5050503c" "4464544c44"
    "0008364100" "00007f0000" "0041360800" "1008081008"
)


class Canvas:
    def __init__(self, width, height):
        self.width, self.height = width, height
        self.rows = [bytearray(b"\xff" * width) for _ in range(height)]

    def rect(self, x, y, w, h):
        for row in self.rows[max(y, 0):y + h]:
            row[max(x, 0):x + w] = b"\x00" * len(row[max(x, 0):x + w])

    def text(self, x, y, text, scale):
        for i, ch in enumerate(text):
            code = ord(ch) if 0x20 <= ord(ch) < 0x7F else ord("?")
            glyph = FONT[(code - 0x20) * 5:(code - 0x20) * 5 + 5]
            for col, bits in enumerate(glyph):
                for row in range(7):
                    if bits >> row & 1:
                        self.rect(x + (i * 6 + col) * scale, y + row * scale, scale, scale)

    def png(self, dpi=300):
        def chunk(kind, data):
            return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
        raw = b"".join(b"\x00" + bytes(row) for row in self.rows)
        per_metre = round(dpi / 0.0254)
        return (b"\x89PNG\r\n\x1a\n"
                + chunk(b"IHDR", struct.pack(">IIBBBBB", self.width, self.height, 8, 0, 0, 0, 0))
                + chunk(b"pHYs", struct.pack(">IIB", per_metre, per_metre, 1))
                + chunk(b"IDAT", zlib.compress(raw, 9))
                + chunk(b"IEND", b""))


def wrap(text, width):
    lines, line = [], ""
    for word in text.split():
        if line and len(line) + 1 + len(word) > width:
            lines.append(line)
            line = word
        else:
            line = f"{line} {word}".strip()
    return lines + [line] if line else lines


# The label: 600 px wide at 300 dpi (about 51 mm), any label printer or a sheet of paper.
WIDTH, MARGIN = 600, 30


def layout(ssid, password, button="BOOT"):
    """Everything on the label as (kind, x, y, args), shared by the PNG and the SVG."""
    qr = segno.make(wifi_qr_text(ssid, password), error="m", micro=False)
    matrix = [list(row) for row in qr.matrix_iter(scale=1, border=4)]
    module = (WIDTH - 2 * MARGIN) // len(matrix)
    side = module * len(matrix)
    items = [("qr", (WIDTH - side) // 2, MARGIN, (matrix, module))]
    y = MARGIN + side + 10
    for text, scale, gap in [("Wi-Fi: " + ssid, 3, 34), ("Password:", 3, 34)]:
        items.append(("text", MARGIN, y, (text, scale)))
        y += gap
    # The password at the largest size that fits, broken into lines if it is long.
    big = 3 if len(password) * 18 <= WIDTH - 2 * MARGIN else 2
    per_line = (WIDTH - 2 * MARGIN) // (6 * big)
    for start in range(0, len(password), per_line):
        items.append(("text", MARGIN, y, (password[start:start + per_line], big)))
        y += 10 * big
    y += 16
    lines = wrap(INSTRUCTIONS, (WIDTH - 2 * MARGIN) // 12)
    lines += wrap(SIGN_IN.format(url=HOTSPOT_URL), (WIDTH - 2 * MARGIN) // 12)
    lines += wrap(LATER.format(button=button), (WIDTH - 2 * MARGIN) // 12)
    for line in lines:
        items.append(("text", MARGIN, y, (line, 2)))
        y += 22
    return items, y + MARGIN


def render_png(ssid, password, button="BOOT"):
    items, height = layout(ssid, password, button)
    canvas = Canvas(WIDTH, height)
    for kind, x, y, args in items:
        if kind == "qr":
            matrix, module = args
            for r, row in enumerate(matrix):
                for c, dark in enumerate(row):
                    if dark:
                        canvas.rect(x + c * module, y + r * module, module, module)
        else:
            canvas.text(x, y, *args)
    return canvas.png()


def render_svg(ssid, password, button="BOOT"):
    items, height = layout(ssid, password, button)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH / 300 * 25.4:.1f}mm" '
           f'height="{height / 300 * 25.4:.1f}mm" viewBox="0 0 {WIDTH} {height}">',
           f'<rect width="{WIDTH}" height="{height}" fill="#fff"/>']
    def esc(text):
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for kind, x, y, args in items:
        if kind == "qr":
            matrix, module = args
            path = "".join(f"M{x + c * module} {y + r * module}h{module}v{module}h-{module}z"
                           for r, row in enumerate(matrix) for c, dark in enumerate(row) if dark)
            out.append(f'<path d="{path}"/>')
        else:
            text, scale = args
            family = "monospace" if text in password else "Helvetica, Arial, sans-serif"
            out.append(f'<text x="{x}" y="{y + 7 * scale}" font-size="{9.5 * scale:.0f}" '
                       f'font-family="{family}">{esc(text)}</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


def reported_length(reply: str):
    """The `len=N` field of a console reply (the console never echoes a secret's value)."""
    for field in reply.split():
        if field.startswith("len=") and field[4:].isdigit():
            return int(field[4:])
    return None


def write_to_board(board: str, port_name: str, password: str) -> bool:
    """Store `password` as the board's `ap_pass` over the serial console and check it."""
    import serial
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import board as boards
    from provision import send

    if port_name == "auto":
        port_name = boards.find_port(board)
    boards.check_port(board, port_name)
    try:
        # The board's own way of opening the port without resetting it (tools/board.py).
        port = boards.open_port(board, port_name, 115200)
    except serial.SerialException as e:
        print(f"cannot open {port_name}: {e}", file=sys.stderr)
        return False
    try:
        # Opening the port can reset the board; wait until its console answers.
        deadline = time.time() + 40
        while not send(port, "help", "cmd=help", timeout=3.0):
            if time.time() > deadline:
                print("the board's console did not answer (is the firmware flashed and running?)",
                      file=sys.stderr)
                return False
        before = send(port, "get ap_pass", "cmd=get")
        if before and "error" in before:
            print(f"the board's firmware does not know the ap_pass setting: {before}", file=sys.stderr)
            return False
        reply = send(port, f"set ap_pass {password}", "cmd=set")
        if not reply or "error" in reply or reported_length(reply) != len(password):
            print(f"the board did not store the password: {reply or 'no reply'}", file=sys.stderr)
            return False
        check = send(port, "get ap_pass", "cmd=get")
        if not check or "set=1" not in check.split() or reported_length(check) != len(password):
            print(f"the board does not read the password back: {check or 'no reply'}", file=sys.stderr)
            return False
        replaced = before and "set=1" in before
        print("stored on the board as ap_pass" + (" (replacing its previous hotspot password)" if replaced else ""))
        return True
    finally:
        port.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = ap.add_mutually_exclusive_group()
    source.add_argument("--random-password", action="store_true", help="make a strong random password")
    source.add_argument("--password-env", metavar="VAR", help="read the password from this environment variable")
    source.add_argument("--password-file", metavar="PATH", help="read the password from this file")
    ap.add_argument("--ssid", help="check that the password gives this hotspot name")
    ap.add_argument("--save-password", metavar="PATH", help="write the password to this file (mode 0600)")
    ap.add_argument("--out", default="sticker.png", help="PNG label to write (default sticker.png)")
    ap.add_argument("--svg", metavar="PATH", help="also write the label as SVG")
    ap.add_argument("--port", help="first write the password to the board on this serial port "
                    "(needs pyserial), then draw the label; `auto` finds the --board's port")
    ap.add_argument("--board", choices=["esp32", "esp32s3"], default="esp32",
                    help="which board is on --port (tools/board.py; default esp32)")
    ap.add_argument("--button", default=None,
                    help="the label of the board's GPIO0 button on the sticker (default: BOOT; "
                    "PRG for --board esp32s3, the Heltec V4)")
    ap.add_argument("--self-test", action="store_true", help="check the hotspot name derivation and exit")
    args = ap.parse_args()

    if args.self_test:
        ok = hotspot_ssid(SELF_TEST[0]) == SELF_TEST[1]
        print("ok" if ok else "hotspot name derivation differs from the firmware's")
        return 0 if ok else 1

    if args.random_password:
        password = random_password()
    elif args.password_env:
        password = os.environ.get(args.password_env, "")
    elif args.password_file:
        with open(args.password_file) as f:
            password = f.read().strip()
    else:
        import getpass
        password = getpass.getpass("Hotspot password (8 to 63 characters, not shown): ")
    if not valid_wpa_password(password):
        print("the password must be 8 to 63 printable ASCII characters", file=sys.stderr)
        return 1
    if password != password.strip():
        # The console's `set` trims the value, so the board would store another password.
        print("the password must not start or end with a space", file=sys.stderr)
        return 1
    if not args.random_password and len(password) < MIN_CHOSEN:
        print(f"a chosen password must be at least {MIN_CHOSEN} characters (the network name "
              "gives away 16 bits of a hash of it); use --random-password", file=sys.stderr)
        return 1
    ssid = hotspot_ssid(password)
    button = args.button or ("PRG" if args.board == "esp32s3" else "BOOT")
    if args.ssid and args.ssid != ssid:
        print(f"that password gives the hotspot name {ssid}, not {args.ssid}", file=sys.stderr)
        return 1

    # The new password goes to a file of its own before the board gets it, so a failure
    # after the write cannot leave a board whose hotspot password nobody has; it replaces the
    # saved file (which may hold the only copy of the board's previous password) only once
    # the board has read it back.
    pending = None
    if args.save_password:
        pending = args.save_password + ".new"
        fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.fchmod(fd, 0o600)  # also when the file was already there
        with os.fdopen(fd, "w") as f:
            f.write(password + "\n")
            f.flush()
            os.fsync(f.fileno())
    if args.port and not write_to_board(args.board, args.port, password):
        print("no label made: the board does not have this password", file=sys.stderr)
        if pending:
            print(f"the new password is kept in {pending}, the old file is unchanged", file=sys.stderr)
        return 1
    if pending:
        os.replace(pending, args.save_password)
        os.chmod(args.save_password, 0o600)
    with open(args.out, "wb") as f:
        f.write(render_png(ssid, password, button))
    if args.svg:
        with open(args.svg, "w") as f:
            f.write(render_svg(ssid, password, button))
    print(f"sticker for {ssid}: {args.out}" + (f", {args.svg}" if args.svg else ""))
    if args.random_password and not args.save_password and not args.port:
        print("the new password is only on the label: write it to the board before you lose it "
              "(or run again with --save-password)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
