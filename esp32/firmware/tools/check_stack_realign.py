#!/usr/bin/env python3
"""Refuse a firmware image in which a function realigns its stack the way LLVM's Xtensa
backend does it.

A function that holds a value aligned to more than 32 bytes gets its stack pointer rounded
after `entry`, and the backend does that with plain arithmetic instead of `movsp`:

    and   x, s, x      x holds the mask; s is a1, or a7 with frame pointers forced
    sub   x, y, x
    add.n a1, a1, x    (or add a1, a1, x)

The windowed ABI keeps the caller's saved registers in the 16 bytes below the callee's stack
pointer and finds them through it. If the caller's registers are spilled between `entry` and
that addition (an interrupt landing there is enough: interrupt entry spills every window),
they are written where the old stack pointer says and read back where the new one says, and
the caller returns to whatever lies there. A function whose prologue runs on every turn of
the event loop loses that race within minutes: on the ESP32-S3 it showed up as
`Double exception` resets. A realigned function with arguments passed on the stack also
reads them at the wrong address.

Known upstream: espressif/llvm-project#140, esp-rs/rust#284. What set it off here was
`std::sync::mpsc`'s channel, whose parts are 64-byte aligned (`CachePadded`), inlined into
two futures polled on the event loop. Any value aligned past 32 does the same, from any
crate, and no test on the host shows it. This check reads the machine code, so it catches
the next one whatever it comes from.

    tools/check_stack_realign.py path/to/elf
        exit 0: none; exit 1: prints where; exit 2: not an Xtensa ELF, or unreadable

It needs nothing but Python 3 and reads the ELF itself (objdump does not disassemble all of
rustc's Xtensa output). It scans every byte of every executable section for the three
instructions in a row, so it does not depend on symbols (a stripped image is checked just
the same; symbols only give the hits their names) or on how far into the prologue the
sequence sits. GCC never emits it (it over-allocates and rounds a pointer instead), nor does
a correct `movsp`-based realignment.
"""
import struct
import sys

EM_XTENSA = 94
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHF_EXECINSTR = 0x4
STT_FUNC = 2


def fail(message):
    print(f"check_stack_realign.py: {message}", file=sys.stderr)
    sys.exit(2)


def sections(data):
    if len(data) < 0x34 or data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        fail("not a little-endian ELF32 file")
    machine, = struct.unpack_from("<H", data, 0x12)
    if machine != EM_XTENSA:
        fail(f"not an Xtensa ELF (machine {machine})")
    shoff, = struct.unpack_from("<I", data, 0x20)
    shentsize, shnum, _shstrndx = struct.unpack_from("<HHH", data, 0x2E)
    out = []
    for i in range(shnum):
        _name, kind, flags, addr, off, size, link, _info, _align, _entsize = struct.unpack_from(
            "<IIIIIIIIII", data, shoff + i * shentsize)
        out.append(dict(kind=kind, flags=flags, addr=addr, off=off, size=size, link=link))
    return out


def function_symbols(data, secs):
    """Sorted (address, name) of the function symbols, if the image has any."""
    out = []
    for sec in secs:
        if sec["kind"] != SHT_SYMTAB:
            continue
        strtab = secs[sec["link"]]
        for i in range(sec["size"] // 16):
            name, value, _size, info, _other, shndx = struct.unpack_from(
                "<IIIBBH", data, sec["off"] + i * 16)
            if info & 0xF == STT_FUNC and shndx != 0:
                start = strtab["off"] + name
                out.append((value, data[start:data.index(b"\0", start)].decode("utf-8", "replace")))
    out.sort()
    return out


def realignments(code):
    """Offsets in `code` of `and x,s,x; sub x,y,x; add[.n] a1,a1,x`.

    Encodings (Xtensa ISA, little-endian; RRR is byte0 = t<<4 | op0, byte1 = r<<4 | s,
    byte2 = op2<<4 | op1, and RRRN is byte0 = t<<4 | op0, byte1 = r<<4 | s):
        and   x, s, x    x0  xs  10
        sub   x, y, x    x0  xy  c0
        add.n a1, a1, x  xa  11
        add   a1, a1, x  x0  11  80
    """
    hits = []
    start = 0
    while True:
        i = code.find(b"\x10", start)   # the AND's last byte
        if i < 0:
            return hits
        start = i + 1
        if i < 2 or i + 5 >= len(code):
            continue
        b = code[i - 2:i + 7]
        x = b[0] >> 4
        if b[0] != x << 4 or b[1] >> 4 != x:
            continue                                        # not `and x, s, x`
        if b[3] != x << 4 or b[4] >> 4 != x or b[5] != 0xC0:
            continue                                        # not `sub x, y, x`
        narrow = b[6] == (x << 4 | 0xA) and b[7] == 0x11
        wide = len(b) == 9 and b[6] == x << 4 and b[7] == 0x11 and b[8] == 0x80
        if narrow or wide:
            hits.append(i - 2)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    try:
        data = open(sys.argv[1], "rb").read()
    except OSError as e:
        fail(f"cannot read {sys.argv[1]}: {e.strerror}")
    secs = sections(data)
    code = [s for s in secs if s["flags"] & SHF_EXECINSTR and s["kind"] == SHT_PROGBITS]
    if not code:
        fail("no executable section in this ELF")
    symbols = function_symbols(data, secs)
    found = []
    for s in code:
        for off in realignments(data[s["off"]:s["off"] + s["size"]]):
            addr = s["addr"] + off
            name = "?"
            lo, hi = 0, len(symbols)
            while lo < hi:                                  # last symbol at or before addr
                mid = (lo + hi) // 2
                if symbols[mid][0] <= addr:
                    lo = mid + 1
                else:
                    hi = mid
            if lo and addr - symbols[lo - 1][0] < 0x8000:   # further off is some other function
                name = f"{symbols[lo - 1][1]}+0x{addr - symbols[lo - 1][0]:x}"
            found.append((addr, name))
    if found:
        print(f"check_stack_realign.py: {len(found)} function(s) move the stack pointer "
              "without movsp (a value aligned past 32 bytes on their stack):", file=sys.stderr)
        for addr, name in found:
            print(f"  0x{addr:08x} {name}", file=sys.stderr)
        sys.exit(1)
    print("check_stack_realign.py: no function realigns its stack")


if __name__ == "__main__":
    main()
