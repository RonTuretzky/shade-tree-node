#!/usr/bin/env python3
"""Refuse a firmware image in which a function realigns its stack the way LLVM's Xtensa
backend does it: after `entry` it rounds a1 to a 32/64-byte boundary with plain arithmetic
(`and aX, a1, aX` ... `add.n a1, a1, aX`) instead of `movsp`. The windowed ABI keeps the
caller's saved registers 16 bytes below the stack pointer and finds them through it; once a1
has moved without `movsp`, the next window overflow or underflow writes or reads them in the
wrong place, over another live frame. On the ESP32-S3 that showed up as `Double exception`
resets within minutes.

LLVM emits this prologue for any function that holds a value aligned to more than the stack's
16 bytes. The one that bit was `std::sync::mpsc`'s channel (its `CachePadded` parts are
64-byte aligned on this target), inlined into two futures polled on the event loop; anything
with `#[repr(align(32))]` or more would do the same. This check looks at the machine code, so
it also catches the next one.

    tools/check_stack_realign.py path/to/elf      # exit 0: none; exit 1: prints the functions

Needs nothing but Python 3: it reads the ELF itself (objdump does not disassemble all of
rustc's Xtensa output).
"""
import struct
import sys

SHF_EXECINSTR = 0x4
STT_FUNC = 2


def sections(data):
    if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        sys.exit("check_stack_realign.py: not a little-endian ELF32 file")
    shoff, = struct.unpack_from("<I", data, 0x20)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x2E)
    out = []
    for i in range(shnum):
        name, kind, flags, addr, off, size, link, _info, _align, entsize = struct.unpack_from(
            "<IIIIIIIIII", data, shoff + i * shentsize)
        out.append(dict(name=name, kind=kind, flags=flags, addr=addr, off=off, size=size,
                        link=link, entsize=entsize))
    return out


def functions(data, secs):
    """(address, name) of every function symbol."""
    for sec in secs:
        if sec["kind"] != 2:  # SHT_SYMTAB
            continue
        strtab = secs[sec["link"]]
        for i in range(sec["size"] // 16):
            name, value, _size, info, _other, shndx = struct.unpack_from(
                "<IIIBBH", data, sec["off"] + i * 16)
            if info & 0xF == STT_FUNC and shndx != 0:
                start = strtab["off"] + name
                yield value, data[start:data.index(b"\0", start)].decode("utf-8", "replace")


def realigns(code):
    """Whether the bytes after a function's start are `entry a1, N` followed, within the
    prologue, by an AND with a1 as an operand and then an addition into a1."""
    if len(code) < 3 or code[0] != 0x36 or code[1] & 0x0F != 0x01:
        return False  # not `entry a1, N`
    body = code[3:3 + 24]
    for i in range(len(body) - 2):
        # AND ar, as, at with as = a1: byte0 = t<<4 | 0, byte1 = r<<4 | 1, byte2 = 0x10
        if body[i] & 0x0F == 0 and body[i + 1] & 0x0F == 0x01 and body[i + 2] == 0x10:
            rest = body[i + 3:]
            for k in range(len(rest) - 1):
                # ADD.N a1, a1, at: byte0 = t<<4 | 0xA, byte1 = 0x11
                if rest[k] & 0x0F == 0x0A and rest[k + 1] == 0x11:
                    return True
                # ADD/SUB a1, a1, at (24-bit): byte0 = t<<4 | 0, byte1 = 0x11, byte2 = 0x80/0xC0
                if (k + 2 < len(rest) and rest[k] & 0x0F == 0 and rest[k + 1] == 0x11
                        and rest[k + 2] in (0x80, 0xC0)):
                    return True
    return False


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    data = open(sys.argv[1], "rb").read()
    secs = sections(data)
    code = [s for s in secs if s["flags"] & SHF_EXECINSTR and s["kind"] == 1]
    bad = set()
    for addr, name in functions(data, secs):
        for s in code:
            if s["addr"] <= addr < s["addr"] + s["size"]:
                off = s["off"] + addr - s["addr"]
                if realigns(data[off:off + 32]):
                    bad.add((addr, name))
    if bad:
        print(f"check_stack_realign.py: {len(bad)} function(s) move the stack pointer "
              "without movsp (an over-aligned value on their stack):", file=sys.stderr)
        for addr, name in sorted(bad):
            print(f"  0x{addr:08x} {name}", file=sys.stderr)
        sys.exit(1)
    print("check_stack_realign.py: no function realigns its stack")


if __name__ == "__main__":
    main()
