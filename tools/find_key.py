#!/usr/bin/env python3
r"""Find the SCLib obfuscated entitlement-key string "\2=;3R5+*" in a PE and
report its file offset and virtual address (imagebase 0x180000000).

That string is the anchor for the whole chain:
    key string  --xref-->  checker (entitlement membership test)
    checker     --xref-->  gate (small; `checker()==0` + date-window)
    gate        --xref-->  status (returns the registered bool)

    python tools/find_key.py <file.vst3>
"""
import struct
import sys

KEY = bytes.fromhex("5C323D3B33523 52B2A".replace(" ", ""))  # \2=;3R5+*


def sections(d):
    e = struct.unpack_from("<I", d, 0x3C)[0]
    coff = e + 4
    num = struct.unpack_from("<H", d, coff + 2)[0]
    optsz = struct.unpack_from("<H", d, coff + 16)[0]
    sect = coff + 20 + optsz
    out = []
    for i in range(num):
        o = sect + i * 40
        name = d[o:o + 8].rstrip(b"\0").decode("latin1")
        vsz, va, rsz, raw = struct.unpack_from("<IIII", d, o + 8)
        out.append((name, va, vsz, raw, rsz))
    return out


def off_to_va(secs, fo, imagebase=0x180000000):
    for _name, va, _vsz, raw, rsz in secs:
        if raw <= fo < raw + rsz:
            return imagebase + va + (fo - raw)
    return None


def main():
    if len(sys.argv) < 2:
        print(__doc__); return 1
    path = sys.argv[1]
    d = open(path, "rb").read()
    secs = sections(d)
    print(path)
    i, found = 0, False
    while True:
        j = d.find(KEY, i)
        if j < 0:
            break
        found = True
        va = off_to_va(secs, j)
        print("  key @ file 0x%X  VA 0x%X" % (j, va if va else 0))
        i = j + 1
    if not found:
        print("  key not found (packed, or a different SCLib string scheme)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
