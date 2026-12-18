#!/usr/bin/env python3
"""Map a PE virtual address (imagebase 0x180000000) to its file offset, and dump
the 16 bytes there. Used to turn an RE-pinned function VA into a patch offset.

    python tools/pe_offset.py <file.vst3> 0x180157640 0x18015C3B0
"""
import struct
import sys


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


def va_to_off(secs, rva):
    for _name, va, vsz, raw, rsz in secs:
        if va <= rva < va + max(vsz, rsz):
            return raw + (rva - va)
    return None


def main():
    if len(sys.argv) < 3:
        print(__doc__); return 1
    path = sys.argv[1]
    vas = [int(x, 16) for x in sys.argv[2:]]
    d = open(path, "rb").read()
    secs = sections(d)
    print("sections:")
    for name, va, vsz, raw, _rsz in secs:
        print("  %-8s VA=0x%X raw=0x%X vsize=0x%X" % (name, va, raw, vsz))
    print("resolve:")
    for va in vas:
        fo = va_to_off(secs, va - 0x180000000)
        if fo is None:
            print("  VA 0x%X -> UNMAPPED" % va)
        else:
            print("  VA 0x%X -> file 0x%X : %s" % (va, fo, d[fo:fo + 16].hex(" ")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
