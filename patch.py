#!/usr/bin/env python3
"""
Sonic Charge / SCLib native registration patcher.

Forces the native entitlement/registration verdict to "licensed" by rewriting
two SCLib function entries so they return the success constant:

    gate    entitlement / feature gate (bool)      -> B0 01 C3        (mov al,1 ; ret)
            gates audio demo, save, feature flags, PO-32 mode
    status  registration-status accessor (__int64) -> B8 01 00 00 00 C3 (mov eax,1 ; ret)
            feeds the Cushy "isRegistered" UI flag

Locating the two functions
---------------------------
* signature path - a wildcarded byte signature (operands masked) derived from
  the SCLib 3.3.4 build. It matches identical-codegen builds and reports the
  function entry directly. Applied only on an EXACTLY-once match (fail-closed).
* explicit path  - for builds whose codegen differs, the two entries were pinned
  by reverse engineering (see docs/OFFSETS.md) and are listed as file offsets
  with an original-byte prefix guard. A build whose bytes don't match the guard
  is skipped, not mis-patched.

The tool works on COPIES written to --out. It never writes to --src.
Install (overwrite the originals) is a separate, elevated step: install.ps1.
"""
import argparse
import os
import sys

DEFAULT_SRC = r"C:\Program Files\Common Files\VST3\Sonic Charge"

FILES = ["Microtonic.vst3", "Microtonic Multi.vst3", "Synplant.vst3",
         "Bitspeek.vst3", "Echobode.vst3", "Permut8.vst3"]

RET_TRUE_BOOL = bytes.fromhex("B001C3")        # mov al,1 ; ret
RET_TRUE_INT  = bytes.fromhex("B801000000C3")  # mov eax,1 ; ret

# site -> (wildcarded signature beginning at the function entry, patch bytes)
SITES = {
    "gate": (
        "48 89 6C 24 10 48 89 74 24 ? 57 48 83 EC 20 48 83 79 ? ? 48 8B F9 74 ? "
        "48 83 79 ? ? 74 ? 40 B6 01 EB ? 40 32 F6 48 83 79 ? ? 48 89 5C 24 ? 74 ? "
        "33 C9 E8 ? ? ? ? 48 8B D8 40 84 F6 74 ? 48 8D 4F ? E8 ? ? ? ? 48 8B C8 FF 40 ? E8",
        RET_TRUE_BOOL,
    ),
    "status": (
        "48 8B C4 4C 89 48 20 4C 89 40 ? 55 57 41 56 48 8D 68 ? 48 81 EC 00 01 00 00 "
        "48 C7 45 ? ? ? ? ? 48 89 58 ? 48 89 70 ? 4C 8B F2 48 8B D9 40 32 F6 48 8D 4D ? "
        "E8 ? ? ? ? 90 4D 8B C6 48 8D 55 ? 48 8D 4C 24 ? E8 ? ? ? ? 90 48 8B D3 "
        "48 8D 4C 24 ? E8 ? ? ? ? 0F B6 F8 48 83 7C 24 ? ? 0F 84",
        RET_TRUE_INT,
    ),
}

# Build-specific entries pinned by RE. Keyed by file name.
#   (file_offset, original_prefix_hex_guard, patch_bytes, label, sha256_of_build)
# sha256 identifies the exact build the offset was derived from; the prefix
# guard is the actual safety check applied at patch time.
EXPLICIT = {
    "Synplant.vst3": [
        (0x156A40, "48896C24", RET_TRUE_BOOL, "gate",   "62c07137f266174f367b6dc0b42238593619eff716d3b2891e8acb168da4a61d"),
        (0x15B7B0, "488BC455", RET_TRUE_INT,  "status", "62c07137f266174f367b6dc0b42238593619eff716d3b2891e8acb168da4a61d"),
    ],
    "Bitspeek.vst3": [
        (0x0DEB20, "48896C24", RET_TRUE_BOOL, "gate",   "9a05df4c8cb40082a4af2462d0809977c6e4485df6ca12612b1f159d8391f5db"),
        (0x0E34A0, "488BC455", RET_TRUE_INT,  "status", "9a05df4c8cb40082a4af2462d0809977c6e4485df6ca12612b1f159d8391f5db"),
    ],
    "Echobode.vst3": [
        (0x0E4630, "48896C24", RET_TRUE_BOOL, "gate",   "9cca9faeaa464b1cad67adcb3cd061e95ee7c09a2ae4f00f2544995b0fbf5b51"),
        (0x0E8FB0, "488BC455", RET_TRUE_INT,  "status", "9cca9faeaa464b1cad67adcb3cd061e95ee7c09a2ae4f00f2544995b0fbf5b51"),
    ],
    "Permut8.vst3": [
        # gate (file 0xCEC60) is caught by the signature path; only status is explicit.
        (0x0D3430, "488BC44C894820", RET_TRUE_INT, "status", "af32955b9bf20bb47b014ec895b886d8409264fc07435123a2a8f24ce6e15add"),
    ],
}


def parse_sig(s):
    pat, mask = bytearray(), bytearray()
    for t in s.split():
        if t in ("?", "??"):
            pat.append(0); mask.append(0)
        else:
            pat.append(int(t, 16)); mask.append(1)
    return bytes(pat), bytes(mask)


def find_all(data, pat, mask):
    n = 0
    while n < len(mask) and mask[n]:
        n += 1
    anchor = pat[:n]
    hits, start = [], 0
    while True:
        i = data.find(anchor, start)
        if i < 0:
            break
        if i + len(pat) <= len(data) and all(
            (not mask[j]) or data[i + j] == pat[j] for j in range(len(pat))
        ):
            hits.append(i)
        start = i + 1
    return hits


def patch_file(name, src_dir, out_dir, comp):
    src = os.path.join(src_dir, name)
    if not os.path.exists(src):
        return "%-22s MISSING" % name
    data = bytearray(open(src, "rb").read())
    plan, notes, seen = [], [], set()

    # explicit sites first (prefix-guarded)
    for off, prefix, newb, label, _sha in EXPLICIT.get(name, []):
        exp = bytes.fromhex(prefix)
        if bytes(data[off:off + len(newb)]) == newb:
            notes.append("%s: already patched @0x%X" % (label, off)); seen.add(off)
        elif bytes(data[off:off + len(exp)]) == exp:
            plan.append((label, off, newb)); seen.add(off)
        else:
            notes.append("%s: PREFIX MISMATCH @0x%X (different build?) -> skipped" % (label, off))

    # signature sites
    for site, ((pat, mask), newb) in comp.items():
        hits = find_all(data, pat, mask)
        if len(hits) == 1:
            if hits[0] not in seen:
                plan.append((site, hits[0], newb))
        elif len(hits) == 0:
            if name not in EXPLICIT:
                notes.append("%s: not found (already patched or different build)" % site)
        else:
            notes.append("%s: AMBIGUOUS (%d) -> skipped" % (site, len(hits)))

    if not plan:
        tag = "already patched" if notes and all("already patched @" in n for n in notes) else "no sites patched"
        return "%-22s %s  [%s]" % (name, tag, "; ".join(notes) or "-")

    for _site, off, newb in plan:
        data[off:off + len(newb)] = newb
    if len(data) != os.path.getsize(src):
        return "%-22s SIZE DRIFT -> aborted (nothing written)" % name

    os.makedirs(out_dir, exist_ok=True)
    dst = os.path.join(out_dir, name)
    with open(dst, "wb") as f:
        f.write(data)
    v = open(dst, "rb").read()
    okall = all(v[off:off + len(nb)] == nb for _, off, nb in plan)
    kind = "FULL" if len(plan) == 2 else "PARTIAL"
    lines = ["%-22s %s  %s" % (name, kind, "OK" if okall else "VERIFY-FAIL")]
    for site, off, nb in plan:
        lines.append("      %-7s @0x%06X  %s" % (site, off, nb.hex()))
    if notes:
        lines.append("      note: " + "; ".join(notes))
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Sonic Charge / SCLib native registration patcher")
    ap.add_argument("--src", default=DEFAULT_SRC,
                    help="folder holding the original .vst3 files (default: standard VST3 path)")
    ap.add_argument("--out", default=os.path.join(os.getcwd(), "patched"),
                    help="output folder for patched copies (default: ./patched)")
    ap.add_argument("--only", nargs="*", metavar="NAME",
                    help="patch only these file names (default: all known)")
    args = ap.parse_args()

    comp = {k: (parse_sig(v[0]), v[1]) for k, v in SITES.items()}
    targets = args.only if args.only else FILES

    print("Sonic Charge / SCLib native registration patcher")
    print("src:", args.src)
    print("out:", args.out)
    print("=" * 72)
    for name in targets:
        print(patch_file(name, args.src, args.out, comp))
    print("=" * 72)
    print("gate   -> B0 01 C3          (mov al,1 ; ret)")
    print("status -> B8 01 00 00 00 C3 (mov eax,1 ; ret)")
    print("A 'no sites patched' / PREFIX MISMATCH means a different build:")
    print("re-pin per docs/OFFSETS.md and add the offsets to EXPLICIT.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
