# sc-sclib-unlock

Native registration patcher for the **SCLib** Sonic Charge plugins
(Microtonic, Microtonic Multi, Synplant, Bitspeek, Echobode, Permut8) — Windows
VST3, x64.

The licence check is an online, server-signed activation with a hardware-bound
token — there is no serial, so no offline keygen is possible. Instead this
forces the two native verdict functions in SCLib to report "licensed":

| site   | function role                              | patch               |
|--------|--------------------------------------------|---------------------|
| gate   | per-feature entitlement / validity (bool)  | `B0 01 C3` → `mov al,1; ret` |
| status | registration status → Cushy `isRegistered` | `B8 01 00 00 00 C3` → `mov eax,1; ret` |

Full analysis and per-build addresses: [docs/OFFSETS.md](docs/OFFSETS.md).

## Requirements

- Windows, Python 3.8+
- The installed plugins at
  `C:\Program Files\Common Files\VST3\Sonic Charge\`

No third-party Python packages.

## Usage

**1 — patch (writes copies, never touches the originals):**

```powershell
python patch.py
```

Copies land in `.\patched\`. Each line reports `FULL`/`PARTIAL` and the offsets
written, e.g.:

```
Microtonic.vst3        FULL  OK
      gate    @0x143460  b001c3
      status  @0x146730  b801000000c3
```

Options: `--src <dir>` (originals), `--out <dir>` (copies),
`--only Microtonic.vst3 ...` (subset).

**2 — install (overwrites the originals, with a backup):**

Needs admin, because it writes to `Program Files`. From a normal PowerShell in
the repo folder:

```powershell
Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-NoExit','-ExecutionPolicy','Bypass','-File',"$PWD\install.ps1"
```

A UAC prompt appears; the elevated window copies the six files, backs up the
originals to `.\backup_orig\` once, verifies sizes, and prints a summary. Then
rescan the plugin folder in your DAW.

**Rollback:** copy `backup_orig\*.vst3` back over the Sonic Charge folder.

## How it works (short)

All five plugins statically link SCLib, so they share the same check code. The
locator is version-independent:

```
"\2=;3R5+*"  (obfuscated key string)
   └─xref→ checker (entitlement membership test)
             └─xref→ gate   (checker()==0 + subscription-date window)
                        └─xref→ status (returns the registered bool)
```

`patch.py` finds the two entries two ways:

- **signature** — a wildcarded byte pattern from the 3.3.4 build; matches
  identical-codegen builds and is applied only on an exactly-once hit
  (fail-closed).
- **explicit** — RE-pinned file offsets for builds whose codegen differs, each
  guarded by the original entry bytes so a wrong build is skipped, not
  corrupted.

Patching the entry to return the success constant leaves the rest of the
function as unreachable dead code.

## Re-pinning after a plugin update

A new build shifts the addresses. `patch.py` will say `no sites patched` or
`PREFIX MISMATCH`. Re-pin with `tools/find_key.py` + `tools/pe_offset.py` and
the 6-step chain in [docs/OFFSETS.md](docs/OFFSETS.md#re-pinning-a-new-build),
then add the rows to `EXPLICIT`.

## Layout

```
patch.py            signature + explicit patcher (writes copies)
install.ps1         elevated overwrite + backup
tools/find_key.py   locate the SCLib key string (RE anchor)
tools/pe_offset.py  VA -> file offset + entry bytes
docs/OFFSETS.md     functions, patch bytes, per-build offsets, re-pin method
```

## Notes

- Verified: bytes written and read back on copies, sizes unchanged. Not yet
  exercised in a DAW — load a patched `.vst3` and confirm the demo limit / nag
  is gone.
- Vendor binaries are **not** included and are git-ignored. Bring your own.
- Research / interoperability use. Names and marks belong to their owners.
