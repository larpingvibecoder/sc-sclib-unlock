# Offsets & how they were pinned

All five plugins share **SCLib** (Sonic Charge's static library). The licence
check is an online, server-signed activation (not a serial), so there is no
offline keygen. The crack targets two SCLib functions that every build has.

## The two functions

Named after the SCLib 3.3.4 (Microtonic) symbols:

### `gate` — `sub_180143E60` (bool)
Per-feature entitlement + validity check. Decompiles to:

```c
bool gate(auth *a, feature_id f) {
    v = a->field16 != 0 && a->expiry != 1;
    if (a->expiry != 0) {            // subscription window
        if (!v) return false;
        if (a->end   >= mktime(month+1)) return false;
        if (now       <  mktime(month-1)) return false;
        if (now       >= mktime(year+1))  return false;
    } else if (!v) return false;
    return checker(a->entitlements /*+96*/, f) == 0;   // not-restricted
}
```
Callers use `true = full/allowed`, `false = restricted/expired`. 10 call sites
(audio, save, feature flags, PO-32). Forcing it to `return true` lifts every
gate.

### `status` — `sub_180147130` (__int64)
Registration-status accessor that feeds the Cushy `isRegistered` UI flag.
`v = 1` (registered) requires `gate(...) == true` **and** a GUID match. Forcing
it to `return 1` clears the UI nag / unregistered state.

### `checker` — `sub_180146E70` (anchor, not patched)
Entitlement-membership test. Builds the obfuscated key string `"\2=;3R5+*"`,
looks the product up in the verified auth, and returns whether a feature GUID is
present. Its reference to that string is the locator anchor for every build.

## Patch bytes

| site   | bytes                | asm              |
|--------|----------------------|------------------|
| gate   | `B0 01 C3`           | `mov al,1 ; ret` |
| status | `B8 01 00 00 00 C3`  | `mov eax,1 ; ret`|

Written at the function entry. The original body past the new `ret` becomes
dead code; nothing jumps into it, so execution is unaffected.

## Pinned offsets

`gate`/`status` are **file offsets** (imagebase `0x180000000`). Microtonic and
Microtonic Multi are located by signature (no hardcoded offset needed); the rest
are pinned explicitly and guarded by an original-byte prefix.

| plugin (version)        | gate VA / file off      | status VA / file off     | sha256 (build) |
|-------------------------|-------------------------|--------------------------|----------------|
| Microtonic 3.3.4        | `0x180143E60` / 0x143460 | `0x180147130` / 0x146730 | 21fecffd… |
| Microtonic Multi 3.3.4  | signature → 0x143630     | signature → 0x146900     | (sig)     |
| Synplant 2.0.2          | `0x180157640` / 0x156A40 | `0x18015C3B0` / 0x15B7B0 | 62c07137… |
| Bitspeek 1.7            | `0x1800DF720` / 0x0DEB20 | `0x1800E40A0` / 0x0E34A0 | 9a05df4c… |
| Echobode 1.2            | `0x1800E5230` / 0x0E4630 | `0x1800E9BB0` / 0x0E8FB0 | 9cca9fae… |
| Permut8 1.2.3           | `0x1800CF860` / 0x0CEC60 | `0x1800D4030` / 0x0D3430 | af32955b… |

`status` prologues differ slightly across builds (the prefix guard in
`patch.py` encodes each), which is why only the 3.3.4-codegen builds share the
signature.

## Re-pinning a new build

1. `python tools/find_key.py <plugin.vst3>` → VA of the key string `"\2=;3R5+*"`.
2. In IDA/REA, `xrefs` that VA → the **checker** (the func that builds the
   string and does a membership test; ~0x2bd bytes).
3. `xrefs` the checker → its small caller (~0xd0 bytes) is **gate**
   (`checker()==0` + the `mktime` window). Confirm by decompiling.
4. `xrefs` gate → the ~0x2aa-byte caller is **status** (`v=1` on
   `gate() && guid-match`). Confirm by decompiling.
5. `python tools/pe_offset.py <plugin.vst3> <gateVA> <statusVA>` → file offsets
   and the entry bytes (first 3–7 bytes become the prefix guard).
6. Add the two rows to `EXPLICIT` in `patch.py`.

The chain is version-independent; only the addresses move.
