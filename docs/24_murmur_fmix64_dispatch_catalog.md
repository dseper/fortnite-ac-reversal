---
title: Murmur fmix64 Dispatch Catalog
layer: kernel
last_updated: 2026-12-05
---

# Murmur fmix64 Dispatch Catalog

## Overview

The pinned `EasyAntiCheat_EOS.sys` driver carries exactly one entry
in its import table (`FLTMGR.SYS!FltRegisterFilter`). Every other
kernel surface — `PsSetCreateProcessNotifyRoutineEx`,
`ObRegisterCallbacks`, `CmRegisterCallbackEx`,
`KeRegisterBugCheckReasonCallback`, `IoCreateDeviceSecure`, every
crypto primitive — is reached through **1,176 custom-hash dispatch
sites** in `.text` that use the Murmur fmix64 M1 constant
`0xFF51AFD7ED558CCD` as part of a per-site hash kernel.

This doc enumerates the structure of the dispatch and catalogs
representative sites with their per-site salt keys. The constants are
not API-name hashes; each is a `salt × hash(runtime_input)`
table-indexer. Byte-settled against `FMIX64_CRACKED_ROUND2.md` and
`ARCHITECTURAL_FACTS.md §1`.

## Internals

### Byte-settled site count **[byte]**

| Pattern | Hits in driver `.text` |
|---|---:|
| M1 byte-literal `CD 8C 55 ED D7 AF 51 FF` (LE) | **1,176** |
| Same site exhibiting `shr <reg>,0x3c + shr <reg>,cl` within 56B | **1,132** (96.3%) |
| False-positive remainder (byte-fragment inside unrelated data) | ~44 |

Reproduction: walk `.text` for every occurrence of the 8-byte LE
pattern of `0xFF51AFD7ED558CCD`, disassemble ±56B around each hit,
count matches of the shift-variable shape. Matches
`FMIX64_CRACKED_ROUND2.md §1.2`.

### The hash kernel is NOT standard fmix64 **[byte]**

The dispatch uses the fmix64 M1 constant, but the kernel differs from
canonical MurmurHash3 fmix64 in three material ways:

1. No pre-mix `h ^= h >> 33` (missing the initial xor-shift).
2. The right-shift amount is **variable** — taken from the top 4
   bits of the first multiply result (`shr reg, 0x3c` → `cl`; then
   `shr reg, cl`) — not the fixed 33.
3. No second multiply by M2 and no final `h ^= h >> 33`. Instead
   the routine XORs the intermediate with the **original input**.

Reversed C-pseudocode:

```c
uint64_t eac_hash(uint64_t x) {
    uint64_t rdx = x * 0xFF51AFD7ED558CCDULL;
    uint64_t sh  = (rdx >> 60) & 0x3f;        // shift amount from top-4 bits
    uint64_t t   = (rdx >> 32) >> sh;         // variable-shift upper half
    t ^= rdx;
    t  = t * 0xFF51AFD7ED558CCDULL;           // same M1 reused (not M2)
    t ^= x;                                   // xor-with-input terminator
    return t;
}
```

### Per-site shape (representative byte prologue) **[byte]**

Site VA `0x14000aa94`, file offset `0x9e94`:

```
0x14000aa94  push r15 ... push rbx          ; prologue
0x14000aaa0  sub  rsp, 0x48
0x14000aaa4  mov  rsi, rcx                  ; rsi = arg0 (input hash)
0x14000aaa7  movabs r12, 0x08266e79a7b37da5 ; <<< per-site SALT KEY
0x14000aab1  movabs rax, 0xff51afd7ed558ccd ; M1 constant
0x14000aabb  mov  rdx, rcx
0x14000aabe  imul rdx, rax                  ; rdx = rcx * M1
0x14000aac2  mov  r14, rdx
0x14000aac5  shr  r14, 0x20
0x14000aac9  mov  rcx, rdx
0x14000aacc  shr  rcx, 0x3c                 ; cl = rdx >> 60
0x14000aad0  shr  r14, cl                   ; r14 = (rdx>>32) >> cl   (variable)
0x14000aad3  xor  r14, rdx                  ; r14 ^= rdx
0x14000aad6  imul r14, rax                  ; r14 *= M1  (same M1 reused)
0x14000aada  xor  r14, rsi                  ; r14 ^= rsi (input)      <-- eac_hash(x)
0x14000aadd  imul r12, r14                  ; r12 = SALT * eac_hash(x)  <-- composite
0x14000aae1  mov  rax, qword ptr [rip+0x30e020]  ; load table base ptr
0x14000aae8  mov  r15, r12
0x14000aaeb  neg  r15
0x14000aaee  cmp  qword ptr [rax + r15], 0  ; table[-composite] != 0 ?
```

The immediate `0x08266e79a7b37da5` loaded TWO instructions before
the M1 constant is the **per-site salt** — not a pre-computed hash
of any string. Static-reversing attempts that treated these as
hash outputs and tried to brute-force the pre-image failed
exhaustively (see §2 of `FMIX64_CRACKED_ROUND2.md`: ~51.3M hash
calls against name + VA + RVA + numeric wordlists, 0 hits).

### Representative per-site salt catalog **[byte]**

The salts are compile-time 64-bit constants. Different sites use
different salts; some sites use multiple salts chained. Known salts
across the first ~10 sites surveyed:

| Site VA | Per-site salt(s) folded with hash |
|---|---|
| `0x14000aa94` | `0x08266e79a7b37da5` |
| `0x14000b5aa` | `0x3aa3b181aba9fa2a`, `0x48f0908d865218c2`, `0x86bfd8adfb17d631` |
| `0x14000babe` | `0x16f40de581d7a029`, `0xb5184b21807dc306`, `0x237316bdcf16f466` |
| `0x14000eaf4` | `0xa38d58e4a5270bb9`, `0x6bad438ed987af21`, `0x92de945b2817f969` |
| `0x14000f24c` | `0x38eee1401af6837b`, `0x1a8abce568946f49`, `0x435a1b45a479b69a` |
| `0x14001a9d4` | (hash kernel present; immediates past window) |
| `0x14006e930` | (hash kernel, two M1 copies, same structural shape) |
| `0x1400134c9` | `0xfbc1790e23002d07`, `0xef1fd7b5f3316cc1`, `0x0cf1bf53ad75f205` |
| `0x1400152aa` | `0x6db64c8c28d9368c` (+ more past window) |

Each site: arg-register load → hash kernel → per-site salt(s)
`imul` → table index.

### The dispatcher prologue uses the same constant **[byte]**

The top-level `IRP_MJ_DEVICE_CONTROL` dispatcher at `0x1400877c5`
runs the same `movabs rdx, 0xFF51AFD7ED558CCD` + fmix64 shape to
decrypt ~45 `.rdata` globals into stack slots before entering the
VM-encoded IOCTL discriminator (see
[`./27_ioctl_handlers_full_walk.md`](./27_ioctl_handlers_full_walk.md)).
That makes the dispatcher one of the 1,176 sites — but a special
one, because the input is `(DeviceObject, Irp)` concatenated via
`shl rsi,0x1c; or rsi,rcx`, not an API-name pointer.

### Taxonomy

| Site class | Count (approx) | Role |
|---|---:|---|
| API-resolution dispatch (ntoskrnl export lookup via hash of exported-name's own hash pre-computed per site) | ~1,100 | Replaces import-table resolution; this is what makes the driver carry only one import |
| IRP/dispatch prologue (dispatches on IRP state) | 1 | `0x1400877c5` IRP_MJ_DEVICE_CONTROL |
| Signature-match / blacklist indexing | ~30 | Used by handlers `0x22E063/0x22E067` signature-scan |
| Callback-table re-check (walks `PspCreateProcessNotifyRoutine` etc.) | ~10 | Self-integrity |
| Miscellaneous (per-site scattered) | ~35 | One-off table lookups |

Numbers are inferred from site-cluster distribution; precise
assignment per site requires function-level attribution that is
ongoing (see dossier `DRIVER_254_REG_SITES_CLASSIFIED.md`).

## Detection Vectors

- **Dispatcher prologue tampering.** The `0x14000aa94`-class
  prologue reads a `.rdata`-resident table base via
  `[rip+disp32]`; a hook that replaces the base pointer is
  detected by (a) self-hash of the driver's `.text`, (b) sanity
  check of the `.rdata` table layout on first invocation each
  session.
- **Table-collision input.** Because the dispatch is
  `table[-(salt * eac_hash(x))]`, a crafted `x` that produces a
  hash collision with a sensitive slot would be an exploit —
  blocked in practice because the salts are per-site (collisions
  are per-site, not global) and the input is always an internal
  pointer, not attacker-controlled.
- **Static-reversing signature.** The byte-literal
  `CD 8C 55 ED D7 AF 51 FF` occurring 1,176 times is a fingerprint
  of EAC drivers specifically (Vanguard, BattlEye, and FACEIT
  drivers use different constants / dispatch shapes).

## Known Bypass Surface (historical/public)

- **Pre-image brute-force.** Exhaustively failed —
  `FMIX64_CRACKED_ROUND2.md §2` ran ~51.3 M hash calls across
  name, VA, RVA, and numeric wordlists with zero hits. The salts
  are not pre-images of anything — they are opaque nonces.
- **Replacing the hash kernel with a stub.** Would require
  patching all 1,176 sites simultaneously; defeated by HVCI /
  PatchGuard on modern Windows.
- **Hooking `ntoskrnl` export resolution.** No native
  `MmGetSystemRoutineAddress` call chain to hook — the driver
  never calls it. Hooks on `_LDR_DATA_TABLE_ENTRY` walk would need
  BYOVD and are partially countered by the driver's own
  `PsLoadedModuleList` sweep at `DriverEntry`.

## References

- Local corpus: `ARCHITECTURAL_FACTS.md §1` (byte-source for 1,176
  count); `FMIX64_CRACKED_ROUND2.md` (full hash-kernel reversal +
  per-site salt catalog); `DRIVER_254_REG_SITES_CLASSIFIED.md`
  (per-function attribution in progress); `FMIX64_BRUTEFORCE.md` /
  `FMIX64_WORDLIST_ATTACK.md` (historical pre-image attack reports;
  all 0 hits).
- Public — MurmurHash3 finalizer reference:
  <https://github.com/aappleby/smhasher/blob/master/src/MurmurHash3.cpp>
- Cross-links:
  [`./11_driver_load_and_init.md`](./11_driver_load_and_init.md)
  (hash dispatch replaces import-table resolution),
  [`./21_ioctl_surface.md`](./21_ioctl_surface.md),
  [`./27_ioctl_handlers_full_walk.md`](./27_ioctl_handlers_full_walk.md)
  (dispatcher prologue uses the same hash kernel),
  [`./22_kernel_module_integrity.md`](./22_kernel_module_integrity.md).
