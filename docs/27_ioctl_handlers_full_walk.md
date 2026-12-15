---
title: IOCTL Handlers — Full Walk
layer: kernel
last_updated: 2026-12-05
---

# IOCTL Handlers — Full Walk

## Overview

This doc enumerates every one of the 15 known IOCTL handlers in the
pinned `EasyAntiCheat_EOS.sys` driver's `0x22E0xx` range, with per-
handler VA, file offset, byte prologue, and byte-grounded semantic
classification. It is the full-walk companion to the summary table
in [`./21_ioctl_surface.md`](./21_ioctl_surface.md).

All data is verified against `DETECTION_ioctl_semantics.md`. Every byte
is reproducible with `pefile` + `capstone` over the pinned driver.

## Internals

### `CTL_CODE` decode (uniform across all 15) **[byte]**

```
IOCTL = (DeviceType<<16) | (Access<<14) | (Function<<2) | Method
```

| Field | Value | Meaning |
|---|---|---|
| `DeviceType` | `0x0022` | `FILE_DEVICE_UNKNOWN` |
| `Access` | `3` | `FILE_READ_ACCESS | FILE_WRITE_ACCESS` |
| `Method` | `3` | `METHOD_NEITHER` — I/O manager does not probe or copy; driver receives raw `Type3InputBuffer` and `UserBuffer` |

Caller must open the handle with `GENERIC_READ|GENERIC_WRITE`;
`FILE_ANY_ACCESS(0)` is rejected pre-dispatch by the I/O manager
with `STATUS_ACCESS_DENIED`. The `METHOD_NEITHER` choice is
load-bearing: it means probing responsibility falls entirely on the
driver, and makes the IOCTL contract invisible to passive filter
drivers that expect `METHOD_BUFFERED`/`METHOD_IN_DIRECT`.

### Function-code layout

| Function | IOCTL |
|---:|---|
| `0x801` | `0x22E007` |
| `0x803` | `0x22E00F` |
| `0x805` | `0x22E017` |
| `0x806` | `0x22E01B` |
| `0x807` | `0x22E01F` |
| `0x808` | `0x22E023` |
| `0x810` | `0x22E043` |
| `0x811` | `0x22E047` |
| `0x812` | `0x22E04B` |
| `0x813` | `0x22E04F` |
| `0x814` | `0x22E053` |
| `0x816` | `0x22E05B` |
| `0x818` | `0x22E063` |
| `0x819` | `0x22E067` |
| `0x81A` | `0x22E06B` |

Gaps `0x800, 0x802, 0x804, 0x809..0x80F, 0x815, 0x817` — ~12 reserved
or retired slots; no byte-verifiable handlers, excluded.

### Top-level `IRP_MJ_DEVICE_CONTROL` dispatcher **[byte]**

Candidate VA `0x1400877c5` (file offset `0x86BC5`). Byte prologue:

```
0x1400877C5: push rbp / push r15 / push r14 / push rsi / push rdi / push rbx
0x1400877CD: sub  rsp, 0x158
0x1400877D4: lea  rbp, [rsp+0x80]
0x1400877DC: mov  rsi, rdx                   ; rdx = PIRP
0x1400877DF: shl  rsi, 0x1C
0x1400877E3: or   rsi, rcx                   ; rcx = PDEVICE_OBJECT
0x1400877E6: movabs rdx, 0xFF51AFD7ED558CCD  ; MurmurHash3 fmix64 constant
0x1400877F0: mov  r8, rsi
0x1400877F3: imul r8, rdx
0x1400877F7: mov  rax, r8
0x1400877FA: shr  rax, 0x20
0x1400877FE: mov  rcx, r8
0x140087801: shr  rcx, 0x3C
0x140087805: shr  rax, cl
0x140087808: xor  rax, r8
0x14008780B: imul rax, rdx                   ; fmix64 second mul
0x14008780F: xor  rax, rsi
```

Mashes `(DeviceObject, Irp)` into a hash seed via `shl rsi,0x1c; or rsi,rcx`,
then runs MurmurHash3 fmix64 (const `0xFF51AFD7ED558CCD`) on the result
and uses the hash to decrypt ~45 `.rdata` globals into stack slots
before entering the VM-encoded discriminator. First native
`IoStack->IoControlCode` read is past the first 80 instructions —
the discriminator itself is virtualized.

### Sparse jump table at `0x14031CB30`

115 signed-int32-disp32 entries targeting VAs in
`0x1400C78xx..0x1400CA0C5`. **71 of 115 entries default to
`0x1400CA0C5`** (the VM epilog/no-op); only 44 are unique live
targets. None of the 15 known IOCTL handler RVAs appear in this
table — it is a **VMProtect 3.x VM-handler dispatch table** keyed by
a VM-internal opcode fetched from `[r8]` (VIP), not by
`IoStack->IoControlCode`.

### Per-handler byte verification **[byte]**

| IOCTL | Handler VA | File off | First 16 bytes | Semantic |
|---|---:|---:|---|---|
| `0x22E007` | `0x1400C79C0` | `0xC6DC0` | `15 CB D7 24 00 49 29 C2 4C 89 D9 49 89 F0 4D 89` | VM micro-op, indirect `call r10` after sub-decrypt |
| `0x22E00F` | `0x1400C74A3` | `0xC68A3` | `00 00 48 83 C4 10 5D 41 FF E1 00 00 00 00 00 55` | Interior re-entry into shared VMP function (real start +2) |
| `0x22E017` | `0x1400CAEC2` | `0xCA2C2` | `9A 97 72 B5 48 0F AF C7 48 8B 15 D7 A2 24 00 48` | VM opcode trampoline, falls into continuation `0x1400C8D3A` |
| `0x22E01B` | `0x1400CB391` | `0xCA791` | `DA 4F 80 F3 2D 6B CA 90 89 4C 24 2C 48 B9 9B 0A` | Per-byte iterator micro-op; decrypts callback pointer onto `[rsp+0x40]` |
| `0x22E01F` | `0x1400CB637` | `0xCAA37` | `B0 48 89 F9 FF D0 84 C0 75 3E E9 A3 00 00 00 90` | Safe-dispatch user-callback wrapper (calls `SafeDispatch_UserCallback` @ `0x1402482A0`) |
| `0x22E023` | `0x1400CC32F` | `0xCB72F` | `00 00 00 41 8B B4 24 18 01 00 00 49 8B 84 24 68` | VM-context micro-handler (interior; real start +3). Reads `[r12+0xE8/0x150/0x168/0xE0]` VM-context slots |
| `0x22E043` | inline | — | — | No distinct handler — constant-reply / ping path in dispatcher body |
| `0x22E047` | `0x1400CC729` | `0xCBB29` | `41 69 CE 1E 88 FF FF 66 33 08 0F B7 C9 81 F9 23` | **PE PARSER — find IMAGE_SECTION_HEADER by name; writes `*r15` = section base, `*rsi` = section VirtualSize** |
| `0x22E04B` | `0x1400576E6` | `0x56AE6` | `33 00 49 8B 04 24 48 B9 16 FB 9E 5B 96 24 4A 86` | VMProtect VM-handler template: `next_handler = ctx[0xC0] + new_VIP + KEY3` (KEY3 = `0x7D138C06E585A82F`) |
| `0x22E04F` | `0x1400CD26C` | `0xCC66C` | `9E 5C C6 B3 E2 78 49 0F AF C4 48 8B 0D 2B CE 24` | Integer comparator wrapper — two decrypted indirect calls, second compares returned value against a size |
| `0x22E053` | `0x1400CD4FA` | `0xCC8FA` | `B1 49 0F AF C5 49 BE AB 5F AB 4E 1B 20 96 B0 49` | Two-step indirect-call wrapper; compact `xor r12d,r12d; mov eax,r12d; ret` success tail |
| `0x22E05B` | `0x1400CD89E` | `0xCCC9E` | `C1 61 0E FF 86 6F 94 42 49 0F AF C7 49 B8 25 42` | Path-scan primitive — walks `[rsi+8]` for `0x2E` (.) / `0x5C` (\\) separators; encrypted tag match (`0xB384 / 0x550C / 0xC012`) |
| `0x22E063` | `0x1400CDD2E` | `0xCD12E` | `17 56 10 19 50 27 61 88 48 31 CA 48 89 94 24 F0` | Signature-scan setup — spills ~20 decrypted constants into `[rsp+0x98..0x1C8]` before masked-byte-match loop |
| `0x22E067` | `0x1400CE12D` | `0xCD52D` | `33 84 24 40 01 00 00 4C 89 E9 4C 8B AC 24 E8 00` | Signature-scan body — three masked-byte-match loops over `[rsp+0x190]`, 0x100-byte signature template |
| `0x22E06B` | `0x1400CE405` | `0xCD805` | `31 8D DF 78 9A E1 0C 49 0F AF C5 4C 8B 0D C1 6E` | Loaded-module/entry iteration — stride `0x128`, name-offset at `+0x26`; inline `strlen` on pointed name |

### `0x22E047` deep dive — native parser with unresolved resolver **[byte + execution]**

The containing PDATA function begins at `0x1400CC694`, not at the parser
label. Its prologue recovers six native arguments, prezeros address/size
outputs, derives a 64-bit key, and makes an indirect resolver call through
runtime-encoded global `0x140315038`. Only that call's nonzero `RAX` return
is parsed as a PE base. The resolver target and natural caller remain
unresolved, so this is not a fully recovered standalone leaf.

At parser label `0x1400CC729`, keyed checks validate DOS/NT signatures and
walk `IMAGE_SECTION_HEADER` entries with stride `0x28`. Entries with zero
VirtualAddress or VirtualSize are skipped. A matching eight-byte Name writes
`image + VirtualAddress` through argument 6 and zero-extended VirtualSize
through `R9`. Failure returns zero; the prologue has already zeroed both
outputs.

For the normal-layout test key `0x0C47394295C18059`, arithmetic reduces the
section-table bias to `0x18`, loop decrement to `1`, and success return to
`0x11195901`. `python extract/probe_ioctl_22e047.py` executes the native
parser bytes and passes **11/11** synthetic-image cases. Exact ABI, formulas,
scope, and results are in [`IOCTL_22E047_WALKER.md`](./IOCTL_22E047_WALKER.md).
No target module or integrity-scanner consumer is established.

### Why dispatch is VM-encoded (reproducible evidence)

1. **Zero byte hits** for any of the 15 IOCTL DWORDs in the 46 MB
   image (search by `struct.pack('<I', c)`).
2. **Zero byte hits** for any of the 14 non-inline handler VAs/RVAs
   as immediate or pointer.
3. The sparse jump table at `0x14031CB30` targets **VMP opcode
   handlers** (`0x1400C78xx..0x1400CA0C5`), not any of the 15 IOCTLs.
4. Three handlers (`0x22E007 / 0x00F / 0x017`) share one 14753-byte
   `.pdata` function `[0xC7788..0xCB129]` with offsets
   `+0x238 / +0x2D1B / +0x373A` → mid-function re-entry labels.
5. `0x22E023 / 0x22E04B` have **no `.pdata` entry** — they live in
   `.pdata` gaps as VM-micro-handlers.

Combined: the `IoControlCode` discriminator is implemented as
VMProtect 3.x bytecode; "handler VAs" are VM re-entry labels rather
than conventional dispatch targets.

## Detection Vectors

- **IOCTL replay without the expected per-handler decryption context.**
  Several handlers (`0x22E007`, `0x22E01B`, `0x22E05B`) decrypt
  callback pointers or compare against keys derived from the enclosing
  VM state. Invoking them standalone (via a manually-crafted IRP)
  either hits a wrong-key branch or jumps to an undefined location —
  both self-detected by the scan-worker correlation state.
- **PE-parser (0x22E047) applied to unusual images.** The driver
  logs which image bases its PE parser is invoked on; applying it to
  a known-good kernel image on an unusual schedule is a behavioural
  fingerprint.
- **Signature-scan triggers (0x22E063/0x22E067).** The 0x100-byte
  signature template is runtime-decrypted. The template's constituent
  constants and the stack scratch zero-wipe are both detectable
  if a cheat snapshots the VM state.
- **Handle-lifetime drift.** Per
  [`./21_ioctl_surface.md`](./21_ioctl_surface.md), the IRP_MJ_CREATE
  is stateless and per-EPROCESS authorization is enforced at the
  IOCTL prologue — a session that holds a handle past process
  teardown is detected.

## Known Bypass Surface (historical/public)

- **Hooking `IRP_MJ_DEVICE_CONTROL`** at the dispatcher prologue.
  Historically attempted via BYOVD; defeated because the fmix64 hash
  dispatch prologue re-decrypts ~45 `.rdata` globals every entry and
  a hook that sits past the dispatch misses the state.
- **Spoofing a valid session** via `0x22E04B` replay. Blocked because
  that handler is VM-encoded and the "next handler" formula consumes
  a KEY3 (`0x7D138C06E585A82F`) rolled per session.
- **IOCTL fuzzing** of the gaps (`0x800, 0x802, 0x804, …`). The
  dispatcher sets a hard default to the VM epilog `0x1400CA0C5` for
  all unmatched codes — fuzzing produces no useful side channel.
- **Section-parser abuse.** Historically, attempts to feed the
  `0x22E047` PE parser a crafted image to extract data from kernel
  context; blocked by the per-session auth check in the prologue
  (only the service process can reach it).

## References

- Local corpus: `DETECTION_ioctl_semantics.md` (full byte source);
  `CORRECTIONS.md` §5 (`IRP_MJ_CREATE` stateless +
  per-`EPROCESS` auth); `EAC_MASTER_DOSSIER_FINAL_SUPPLEMENT.md`
  §21S / §28S / §33S (findings re-verified byte-by-byte).
- Reproduction: see §7 of `DETECTION_ioctl_semantics.md` —
  `pefile` + `capstone` from the pinned driver image.
- Cross-links:
  [`./21_ioctl_surface.md`](./21_ioctl_surface.md),
  [`./24_murmur_fmix64_dispatch_catalog.md`](./24_murmur_fmix64_dispatch_catalog.md)
  (fmix64 constant used by the dispatcher prologue),
  [`./11_driver_load_and_init.md`](./11_driver_load_and_init.md),
  [`./22_kernel_module_integrity.md`](./22_kernel_module_integrity.md)
  (possible consumer domain; no consumer linkage established),
  [`./IOCTL_22E047_WALKER.md`](./IOCTL_22E047_WALKER.md).
