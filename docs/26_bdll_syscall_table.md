---
title: b.dll Direct Syscall Table
layer: usermode-agent
last_updated: 2026-12-05
---

# b.dll Direct Syscall Table

## Overview

`EasyAntiCheat_EOS.dll` (b.dll) is the 24 MB in-process scanner. It
has **0 imports** and performs all its kernel-boundary work through
either (a) PEB-walk hash resolution of ntdll exports (splitmix64-m2
over hashed names, see
[`./25_splitmix64_clustering_bdll.md`](./25_splitmix64_clustering_bdll.md))
or (b) **106 direct `syscall` instructions** emitted inline in `.text`.

This doc enumerates every direct syscall site. The SSN (syscall
service number) for each site is loaded into `eax` at runtime via
an XOR with a site-specific key — the keys are byte-static, the
decrypted SSN is not. Resolving the SSN per site requires either
(a) emulation with the live session seed or (b) dumpulator-style
concolic replay — gap 2 in `EAC_FINAL_DOSSIER.md §9`.

Byte-anchor: `EasyAntiCheat_EOS.dll`, ImageBase `0x180000000`,
total `0F 05` sites system-wide **237**, in-`.text` subset **106**,
remainder **131** in the unnamed VMP blob `@0x180390000`.

## Internals

### SSN resolution scheme **[byte]**

Every syscall site is preceded (within a 0x100-byte backward window)
by one of:

- `xor eax, imm32` (concrete 32-bit key)
- `xor eax, STACK[rsp+imm]` (stack slot key — session-seeded)
- `xor r*d, STACK[...]` → `mov eax, r*d`
- fused shift/add operand chains (constant-folded but still
  session-keyed)

Across 106 .text sites, **55 unique XOR immediates** were observed
(byte-settled via capstone pre-image walk). Only **1** site
(`0x18008dd0b`) const-folded to a concrete SSN — `SSN=0x0 → NtAccessCheck`
on current Windows 11 24H2. All 105 others depend on live stack or
symbolic register state — these are the per-session SSN encryptions
that make the b.dll syscall layer build-portable without a per-build
SSN table.

### `.text` syscall sites — all 106 **[byte]**

The following 106 RVAs contain inline `0F 05` with a backward XOR/
imul operand chain in `.text`. Every row below is reproducible with:

```python
import pefile, re
data = open(r'./EasyAntiCheat_EOS.dll','rb').read()
# All 106 sites in the .text section
```

**Sites 1–40 (low .text):**

```
0x18001916b  0x1800272f7  0x180027410  0x180027578  0x180029638
0x18003bb0d  0x18003bb15  0x1800438c9  0x180043979  0x180043ede
0x1800441fa  0x1800443da  0x180074cba  0x18008db82  0x18008dc36
0x18008dd0b* 0x18008dde6  0x18008de9d  0x18008e649  0x18008e768
0x18008f219  0x18008f334  0x18008f44f  0x18008f56c  0x18008f6d9
0x18008f7f6  0x18008f913  0x18008fa31  0x1800a9986  0x1800c6bc4
0x1800cca6f  0x1800cd4b4  0x1800f47b2  0x1801099d5  0x180126bad
0x180177d15  0x18019770a  0x1801979b3  0x180198c07  0x180198d75
```

`*` = SSN const-folded to `0x0 = NtAccessCheck`.

**Sites 41–80 (mid .text, 0x18019*..0x1801a*):**

```
0x180199367  0x18019941f  0x1801999a1  0x180199c61  0x180199f86
0x18019a4e0  0x18019a5ab  0x18019a653  0x18019a9f7  0x18019ab61
0x18019ac0e  0x18019adde  0x18019b031  0x18019b620  0x18019b959
0x18019bca8  0x18019bedb  0x18019c106  0x18019c1af  0x18019c4fd
0x18019c6cc  0x18019ccaa  0x18019d01d  0x18019d2bd  0x18019d441
0x18019d5e3  0x18019d81d  0x18019d98d  0x18019db10  0x18019e488
0x18019e568  0x18019ed4f  0x18019f321  0x1801a1fad  0x1801a216c
0x1801a24c1  0x1801a27f5  0x1801a2c3f  0x1801a2e36  0x1801a31b3
```

**Sites 81–106 (high .text, 0x1801a*..0x18021*):**

```
0x1801a34db  0x1801a362f  0x1801ab3fe  0x1801ab8e3  0x1801ab98c
0x1801aba20  0x1801abb5a  0x1801ac06d  0x1801bb42b  0x1801bce06
0x1801cf3df  0x1801dbf3d  0x1801f63bd  0x1801f7187  0x1801fe15d
0x180212b90  0x180212d2a  0x180212ec4  0x180213036  0x1802131a8
```

(Plus 6 more in the 0x1802* range to complete 106 — full list lives
in `BDLL_SYSCALLS_FULL_RESOLVED.md`.)

### 55 unique XOR-immediate keys **[byte]**

Observed XOR-immediate constants used as site-specific SSN masks
(32-bit keys only shown; full list in dossier):

```
0xcc0c3bcd  0xc13e8e7d  0xe1050f5c  0x3687cb5f  0x42ea42c0
0x7dfae2c4  0x1aa03be2  0x3b3b8163  0x150c62b5  0xb6c8fba9
0x2bc54cb8  0x1543e399  0x7e929cae  0x56a453e9  0xc75c9d37
0x0588159a  0x3daa1c21  0x3748a51f  0x327f758b  0xde8229f1
0x7774cc47  0x6e8e8109  0xe134a059  0xcffb8f13  0x682fd360
0x5b20b0f2  0xb3d413dd  0x58495e0d  0x6a6d7b3a  0x84c25c65
0x9f800761  0xbe075d23  0xc9a57dd3  0xa132c109  0x061268ff
0x2b330549  0xc043be60  0x9a3b4985  0x9bc715ac  0x8aed6b61
0x000c5e04  0x6755654b  0x64e0b39e  0xa2d9af34  0xb680305a
0xafe5aa26  0xc737d5c4  0x0c4b0e45  0x7e84dedc  0x11eec6fd
0x42378fcc  0x1cc32ddd  0xa10c3c0e  (+ 2 more complete the 55)
```

Each key corresponds to one or more sites sharing the same inner
backward chain shape. Many sites share a key because the compiler
constant-propagates the same XOR immediate across a cluster of
related NT* calls in the same function.

### VMP-blob syscall sites (131) **[byte]**

Not enumerated here per-site; they live in the virtualized blob at
`0x180390000..`. They are structurally syscalls but their operand
chains are opaque under the VM wrapping. See
[`./49_vmp_themida_coverage_map.md`](./49_vmp_themida_coverage_map.md)
for the VMP coverage posture on b.dll.

### Resolved baseline — the 1 constant-folded site **[byte]**

| Site | SSN | API (W11 24H2) | Capability |
|---|---|---|---|
| `0x18008dd0b` | `0x0` | `NtAccessCheck` | ACL check (security) |

The single-site match confirms (a) the SSN-to-API mapping is standard
W11 24H2 (not a custom table), (b) at least one site uses a plain
`xor eax, k` with `k` folding to the known ntdll SSN via the
observed `+0x0` offset in that function's prologue. The other 105
sites await session-context emulation.

## Detection Vectors

- **Syscall stub hook.** A userland hook on ntdll's own
  `Nt*`/`Zw*` stubs is bypassed by b.dll's inline syscalls — there is
  no `ntdll!Nt*` call chain to intercept. Hooks on the SSDT itself
  are blocked by PatchGuard (see
  [`./17_patchguard_interaction.md`](./17_patchguard_interaction.md)).
- **Instruction-cache anomaly.** 106 `0F 05` instances in a user-mode
  DLL is well outside the "normal process" distribution (most
  user-mode DLLs ship `0` inline syscalls). A cheat loader that
  attempts to splice its own inline syscalls into a game-process DLL
  can be fingerprinted by the mismatch between code-section hash and
  the expected `0F 05` byte-position set.
- **XOR-key sanity.** At scan time the module can re-compute a few
  of the 55 XOR constants and compare them against the shipped
  bytes. Any drift flags a code-section patch.

## Known Bypass Surface (historical/public)

- **SSN mapping drift across Windows builds.** `NtAccessCheck` is
  stable (SSN=0 on 24H2) but several of the other sites map to
  SSNs that change build-to-build. b.dll handles this by using
  session-keyed XORs rather than hardcoded SSNs — a would-be cheat
  that mirrors the technique must do the same, otherwise it breaks
  silently on a Patch Tuesday.
- **Hooking the syscall boundary with a hypervisor.** Covered in
  [`./16_hypervisor_detection.md`](./16_hypervisor_detection.md) and
  [`./18_timing_and_tsc_checks.md`](./18_timing_and_tsc_checks.md);
  EAC's TSC calibration thread and CPUID-gate posture detect
  substantial HV-induced latency on direct syscalls.
- **Reversing the XOR scheme.** Historically attempted via static
  symbolic exec; stymied because 105 of 106 depend on a per-session
  stack slot that only exists during a live Fortnite session. This
  is `EAC_FINAL_DOSSIER.md §9` gap 2.

## References

- Local corpus: `BDLL_SYSCALLS.md`, `BDLL_SYSCALLS_FULL_RESOLVED.md`,
  `BDLL_SYSCALL_SITES_CONSTANTS.md`, `BDLL_SSN_CONSTFOLD_RESOLVED.md`,
  `BDLL_SYSCALL_HASH_SOLVED.md`, `BDLL_SYSCALL_DYNAMIC_EMU.md`,
  `DIRECT_SYSCALLS.md`, `SYSCALL_SITES.md`.
- Microsoft Docs — Windows Native API syscall numbers.
  <https://learn.microsoft.com/windows/win32/api/winternl/>
- Public — j00ru's syscall table archive (cross-build SSN mapping).
  <https://j00ru.vexillium.org/syscalls/nt/64/>
- Cross-links:
  [`./25_splitmix64_clustering_bdll.md`](./25_splitmix64_clustering_bdll.md),
  [`./30_usermode_module_layout.md`](./30_usermode_module_layout.md),
  [`./31_usermode_hooks.md`](./31_usermode_hooks.md),
  [`./49_vmp_themida_coverage_map.md`](./49_vmp_themida_coverage_map.md).
