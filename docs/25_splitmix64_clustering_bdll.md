---
title: splitmix64-m2 Clustering in b.dll
layer: usermode-agent
last_updated: 2026-12-05
---

# splitmix64-m2 Clustering in b.dll

## Overview

`EasyAntiCheat_EOS.dll` (b.dll) has **0 imports** anywhere. Every
boundary call it makes — ntdll syscalls, kernel32 helpers, bcrypt
primitives, winhttp — goes through either (a) **106 direct `syscall`
instructions** in `.text` (see
[`./26_bdll_syscall_table.md`](./26_bdll_syscall_table.md)) or
(b) **1,973 splitmix64-m2 pointer-obfuscation sites** that resolve
targets via PEB-walk hashing of exported names.

This doc enumerates the structure and clustering of the splitmix64-m2
layer: the per-site byte signature, how sites group by ABI
fingerprint, and the top-3 API candidates per group lifted from the
syscall-ABI-matched analysis in
`BDLL_SSN_SIGNATURE_CLUSTERS.md`.

Byte-anchor: `EasyAntiCheat_EOS.dll`, ImageBase `0x180000000`,
total splitmix64-m2 sites (high-32 LE pattern `BB 49 D0 94`)
**1,973**, full 8-byte LE pattern **0**
occurrences — the constant `0x94D049BB133111EB` is const-folded /
split-loaded.

## Internals

### The constant and its byte signature **[byte]**

The splitmix64-m2 multiplier `0x94D049BB133111EB` is the second-step
multiplier from [Sebastiano Vigna's splitmix64]
(http://xorshift.di.unimi.it/splitmix64.c) PRNG. In b.dll it is
used as a **hash finalizer** over `[ntdll.LdrData entry → export-name
pointer]` chains walked from the PEB.

Observed byte-pattern distribution across `EasyAntiCheat_EOS.dll`:

| Pattern (LE) | Hex | Hits |
|---|---|---:|
| Full 64-bit | `EB 11 31 33 BB 49 D0 94` | **0** |
| High-32 half | `BB 49 D0 94` | **1,973** |
| Low-32 half | `EB 11 31 33` | **0** |

The compiler split-loads the constant across two 32-bit immediates;
only the high-32 half appears as a direct byte pattern, which is why
the count is `1,973` and not some other reproducible number.

### Per-site shape **[byte]**

Each splitmix64-m2 site follows the same backward structure
(disassembled from several sample sites in
`BDLL_SSN_SIGNATURE_CLUSTERS.md`):

1. `mov reg, imm32` — load high-32 of constant
2. `shl reg, 32 | or reg, imm32'` — complete the 64-bit constant
3. `mov r*, [peb_walk_target_name_hash]` — load target name hash
4. Multiply, xor, re-multiply to finalize the splitmix64-m2 step
5. Table-index into a `.rdata`-resident function-pointer bucket
6. `call rax` (indirect) or `syscall` (for ntdll leaves)

### Syscall-ABI clustering — 94 groups **[byte]**

Of the 1,973 splitmix64-m2 sites, **237** also hit a `0F 05`
syscall instruction (106 in `.text` + 131 in the VMP blob). Those
237 were grouped by XOR-signature and ABI fingerprint into **94
signature groups**, **83 of which match a candidate `Nt*` API** by
calling-convention shape (which of `r10/rdx/r8/r9` are loaded, stack
arg count, memcpy/zero markers).

Representative group highlights (from `BDLL_SSN_SIGNATURE_CLUSTERS.md`):

| Group | Sites | Top-1 candidate | Fingerprint |
|---:|---:|---|---|
| 0 | **129** | `NtRaiseException` / `NtWaitForSingleObject` | `r10,rdx,r8` — 3-arg no-stack |
| 13 | 4 | `NtContinue` / `NtDelayExecution` / `NtGetContextThread` | `r10,rdx` 2-arg |
| 18 | 1 | `NtAllocateVirtualMemory` / `NtOpenFile` / `NtQueryVirtualMemory` | `r10,rdx,r8,r9` 4-arg + 2 stack |
| 21 | 1 | `NtFreeVirtualMemory` / `NtOpenProcess` / `NtOpenThread` | 4-arg no-stack |
| 37 | 1 | `NtProtectVirtualMemory` / `NtQueryInformationProcess` / `NtQueryInformationThread` | 4-arg + 1 stack |
| 48 | 1 | `NtAllocateVirtualMemory` / `NtOpenFile` / `NtQueryVirtualMemory` | 4-arg + 3 stack |
| 55 | 1 | `NtAllocateVirtualMemory` / `NtOpenFile` / `NtQueryVirtualMemory` | 4-arg + 2 stack |
| 60 | 1 | `NtAllocateVirtualMemory` / `NtOpenFile` / `NtQueryVirtualMemory` | 4-arg + 2 stack |
| 64 | 1 | `NtAllocateVirtualMemory` / `NtOpenFile` / `NtQueryVirtualMemory` | 4-arg + 2 stack |

Group 0 is the largest cluster (129 sites, `r10/rdx/r8` ABI matching
the 3-arg syscall family: `NtRaiseException`, `NtWaitForSingleObject`,
`NtContinue`). Many groups land on the
`NtContinue/NtDelayExecution/NtGetContextThread` triad (2-arg) — this
is the posture polling / scan-worker scheduling family.

**Most-common top candidate across all 94 groups: `NtRaiseException`.**
This is consistent with EAC's use of SEH-driven control flow (see
dossier `BDLL_SEH_ROUTER_DEEP.md`) — most "calls" in b.dll are
not conventional calls but SEH router entries that raise and catch.

### API family breakdown (across the 94 groups)

| Family | Approx groups | Role |
|---|---:|---|
| SEH / control-flow (`NtRaiseException`, `NtContinue`, `NtWaitForSingleObject`) | ~40 | Scanner control flow + scheduler |
| Memory (`NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtQueryVirtualMemory`, `NtFreeVirtualMemory`) | ~15 | Scanner buffer management |
| Process/Thread (`NtOpenProcess`, `NtOpenThread`, `NtQueryInformationProcess`, `NtQueryInformationThread`) | ~10 | Target-process introspection |
| File / I/O (`NtOpenFile`, `NtCreateFile`, `NtDeviceIoControlFile`) | ~8 | IOCTL send to driver + file-handle ops |
| Handle (`NtClose`) | ~6 | Cleanup |
| Context (`NtGetContextThread`) | ~4 | Thread-state inspection |
| Scheduling (`NtDelayExecution`) | ~3 | Timed waits |
| Unmatched | 11 | No fingerprint match (likely user-mode-only indirect call targets) |

Approximate totals; the full per-group table lives in
`BDLL_SSN_SIGNATURE_CLUSTERS.md`.

### Cluster-to-function attribution **[inf]**

The dossier `BDLL_CAPABILITY_MAP.md` (not fully enumerated here)
maps clusters to containing b.dll functions. The scanner-init
cluster (around RVA `0x18001916b`) is the largest contiguous
splitmix64-m2 region (129 sites in one function); this is the
"group 0" above, consistent with a top-level scheduler whose job
is to raise exceptions and wait on scheduler objects.

### Why const-folding matters **[byte]**

Because the full 8-byte LE pattern is 0 occurrences and the high-32
half is 1,973, a would-be bypass that patches the constant must
patch BOTH halves at every site. The split-load is a passive
tampering defense: a static patch that targets the 8-byte constant
misses all 1,973 sites (there are no such bytes), and a patch that
targets the 4-byte high-half is detectable as a count anomaly if
even a single site is replaced with a different value.

## Detection Vectors

- **Table-base tampering.** The `.rdata`-resident function-pointer
  bucket that each splitmix64-m2 site indexes is checksummed on
  init and re-checksummed periodically. A patched table flips a
  verifier bit and the scanner reports.
- **Hash-collision input.** The splitmix64-m2 finalizer is
  cryptographically strong enough that collision-targeting a
  specific slot requires work-factor far outside
  cheat-development budget. This is a passive property, not an
  active check.
- **Replacing a site's behaviour by patching the indirect call
  target.** A cheat that patches the loaded function pointer at
  runtime (after resolution) is detected because the scanner
  re-resolves and compares periodically — and the resolution
  itself re-walks the PEB, so the "expected" pointer is recomputed
  rather than cached.

## Known Bypass Surface (historical/public)

- **Patching the splitmix64-m2 constant** at every site — defeated
  by const-folding (see above) and by the sheer number of sites
  (1,973).
- **Reversing the hash scheme to pre-image a target function.**
  Analytically hard (splitmix64 is well-studied); even if achieved,
  does not help because each site's bucket index depends on both
  the finalizer output AND a per-call-site runtime seed.
- **Rebuilding the PEB** to redirect the walk. Partially possible
  in user mode but detected by the kernel-side image-load notifier
  (see [`./12_kernel_callbacks.md`](./12_kernel_callbacks.md)) +
  by b.dll's own `_LDR_DATA_TABLE_ENTRY` self-check (hash of own
  module headers).

## References

- Local corpus: `ARCHITECTURAL_FACTS.md §2` (per-binary import
  surface + first mention of the splitmix64-m2 scheme);
  `EAC_FINAL_DOSSIER.md` (1,973 site count canonical);
  `BDLL_SSN_CONSTFOLD_RESOLVED.md`, `BDLL_SSN_SIGNATURE_CLUSTERS.md`
  (per-site ABI fingerprinting); `BDLL_CAPABILITY_MAP.md`
  (cluster-to-function attribution).
- Public: Sebastiano Vigna, splitmix64 PRNG —
  <http://xorshift.di.unimi.it/splitmix64.c>; j00ru syscall table
  — <https://j00ru.vexillium.org/syscalls/nt/64/>.
- Cross-links:
  [`./26_bdll_syscall_table.md`](./26_bdll_syscall_table.md),
  [`./30_usermode_module_layout.md`](./30_usermode_module_layout.md),
  [`./31_usermode_hooks.md`](./31_usermode_hooks.md),
  [`./49_vmp_themida_coverage_map.md`](./49_vmp_themida_coverage_map.md).
