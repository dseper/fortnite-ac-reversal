---
title: User-Mode Hooks (eac_usermode Stub)
layer: user
status: final
last_updated: 2026-12-05
---

# User-Mode Hooks (eac_usermode Stub)

## Overview

EAC installs a small hook-engine DLL into the Fortnite game process:
`C:\Windows\System32\eac_usermode_<13-digit-random>.dll` (21,432 bytes,
SHA-256 `052c169c1f7384e119a75ca02e12e808237647076ac2522d0487e0a0fc527112`,
8 byte-identical historical copies on disk — basename rotates, content does
not). On load it **inline-hooks eight `ntdll!Nt*VirtualMemory` APIs in every
module present in the PEB loader list**, and removes the hooks on detach.
All structural claims below are **[byte]**-verified in
`EAC_USERMODE_STUB_ANALYSIS.md` / `EAC_USERMODE_STUB_ALL_TRAMPOLINES.md` /
`EAC_USERMODE_STUB_IPC_DISPATCHER.md` unless marked otherwise.

## Internals

### Binary anatomy **[byte]**

| Attribute | Value |
|---|---|
| EntryPoint | `0x180001b28` (DllMain) |
| Static imports | **0** — all resolved at runtime |
| Exports | 0 |
| Pdata-tracked functions | 29 |
| `.text` | 6,712 B |
| `.rdata` | UTF-16LE module names + 16-byte xmmword API-name prefixes |
| `.data` | 8 ntdll fnptr globals + cleanup flags |
| Signer | EasyAntiCheat Oy via DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1 |

### Attach sequence (DLL_PROCESS_ATTACH) **[byte]**

1. Resolves `LoadLibraryW("ntdll.dll")` via its own helper at `0x1800012c0`
   (no static import).
2. Resolves 8 ntdll exports via `0x180001953(hNtdll, name)`, caches the
   pointers in `.data` globals.
3. Walks `PEB_LDR_DATA.InMemoryOrderModuleList`
   (`gs:[0x30]→Peb→Ldr→+0x18→+0x30`).
4. For each module: per-module installer `0x180001e19(module, flag=1)`
   rebuilds each API name on the stack (16-byte `.rdata` xmmword prefix +
   tail OR-ed via `movabs rax, 0x79726f6d654d6c` (`"lMemory\0"`) or
   `mov edx, 0x79726f` (`"ory\0"`) — stack-built-string anti-static trick)
   and calls the hook-install primitive `0x18000206d` with
   `(module, install_flag, L"ntdll.dll", api_name, &hook_target_trampoline,
   original_fnptr)`.

Detach (`DLL_PROCESS_DETACH`) checks 7 global flags, re-walks the list with
`flag=0`, and uninstalls all hooks through the same path. **[byte]**

### The eight hooked APIs **[byte]**

| Slot | fnptr global (`.data`) | Name origin (`.rdata`) | API |
|---|---|---|---|
| 0 | `[rip+0x2428]` | `0x1800030c0` | `NtAllocateVirtualMemory` |
| 1 | `[rip+0x2413]` | `0x1800030e0` | `NtReadVirtualMemory` |
| 2 | `[rip+0x23fb]` | `0x180003100` | `NtWriteVirtualMemory` |
| 3 | `[rip+0x23e3]` | `0x180003060` | `NtProtectVirtualMemory` |
| 4 | `[rip+0x23ce]` | `0x180003120` | `NtQueryVirtualMemory` |
| 5 | `[rip+0x23b9]` | `0x180003140` | `NtFreeVirtualMemory` |
| 6 | `[rip+0x23a1]` | `0x180003160` | `NtFlushVirtualMemory` |
| 7 | `[rip+0x2389]` | `0x180003180` | `NtSetInformationVirtualMemory` |

These eight are the complete classic cheat-primitive surface for cross-module
memory manipulation **inside** the process: allocate, read, write, protect,
query, free, flush, set-information. Anything mapping a payload, patching
code, or scanning memory through ntdll passes through one of these slots.

Each hook target is a local trampoline; the 8 trampoline bodies are cataloged
in `EAC_USERMODE_STUB_ALL_TRAMPOLINES.md`, and the IPC dispatcher the
trampolines report to is carved in
`EAC_USERMODE_STUB_IPC_DISPATCHER.md`. **[byte]**

### Relationship to b.dll's direct syscalls

The in-process scanner (b.dll, `EasyAntiCheat_EOS.dll`) does **not** trust
user-mode ntdll: it contains **106 direct `syscall` instruction sites** with
55 distinct XOR-encoded syscall-number constants, dynamically resolved
(`BDLL_SYSCALLS.md`, `BDLL_SYSCALL_DYNAMIC_EMU.md`,
`DETECTION_syscall_resolution.md`). **[byte]** Consequence: the stub hooks
observe *third-party* code calling ntdll, while EAC's own scanner traffic
bypasses user-mode hooking entirely. The two layers are complementary, not
redundant.

## Full syscall table and clustering

The per-site RVA table for all **106** direct `syscall` insns in
b.dll `.text` (plus 131 in the VMP blob = 237 total), the **55
unique XOR keys** used as site-specific SSN masks, and the 1
const-folded site (`NtAccessCheck` @ `0x18008dd0b`) are in
[`./26_bdll_syscall_table.md`](./26_bdll_syscall_table.md).

The complementary PEB-walk hash-resolution path — all **1,973**
splitmix64-m2 sites bucketed by syscall-ABI fingerprint into 94
signature groups with top-3 `Nt*` candidates per group — lives in
[`./25_splitmix64_clustering_bdll.md`](./25_splitmix64_clustering_bdll.md).

## Detection Vectors

- **Foreign memory tooling inside the process**: any cheat DLL already loaded
  when the stub attaches gets its *own copy* of the 8 ntdll thunks hooked
  (per-module install), so even a payload that reads ntdll's exports and
  calls them locally is seen. **[byte]** for the per-module walk.
- **Late-arriving modules**: modules loaded after attach are visible to
  b.dll's loader-list scans and (on builds with DLL-notification
  registration, **[inf]**) to notification callbacks — see
  [./32_process_environment_scans.md](./32_process_environment_scans.md).
- **Hook tampering**: unhooking restores bytes the scanner can re-hash; the
  b.dll MEM_HASH_SCAN chain class (14,726 hash-deterministic VMP chains,
  99.86% memory-hash-scan purpose classification) is the integrity mechanism
  that re-reads code regions. **[emu]** (`_ALL_CHAINS_ANTICHEAT_PURPOSE_FINAL.md`)
- **ntdll .text integrity**: public EAC behavior, corroborated by the hash-scan
  chain class — modified ntdll prologues (including self-unhooking) produce
  mismatches against reference hashes. **[emu/inf]**

## Known Bypass Surface (historical/public)

Conceptual only; cited classes are public knowledge in the anti-cheat
research community (UnknownCheats anti-cheat-bypass subforum archive present
locally at `more ac/eac-eos-fortnite-analysis-main_[unknowncheats.me]_`).

- **Direct syscalls from the cheat side** — matching EAC's own technique:
  resolve SSNs from a clean ntdll and invoke `syscall` directly, skipping the
  hooked stubs. Public tooling lineage: "SysWhispers"-style SSN resolution
  (jthuraisamy/SysWhispers, 2019+) and its successors. EAC's counter is the
  same b.dll hash-scan class pointed at syscall-site anomalies plus
  kernel-side thread-context inspection. **[ext]**
- **Stub unload / detach-path abuse** — the detach path uninstalls hooks via
  7 global flags; forcing a premature `DLL_PROCESS_DETACH` was a discussed
  public route. The stub's tiny import-free footprint makes external
  detection of the unload itself the counter. **[ext]**
- **Fresh-copy remapping of ntdll** — map a second clean copy of ntdll from
  disk (KnownDLLs bypass via file mapping) and call its exports. Publicly
  documented against multiple ACs; countered by hash scans keyed to
  *behavioral* sites (the direct-syscall scanner does not care which copy of
  ntdll a call came from once thread context is inspected). **[ext]**
- **Hardware-breakpoint and VEH-only tooling** — avoids patching any bytes
  the hash scanner covers; pushed EAC toward debug-register and VEH-chain
  inspection (see [./32_process_environment_scans.md](./32_process_environment_scans.md)). **[ext]**

Each class has a documented counter. The historical catalog continues in
[./44_historical_bypass_surface_usermode.md](./44_historical_bypass_surface_usermode.md).

## References

- Local corpus (byte-verified): `EAC_USERMODE_STUB_ANALYSIS.md`,
  `EAC_USERMODE_STUB_ALL_TRAMPOLINES.md`,
  `EAC_USERMODE_STUB_IPC_DISPATCHER.md`, `EAC_USERMODE_STUB_PRESERVED.md`,
  `BDLL_SYSCALLS.md`, `BDLL_SSN_CONSTFOLD_RESOLVED.md`,
  `DETECTION_syscall_resolution.md`,
  `_ALL_CHAINS_ANTICHEAT_PURPOSE_FINAL.md`
- Cross-links: [./30_usermode_module_layout.md](./30_usermode_module_layout.md),
  [./32_process_environment_scans.md](./32_process_environment_scans.md),
  [./14_memory_integrity_scans.md](./14_memory_integrity_scans.md),
  [./13_handle_stripping.md](./13_handle_stripping.md)
- Public background: SysWhispers lineage (jthuraisamy/SysWhispers, GitHub);
  UnknownCheats anti-cheat-bypass subforum <https://www.unknowncheats.me/forum/anti-cheat-bypass/>
