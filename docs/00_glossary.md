---
title: EAC Glossary
layer: meta
last_updated: 2026-12-05
---
# EAC Glossary

## Overview

Shared vocabulary for the EasyAntiCheat-for-Fortnite documentation set.
Every cross-file reference should resolve against the definitions
below. When a term is ambiguous in public sources (e.g. "anti-cheat
kernel module" vs "EAC driver" vs "EasyAntiCheat.sys"), the version in
this file is the one used across the set. Terms are grouped by layer;
within a group they are alphabetical. For the full reading order and
per-file topic index see
[`./README.md`](./README.md); for the master
bibliography see
[`./45_references_and_sources.md`](./45_references_and_sources.md).

## Internals

### Kernel-layer terms

- **EasyAntiCheat_EOS.sys** — the x64 kernel-mode driver image shipped
  with the pinned Nov-2026 Fortnite EAC-EOS build (~46 MiB,
  `BINARIES_PIN_MANIFEST.md`). Loaded by the `EasyAntiCheat_EOS.exe`
  service ("svc") via `OpenSCManager` / `CreateServiceW` /
  `StartServiceW` on game session start. Pre-EOS Fortnite builds used
  `EasyAntiCheat.sys`; that name is retained in historical references
  only.
- **EasyAntiCheat.sys** — historical / pre-EOS driver name. Used in
  older write-ups and prior Fortnite builds. **Not the pinned build's
  driver.**
- **ObRegisterCallbacks** — Windows kernel API letting a driver intercept handle
  creation / duplication for a given object type. EAC uses it to strip
  high-privilege handles to the Fortnite process. See
  [`./12_kernel_callbacks.md`](./12_kernel_callbacks.md).
- **PsSetCreateProcessNotifyRoutineEx** — process-create notification callback.
  EAC uses it to see every process spawn on the box during a session.
- **CmRegisterCallbackEx** — registry-op notification callback. Used to watch
  registry activity that correlates with cheat tooling (driver installs,
  service entries, shellbag writes by injectors).
- **MmGetPhysicalMemoryRangesEx2** / **MmCopyMemory** — kernel APIs usable for
  physical and non-paged memory walks. Behavioural signature of several memory
  acquisition tools.
- **PatchGuard (KPP)** — Kernel Patch Protection. Randomised deferred checks on
  critical kernel structures. EAC coexists with it rather than relying on it.
  See [`./17_patchguard_interaction.md`](./17_patchguard_interaction.md).
- **DSE** — Driver Signature Enforcement. x64 Windows requirement that kernel
  images carry a trusted signature chain. Kernel cheats historically disabled
  it via `g_CiOptions` / `CiValidateImageHeader` patches.
- **HVCI / Memory Integrity** — Hypervisor-protected Code Integrity. Moves the
  code-integrity policy decision into VTL1. Blocks the simple
  kernel-RW-primitive-into-DSE-flip path.
- **VBS** — Virtualization-Based Security. Umbrella for HVCI, Credential Guard,
  Secure Kernel. EAC queries its posture at startup.
- **VTL0 / VTL1** — Virtual Trust Levels under VBS. Normal kernel runs at VTL0,
  Secure Kernel at VTL1.
- **SMEP / SMAP / CET** — CPU features. Supervisor Mode Execution/Access
  Prevention and Control-flow Enforcement Technology. All three raise the cost
  of classic kernel exploit payloads.
- **BYOVD** — Bring Your Own Vulnerable Driver. Load a signed driver that has
  an exploitable IOCTL (RW primitive) and use it as a staging platform.
  Historical EAC bypass category; see
  [`./23_historical_bypass_surface_kernel.md`](./23_historical_bypass_surface_kernel.md).
- **MDL** — Memory Descriptor List. Describes a set of physical pages backing a
  virtual range. Used by both legitimate drivers and by scanners.
- **KUSER_SHARED_DATA** — fixed-address kernel/user shared page. Clock and QPC
  fields here are one of the timing cross-checks EAC performs against the TSC.
- **Minifilter / `FltRegisterFilter`** — Windows filesystem-filter framework.
  The pinned-build driver registers as a minifilter; this is **the single
  reason `FLTMGR.SYS!FltRegisterFilter` is its only import** (framework
  handshake). Filter targets `FileInformationClass {10, 11, 65, 72}` with
  an 8 MiB section-sync cap and a 41-entry extension table (the 41-entry
  count is `[inf]`; see [`./28_minifilter_extension_table.md`](./28_minifilter_extension_table.md)
  for the independent byte verification + caveat).
- **Per-site salt (fmix64)** — 64-bit compile-time constant loaded two
  insns before the Murmur M1 immediate at every fmix64 dispatch site.
  Historically mistaken for a hash output; its role is
  `table_index = salt × eac_hash(runtime_input)`. Exhaustive pre-image
  attacks fail by design. See
  [`./24_murmur_fmix64_dispatch_catalog.md`](./24_murmur_fmix64_dispatch_catalog.md).
- **Per-thread shadow table** — one `0x78`-byte record per OS thread
  allocated by the `PsSetCreateThreadNotifyRoutine` callback;
  publication slot at offset `+0x4e8` updated via `lock cmpxchg` for
  lockless reader observation. Carries stack base, start address, and
  syscall heuristic bits. Distinct from the 14-slot private context
  table. See [`./29_per_thread_context_table.md`](./29_per_thread_context_table.md).
- **14-slot private context table** — not kernel-registered; 14 records
  × `0x78` bytes keyed off a private sentinel pointer. Invoked from
  inside public callbacks to centralize per-thread stateful logic
  across the Ps/Ob/Cm/Flt/bugcheck surfaces. See
  [`./29_per_thread_context_table.md`](./29_per_thread_context_table.md).
- **VMENTER site** — a call into a VMProtect-protected virtualized
  function via the invariant prologue `lea rsp, [rsp-0x1c0] ; call <dispatcher>`.
  Driver has 12,056 such sites; b.dll has 6,118; a.dll has 670. Seeds
  are 100% unique within each binary. See
  [`./49_vmp_themida_coverage_map.md`](./49_vmp_themida_coverage_map.md).
- **K3 opcode** — the third per-handler VMProtect key constant.
  `K3_IS_VM_OPCODE.md` proves K3 is simultaneously the handler's
  encryption-key constant AND the VM operation identifier (97.9%
  body-size uniformity within K3 groups). In the **driver's primary
  dispatcher**, the fixed re-extraction (`K3_EXTRACTION_FIXED.md`)
  counts **5,007 unique K3 values** across **9,191** handlers; the
  earlier extraction in `VMP_K3_OPCODE_FREQUENCY.md` counted **4,877**
  across 9,064. ~500 manually interpreted; the rest behaviourally
  labelled. b.dll and a.dll K3 counts have not been separately
  extracted (cross-binary extrapolation not claimed).
  See [`./49_vmp_themida_coverage_map.md`](./49_vmp_themida_coverage_map.md).
- **Murmur fmix64 dispatch** — the pinned-build driver resolves ~every
  ntoskrnl API at runtime via a custom hash-dispatch table keyed on Murmur
  fmix64 (constant `0xFF51AFD7ED558CCD`), with **1,176** call sites
  (`ARCHITECTURAL_FACTS.md` §1). The user-mode scanner `b.dll` uses a
  parallel splitmix64-m2 scheme (constant `0x94D049BB133111EB`),
  **1,973 call sites**. A byte-scan of the pinned
  `binaries/… EasyAntiCheat_EOS.dll` for the little-endian high-32 bits
  of the constant (`BB 49 D0 94`) finds **1,973 occurrences** across the
  whole file. The full little-endian 8-byte
  pattern `EB 11 31 33 BB 49 D0 94` does not appear anywhere in the file
  (0 occurrences), because the constant is **split-loaded /
  const-folded** across two half-register loads at each dispatch site —
  consistent with the corpus dossier `BDLL_SSN_CONSTFOLD_RESOLVED.md`.
  This matches `EAC_FINAL_DOSSIER.md` and
  `./30_usermode_module_layout.md` usage of **1,973** sites.
  (`ARCHITECTURAL_FACTS.md §2` states 1,390 — the lower number counts a
  narrower subset; the byte-scan finds 1,973.) **[byte]**
- **`Global\EasyAntiCheat_EOSBin`** — the 96 MiB named section used to
  deliver the driver image from user-mode to the kernel loader at startup.
  Driver bytes sit at offset `+0x1C`; magic check
  `*(DWORD*)mapped XOR r15d == 0x9B9BDCD5`. Primary IPC artefact for the
  svc ↔ driver handshake path.
- **Anti-Cheat Integrity CA / CA1 / CA10** — the two-tier private PKI.
  **CA** (exact CN pending byte-anchor; upstream analysis renders the
  string as `CA11`, which is a parser artifact — the byte after the
  CN encoding is `0x31`) is the root (SPKI SHA-256 hash-pinned, not
  shipped as a full cert); **CA1** (canonical CN
  `Anti-Cheat Integrity Intermediate CA1`) and **CA10** are the
  role-segregated intermediates. CA1 is embedded byte-identical in
  `a.dll:0xf4d50` and `b.dll:0x2f46c0`. Older corpus references to
  "CA11" refer to the CA root; see `docs/19_driver_signature_and_cert_chain.md`
  for the full ASN.1-adjacency explanation.

### User-mode-layer terms

- **EasyAntiCheat_x64.dll** — the historical name for the user-mode module
  loaded into the game's address space. On the pinned Nov 2026 Fortnite
  build, see the `a.dll` / `b.dll` / `eac_usermode stub` entries below.
- **FortniteClient-Win64-Shipping_EAC.exe** — the generic/pre-EOS name for
  the EAC-wrapped Fortnite shipping executable. On the pinned Nov 2026
  Fortnite build this is **`FortniteClient-Win64-Shipping_EAC_EOS.exe`** —
  the bootstrap launcher (x64, 5,210,040 bytes). It performs an integrity
  handshake with the service before transferring control to
  `FortniteClient-Win64-Shipping.exe` (the UE5 game process).
- **a.dll** — shorthand used throughout the documentation set for
  `EasyAntiCheat.packed (1).dll` (x64, 36,403,128 bytes). Loaded into the
  game process by the launcher; VMProtect-guarded; runs pre-flight checks
  and manual-maps `b.dll`.
- **b.dll** — shorthand for `EasyAntiCheat_EOS.dll` (x64,
  24,245,760 bytes). Manual-mapped by `a.dll` into the game process; **no
  IAT**, **no TLS directory**; uses PEB-walk hash resolution
  (splitmix64-m2 seed `0x94D049BB133111EB`, ~1,973 call sites) and
  106 direct `syscall` instructions so it does not depend on `ntdll`
  stubs that may be user-mode-hooked.
- **eac_usermode stub** — the 21,432-byte x64 DLL dropped to
  `C:\Windows\System32\eac_usermode_<13-digit>.dll` (basename rotates,
  content does not). Loaded into the game process; on
  `DLL_PROCESS_ATTACH` inline-hooks 8 `Nt*VirtualMemory` APIs across
  every module in the PEB loader list. See
  [`./31_usermode_hooks.md`](./31_usermode_hooks.md).
- **svc** — shorthand for `EasyAntiCheat_EOS.exe` (**i386**,
  1,041,336 bytes). The LocalSystem service broker; sits outside the
  game process, brokers kernel ↔ user traffic (named section
  `Global\EasyAntiCheat_EOSBin` with driver image at offset `0x1C` and
  magic check `*(DWORD*)mapped XOR r15d == 0x9B9BDCD5`), drains driver
  IOCTL results, and POSTs telemetry over libcurl + Schannel.
- **Easy Services** — generic name for the service component; on this
  build the implementation is `svc` above.
- **EOS SDK** — Epic Online Services SDK, shipped as
  `EOSSDK-Win64-Shipping.dll` (x64, 47,839,632 bytes) in the pinned
  build. Sits alongside EAC in the game process; exposes 55-57
  `EOS_AntiCheat*` exports; the `EOS_AntiCheatClient` vtable hangs off
  `EOS_Platform` slot `0xe0` (client) / `0xe8` (server).
- **`launcher_error.error_*`** — the 62-entry byte-verified string
  family emitted by the launcher when a pre-flight environment check
  refuses to launch (debugger, kernel modified, DSE off, blacklisted
  driver, conflicting AC, etc.). **A launch refusal is not a ban** —
  see [`./41_ban_taxonomy.md`](./41_ban_taxonomy.md).
- **DataRouter** — Epic's telemetry ingest endpoint family; the
  user-agent string `Service/1.5.9` and libcurl+Schannel TLS pinning
  are byte-verified in the service binary. See
  [`./39_telemetry_channel.md`](./39_telemetry_channel.md).

### EOS Anti-Cheat enum terms

- **`EOS_EAntiCheatCommonClientActionReason`** — the EOS SDK enum
  carried in client-action callbacks; members cited across docs as
  `EOS_ACCCAR_*` (e.g. `EOS_ACCCAR_ClientViolation`,
  `EOS_ACCCAR_BackendViolation`, `EOS_ACCCAR_PermanentBanned`). Full
  11-member table with integer values is byte-carved from the pinned
  EOSSDK binary in `BAN_PAYLOAD_CARVE.md` §6 and reproduced in
  [`./41_ban_taxonomy.md`](./41_ban_taxonomy.md) **[byte]**. Companion
  enum **`EOS_EAntiCheatCommonClientAction`** has two members
  (`Invalid`, `RemovePlayer`) per the same carve.

### Network / backend terms

- **Verdict pipeline** — Epic-side ingestion that consolidates client reports
  into a ban / shadow / allow decision.
- **HWID ban** — Hardware-ID based ban using the client fingerprint set
  described in `./42_hwid_fingerprinting.md`.
- **Shadow ban** — matchmaking segmentation that silently pools flagged
  accounts.

### Evidence tiers

Applies across the 00-45 corpus:

- **`[byte]`** — claim is verified against the pinned sample bytes in this
  folder (see `BINARIES_PIN_MANIFEST.md`).
- **`[emu]`** — observed via emulation / lifting (e.g. VMProtect lifters).
- **`[dyn]`** — observed by dynamic execution (debugger load, probe, etc.).
- **`[inf]`** — inferred from strong byte-adjacent evidence but not itself
  byte-matched.
- **`[ext]`** — external / public-research claim; not verified against the
  pinned sample.
- **`[verify]`** — flag appended when a claim was deliberately not
  re-checked (deep URLs, enum names, etc.).

### Terms deliberately not used

- "Rootkit." Historical write-ups use it for EAC itself; it is a load pattern,
  not the right descriptor. Use "kernel driver" or "kernel module."
- "Cheat engine" to mean any memory-editor. Reserve for the specific tool;
  use "memory editor" generically.

## Detection Vectors

Glossary terms appear in every downstream detection-vector section; terms added
to other docs should be defined here so cross-document references stay
resolvable.

## Known Bypass Surface (historical/public)

See [`./23_historical_bypass_surface_kernel.md`](./23_historical_bypass_surface_kernel.md)
and `./44_historical_bypass_surface_usermode.md`. This glossary only hosts the
labels those docs cite.

## References

- Microsoft Docs — `ObRegisterCallbacks`, `PsSetCreateProcessNotifyRoutineEx`,
  `CmRegisterCallbackEx`, `MmCopyMemory`.
- Microsoft — "Device Guard and Credential Guard hardware readiness tool"
  (VBS / HVCI background).
- Intel SDM Vol. 3A — SMEP/SMAP/CET definitions.
- Alex Ionescu, "PatchGuard: Reverse Engineering" write-up series.
- UnknownCheats — EAC subforum (general reference, individual threads cited in
  topical docs).
