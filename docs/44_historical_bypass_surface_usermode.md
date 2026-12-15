---
title: Historical Bypass Surface (User-Mode)
layer: user
status: final
last_updated: 2026-12-05
---

# Historical Bypass Surface (User-Mode)

## Overview

Consolidated historical catalog of **publicly documented** user-mode bypass
classes against EAC (with Fortnite context where public). Sourced from
public research; the local byte-verified corpus is cited where it proves or
refutes a class for the pinned build. Kernel-side history is in
[./23_historical_bypass_surface_kernel.md](./23_historical_bypass_surface_kernel.md);
this file covers the user-mode half. Lists classes, mechanisms, and the
counter that defeated each.

## Internals

### A. Injection and mapping classes

| Era | Class | Mechanism (conceptual) | Counter / status |
|---|---|---|---|
| pre-2018 → | DLL injection (LoadLibrary, APC, hijacked threads) | foreign module in game process | loader-list census + module inventory; dead against modern builds **[byte]** (census machinery: [./30](./30_usermode_module_layout.md), [./32](./32_process_environment_scans.md)) |
| 2018 → | Manual mapping | no loader-list entry, self-relocated image | hash scans not keyed to loader list; thread-start and VAD anomalies; degraded but persistent class **[ext]** |
| 2019 → | Process hollowing of whitelisted names | name-trust abuse | hash-matched names + module sig verify **[byte]** (`DETECTION_module_sig_verify.md`) |
| 2020 → | Code cave / thread hijack in signed modules | borrow a trusted module's pages | MEM_HASH_SCAN over code sections **[emu]** (`_ALL_CHAINS_ANTICHEAT_PURPOSE_FINAL.md`) |

### B. Hook-evasion classes

| Class | Mechanism | Counter |
|---|---|---|
| Direct syscalls (SysWhispers lineage, 2019+) | resolve SSNs, invoke `syscall` directly, skip hooked ntdll stubs | EAC's own scanner already uses **106 direct syscalls** — it does not trust user ntdll either; thread-context inspection is hook-independent **[byte]** (`BDLL_SYSCALLS.md`) |
| ntdll remapping (fresh copy from disk) | call exports of a second, unhooked mapping | behavioral/thread checks survive; scan targets are not copy-specific **[ext]** |
| Unhooking / restoring stub bytes | revert the eac_usermode hooks ([./31](./31_usermode_hooks.md)) | hash scans re-read the same bytes; stub detach path is flag-guarded **[byte]** |
| Hardware breakpoints / VEH-only tooling | no byte patches at all | debug-register and VEH-chain scrutiny **[ext]**; int3/anti-debug instruction checks **[byte/capa]** (`CAPA_FINDINGS.md`) |

### C. Handle and access classes

| Class | Mechanism | Counter |
|---|---|---|
| OpenProcess + RPM/WPM from usermode tool | classic external cheat | Ob callback registration exists, but current-build access-mask effects are unresolved: entry-identity and identity-transform claims were rejected by `extract/probe_ob_preop.py`; neither stripping nor identity transformation is asserted (`OBJECT_CALLBACK_EVIDENCE_BOUNDARY.md`) |
| Abusing existing open handles (lsass/prompt classes) | steal a handle someone else opened | kernel handle-table auditing **[ext]** |
| Split I/O across processes (proxy reader) | reader in one proc, logic in another | cross-process correlation; window/overlay census ([./34](./34_overlay_and_window_detection.md)) **[ext]** |

### D. Identity and telemetry classes

| Class | Mechanism | Counter |
|---|---|---|
| Telemetry blocking (firewall/hosts) | starve DataRouter | heartbeat absence is itself actionable **[ext]** ([./39](./39_telemetry_channel.md)) |
| MITM with forced-trust CA | read the channel | libcurl pinning (pin support **[byte]**; pins not plaintext) (`SVC_LIBCURL_PIN_ANALYSIS.md`) |
| Event replay | resend canned clean events | session nonces + attestation binding **[inf/ext]** |
| HWID rotation after ban | spoof serials | multi-anchor composite + TPM attestation **[byte]** (machinery) ([./42](./42_hwid_fingerprinting.md)) |

### E. Session/protocol classes

| Class | Mechanism | Counter |
|---|---|---|
| Callback neutering | stub integrity-violation callbacks | backend heartbeat/verdict independence ([./40](./40_backend_verdict_pipeline.md)) **[ext]** |
| Fake EOS_AntiCheatClient session | reimplement the interface | server-side `AddNotifyClientActionRequired` + message protection **[byte]** (API surface) **[ext]** (attacks) |
| Launch-parameter/config tampering | alter Settings.json / args | module sig verify + backend config validation **[byte]** (`DETECTION_module_sig_verify.md`) |

### F. Environment classes

| Class | Mechanism | Counter |
|---|---|---|
| Debugger stealth plugins (ScyllaHide class) | patch PEB/heap flags, hook NtQueryInformationProcess | re-reads from kernel side; timing checks ([./18_timing_and_tsc_checks.md](./18_timing_and_tsc_checks.md)) **[ext]** |
| VM/sandbox analysis | run under hypervisor | Xen/QEMU/VBox strings **[byte]**, CPUID/TSC classes **[byte]** ([./16_hypervisor_detection.md](./16_hypervisor_detection.md)) |
| Wine | run under Wine to dodge Windows checks | `wine_get_version` probe gates features silently **[byte]** (`WINE_DETECTION_FLOW.md`) |

## Detection Vectors

The counters above, consolidated: every historical class is answered by
one of (1) hash-scan integrity, (2) census (modules/processes/windows),
(3) kernel-reachable truth (callbacks, handles, thread context), (4)
server-side correlation independent of the client. The
long-term public trend is migration to **kernel/DMA and hardware
man-in-the-middle** precisely because classes A–F are squeezed.

## Known Bypass Surface (historical/public)

The currently-discussed public end-state (conceptual): hypervisor-based
tooling (EPT hooks with no in-guest bytes modified), DMA read/write from a
second device, and hardware input relays. Each is documented in the lead's
kernel set ([./20_physical_memory_paths.md](./20_physical_memory_paths.md),
[./23_historical_bypass_surface_kernel.md](./23_historical_bypass_surface_kernel.md))
and in [./16_hypervisor_detection.md](./16_hypervisor_detection.md) —
their counters are kernel/backend, which is why this user-mode history
"ends" there. **[ext]**

## References

- Local corpus (byte-verified): `CORRECTIONS.md` §4,
  `BDLL_SYSCALLS.md`, `DETECTION_module_sig_verify.md`,
  `SVC_LIBCURL_PIN_ANALYSIS.md`, `WINE_DETECTION_FLOW.md`,
  `CAPA_FINDINGS.md`, `_ALL_CHAINS_ANTICHEAT_PURPOSE_FINAL.md`,
  `BYPASS_POC_CORPUS_INDEX.md` (local index of public PoC material)
- Local public-research archives: `fortnite-ac-reversal-main/`,
  `more ac/eac-eos-fortnite-analysis-main_[unknowncheats.me]_`
- Cross-links: every per-topic doc 30–42; kernel counterparts
  [./23_historical_bypass_surface_kernel.md](./23_historical_bypass_surface_kernel.md)
- Public: SysWhispers (jthuraisamy/SysWhispers, GitHub); ScyllaHide
  (x64dbg/ScyllaHide, GitHub); UnknownCheats anti-cheat subforum
  <https://www.unknowncheats.me/forum/anti-cheat-bypass/>
