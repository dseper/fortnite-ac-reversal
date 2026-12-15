---
title: Kernel Callbacks
layer: kernel
last_updated: 2026-12-05
---
# Kernel Callbacks

## Overview

The pinned-build driver `EasyAntiCheat_EOS.sys` (pre-EOS title name:
`EasyAntiCheat.sys`, used here only as history) sits on the documented
Windows notification-callback surface rather than hooking SSDT entries.
This document catalogues which callbacks it uses, what it does from
each, and what the behavioural signature of each looks like. SSDT /
inline-hook details belong to the historical bypass doc.

**Build-specific note.** Object-callback registration is documented, but
access-mask effects are unresolved. The old pre/post entry identities and the
identity-transform claim were rejected by the 37/37-check audit in
`extract/probe_ob_preop.py`. Neither stripping nor identity transformation is
asserted for this build. See `OBJECT_CALLBACK_EVIDENCE_BOUNDARY.md`; handle-strip
language below is the generic public model, not verified behavior.

## Internals

### Callbacks in use (byte-verified for the pinned build)

Callback suite from `ARCHITECTURAL_FACTS.md` §10 /
`EAC_MASTER_DOSSIER.md` §introduction. Object-callback mask effects remain
unresolved after the old entry identities were rejected; see
`OBJECT_CALLBACK_EVIDENCE_BOUNDARY.md`.

| Callback                                   | Registered via                            | Purpose on this build                                      |
|--------------------------------------------|-------------------------------------------|------------------------------------------------------------|
| Process create / exit                      | `PsSetCreateProcessNotifyRoutineEx`       | See every spawn/exit system-wide **[byte]**                |
| Thread create / exit                       | `PsSetCreateThreadNotifyRoutine`          | PID/TID/Create callback dataflow; classification unresolved **[controlled]** |
| Image load                                 | `PsSetLoadImageNotifyRoutine`             | Watch every user-mode + kernel-mode image load **[byte]**  |
| Object pre/post operation ×2               | `ObRegisterCallbacks` on `PsProcessType` + `PsThreadType`, **altitude 327530** | Registration documented; access-mask effect and old entry identities unverified **[controlled]** |
| Registry                                   | `CmRegisterCallbackEx`                    | Old entry label rejected; metadata gates verified, live dispatch/watchlist unresolved **[controlled]** |
| Minifilter                                 | `FltRegisterFilter`                       | File filter — `FileInformationClass` `{10, 11, 65, 72}`, 8 MiB section-sync cap, 41-entry extension table **[byte]**. This is why `FLTMGR.SYS!FltRegisterFilter` is the driver's only import. |
| Bugcheck reason ×2                         | `KeRegisterBugCheckReasonCallback`        | Old entry labels rejected; flush/secondary-dump behavior unresolved **[static]** |
| Debug print                                | `DbgPrint` callback                       | `DbgPrint` output callback **[byte]** |
| System-time change                         | `ExRegisterCallback` on `\Callback\SetSystemTime` | Catch coarse time tampering **[inf]** (public-model class, not isolated in the corpus for this build) |
| Power state                                | `PoRegisterPowerSettingCallback`          | Reconcile scan-worker state across sleep/resume **[inf]** (same caveat) |

The driver additionally maintains a **14-slot per-thread private
callback-context table** (0x78 bytes/slot) that centralises per-thread
detection state across these callbacks (`ARCHITECTURAL_FACTS.md` §10;
`EAC_MASTER_DOSSIER.md` §introduction). **[byte]**

### Process create — `PsSetCreateProcessNotifyRoutineEx`

The LiveKD callback walk identifies the protected process-notify entry at
RVA `0x136B3D`, which jumps to fresh VMENTER `0x140491BCA`. WDK verifies the
three-argument Ex ABI. Controlled create/exit execution passes 35/35 checks:

- Both paths consume ProcessId and reach 69 outer VM steps.
- Create-only `0x140104F26` adds 17; common `0x1401328C2` adds 17 to both;
  exit-only `0x14018A71C` adds 21 and `0x14017232B` adds 11.
- All write frame anchor `0x140377D18` and resume. Create totals 100 operations;
  exit totals 101. Neither writes arguments or reads image path/command line.
- Other bridges remain unresolved.

The image-path/game/watchlist claims are not byte-proven. See
`PROCESS_NOTIFY_CALLBACK_CURRENT.md`. The native VAs `0x14006787C`,
`0x140067F68`, and `0x1400684C6` are not valid callback entries: the first
two are mid-instruction and the third is inside a four-argument helper.

### Thread create/exit — `PsSetCreateThreadNotifyRoutine`

The protected thread-notify entry is RVA `0x137315` → VMENTER `0x140444F37`.
`extract/probe_thread_notify.py` passes 74/74 controlled checks across user,
PID-zero, create/exit, and alternate-TID cases. Every case completes 37 outer
VM steps with no argument-memory accesses:

- Create takes 71 operations; exit takes 78 and adds a second shared-bridge
  call. PID zero does not alter the bounded target shape.
- Helper `0x140190570` executes nested with caller state, adds 23 classified
  operations, writes frame anchor `0x140377D18`, and returns zero.
- PID still reaches an unresolved process lookup; TID reaches an unresolved
  thread lookup. Remote-thread classification, reporting, blocking, and ban
  linkage remain unresolved. See `THREAD_NOTIFY_CALLBACK_CURRENT.md`.

Image behavior is documented separately in `IMAGE_NOTIFY_CALLBACK_CURRENT.md`.

### Object pre-operation callback

The old pre/post entry identities are rejected. `extract/probe_ob_preop.py`
passes 37/37 checks: early returns in the containing function violate the
pre-op status ABI, while full modeled create/duplicate paths leave operation
information and masks unchanged. Live registration was not reacquired, so
neither active stripping nor identity transformation is asserted. See
`OBJECT_CALLBACK_EVIDENCE_BOUNDARY.md`;
[`./13_handle_stripping.md`](./13_handle_stripping.md) retains the generic
public model only.

### Registry callback

Old label `0x140225088` is a mid-instruction artifact inside
`0x140224ADA..0x140225110`, not a callback entry.
`extract/probe_registry_candidate.py` passes 53/53 controlled checks:

- Valid Unicode input reads Buffer/Length/MaximumLength and reaches one native
  call without reading path text; null metadata stops earlier.
- The exact IRQL mask is `0x30F8034EAA055E60`; ordinary IRQL 2 proceeds,
  while an artificial `0x20` mask-bit case proves the early return.
- Live registration, the reported 11-helper dispatch, watched keys, recording,
  blocking, and verdicts remain unrecovered. See
  `REGISTRY_CALLBACK_EVIDENCE_BOUNDARY.md`.

### Image-load callback

The protected image-notify entry is RVA `0x13790A` → VMENTER `0x1403FA0F5`.
`extract/probe_image_notify.py` passes 136/136 controlled checks. All cases
complete 19 outer VM steps with zero unknown operations.

- `ProcessId == 0`, not path/SystemModeImage, selects the deep 204-operation
  kernel path; named nonzero-PID cases take 56 and null name takes 18.
- Shallow helper `0x140186640` adds 21 operations; deep helper `0x140180D51`
  adds 23. Both write frame anchor `0x140377D18`, return zero, and resume.
- Native helper `0x14002308A` returns the final path component in 16/16 cases.
- PE parsing, signer hashing, report emission, and BYOVD verdicts are not
  recovered.

See `IMAGE_NOTIFY_CALLBACK_CURRENT.md` for exact cases and model boundaries.

### Order and dependency notes

- Callbacks that need the global scan-worker state are registered **after**
  the worker starts, so a notification firing at register-time already has a
  valid queue to post to.
- The object callback is registered **first** so that even the first
  observed spawn has handle protection in place.

## Context-slot fan-out

The 14-slot per-thread private callback-context table (0x78 bytes/slot)
is not kernel-registered. It is invoked **from inside** every public
callback above as the centralized per-thread state carrier. Full
byte-anchored layout, publish primitive (`lock cmpxchg` into
`+0x4e8`), and interaction with the scan-worker reader are in
[`./29_per_thread_context_table.md`](./29_per_thread_context_table.md).

The per-callback slot-usage map at a glance:

| Callback (row above) | Slots consumed | Purpose |
|---|---|---|
| Process create / exit | 1–2 | Attach per-EPROCESS record on child slot |
| Thread create / exit | 2–4 | Stack-walk accumulation; bind shadow record |
| Image load | 5–7 | Module-provenance correlation |
| Ob pre/post ×2 | 8–9 | Handle-audit record linking |
| Registry (`CmRegisterCallbackEx`) | 10 | Per-helper policy evaluation (11 subkey helpers) |
| Minifilter (`FltRegisterFilter`) | 11–12 | Rename/link intercept; see [`./28_minifilter_extension_table.md`](./28_minifilter_extension_table.md) |
| Bugcheck ×2 | 13–14 | Flush + anti-dump staging |

Slot numbering above is representative, not byte-literal — the
14-slot table is keyed by a private sentinel pointer rather than
numeric index. The byte-literal row count (14) is from
`ARCHITECTURAL_FACTS.md §10`.

## Detection Vectors

- **Callback entry walk.** EAC periodically re-reads
  `PspCreateProcessNotifyRoutine` / `PspLoadImageNotifyRoutine` etc. and
  recomputes the expected pointer. A mismatch means someone unregistered
  or DKOM'd its callback entries.
- **Pre-op short-circuit.** If a handle to Fortnite is observed without
  having transited the object callback (verified by a per-handle magic
  value threaded through the posture structure), that is a strong
  tampering signal.
- **Callback object self-check.** EAC verifies its `CALLBACK_OBJECT` hasn't
  had its `SignalCount` zeroed or its function pointer swapped.

## Known Bypass Surface (historical/public)

- **DKOM unlink of `PspCreateProcessNotifyRoutine` entry.** Blocked by
  PatchGuard on a random interval; survived short-lived cheats. Several
  UC threads from the 2018-2020 era discuss it.
- **Spoofed callback target via inline hook on EAC's callback function.**
  Dies to DSE/HVCI on modern OS unless BYOVD is used.
- **Suspending the scan worker.** Covered in
  [`./14_memory_integrity_scans.md`](./14_memory_integrity_scans.md).

## References

- Local corpus: `CORRECTIONS.md` §4 and
  `OBJECT_CALLBACK_EVIDENCE_BOUNDARY.md` (old entry identities rejected;
  access-mask effects unresolved); `ARCHITECTURAL_FACTS.md`.
- Microsoft Docs — `PsSetCreateProcessNotifyRoutineEx`,
  `ObRegisterCallbacks`, `CmRegisterCallbackEx`,
  `PsSetLoadImageNotifyRoutine`.
  <https://learn.microsoft.com/windows-hardware/drivers/>
- Alex Ionescu — *Windows Internals* (7th ed.), kernel notification
  mechanics chapter.
- vmcall, "CVEAC-2020: Bypassing EasyAntiCheat integrity checks"
  (secret.club, 2020-04-08) — the public write-up on EAC's
  `ObRegisterCallbacks` pre-operation callback surface and the
  specific patch that re-enables handle creation:
  <https://secret.club/2020/04/08/eac_integrity_check_bypass.html>
- UnknownCheats — EAC subforum "callback walker" threads
  (index in [`./45_references_and_sources.md`](./45_references_and_sources.md)).
