---
title: PatchGuard Interaction
layer: kernel
last_updated: 2026-12-05
---
# PatchGuard Interaction

## Overview

PatchGuard (Kernel Patch Protection, KPP) is Microsoft's defence against
modification of a short list of critical kernel structures on x64. It
runs on a randomised, deferred schedule and BSODs the box
(BugCheck 0x109, `CRITICAL_STRUCTURE_CORRUPTION`) when it detects a
tampered structure. EAC does not depend on PatchGuard and does not
disable or extend it — but it cohabits with it and benefits from it.
This doc covers the cohabitation surface.

## Internals

### What PatchGuard protects (relevant subset)

- SSDT / shadow SSDT (`KiServiceTable`, `KeServiceDescriptorTable`).
- IDT.
- GDT.
- `MSR_LSTAR` (SYSCALL target).
- `KdpStub` / `KdInitSystem` region.
- Various hot export functions (`NtCreateFile`, `NtClose`, etc.) in
  `ntoskrnl`'s `.text`.
- `ObTypeIndexTable`.
- `PsInvertedFunctionTable`.

### Where EAC overlaps

- EAC uses **documented** callbacks, which PatchGuard does not consider
  "tampering." See [`./12_kernel_callbacks.md`](./12_kernel_callbacks.md).
- EAC does **not** inline-hook `NtCreateFile` or other hot APIs (doing
  so would guarantee a BSOD within one PatchGuard interval).
- EAC may read protected regions for its own scans but never modify
  them.

### Benefits EAC gets for free

A cheat that attempts the classic playbook — SSDT patching, IDT patching,
LSTAR swap — gets BSOD'd by PatchGuard within seconds-to-minutes. From
EAC's perspective, PatchGuard is a cheap "any cheat using 2008-vintage
techniques will crash itself" filter.

### Where cheats attack PatchGuard (and EAC watches)

Cheats historically responded to PatchGuard in three ways:

1. **Avoid.** Do not modify protected regions. Instead use less-protected
   structures (callback lists, hot patches on non-protected drivers, hooks
   on non-core modules). EAC's callback-table scans (see
   [`./12_kernel_callbacks.md`](./12_kernel_callbacks.md)) cover a large
   part of this.
2. **Suppress.** Find PatchGuard's deferred DPCs / Timer DPCs in
   `KiTimerTableListHead` and un-queue them. Historical research
   (Uninformed journal etc.) documents multiple suppression variants.
   EAC cannot block suppression directly, but a system that is
   observable-PatchGuard-off while a kernel cheat is loaded is
   observable: no `CRITICAL_STRUCTURE_CORRUPTION` BSODs across the
   fleet for a user whose posture suggests kernel cheat → anomalous.
3. **Race.** Hook, do the read, unhook before PatchGuard runs. Extremely
   fragile.

### EAC posture signals related to KPP

- A kernel module modifying `PspCfgCheckRoutine` tables, context-swap
  callback lists, or similar KPP-adjacent but KPP-unprotected targets —
  caught by EAC's own callback walker.
- Suspiciously long intervals with no PatchGuard-triggered BSOD on a
  fleet-wide basis for a suspected-cheat user — backend correlation.

## EAC's own non-KPP self-protection

EAC does not suppress PatchGuard and does not rely on it.
Its own tamper-detection surfaces are:

- **Self-hash of driver `.text` baseline** (step 1 of DriverEntry self-checks
  in [`./11_driver_load_and_init.md`](./11_driver_load_and_init.md)).
- **Callback-table walker** on `PspCreateProcessNotifyRoutine` /
  `PspLoadImageNotifyRoutine` / `PspCreateThreadNotifyRoutine`
  (periodic, byte-source `EAC_MASTER_DOSSIER.md §14`).
- **VMProtect handler fingerprinting** — see
  [`./49_vmp_themida_coverage_map.md`](./49_vmp_themida_coverage_map.md)
  for the 18,844-VMENTER-site inventory + the 100%-unique-seed
  property that turns any handler-splice attempt into a mismatch.
- **Per-callback context slot sanity** — the 14-slot context table
  (see [`./29_per_thread_context_table.md`](./29_per_thread_context_table.md))
  carries verifier bits that cross-callback inconsistencies trip.

Even a successful KPP bypass does not evade EAC's protected surface:
the driver detects the tamper via its own loop and reports to the
backend regardless of whether KPP fires.

## Detection Vectors

- Any live kernel hook on a non-EAC module that is NOT tripping PatchGuard
  is only possible via either (a) a non-KPP-protected target, or (b) KPP
  suppression. (a) is caught locally; (b) is caught by the absence of
  expected KPP-triggered events.
- Attempts to resolve PatchGuard's own structures from EAC are notable in
  their own right; EAC deliberately avoids PatchGuard-internal symbols so
  that its memory reads do not tickle KPP during a check.

## Known Bypass Surface (historical/public)

- **DPC-based KPP suppression** — Uninformed Journal Vol. 3, "Bypassing
  PatchGuard on Windows x64." Historical, closed by per-version
  re-architecture of KPP's deferred execution over the years.
- **Timer-based KPP suppression** — later refinement, still historical.
- **HVCI as a PatchGuard replacement** — not a bypass; complements KPP.
  With HVCI on, VTL1 gates the structure writes before KPP ever has to
  react.

## References

- Microsoft — Kernel Patch Protection FAQ (archived technet /
  learn.microsoft.com).
- *Uninformed Journal*, Vol. 3 Article 3 — Skywing, "Bypassing
  PatchGuard on Windows x64."
  <https://uninformed.org/?v=3&a=3>
- Alex Ionescu, "Bringing Call Gates Back" (alex-ionescu.com,
  2017-08) — documents (in the mitigations section) PatchGuard's
  Windows 10 Anniversary Update LDTR-register check (non-zero LDTR
  → bugcheck): <https://www.alex-ionescu.com/2017/08/>
- Alex Ionescu, "DKOM 3.0 — Hiding and Hooking with Windows
  Extension Hosts" (Infiltrate 2019) — PatchGuard-unprotected
  extension-host surface that modern rootkits / cheat drivers lean
  on:
  <http://publications.alex-ionescu.com/Infiltrate/Infiltrate%202019%20-%20DKOM%2030%20-%20Hiding%20and%20Hooking%20with%20Windows%20Extension%20Hosts.pdf>
- Skywing, "PatchGuard Reloaded: A Brief Analysis of PatchGuard
  Version 3" (*Uninformed Journal* Vol. 8 Article 5, September
  2007): <https://uninformed.org/?a=5&t=pdf&v=8>
- Windows Internals (7th ed.) — Security, PatchGuard section.
- UnknownCheats — KPP-era discussions (indexed at
  [`./45_references_and_sources.md`](./45_references_and_sources.md)).
