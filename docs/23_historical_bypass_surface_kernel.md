---
title: Historical / Public Bypass Surface (Kernel)
layer: kernel
last_updated: 2026-12-05
---
# Historical / Public Bypass Surface (Kernel)

## Overview

This doc catalogues the kernel-side bypass categories that have appeared
in public research and forum discussion over the lifetime of EAC's
deployment on Fortnite, with category, era, status (open / closed /
partial), and the EAC counter for each.

## Internals

### 1. Classic DSE flip (`g_CiOptions` patch)

- **Era:** 2008-2018 (pre-HVCI).
- **Mechanism:** Signed driver exposes an RW primitive; attacker flips
  the `g_CiOptions` byte inside `ci.dll` to bypass DSE, then loads any
  unsigned driver.
- **Status:** Closed on HVCI boxes (VTL1 gates the policy). Open on
  non-HVCI consumer Windows.
- **EAC counter:** `g_CiOptions` runtime read; cross-check against
  initial value. HVCI posture is itself weight.
- **See:** [`./15_dse_hvci_vbs.md`](./15_dse_hvci_vbs.md).

### 2. SSDT / IDT inline hooks

- **Era:** pre-Windows 7 x64 (effectively dead on x64 since 2008).
- **Mechanism:** Classic Vista-era rootkit. Hook `NtOpenProcess` etc.
- **Status:** Killed by PatchGuard.
- **EAC counter:** None needed — PatchGuard BSODs.
- **See:** [`./17_patchguard_interaction.md`](./17_patchguard_interaction.md).

### 3. DKOM unlink of callbacks

- **Era:** 2010-2019.
- **Mechanism:** DKOM-unlink EAC's entries in
  `PspCreateProcessNotifyRoutine`, `PspLoadImageNotifyRoutine`, etc.
- **Status:** PatchGuard covers the modified arrays on some builds;
  EAC's own callback walker (see
  [`./12_kernel_callbacks.md`](./12_kernel_callbacks.md)) catches the
  rest.
- **EAC counter:** Callback-table walker + cross-check against expected
  entries.

### 4. Manually-mapped kernel driver

- **Era:** 2015-present.
- **Mechanism:** Use a signed driver's RW primitive to allocate
  non-paged pool, copy a cheat driver's `.text` into it, patch imports,
  jump to its "entry." No image-load callback fires.
- **Status:** Open on well-crafted variants. One of the most durable
  bypass categories.
- **EAC counter:** Big-pool scan, VAD/PTE cross-check, signed-driver
  revocation list (because the staging driver is still visible), plus
  cross-correlation with user-mode signals from companion docs.

### 5. BYOVD — IOCTL abuse

- **Era:** 2015-present.
- **Mechanism:** Load a WHQL-signed vulnerable driver (Gigabyte GDRV,
  iQVW64, Phymem, Zemana, Dell dbutil, etc.) and use its IOCTL as a
  physical-memory RW primitive without needing to disable DSE.
- **Status:** Partially closed by Microsoft's recommended driver
  blocklist on Windows 11 S / Windows 11 + "Memory Integrity." Open on
  other configurations.
- **EAC counter:** Image-load observation + revocation list;
  see [`./19_driver_signature_and_cert_chain.md`](./19_driver_signature_and_cert_chain.md)
  and [`./20_physical_memory_paths.md`](./20_physical_memory_paths.md).

### 6. KPP (PatchGuard) suppression

- **Era:** 2007-2013 primarily (Skywing, Uninformed Vol. 3).
- **Mechanism:** Locate PatchGuard's deferred DPCs / timers and
  un-queue them so KPP never fires.
- **Status:** Repeatedly re-architected by Microsoft; current public
  suppression methods are old and partial.
- **EAC counter:** Does not suppress KPP itself, but relies on the
  cross-fleet absence of KPP-triggered events for a specific user as a
  secondary signal.

### 7. Hypervisor-based stealth (type-1.5)

- **Era:** 2016-present.
- **Mechanism:** Thin cheat hypervisor that EPT-remaps game pages or
  shadows memory reads. Cheat reads via its own HV, EAC reads "clean"
  memory.
- **Status:** Open on well-crafted custom HVs; not trivial to build.
- **EAC counter:** [`./16_hypervisor_detection.md`](./16_hypervisor_detection.md)
  + timing checks in
  [`./18_timing_and_tsc_checks.md`](./18_timing_and_tsc_checks.md).

### 8. DMA cheating (PCIe / FPGA / Thunderbolt)

- **Era:** 2016-present.
- **Mechanism:** Hardware device on the PCIe bus performs memory reads.
  Cursor/input via a separate device.
- **Status:** Host-side detection is inherently limited; mitigations
  are IOMMU / Kernel DMA Protection + cross-correlation with
  input-side signals (see companion docs).
- **EAC counter:** Posture flagging (DMA protection off),
  cross-correlation with `./33_input_device_integrity.md` /
  `./34_overlay_and_window_detection.md`, plus partially-public
  heuristics around novel PCIe device enumeration.

### 9. Handle brokers

- **Era:** 2015-2020.
- **Mechanism:** Use a signed driver to open a handle to Fortnite in
  kernel, duplicate to user-mode. Duplicate transits the pre-op
  callback → stripped. Variants tried kernel-DKOM into the handle
  table instead.
- **Status:** Closed in practice; see
  [`./13_handle_stripping.md`](./13_handle_stripping.md).

### 10. Driver downgrade / `ci.dll` downgrade

- **Era:** 2018-2020.
- **Mechanism:** Boot with an older `ci.dll` whose policy is laxer.
- **Status:** Closed by Secure Boot revocation list on current builds.
- **EAC counter:** `ci.dll` version/hash recorded as posture.

### 11. Pre-EAC resident cheat driver

- **Era:** 2015-present (recurring).
- **Mechanism:** Load the cheat driver at system boot (persistence
  service, WHQL-signed shell, etc.). EAC loads after and misses the
  image-load callback.
- **Status:** Partially closed by `PsLoadedModuleList` walk at EAC
  `DriverEntry`.
- **EAC counter:** Initial module-list sweep + authenticode hash
  checks on everything already resident; see
  [`./22_kernel_module_integrity.md`](./22_kernel_module_integrity.md).

### 12. Virtualised shadow stack / CET bypasses

- **Era:** 2022-present.
- **Mechanism:** Edge-case primitives built on CET-adjacent weaknesses
  to gain kernel code exec without triggering standard detection.
- **Status:** CVE-tracked; largely out of hobbyist reach.
- **EAC counter:** Patch posture + kernel integrity scans; EAC itself
  is built CET-compatible and HVCI-compatible.

## Detection Vectors

Per category above. The common theme: EAC's bias is "record, correlate,
decide at the backend" rather than "block in the kernel." The reasons
are stability (false positives in kernel action = BSODs) and
anti-signal-leak (blocking tells the cheat it was seen).

## Known Bypass Surface (historical/public)

The open categories circa 2024-2026:

- Well-crafted manual-map kernel drivers (category 4).
- Well-tuned custom hypervisors (category 7).
- DMA cheats on hosts without IOMMU (category 8).
- Novel BYOVD drivers added to the block list only post-use
  (category 5, tail).

Everything else is either closed in practice or has strong, cheap
signals that end in a ban.

## References

- *Uninformed Journal*, Vol. 3 Article 3 — Skywing, "Bypassing
  PatchGuard on Windows x64" (category 6).
  <https://uninformed.org/?v=3&a=3>
- Microsoft — Recommended driver block rules (category 5).
  <https://learn.microsoft.com/windows/security/threat-protection/windows-defender-application-control/microsoft-recommended-driver-block-rules>
- Alex Ionescu — hypervisor + secure-kernel talk archive (category 7
  and adjacent). Specific titles cited in companion docs:
  "Battle of SKM and IUM" (BlackHat 2015), "Advancing the State of
  UEFI Boot Kits" (OffensiveCon 2018), "Next Gen Windows Security —
  Secure Launch, SGRM, CET" (ISA 2018), "DKOM 3.0 — Hiding and Hooking
  with Windows Extension Hosts" (Infiltrate 2019), "Bringing Call
  Gates Back" (blog, 2017-08). Archive root:
  <https://www.alex-ionescu.com/> / <http://publications.alex-ionescu.com/>.
- Ulf Frisk — PCILeech / MemProcFS (category 8).
  <https://github.com/ufrisk/pcileech> ·
  <https://github.com/ufrisk/MemProcFS>
- vmcall, "CVEAC-2020: Bypassing EasyAntiCheat integrity checks"
  (secret.club, 2020-04-08) — EAC-specific ObCallback-side bypass
  + integrity-check write-up:
  <https://secret.club/2020/04/08/eac_integrity_check_bypass.html>
- drew, "Hiding execution of unsigned code in system threads"
  (secret.club, 2021-01-12) — category-4 (manual-map) counter write-up:
  <https://secret.club/2021/01/12/callout.html>
- vmcall, "Hypervisors for Memory Introspection and Reverse
  Engineering" (secret.club, 2025-06-02) — category-7 (custom-HV
  stealth) current public work:
  <https://secret.club/2025/06/02/hypervisors-for-memory-introspection-and-reverse-engineering.html>
- jrmillin / vmcall, "Why anti-cheat software utilize kernel drivers"
  (secret.club, 2020-04-17) — category-8 (DMA) background:
  <https://secret.club/2020/04/17/kernel-anticheats.html>
- vmcall, "Bypassing kernel function pointer integrity checks"
  (secret.club, 2019-11-06) — category-adjacent kernel-code-alignment
  / blind-integrity-check write-up:
  <https://secret.club/2019/11/06/kernel-code-alignment.html>
- UnknownCheats — EAC and kernel-cheat subforums (indexed at
  [`./45_references_and_sources.md`](./45_references_and_sources.md)).
- `loldrivers.io` — vulnerable-driver index (category 5).
