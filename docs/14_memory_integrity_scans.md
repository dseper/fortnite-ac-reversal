---
title: Memory Integrity Scans
layer: kernel
last_updated: 2026-12-05
---
# Memory Integrity Scans

## Overview

A scan worker inside `EasyAntiCheat_EOS.sys` (pre-EOS title name:
`EasyAntiCheat.sys`, retained as historical label only) walks selected
virtual and physical memory ranges on a periodic cadence and records
hashes, anomalies, and "unexpected executable mappings" into the
posture blob that feeds the backend verdict pipeline. This doc
describes the scan surface, the walk mechanisms, and the detection
signals they produce.

## Internals

### Scan cadence

- A system worker thread runs at `PASSIVE_LEVEL`, wakes on a jittered
  periodic timer (nominal period in low-tens-of-seconds range, with a
  per-session random offset so cheats cannot align against a fixed phase).
- Additional scans are triggered by:
  - Image-load callbacks (post-load, walk the loaded range).
  - Handle-table changes on the game process.
  - Explicit launcher IOCTL (handshake and "deep scan" request).
  - Return-from-sleep power callback.

### Scan surfaces

1. **Game-process `.text`.** Snapshot the mapped image's code section,
   hash per page, compare against the authenticode-reference hash. Any
   write-detected page is flagged. Includes the in-process AC modules
   (`a.dll` = `EasyAntiCheat.packed (1).dll`, `b.dll` =
   `EasyAntiCheat_EOS.dll`, the `eac_usermode_<13-digit>.dll` hook
   stub — historical pre-EOS title name `EasyAntiCheat_x64.dll`, kept
   as label) and every module on a short "must not be hooked" list
   (ntdll, kernel32, user32 — hot APIs for cheat trampolines).
2. **Game-process VADs.** Walk `_MMVAD` tree of the Fortnite process,
   categorise each range by type (image / mapped-file / private / pagefile-
   backed), executable permission, and whether the range came from a
   trusted image load. Standalone `PAGE_EXECUTE_READWRITE` private ranges
   are a classic injected-shellcode shape.
3. **Kernel `_MODULE` list.** Walk `PsLoadedModuleList`, hash each
   driver's code section using the cached-at-load hash from
   [`./22_kernel_module_integrity.md`](./22_kernel_module_integrity.md),
   compare against the current in-memory bytes.
4. **Non-paged pool scans.** Opportunistic. Walk the big-pool allocation
   tracker (`MmBigPoolTable` + friends, resolved by pattern), looking
   for `PAGE_EXECUTE` non-paged allocations that do not correspond to
   any known driver image.
5. **Hardware breakpoint register inspection.** Each context-switched
   thread in the game has its DR0-3 / DR7 snapshotted periodically via
   `KeSetKernelRoutine` / APC — a classic trampoline using hardware
   breakpoints is caught here.

### Walk mechanisms

- Virtual-to-physical: `MmGetPhysicalAddress` for sanity + `MmCopyMemory`
  with `MM_COPY_MEMORY_VIRTUAL` for reads that must survive guard-page
  anti-patterns.
- For another process's address space: `KeStackAttachProcess` /
  `KeUnstackDetachProcess` around the scan. VADs traversed via the
  target `_EPROCESS->VadRoot` AVL tree.
- Page-table walks: resolved by reading CR3 of the target process, then
  walking PML4/PDPT/PD/PT; used to confirm a VAD claim against the actual
  mapping (e.g. VAD says NX but PTE says X — a hook).

### Hash management

- Baseline hashes are built at image-load time and stored in a
  non-paged, callback-locked cache (see
  [`./22_kernel_module_integrity.md`](./22_kernel_module_integrity.md)).
- Current hashes are recomputed each scan. Mismatch → event recorded with
  the page offsets and current bytes.

### Suppression & timing

- Scans avoid raising their own IRQL to DISPATCH except for very short
  read bursts, to stay compatible with HVCI and not stall the system.
- A watchdog in a second kernel thread verifies the scan worker is making
  progress (counter incrementing). Worker stalls are themselves a signal.

## Scan-worker state readers

The scan worker is the primary **reader** of both the per-thread
shadow table and the 14-slot callback-context table. It takes no
locks — it re-reads the shadow-table publication slot at offset
`+0x4e8` each pass via a pointer load (producers publish via
`lock cmpxchg`). Full byte-anchored layout of both tables is in
[`./29_per_thread_context_table.md`](./29_per_thread_context_table.md).

A transient suspicious state observed by one callback may disappear by
the time the scan worker reads the context table. EAC's detection bias
is therefore **record-and-correlate-at-backend** rather than
**block-at-kernel**: the worker observes rather than reacts
synchronously, and the backend consolidates across sessions.

## Detection Vectors

- **`.text` hash mismatch on game or hot module** — injected hook.
- **Private `PAGE_EXECUTE_*` VAD in Fortnite's space** — injected code.
- **PTE/VAD disagreement** — page-level hook or stealth mapping.
- **Driver `.text` mismatch** — kernel hook on a non-EAC driver, or a
  hooked-ntoskrnl variant (PatchGuard also covers this, EAC records it
  independently).
- **Non-paged `PAGE_EXECUTE` pool with no owning image** — kernel
  shellcode.
- **DR registers set in a non-EAC thread** — hardware-breakpoint hook.
- **Scan watchdog stall** — worker was paused / its context tampered.

## Known Bypass Surface (historical/public)

- **Un-hook + re-hook around scan phase.** Requires predicting the
  jittered cadence; the random offset per session makes it fragile but
  not impossible. Several UC-discussed variants use a signed driver to
  observe the scan's own instruction pointer to time it.
- **Page-remapping tricks (CoW hijack, Windows 10-era "ghost mapping").**
  Historical; HVCI largely closes the executable-remap path.
- **Hiding from the VAD walk via `_MMVAD` unlink.** Caught by the
  PTE cross-check above.
- **Pausing the scan worker via APC storm.** Watchdog catches sustained
  stalls; short stalls get through but the baseline scan still re-fires.

## References

- Microsoft Docs — `KeStackAttachProcess`, `MmCopyMemory`,
  `MmGetPhysicalAddress`, `PsLoadedModuleList`.
- Windows Internals (7th ed.) — Virtual Memory, VAD tree.
- Intel SDM Vol. 3A — paging and page-table structures.
- vmcall, "BattlEye stack walking" (secret.club, 2020-01-05) — the
  canonical public write-up on VAD / `MEM_IMAGE` / `MEM_COMMIT`
  heuristics against manually-mapped and shellcode-style modules:
  <https://secret.club/2020/01/05/battleye-stack-walking.html>
- drew, "Hiding execution of unsigned code in system threads"
  (secret.club, 2021-01-12) — the companion write-up on kernel
  system-thread stack-trace detection of manually-mapped drivers:
  <https://secret.club/2021/01/12/callout.html>
- UnknownCheats — scan-timing threads (indexed in
  [`./45_references_and_sources.md`](./45_references_and_sources.md)).
