---
title: Input Device Integrity
layer: user
status: final
last_updated: 2026-12-05
---

# Input Device Integrity

## Overview

Aim-assist abuse in Fortnite is dominated by **input-path forgery**:
software that synthesizes mouse/keyboard or controller input indistinguishable
from hardware. EAC's answer is input-device integrity checking — enumerating
the HID/USB stack, fingerprinting known virtual-input drivers, and flagging
input that arrives without a physical device behind it. This is the least
statically visible part of EAC: the corpus contains **no byte-verified
plaintext input-device blacklist** in the pinned build. The sections below
separate local byte evidence from established public research (**[ext]**)
and mark the gap explicitly.

## Internals

### What the local corpus proves **[byte]**

- The **launcher actively scans processes** for two input-remapping tools by
  name: `DS4Windows.exe` and `InputMapper.exe`, via
  `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` at fn `0x1400d0f50`.
  **[byte]** (`DETECTION_process_blacklist.md` §TL;DR) — these are
  controller-emulation tools (DualShock 4 → XInput), i.e. *input-integrity*
  targets, not debuggers.
- The driver registers process/thread/image notify routines, Ob callbacks
  (×2, altitude 327530), a minifilter, and Cm callbacks — the kernel half of
  input-path monitoring rides on those
  ([./12_kernel_callbacks.md](./12_kernel_callbacks.md)). **[byte/inf]**
- Registry watchlist entries (`DETECTION_registry_watchlist.md`) cover
  device-related keys at the residue/xref-graded level; VMP-resolved runtime
  names are expected to extend it. **[byte: partial]**

### What is public research, not locally byte-proven **[ext]**

Established public knowledge about EAC-class input integrity (documented
across the UnknownCheats anti-cheat subforum and vendor behavior reports):

1. **Virtual HID driver fingerprints** — detection of drivers that create
   synthetic devices:
   - **Interception** (Oblitum's kernel filter driver, `keyboard.sys` /
     `mouse.sys` device objects) — long-standing public EAC detection.
   - **Interception-like clones** and custom KMDF virtual HID sources.
   - **Logitech GHUB/LGS macro surfaces** — the GHUB driver stack exposes a
     software-injectable input path; public reporting describes EAC treating
     GHUB-injected input differently from raw HID.
   - **ViGEmBus** (virtual gamepad emulation) — used legitimately by
     DS4Windows; the launcher-side process name detection above is the
     user-mode half of this.
2. **HID descriptor plausibility** — enumerating `HID\` device instances via
   SetupAPI/CM and checking VID/PID, descriptor lengths, and report
   descriptors against plausible hardware. Microcontroller-based spoofers
   (Arduino/RP2040 host-shield class) present *real* USB descriptors, which
   is why descriptor checks alone are not the whole story **[ext]**.
3. **Raw-input behavioral signals** — `GetRawInputDeviceInfo` /
   `RID_DEVICE_INFO` cross-checks: does the device producing the stream
   exist in the HID enumeration, and does its usage-page/usage match?
   Timing-entropy analysis of the input stream (perfectly uniform report
   cadence is a synthesis tell) is publicly discussed EAC/BE behavior
   **[ext]**; no byte evidence in this corpus.
4. **Kernel-side device-stack inspection** — verifying `mouclass`/`kbdclass`/
   `mouhid`/`hidclass` device stacks have no foreign upper/lower filters.
   That inspection lives in the driver; see
   [./20_physical_memory_paths.md](./20_physical_memory_paths.md) and
   [./12_kernel_callbacks.md](./12_kernel_callbacks.md). **[inf]**

### Why the gap exists

The pinned b.dll has **zero imports and zero plaintext strings**; any input
enumeration (SetupAPI, HidD_*, raw-input) is reached through hash-dispatched
runtime resolution (1,973 splitmix64-m2 sites) and its constants are
runtime-decrypted. Static byte-verification cannot enumerate that class
without dynamic emulation of the resolver — listed as an open item in
`_AUDIT_REPORT.md` §4. **[inf]**

## Detection Vectors

1. **Process-name class** (proven): DS4Windows, InputMapper. **[byte]**
2. **Driver-name class** (public): Interception, ViGEmBus, GHUB macro
   drivers, virtual HID sources. **[ext]** — the driver-side blacklist
   mechanism (RTCore64/GDRV-class names are byte-verified for the BYOVD
   family) is the same machinery; see
   [./23_historical_bypass_surface_kernel.md](./23_historical_bypass_surface_kernel.md).
3. **Device-stack anomaly class** (public): unexpected filter drivers in
   HID/mouse/keyboard stacks. **[ext]**
4. **Behavioral class** (public): input cadence/entropy inconsistent with a
   physical device; input with no corresponding enumerated device. **[ext]**

## Known Bypass Surface (historical/public)

Conceptual only:

- **Hardware-in-the-middle (two-PC / DMA + km-box class)** — real USB
  microcontroller presents a genuine HID descriptor and relays input shaped
  on a second machine; defeats pure software enumeration because every
  software-visible fact is true. Publicly the dominant surviving class;
  counter-pressure is behavioral (cadence/aim-shape analytics server-side,
  see [./40_backend_verdict_pipeline.md](./40_backend_verdict_pipeline.md))
  and USB descriptor heuristics. **[ext]**
- **Interception driver renaming/patching** — historically answered the
  name class; defeated by device-object and driver-hash inspection. **[ext]**
- **Abusing legitimate macro surfaces (GHUB)** — worked until vendor-specific
  fingerprints were added; changes per GHUB release. **[ext]**

## References

- Local corpus (byte-verified): `DETECTION_process_blacklist.md`,
  `DETECTION_registry_watchlist.md`, `_AUDIT_REPORT.md` §4 (open gap),
  `ARCHITECTURAL_FACTS.md`
- Cross-links: [./12_kernel_callbacks.md](./12_kernel_callbacks.md),
  [./32_process_environment_scans.md](./32_process_environment_scans.md),
  [./40_backend_verdict_pipeline.md](./40_backend_verdict_pipeline.md)
- Public background: Interception driver (Oblitum/interception, GitHub);
  ViGEmBus project (nefarius/ViGEmBus, GitHub); UnknownCheats anti-cheat
  subforum <https://www.unknowncheats.me/forum/anti-cheat-bypass/> — local
  archive `more ac/eac-eos-fortnite-analysis-main_[unknowncheats.me]_`
