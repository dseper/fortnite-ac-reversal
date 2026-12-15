---
title: Driver Load and Initialization
layer: kernel
last_updated: 2026-12-05
---
# Driver Load and Initialization

## Overview

How the pinned Fortnite EAC-EOS driver **`EasyAntiCheat_EOS.sys`** gets
from "file on disk" to "fully-initialised driver with active callbacks."
Covers service registration, `DriverEntry`, device creation, callback
registration order, and the first self-checks that run before any game
process is allowed to connect. Historical pre-EOS drivers were named
`EasyAntiCheat.sys`; that name is retained below only as historical
label when discussing legacy builds.

## Internals

### Service registration

- Service name on the pinned Fortnite EAC-EOS build is
  `EasyAntiCheat_EOS`. Pre-EOS Fortnite builds used `EasyAntiCheat`;
  modern EAC-EOS titles share the `_EOS` suffix.
- Created by `EasyAntiCheat_EOS.exe` (the installer / service binary;
  i386 LocalSystem) via `OpenSCManager` → `CreateServiceW` with:
  - `dwServiceType = SERVICE_KERNEL_DRIVER`
  - `dwStartType = SERVICE_DEMAND_START`
  - `lpBinaryPathName = \SystemRoot\System32\drivers\EasyAntiCheat_EOS.sys`
    (legacy / pre-EOS builds: `EasyAntiCheat.sys`).
  - `lpLoadOrderGroup = Base` on some builds.
- The driver image is extracted and copied into
  `%SystemRoot%\System32\drivers\` on first run; on this build the
  driver is additionally delivered from user-mode via the named
  section `Global\EasyAntiCheat_EOSBin` at offset `0x1C` with magic
  check `*(DWORD*)mapped XOR r15d == 0x9B9BDCD5`
  (`EAC_IPC_ARCHITECTURE_CRACKED.md`).

### DriverEntry

`DriverEntry(DRIVER_OBJECT*, UNICODE_STRING*)` flow, in observed order
(`ARCHITECTURAL_FACTS.md` §1, §10; `EAC_MASTER_DOSSIER.md` §§1-2):

1. **Imports are pathologically minimal.** `EasyAntiCheat_EOS.sys` has
   exactly **one** entry in its import table — `FLTMGR.SYS!FltRegisterFilter`
   at IAT VA `0x14031de78` (hint `0xB2`) — because the minifilter
   framework requires it (framework handshake). Every other kernel API
   (`PsSetCreateProcessNotifyRoutineEx`, `ObRegisterCallbacks`,
   `CmRegisterCallbackEx`, `KeRegisterBugCheckReasonCallback`,
   `IoCreateDeviceSecure`, `IoCreateSymbolicLink`, every crypto primitive,
   every memory API) is resolved at runtime via **custom Murmur fmix64
   hash dispatch** against the exported name of `ntoskrnl` — **1,176
   dispatch sites**, constant `0xFF51AFD7ED558CCD` (`ARCHITECTURAL_FACTS.md`
   §1). Resolution is per-hash dispatch, not `MmGetSystemRoutineAddress`
   name-table lookups. **[byte]**
2. Record a build identifier + load timestamp into a global structure (used
   later in report blobs).
3. Query the environment: VBS / HVCI state, test-signing boot flag, kernel
   debugger attached (`KdDebuggerEnabled`, `KdDebuggerNotPresent`), Secure
   Boot via `ExGetFirmwareEnvironmentVariable` on the UEFI secure-boot
   variable, and available CPU features (CPUID leaves 7, 0x40000000..3).
4. Create the device object: `\Device\EasyAntiCheat_EOS` with a
   matching symlink `\DosDevices\EasyAntiCheat_EOS`. Access gating is
   per-`EPROCESS` at the IOCTL prologue, not per-handle at open; the
   `IRP_MJ_CREATE` handler is stateless (see
   [`./21_ioctl_surface.md`](./21_ioctl_surface.md)). `svc`
   (`EasyAntiCheat_EOS.exe`) is the only intended caller.
5. Register the dispatch routines: `IRP_MJ_CREATE`, `IRP_MJ_CLOSE`,
   `IRP_MJ_DEVICE_CONTROL`. In addition, the driver registers itself as a
   **minifilter** via `FltRegisterFilter`, filtering `FileInformationClass`
   `{10, 11, 65, 72}` with an 8 MiB section-sync cap and a 41-entry
   extension table (`ARCHITECTURAL_FACTS.md` §10;
   `EAC_MASTER_DOSSIER.md` §introduction). **[byte]**
6. Register kernel callbacks in the order given in
   [`./12_kernel_callbacks.md`](./12_kernel_callbacks.md). Object-callback
   registration is documented, but access-mask effects are unresolved after
   the old entry identities were rejected; see
   [`./13_handle_stripping.md`](./13_handle_stripping.md) and
   `OBJECT_CALLBACK_EVIDENCE_BOUNDARY.md`.
7. Start the scan worker (a system thread running at `PASSIVE_LEVEL` with
   a periodic timer-based wake) and the TSC calibration thread
   ([`./18_timing_and_tsc_checks.md`](./18_timing_and_tsc_checks.md)).
8. Install the `PsSetLoadImageNotifyRoutine` callback to observe subsequent
   kernel / user image loads system-wide.

### Early self-checks

Before honouring any IOCTL from the launcher the driver runs:

- **Section integrity self-check.** The driver reads its own `.text`
  pages, re-hashes them, and compares against a baseline embedded in a
  `.rdata`-equivalent section. A mismatch sets a "tampered" bit in the
  posture blob — not an immediate BSOD; the information rides along in
  every subsequent report.
- **Callback presence check.** Drivers that register callbacks need to
  verify they weren't immediately unregistered by something else. EAC
  walks `PspCreateProcessNotifyRoutine` entries (resolved by pattern
  on build) and confirms its own are present.
- **Handshake nonce.** A random 128-bit value is stashed in a non-paged
  structure; the launcher must echo it back inside the first IOCTL.

### Unload path

Explicit unload is only allowed when the launcher signals a clean shutdown
(ref-counted session). The driver's `DriverUnload` tears down callbacks in
reverse order, cancels the scan worker, and flushes any pending report
blob to the user-mode runtime via the shared section. If the launcher dies
without signalling, the driver stays resident until reboot — intentional;
the driver cannot be stopped mid-session.

## DriverEntry resolution sequence

The full byte-anchored catalog of all **1,176 fmix64 M1-literal sites**
in the driver `.text` — with the custom hash kernel reversed
(`eac_hash(x)` C-pseudocode, 3-way deviation from canonical
MurmurHash3 fmix64), and representative per-site salt key tables —
is in [`./24_murmur_fmix64_dispatch_catalog.md`](./24_murmur_fmix64_dispatch_catalog.md).

The 64-bit constants loaded two instructions before the M1 immediate at
each site are **per-site salts**, not pre-computed hashes of any
API/driver name. A ~51.3M-attempt pre-image brute-force (name + VA + RVA +
numeric wordlists) returned zero hits for that reason.

The dispatcher prologue `0x1400877c5` for `IRP_MJ_DEVICE_CONTROL`
is one of the 1,176 sites — it hashes `(DeviceObject, Irp)` via
the same kernel before entering the VM-encoded IOCTL discriminator.
See
[`./27_ioctl_handlers_full_walk.md`](./27_ioctl_handlers_full_walk.md)
for the per-handler walk.

## Detection Vectors

- Service install fails (ACL / policy) → launcher refuses to continue.
- Driver image signature invalid on the running OS → load fails at CI;
  surfaced to the user as an EAC error code.
- Device object open fails after load → launcher retries once, then
  reports a hard error.
- Self-hash mismatch → "tampered" bit; backend typically ban-on-sight for
  this specific flag because there is no benign reason the driver's own
  `.text` differs from the shipped bytes.

## Known Bypass Surface (historical/public)

- **Blocking the service install.** Blue-screen if driver is already
  loaded when a cheat loader tries to pin the device; limited.
- **DKOM against `PspCreateProcessNotifyRoutine`.** Historical;
  PatchGuard normally kills this within its random interval. See
  [`./17_patchguard_interaction.md`](./17_patchguard_interaction.md).
- **Stale driver pinning.** Loading an older `EasyAntiCheat_EOS.sys`
  (or legacy `EasyAntiCheat.sys`) that lacks a recent scan — blocked
  for years now by server-side version gating during the handshake.

## References

- Local corpus: `ARCHITECTURAL_FACTS.md` §1,
  `BINARIES_PIN_MANIFEST.md`,
  `EAC_IPC_ARCHITECTURE_CRACKED.md`,
  `CORRECTIONS.md` §5 (`IRP_MJ_CREATE` stateless + per-`EPROCESS`
  auth).
- Microsoft Docs — `DriverEntry`, `IoCreateDevice`,
  `IoCreateSymbolicLink`, `MmGetSystemRoutineAddress`.
  <https://learn.microsoft.com/windows-hardware/drivers/>
- UnknownCheats — EAC "load order and self-check" discussion threads
  (index in [`./45_references_and_sources.md`](./45_references_and_sources.md)).
- vmcall, "CVEAC-2020: Bypassing EasyAntiCheat integrity checks"
  (secret.club, 2020-04-08) — most-relevant public EAC-specific
  ObCallback + integrity-check write-up:
  <https://secret.club/2020/04/08/eac_integrity_check_bypass.html>
