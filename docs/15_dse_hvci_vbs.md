---
title: DSE, HVCI, VBS Posture
layer: kernel
last_updated: 2026-12-05
---
# DSE, HVCI, VBS Posture

## Overview

EAC gates several of its decisions on the host's code-integrity and
virtualisation-based-security posture. The OS enforces DSE; EAC reads the
state and factors it into verdicts: a
host with DSE forcibly disabled, test-signing enabled, or a particular
pattern of HVCI/VBS flags associated with unsigned-driver loading will
be weighted differently at the backend.

## Internals

### What EAC reads

- **Test-signing boot flag.** From the LoaderBlock / system info:
  `SystemCodeIntegrityInformation` (`NtQuerySystemInformation` class 103).
  `CodeIntegrityOptions` bit `CODEINTEGRITY_OPTION_TESTSIGN` (0x02).
- **DSE state.** Same structure; bit `CODEINTEGRITY_OPTION_ENABLED`
  (0x01). A cleared bit on a non-test-signed system is anomalous.
- **HVCI state.** From `SystemIsolatedUserModeInformation` /
  `SystemCodeIntegrityPolicyInformation`, plus a direct read of the
  secure kernel feature bits. On modern builds EAC additionally issues
  the public `VBS` queries documented in
  `Windows.System.Profile.SystemManufacturers` and reconciles them.
- **Secure Boot state.** `ExGetFirmwareEnvironmentVariable` on the
  `SecureBoot` UEFI variable (`{8be4df61-93ca-11d2-aa0d-00e098032b8c}`).
- **Boot-manager flags.** The `BootStatusData` and `SystemBootEnvironment`
  queries. Debug boot (`/debug`), disable-integrity-checks
  (`/disable_integrity_checks`), and no-integrity-checks (`/noic`) flags
  are all captured.
- **Driver store policy.** Any entries loaded with `CI_INVALID_IMAGE`
  override and the `g_CiOptions` runtime value (resolved by scanning
  `ci.dll`'s export + a short pattern).

### How EAC uses it

Posture is a report input, not a hard gate — with one documented
exception: test-signing enabled historically causes Fortnite to refuse
to launch outright. Everything else contributes a weight to the verdict.

Example weightings (illustrative, exact values private to Epic):

| Condition                              | Weight                 |
|----------------------------------------|------------------------|
| Test-signing on                        | Block launch           |
| DSE disabled on non-test-signed system | Very high              |
| HVCI off (user-configurable)           | Neutral                |
| HVCI off + unsigned-driver load seen   | Very high              |
| Secure Boot off                        | Neutral                |
| `/debug` boot flag                     | High                   |
| `g_CiOptions` runtime-patched          | Very high              |

### Interaction with VBS

- HVCI pushes the code-integrity decision into VTL1. Classic kernel
  write primitives (write-what-where in the VTL0 kernel) can no longer
  flip DSE because the policy lives where VTL0 cannot reach.
- VBS also pushes LSA secrets to Credential Guard, unrelated to EAC's
  own flow; some cheats disable VBS for performance, and that posture
  weight is captured.

### Self-posture for the driver

EAC's own image signature must satisfy whatever CI policy the host
enforces. On an HVCI box, `EasyAntiCheat_EOS.sys` (and the legacy
`EasyAntiCheat.sys` on pre-EOS titles) must be HVCI-compatible
(no RWX sections, no self-modifying page tricks). This is a
constraint on the shipped driver; it is observable as the lack of
`IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE` sections.

## Detection Vectors

- Boot flags as listed above.
- Runtime `g_CiOptions` modification (comparing live byte to the
  expected value from `ci.dll`'s initialised state).
- "DSE on at report time, off at scan time" — oscillating state, strong
  signal of a cheat tool flipping around a load.
- HVCI claims off from one API but on from another — inconsistent host
  state.

## Known Bypass Surface (historical/public)

- **`g_CiOptions` patch.** The canonical pre-HVCI bypass. Documented in
  countless 2015-2019 write-ups. Dies on HVCI.
- **BYOVD → map unsigned driver.** Works even with DSE on if the signed
  driver has a map-raw-pages primitive and the target OS lacks HVCI.
  See [`./23_historical_bypass_surface_kernel.md`](./23_historical_bypass_surface_kernel.md).
- **Downgrading to an old `ci.dll`.** Blocked by Secure Boot's revocation
  list on current builds.
- **Hyper-V guest with HVCI "simulated off."** EAC's hypervisor-detection
  heuristics are the counter; see
  [`./16_hypervisor_detection.md`](./16_hypervisor_detection.md).

## References

- Microsoft Docs — `SystemCodeIntegrityInformation` structure,
  `NtQuerySystemInformation`.
  <https://learn.microsoft.com/windows/win32/api/winternl/>
- Microsoft — Device Guard, HVCI and VBS architecture overview.
  <https://learn.microsoft.com/windows/security/>
- Microsoft — Boot Configuration Data reference.
  <https://learn.microsoft.com/windows-hardware/drivers/devtest/boot-options-in-windows>
- Alex Ionescu, "Battle of SKM and IUM — How Windows 10 Rewrites OS
  Architecture" (BlackHat 2015) — the canonical treatment of HVCI
  (SKCI.DLL / Secure Kernel Code Integrity), EPT/SLAT, VSM, and
  hypervisor MSR filtering:
  <http://publications.alex-ionescu.com/BlackHat/BlackHat%202015%20-%20Battle%20of%20SKM%20and%20IUM.pdf>
- Alex Ionescu, "Next Gen Windows Security — Secure Launch, SGRM,
  CET & Other RS5 Changes" (ISA 2018) — HVCI + System Guard / DRTM
  coverage:
  <http://publications.alex-ionescu.com/ISA/ISA%202018%20-%20Next%20Gen%20Windows%20Security%20-%20Secure%20Launch,%20SGRM,%20CET%20and%20Other%20RS5%20Changes.pdf>
- vmcall, "Hypervisors for Memory Introspection and Reverse
  Engineering" (secret.club, 2025-06-02) — the up-to-date deep dive on
  EPT/dual-EPT/VTL0-vs-VTL1 interactions, including how hooks hide
  from HVCI / PatchGuard:
  <https://secret.club/2025/06/02/hypervisors-for-memory-introspection-and-reverse-engineering.html>
- UnknownCheats — `g_CiOptions` thread archive (index in
  [`./45_references_and_sources.md`](./45_references_and_sources.md)).
