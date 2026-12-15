---
title: Hypervisor Detection
layer: kernel
last_updated: 2026-12-05
---
# Hypervisor Detection

## Overview

Cheats increasingly ship a thin type-1 (or type-1.5) hypervisor as the
substrate for stealth: the hypervisor intercepts memory reads to the
game, hides mapped pages, and drops the "visible" bytes to EAC while the
cheat reads the real bytes. EAC's counter is a set of heuristics
that try to distinguish "this box is running Hyper-V / VBS" from "this
box is running a cheat's custom hypervisor." Microsoft's hypervisor is
fingerprintable in standard ways; a cheat hypervisor is not, which is
exactly what makes it detectable.

## Internals

### Signals used

1. **CPUID 0x40000000 vendor leaf.**
   - Hyper-V: `"Microsoft Hv"` in `ecx:edx:ebx`.
   - KVM: `"KVMKVMKVM"`.
   - Xen: `"XenVMMXenVMM"`.
   - A **clean** `0x40000000` on a system whose `CPUID.1:ECX[31]`
     (hypervisor-present bit) is set is highly suspicious.
2. **`CPUID.1:ECX[31]` (hypervisor-present bit).** Set when any
   hypervisor is running the VM. If set but `0x40000000` returns no
   recognisable vendor → custom HV.
3. **TSC behaviour.** See [`./18_timing_and_tsc_checks.md`](./18_timing_and_tsc_checks.md)
   — RDTSC skew, VM-exit cost signatures on serialising instructions.
4. **MSR access.** Attempt to read a conventionally-virtualised MSR
   (`IA32_FEATURE_CONTROL`, `IA32_VMX_BASIC`, LSTAR). Compare the
   fast-path cost against a deliberately-trapped MSR. A custom HV that
   forgets to passthrough a specific MSR will show anomalous latency.
5. **VMX/SVM feature mismatch.** Read the feature-enable bits; on bare
   metal with VBS off, VMX is usually disabled by the OS after
   initialisation. A VMX-enabled box with HVCI reporting off is a
   contradiction.
6. **EPT/NPT page-walk timing.** A Spectre-v1-style cache-timing probe
   on the game's `.text` can reveal that the "same" page is being
   remapped by the HV layer (EPT translations differ even though linear
   addresses are identical).
7. **`vmcall` / `vmmcall` with a tagged magic.** Microsoft hypervisor
   returns a known value for its hypercall interface. A naive custom HV
   either crashes the guest or returns something non-Microsoft-shaped.
8. **Nested-virtualisation self-check.** If Microsoft HV is running the
   box, EAC can issue known-good Hyper-V hypercalls and verify the
   responses shape — they're documented in the Hyper-V TLFS.

### Heuristic combination

A single signal is rarely conclusive. EAC weighs combinations:

- `0x40000000` empty + hypervisor bit set + TSC skew present = custom HV,
  very high weight.
- Microsoft HV strings + Hyper-V TLFS calls succeed + HVCI reported on =
  normal Windows + VBS.
- VMX enabled + no hypervisor bit set + direct `vmxon` attempt succeeds
  = unusual bare-metal state, medium weight.

### Nested-VM cases

Fortnite on a VBS host is fine. Fortnite inside a VM for cloud gaming
has historically been blocked by policy; the detection here is less
interesting than the policy layer (backend decides based on identity).

## Detection Vectors

- Custom HV without CPUID shim → trivially caught by signal #1.
- Custom HV with CPUID shim but incorrect hypercall responses → signal #7.
- HV that forgets to passthrough RDTSC or RDTSCP → signal #3.
- HV that EPT-remaps game code pages → signal #6.

## Known Bypass Surface (historical/public)

- **Match Microsoft's CPUID vendor exactly.** First response from cheat
  HV authors in the mid-2010s. Caught by Hyper-V TLFS hypercall probes.
- **Passthrough all CPUID leaves EXCEPT the stealth ones.** Still leaves
  TSC and EPT signals.
- **"Bare-metal stealth" with an ultra-thin HV that only hides specific
  pages.** Hardest category to catch; EAC relies on the page-timing and
  MSR-latency signals, plus on cross-correlation with
  [`./22_kernel_module_integrity.md`](./22_kernel_module_integrity.md)
  for the HV loader image.
- **Infect the running Microsoft HV via a Secure Launch bug.** CVE-grade;
  not a hobbyist route.

## References

- Intel SDM Vol. 3C — VMX, EPT, VM-exit latency.
  <https://www.intel.com/sdm>
- AMD APM Vol. 2 — SVM / NPT.
  <https://www.amd.com/en/support/tech-docs>
- Microsoft — Hyper-V Top Level Functional Specification (TLFS, latest).
  <https://learn.microsoft.com/virtualization/hyper-v-on-windows/tlfs/>
- Rutkowska — "Red Pill" CPUID/RDTSC HV detection (historical;
  site: `invisiblethings.org` / archived).
- Alex Ionescu, "Battle of SKM and IUM" (BlackHat 2015) — Secure
  Kernel / HVCI architecture + VBS/EPT interaction, background
  for custom-HV detection schemes:
  <http://publications.alex-ionescu.com/BlackHat/BlackHat%202015%20-%20Battle%20of%20SKM%20and%20IUM.pdf>
- Alex Ionescu, "Advancing the State of UEFI Boot Kits"
  (OffensiveCon 2018) — PatchGuard + HyperGuard + Device Guard in
  the hypervisor-adjacent persistence picture:
  <http://publications.alex-ionescu.com/OffensiveCon/OffensiveCon%202018%20-%20Advancing%20the%20state%20of%20UEFI%20Boot%20Kits.pdf>
- vmcall, "How anti-cheats detect system emulation" (secret.club,
  2020-04-13) — MSR / RDTSC / #DB / LBR / XSETBV / CPUID-leaf HV
  detections, with code examples and mitigation:
  <https://secret.club/2020/04/13/how-anti-cheats-detect-system-emulation.html>
- vmcall, "BattlEye hypervisor detection" (secret.club, 2020-01-12)
  — survey of generic-virtualization detections used by BattlEye
  (analogous model):
  <https://secret.club/2020/01/12/battleye-hypervisor-detection.html>
- vmcall, "Hypervisors for Memory Introspection and Reverse
  Engineering" (secret.club, 2025-06-02) — current public work on
  EPT-hooking stealth hypervisors:
  <https://secret.club/2025/06/02/hypervisors-for-memory-introspection-and-reverse-engineering.html>
- UnknownCheats — HV detection discussions (see
  [`./45_references_and_sources.md`](./45_references_and_sources.md)).
