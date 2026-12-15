---
title: Timing and TSC Checks
layer: kernel
last_updated: 2026-12-05
---
# Timing and TSC Checks

## Overview

Timing is cheap to measure and expensive to fake. EAC runs a suite of
cross-clock comparisons to catch hypervisor presence, instruction-trap
hooks, and crude "pause the world" cheat behaviours. The primary clocks
are RDTSC/RDTSCP, QPC (`KeQueryPerformanceCounter`), the HPET (when
visible), the `KUSER_SHARED_DATA` tick count, and the APIC timer.

## Internals

### Clocks used

| Clock              | Source                                     | Notes                                               |
|--------------------|--------------------------------------------|-----------------------------------------------------|
| RDTSC              | `rdtsc` instruction                        | CPU cycle counter; cheap, unserialised              |
| RDTSCP             | `rdtscp` instruction                       | Serialising w.r.t. prior loads/stores; latency differs under VMX |
| QPC                | `KeQueryPerformanceCounter`                | Backed by invariant-TSC on modern CPUs, HPET older  |
| KSHARED tick count | `KUSER_SHARED_DATA` fixed page             | 15.6 ms-granularity, hard for a cheat to desync     |
| APIC timer         | Local APIC counter MSRs                    | Per-CPU, trappable                                  |

### Calibration thread

At `DriverEntry` EAC starts a calibration thread. It runs for a short
burst at elevated priority, binds each iteration to a specific CPU
(`KeSetSystemAffinityThread`), reads RDTSC and QPC pairs, and solves
for an expected linear relationship. The resulting coefficients are
stored for later.

### In-scan comparisons

Each scan iteration samples:

- `delta_rdtsc = rdtsc(t1) - rdtsc(t0)`
- `delta_qpc = qpc(t1) - qpc(t0)`
- Expected ratio from calibration; actual ratio.
- A serialising burst: `cpuid; rdtsc; cpuid; rdtsc`. The latency between
  the two `rdtsc`s on bare metal is a few hundred cycles. Under a
  hypervisor that traps CPUID, this balloons to thousands or tens-of-
  thousands of cycles. (This is the classic Rutkowska timing attack
  flipped for defence.)

### MSR-trap timing

A read of an MSR that the host passes through (e.g. `IA32_PERF_CTR0`)
vs one that it traps (varies) yields a bimodal latency distribution
under a hypervisor. EAC uses a short set of MSRs chosen because their
behaviour is documented.

### Hardware-breakpoint check

Threads in the game process have DR0-3 / DR7 snapshotted periodically.
A set hardware breakpoint register in a context EAC did not set is a
signal; see [`./14_memory_integrity_scans.md`](./14_memory_integrity_scans.md).

### KSHARED cross-check

`KUSER_SHARED_DATA->TickCount` updates at a fixed rate. EAC's scan
worker periodically compares its own cumulative dwell time (computed
from RDTSC + calibration) against the KSHARED tick count delta. A
substantial mismatch (`|delta_computed - delta_tick| > threshold`) is a
"time jumped" signal — hints at either a VM snapshot/restore or a very
crude stall-the-world hack.

### Resume-from-sleep

Power callback (`PoRegisterPowerSettingCallback`) fires on D-state
transitions. The calibration coefficients are invalidated and rebuilt on
resume; stale calibration is a known false-positive source otherwise.

## Detection Vectors

- CPUID → RDTSC burst latency anomalous → hypervisor VM-exit cost
  signature.
- RDTSC / QPC ratio outside calibrated band → either hypervisor or
  cheat-side RDTSC trap.
- KSHARED tick vs computed dwell mismatch → clock skip / snapshot.
- Non-EAC DRx set → hardware-breakpoint hook.
- Repeated "impossibly fast" scan iterations → a cheat may be skipping
  specific scan code paths by trapping the serialising instruction.

## Known Bypass Surface (historical/public)

- **RDTSC rewriting hypervisor.** HV subtracts VM-exit cost from each
  returned RDTSC. Partial defeat; still leaves other-clock cross-check
  and RDTSCP ordering effects.
- **"Time fiddler" that rewrites KSHARED.** KSHARED is writable only
  from the kernel; a cheat with that primitive can already modify
  kernel state.
- **Full-host snapshot/restore.** Rare in gameplay cheating because it
  pauses visible gameplay; shows up as an obvious in-game artifact
  plus the time-jumped signal.

## References

- Intel SDM Vol. 3B — RDTSC, RDTSCP, MSR semantics; Vol. 3C — VM-exit
  latency.
- Microsoft Docs — `KeQueryPerformanceCounter`, `KUSER_SHARED_DATA`.
- Rutkowska, "Red Pill" — original CPUID/RDTSC HV-detection technique
  (historical reference).
- Alex Ionescu, "Battle of SKM and IUM" (BlackHat 2015) — HVCI /
  hypervisor timing-cost background relevant to TSC calibration
  under VBS:
  <http://publications.alex-ionescu.com/BlackHat/BlackHat%202015%20-%20Battle%20of%20SKM%20and%20IUM.pdf>
- vmcall, "How anti-cheats detect system emulation" (secret.club,
  2020-04-13) — TSC / #DB / timing-based HV detection patterns:
  <https://secret.club/2020/04/13/how-anti-cheats-detect-system-emulation.html>
- UnknownCheats — timing-bypass threads (indexed at
  [`./45_references_and_sources.md`](./45_references_and_sources.md)).
