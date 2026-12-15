---
title: Per-Thread Callback Context Table
layer: kernel
last_updated: 2026-12-05
---

# Per-Thread Callback Context Table

## Overview

The `EasyAntiCheat_EOS.sys` driver maintains two distinct per-thread
tracking structures that must be kept separate:

1. **The per-thread shadow table** (`PsSetCreateThreadNotifyRoutine`
   owner) — one `0x78`-byte record per OS thread, allocated on
   thread create, keyed by thread id, with a publication slot at
   offset `+0x4e8` of the enclosing dispatcher structure.
2. **The private 14-slot callback-context table** — not
   kernel-registered, used by EAC's own dispatch slots to centralize
   per-thread stateful logic across the Ps/Ob/Cm/Flt/bugcheck
   callbacks.

This doc byte-anchors both.

## Internals

### Per-thread shadow table (one record per OS thread) **[byte]**

Owner: single `PsSetCreateThreadNotifyRoutine` registration (one of
the three Ps-notify callbacks in
[`./12_kernel_callbacks.md`](./12_kernel_callbacks.md) §14.2).

| Field | Size | Role |
|---|---:|---|
| Record size (per thread) | `0x78` bytes | Full state slot |
| Publication offset (within dispatcher) | `+0x4e8` | Lockless observation point |
| Update primitive | `lock cmpxchg` | Lockless publish — readers never spin |

On thread create the callback allocates a `0x78`-byte record,
populates it (stack base, start address, parent module hint, syscall
heuristic bits), and publishes a pointer at `[dispatcher + 0x4e8]`
via `lock cmpxchg`. On thread exit the record is zeroed and the
pointer cleared.

Purpose: detects injected / remote threads, APC abuse, and
thread-hijack cheats by correlating observed thread start addresses
against the known-good modules seen by the image-load notifier.
The `lock cmpxchg` pattern is the giveaway that readers of this
table operate without taking locks — consistent with the scan-worker
reading it at high frequency without causing contention.

### Private 14-slot callback-context table **[byte]**

Not kernel-registered. 14 records × `0x78` bytes each, keyed off a
private sentinel pointer. Invoked from inside the public callbacks
(thread-notify, image-load, Ob pre/post, registry filter) to run
per-thread stateful logic:

- stack-walk accumulation across multiple callback hits
- syscall heuristics tracking (e.g. "this thread just made N
  suspicious syscalls in a window")
- correlation against the thread shadow table (field-by-field
  reconciliation of thread state)
- staging of bits for the bugcheck Reason=2 anti-dump scrub

The "14 slots" is the dispatch fan-out — each slot represents a
distinct dispatch path (one per contributing callback surface, with
slack). The slot count was byte-settled per
`ARCHITECTURAL_FACTS.md §10` and `EAC_MASTER_DOSSIER.md §14.10`.

### Why two tables, not one **[inf]**

The shadow table is one-to-one with OS threads; the 14-slot context
table is one-to-many (one slot invoked many times across many
threads, with state shared across the slot's domain). Collapsing the
two would require either (a) unbounded per-thread growth of the
14-slot state, or (b) locking around the dispatch path that
contradicts the `lock cmpxchg` pattern observed at `+0x4e8`. Keeping
them separate preserves both properties.

### Interaction with the scan worker **[inf]**

The scan worker (periodic timer-based system thread at
`PASSIVE_LEVEL`, see
[`./14_memory_integrity_scans.md`](./14_memory_integrity_scans.md))
is the primary reader of both tables. It does not take locks; it
re-reads the `+0x4e8` publication slot each pass and uses the
14-slot context state to decide which heuristics to re-run on which
threads. This is why detections tend to be **deferred**: a transient
suspicious state in a thread may disappear between the callback
firing and the scan-worker reading — EAC's bias toward
"record, correlate, decide at backend" is baked into this design.

### Byte-settled numbers **[byte]**

| Fact | Value | Byte source |
|---|---|---|
| Shadow record size | `0x78` bytes | `EAC_MASTER_DOSSIER.md §14.2` |
| Publication offset | `+0x4e8` | same |
| Context-table slot count | 14 | `ARCHITECTURAL_FACTS.md §10` |
| Context-table record size | `0x78` bytes | `EAC_MASTER_DOSSIER.md §14.10` |
| Publish primitive | `lock cmpxchg` | §14.2 |

Numbers derive from the shared dossier via converging observations
from the three files above; static-byte reproduction is non-trivial
because the owning dispatcher is VMP-protected and the sizes/offsets
are compiled into the dispatch prologue as `imul`/`add` with symbolic
register operands.

## Detection Vectors

- **Thread without a shadow record.** Any OS thread observed by the
  scan worker whose publication slot points to null or to a
  stale/zeroed record is a strong injected-thread signal.
- **Shadow-record field drift.** The record stores stack base and
  start address observed at create time; a thread whose current
  stack base diverges from the recorded one is a stack-pivot
  signal.
- **14-slot dispatch gap.** If a callback surface invokes a slot
  whose state field indicates a prior inconsistency (e.g., slot's
  "last callback fired" sequence number out of order), the slot
  reports to the scan worker.
- **Lockless publish tampering.** The `lock cmpxchg` publication
  pattern is detectable via replay: if a cheat tries to write the
  `+0x4e8` slot directly (without the surrounding dispatcher's
  verifier bits), the publish is rejected by the next read.

## Known Bypass Surface (historical/public)

- **DKOM of the shadow table.** Would require kernel RW primitive
  (BYOVD); blocked on HVCI boxes and detected on non-HVCI by the
  driver's own `PspCreateThreadNotifyRoutine` walker (see
  [`./12_kernel_callbacks.md`](./12_kernel_callbacks.md)).
- **APC-based execution that skips the thread-notify callback.**
  Partially closed because `PsSetCreateThreadNotifyRoutine` fires
  for all `NtCreateThreadEx` paths including those initiated from
  user APCs.
- **Suppressing the scan worker to desynchronize the tables.**
  Covered in [`./14_memory_integrity_scans.md`](./14_memory_integrity_scans.md)
  — the worker has a self-heartbeat and the backend correlates on
  heartbeat gaps.
- **Spoofing the `+0x4e8` publication slot.** Would require
  knowing the per-session verifier bits embedded by the enclosing
  VMP dispatcher — not statically extractable.

## References

- Local corpus: `EAC_MASTER_DOSSIER.md §14.2`, `§14.10`;
  `ARCHITECTURAL_FACTS.md §10`.
- Microsoft Docs — `PsSetCreateThreadNotifyRoutine`:
  <https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreatethreadnotifyroutine>
- Cross-links:
  [`./12_kernel_callbacks.md`](./12_kernel_callbacks.md),
  [`./14_memory_integrity_scans.md`](./14_memory_integrity_scans.md),
  [`./22_kernel_module_integrity.md`](./22_kernel_module_integrity.md),
  [`./17_patchguard_interaction.md`](./17_patchguard_interaction.md).
