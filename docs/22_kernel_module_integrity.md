---
title: Kernel Module Integrity Hashing
layer: kernel
last_updated: 2026-12-05
---
# Kernel Module Integrity Hashing

## Overview

Every kernel image that loads on the box during an EAC session is
observed, categorised, and hashed. The resulting hash cache is the
input to the kernel-module portion of the periodic scan
([`./14_memory_integrity_scans.md`](./14_memory_integrity_scans.md)) and
to the BYOVD detection pipeline described in
[`./19_driver_signature_and_cert_chain.md`](./19_driver_signature_and_cert_chain.md).

## Internals

### Cache entry shape

Per observed kernel image:

```
struct kmod_entry {
    UNICODE_STRING path;           // normalised DOS path
    PVOID          base;           // runtime base in the kernel address space
    ULONG          size;           // image size
    LARGE_INTEGER  load_timestamp; // when image-load callback fired
    UCHAR          authenticode_hash[32];   // SHA-256 of PE per PKCS#7 rules
    UCHAR          text_hash_baseline[32];  // hash of .text at load
    UCHAR          signer_subject_fingerprint[20]; // SHA-1 of signer DN+SKI
    ULONG          flags;          // WHQL, /INTEGRITYCHECK, RWX, etc.
    ULONG          vulnerable_list_hit; // index into revocation list or 0
};
```

### Collection path

1. `PsSetLoadImageNotifyRoutine` fires for every image mapped into every
   process, including kernel image loads (`ProcessId == NULL`).
2. For kernel loads, EAC schedules a work item at `PASSIVE_LEVEL`:
   - Walk the PE headers: parse sections, directories, cert table.
   - Hash `.text` section bytes at this moment (baseline).
   - Compute authenticode hash (PE sections minus the cert table and
     checksum field, per Authenticode spec).
   - Extract signer subject distinguished name, Subject-Key Identifier,
     and leaf cert fingerprint.
   - Flag `/INTEGRITYCHECK`, RWX sections, unusual subsystem.
   - Look up authenticode hash in the vulnerable-driver list; set
     `vulnerable_list_hit` if present.
   - Append to the cache (non-paged, protected by a pushlock).

### Rescan path

Periodic scan (and launcher-triggered deep scan):

- Walk the cache.
- For each entry: re-hash the live `.text` at `base..base+size`.
- Compare against `text_hash_baseline`.
- Mismatch → record `(path, offset, len, old_bytes, new_bytes_sample)`
  in the report blob. `new_bytes_sample` is a bounded excerpt (16-32
  bytes centred on the first mismatching byte) to help Epic's backend
  classify the hook shape.

### Cache lifetime

- An entry is created on image load and marked **retired** on image
  unload (`PsSetLoadImageNotifyRoutine` does not itself fire for
  unloads — EAC keys off `PsLoadedModuleList` deltas and the
  image-unload paths via `MmUnloadDriverImage` observations inherent in
  its callbacks).
- Retired entries are retained until session end so a cheat-driver
  load-and-unload cycle during a session is still represented in the
  final report.

### Collisions / misreports

- Legitimate drivers that self-patch their own `.text` are rare but
  exist (some anti-tamper SDKs). EAC maintains a small allow-list;
  entries not on the list that self-modify get flagged.
- Driver verifier can look like tampering; EAC checks for the verifier
  pattern and down-weights.

## Native section parser

IOCTL-associated native function `0x1400CC694` contains a keyed PE section
walker at `0x1400CC729`. It validates DOS/NT signatures, skips sections with
zero VirtualAddress/VirtualSize, compares the full eight-byte Name, and writes
section address/size outputs. The parser passes 11/11 controlled Unicorn cases;
see [`IOCTL_22E047_WALKER.md`](./IOCTL_22E047_WALKER.md).

The containing function first makes an indirect resolver call whose target is
runtime-encoded. Its actual input module, natural caller, and top-level IOCTL
linkage remain unresolved. A kernel-integrity scanner consumer is a plausible
use but is **not established**; no direct caller or scanner linkage was found.

## Detection Vectors

- Vulnerable-driver hit → highest weight; immediate flag.
- `.text` hash mismatch between baseline and current → runtime kernel
  hook. Weight scales with WHO is hooked (ntoskrnl, bigger weight).
- Unknown driver with no matching signer → probable unsigned load; only
  possible on test-signing / DSE-off boxes and gets weighted by that
  posture too.
- Driver loaded with an RWX section → either very old / badly-built
  (rare for recent drivers) or a crafted staging driver.
- Driver signer DN matching a known leaked-cert fingerprint → weight.

## Known Bypass Surface (historical/public)

- **Manually-mapped kernel driver** (no `PsSetLoadImageNotifyRoutine`
  fire). Classic bypass of this entire system. Counter is the
  independent walk of `PsLoadedModuleList` at EAC load time plus
  big-pool scan plus VAD/PTE cross-checks on the user-mode module list
  — but this is genuinely a gap when the manual map is well-done.
- **Hollow out a known-good driver post-load.** Caught by the baseline
  vs current hash compare; the attack window is between load and
  first scan, which is small by design.
- **BYOVD with a one-shot primitive.** The BYOVD driver itself is still
  observed, even if its exploitation is short-lived.

## References

- Microsoft Docs — `PsSetLoadImageNotifyRoutine`, Authenticode PE hash
  rules.
  <https://learn.microsoft.com/windows-hardware/drivers/>
- Microsoft — Kernel-Mode Code Signing policy.
  <https://learn.microsoft.com/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-/>
- Windows Internals (7th ed.) — Image loader chapter.
- drew, "Hiding execution of unsigned code in system threads"
  (secret.club, 2021-01-12) — kernel system-thread stack-trace
  detection of manually-mapped drivers:
  <https://secret.club/2021/01/12/callout.html>
- vmcall, "BattlEye stack walking" (secret.club, 2020-01-05) —
  `MEM_IMAGE` / `MEM_COMMIT` heuristic surface:
  <https://secret.club/2020/01/05/battleye-stack-walking.html>
- UnknownCheats — manual-map discussions (see
  [`./45_references_and_sources.md`](./45_references_and_sources.md)).
