---
title: Minifilter Extension Table and FileInformation Handlers
layer: kernel
last_updated: 2026-12-05
---

# Minifilter Extension Table and FileInformation Handlers

## Overview

The pinned `EasyAntiCheat_EOS.sys` driver registers as a **Windows
file-system minifilter** via its one import,
`FLTMGR.SYS!FltRegisterFilter`. This doc enumerates the minifilter
surface byte-grounded where possible and flags where the known
dossier-level claims are not statically reproducible from the sample
(and therefore remain `[inf]`).

The minifilter is one of the load-bearing detection surfaces: it is
how EAC intercepts file renames/hardlinks that would substitute game
files, and how it enforces the 8 MiB read cap on mmap-based
scraping of the game image. See companion
[`./12_kernel_callbacks.md`](./12_kernel_callbacks.md) §14.8.

## Internals

### Registration **[byte]**

`FltRegisterFilter` is the driver's **only** entry in its import
table (`FLTMGR.SYS!FltRegisterFilter`, IAT VA `0x14031de78`, hint
`0xB2`, see
[`./11_driver_load_and_init.md`](./11_driver_load_and_init.md)).
The minifilter framework requires this symbol to be import-table
visible; it is the only framework handshake that forces an import
in an otherwise fully hash-dispatched driver.

### Operation set the filter handles **[byte / inf]**

Per `EAC_MASTER_DOSSIER.md §14.8` (byte-sourced from the registration
descriptor):

| Operation | Role |
|---|---|
| `IRP_MJ_CREATE` **[byte]** | File open — observe path + requested access |
| `IRP_MJ_SET_INFORMATION` **[byte]** | Metadata-change intercept (rename, delete, hardlink) — filters on `FileInformationClass` |
| `AcquireForSectionSynchronization` **[byte]** | mmap of file into section — enforces read cap on game files |

The driver's descriptor registers for these three; `IRP_MJ_READ` and
`IRP_MJ_WRITE` are intentionally **not** hooked (data-plane
performance avoidance; metadata plane is enough for cheat-tooling
signatures).

### `FileInformationClass` watchlist **[byte]**

On `IRP_MJ_SET_INFORMATION` the pre-op callback inspects
`FileInformationClass`. Four values trigger deeper handling:

| Value | `FILE_INFORMATION_CLASS` | Semantic |
|---:|---|---|
| `10` | `FileRenameInformation` | Classic rename (NT) |
| `11` | `FileLinkInformation` | Hardlink creation |
| `65` | `FileRenameInformationEx` | POSIX-aware rename (added W10 1709) |
| `72` | `FileLinkInformationEx` | POSIX-aware hardlink (added W10 1709) |

All four together close the "rename/link the cheat DLL over a game
file" vector across modern and legacy classes.

### Section-sync verdicts and unverified 8 MiB cap

Controlled native `AcquireForSectionSynchronization` execution verifies protected
`dll` denial (`COMPLETE + ACCESS_DENIED`) and unknown non-Startup no-deny
(`NO_CALLBACK + status 0`), with the expected counters. See
`SECTION_SYNC_CAP_EVIDENCE.md` and `extract/section_sync_cap_audit.json`.

A full executable scan found three `AND ... 0x800000` instructions in unnamed VMP
handlers and no direct `cmp ... 0x800000`; a byte-proven cumulative 8 MiB read
cap is not substantiated. Cap semantics remain unverified pending a read-length
test or same-epoch trace.

### 41-record file-extension classifier **[byte + measured callback returns]**

The current table is byte-verified at RVA `0x3276F0`, with 41 records at
stride `0x90`. Each record starts with SHA1 of the extension's UTF-16LE bytes;
`NAME_POLICY_PROTECTED_CALLBACKS.md` recomputes and verifies every record.
Plaintext extension strings are not required by this representation.

The verified record order is:

```text
bmp, png, zip, 7z, pptx, dll, exe, lnk, doc, docx,
jpg, jpeg, mpg, mp4, avi, ppt, xlsx, xls, gz, db,
py, pyc, c, cpp, h, hpp, js, html, htm,
bat, cmd, txt, hta, vbe, vbs, wsf, wsc, wsh, scr, msi, (empty)
```

Protected callback results measured by `extract/probe_name_callbacks.py`:

- Common (`png, zip, jpg, jpeg, mp4, avi, gz`), `db`, and `txt` return `1` iff
  `NameInfo.NamesParsed & 0x8`; otherwise they return `2`. Outer dataflow proves
  arg0 is the original NameInfo pointer, making `word(arg0+2)` the WDK field.
- Empty extension returns `2` for all tested inputs.
- The `arg3+0x10` dword increments but does not affect the return.
- Access-mask changes `0` versus `0x10116` do not change these protected returns.

The native partition is verified:

- `0x1400AA3CE`: `bmp`, `dll`, `exe`, `lnk` — result 1 iff mapped access intersects
  `0x10116`, otherwise 2.
- `0x1400AA482`: 27 unconditional-result-1 rows (`7z`, Office/document types,
  scripts/source, `scr`, `msi`, and the other non-protected rows).
- Protected common/db/txt/empty stubs own the remaining 7/1/1/1 rows.

`extract/verify_name_policy_records.py` verifies every assignment and the current
record layout (61/61 PASS), including counters, retained path, snapshot, age, and
original-access fields.

See `NAME_POLICY_PROTECTED_CALLBACKS.md` for VMENTER targets. The FLT
caller and concrete gate are resolved in `NAME_POLICY_OUTER_CURRENT.md`:
callback 1 produces outer result 1 and satisfies the native FLT ACCESS_DENIED
predicate; helper `0x1400AD108` is byte-resolved. This is static linkage, not a
live operation denial.

## Detection Vectors

- **Rename/hardlink detection.** The four `FileInformationClass`
  values close the historic "rename `my_cheat.dll` over a signed
  game DLL" trick. A cheat that attempts the operation gets
  `STATUS_ACCESS_DENIED` and the attempt is logged into the
  report blob. Native SET_INFORMATION execution verifies all four classes plus
  an unrelated class: protected, unknown, and Startup cases pass 15/15 in
  `extract/probe_flt_set_information.py`. No unrelated-class allow is inferred.
- **Section-sync filtering.** Native execution verifies protected
  `COMPLETE + ACCESS_DENIED` and unknown `NO_CALLBACK + status 0`. The separate
  cumulative 8 MiB cap remains unverified because no direct comparison exists;
  see `SECTION_SYNC_CAP_EVIDENCE.md`.
- **Startup-parent fallback.** No-record mutation operations are checked against
  the decoded `\\Microsoft\\Windows\\Start Menu\\Programs\\Startup` component using
  the current matcher at `0x1400AB945`; a match produces deny result 1. The decoder,
  access flags, and ParentDir gates pass 36/36 checks in
  `extract/probe_startup_fallback.py`. Native parent matching additionally passes
  11/11 controlled cases in `extract/probe_startup_matcher.py`: ASCII case folding,
  NUL/backslash boundaries, and invalid/null inputs.
- **Extension classification.** Update/final helpers `0x14001A9D4` and
  `0x14001ABE8` were executed natively: all 41 records match exact
  SHA1(UTF-16LE), including the default empty digest. See
  `extract/probe_name_policy_sha1.py`. Additional native cases prove ASCII
  uppercase folds to lowercase before hashing; `é`/`€` remain exact. Total 48/48
  native digest checks PASS. Case behavior is therefore measured, not inferred.
- **Altitude collision.** The minifilter altitude is in the
  `327500..327600` band shared with the Ob callbacks (altitude
  `327530`) — a cheat driver registered at a numerically lower
  altitude cannot shadow EAC's filter.

## Known Bypass Surface (historical/public)

- **Un-registering the minifilter.** Blocked by PatchGuard
  in the general case; the single import of `FltRegisterFilter`
  does not make the un-register path trivially available because
  `FltUnregisterFilter` is itself hash-dispatched (not in the IAT).
- **Bypassing `IRP_MJ_SET_INFORMATION` via ADS.** Historical
  attempts to use alternate data streams to sidestep rename
  intercept; countered because `IRP_MJ_CREATE` also sees the ADS
  path.
- **Mounting protected files via NFS/SMB remotely.** Blocked by
  the minifilter running at the local filter stack level — the
  callback fires whether the mount is local or network.
- **Disabling `FLTMGR` itself.** Requires kernel RW primitive
  (BYOVD); blocked on HVCI / Memory-Integrity boxes.

## References

- Local corpus: `ARCHITECTURAL_FACTS.md §10` (byte-source for
  three-operation registration + 8 MiB + FileInformationClass set);
  `EAC_MASTER_DOSSIER.md §14.8`; `EAC_MASTER_DOSSIER_FINAL_SUPPLEMENT.md`
  §25S (independent byte-level verification of the 41-entry claim).
- Microsoft Docs — File System Minifilter Drivers, Operation
  Callback registration:
  <https://learn.microsoft.com/windows-hardware/drivers/ifs/file-system-minifilter-drivers>
- Cross-links:
  [`./11_driver_load_and_init.md`](./11_driver_load_and_init.md),
  [`./12_kernel_callbacks.md`](./12_kernel_callbacks.md),
  [`./14_memory_integrity_scans.md`](./14_memory_integrity_scans.md),
  [`./24_murmur_fmix64_dispatch_catalog.md`](./24_murmur_fmix64_dispatch_catalog.md).
