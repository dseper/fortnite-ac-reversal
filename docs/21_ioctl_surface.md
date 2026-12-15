---
title: EAC Driver IOCTL Surface
layer: kernel
last_updated: 2026-12-05
---
# EAC Driver IOCTL Surface

## Overview

> **Build-specific surface (Fortnite EAC-EOS, Nov 2026 pinned build).**
> The byte-verified IOCTL surface for this build is under "Pinned-build
> surface." It differs materially from the "generic / historical" IOCTL
> model that circulated for earlier EAC titles (magic-plus-MAC header,
> session-key handshake, APC signalling, three-strikes session poisoning).
> That generic model is retained at the end as **labelled history only**
> and is *not* what `EasyAntiCheat_EOS.sys` does on this build. Sources:
> `CORRECTIONS.md` §5, `ARCHITECTURAL_FACTS.md` §10/§11,
> `EAC_FINAL_DOSSIER.md` §4.8, `EAC_MASTER_DOSSIER.md` §15.

## Internals

### Pinned-build surface **[byte]**

**Device:** `\Device\EasyAntiCheat_EOS` (DOS symlink
`\\.\EasyAntiCheat_EOS`). The driver image is
`EasyAntiCheat_EOS.sys` (~46 MiB, `ARCHITECTURAL_FACTS.md` §1).

**Dispatch:** The driver registers `IRP_MJ_CREATE`, `IRP_MJ_CLOSE`, and
`IRP_MJ_DEVICE_CONTROL`. The `IRP_MJ_CREATE` handler is **stateless**
(returns `STATUS_SUCCESS` with `Information = 0` and allocates no
`FsContext`). There is no per-`FILE_OBJECT` session state.

**Authorization is per-`EPROCESS`.** Every IOCTL handler executes a
common prologue that checks

```
PsGetCurrentProcess() == session.AuthorizedEprocess
```

Only the process registered during `SESSION_AUTH` is authorised; a
different caller holding the same `FILE_OBJECT` handle is rejected.
(`CORRECTIONS.md` §5.)

**Handler bank:** 15 protected labels in the `0x22E0xx` control-code range
(`0x22E00F`..`0x22E06B`) are catalogued in `EAC_MASTER_DOSSIER.md` §15.
Only the native `0x22E047` parser has high-confidence product semantics.
Human-readable names for the other handlers are shape inferences unless
verified by probe. In particular, `SESSION_AUTH` and `READ_MEM` are not
byte-proven labels.

| IOCTL code  | Handler RVA | Arg reg | Confidence | Inferred name                | Shape summary |
|-------------|-------------|---------|------------|------------------------------|---------------|
| `0x22E04B`  | `0x576E6`   | `r9`    | **dispatch arithmetic verified; SESSION_AUTH unresolved** | `SESSION_AUTH` (inference) | Protected next-dispatch microhandler; 24/24 arithmetic checks |
| `0x22E00F`  | `0xCA4A3`   | —       | low        | `READ_MEM` (inference)       | Triad-shaped access pattern; mid-instruction protected label |
| `0x22E01F`  | `0xCB637`   | —       | medium     | `GET_VAD`                    | PID 4B at `+0x8`, flags/count 4B at `+0x10`, target VA 8B at `+0x20`, output via `irp+0x70` |
| `0x22E067`  | `0xCE12D`   | —       | low        | `SELF_CHECK`                 | Zeros 4 bytes at `arg2+0x0` — clears a status/health slot |
| `0x22E04F`  | `0xCD26C`   | —       | low        | `CRL_UPDATE`                 | No args — fire-and-forget CA11 CRL refresh |
| `0x22E043`  | inline      | —       | low        | `HWID_READ`                  | Only inline top-level handler; `+0x10`/4B, `+0x20`/8B — hot small no-sub-dispatch |
| `0x22E007`  | `0xC79C0`   | `r9`    | low        | `GET_MODULE_INFO`            | `+0x10`/4B, `+0x20`/8B — fixed-shape descriptor return |
| `0x22E017`  | `0xCAEC2`   | `rdx`   | low        | `HASH_QUERY`                 | `+0x10`/4B, `+0x20`/8B — hash region or digest lookup |
| `0x22E01B`  | `0xCB391`   | `rdx`   | low        | `ENUM_HANDLES`               | `+0x10`/4B, `+0x20`/8B |
| `0x22E023`  | `0xCC32F`   | `r9`    | low        | `DRIVER_LIST`                | `PsLoadedModuleList` dump variant; `+0x10`/4B, `+0x20`/8B |
| `0x22E053`  | `0xCD4FA`   | `rcx`   | low        | `CALLBACK_DUMP`              | List of registered `Ps/Ob/Cm` callbacks; `+0x10`/4B, `+0x20`/8B |
| `0x22E05B`  | `0xCD89E`   | `r9`    | low        | `GET_VAD variant`            | Region query; `+0x10`/4B, `+0x20`/8B |
| `0x22E047`  | `0xCC694` containing function; parser `0xCC729` | six-argument native ABI | **high (parser only)** | `PE_SECTION_RESOLVER` | Indirect image resolver; exact 8-byte section-name match; address/size outputs; resolver unresolved |
| `0x22E063`  | `0xCDD2E`   | `r8`    | low        | state query (`SELF_CHECK` getter) | Reads the global `0x22E067` cleared |
| `0x22E06B`  | `0xCE405`   | `rcx`   | low        | session/handle release / teardown | Highest IOCTL code, `rcx`-only |

All RVA + argument-register + offset values are **byte-verified** in
`EAC_MASTER_DOSSIER.md` §15. The *names* in the "Inferred name"
column follow the dossier's own confidence labelling; the **high**
entries are structurally unambiguous (opaque auth blob vs.
triad-shape memory-copy), the **medium** entry is isolated by having
a PID slot + address + output descriptor (the only handler with that
shape), and the **low** entries mark rows where only the per-row shape,
not the human-readable name, is proven.

**IOCTL issue shape.** The service opens
`\\.\EasyAntiCheat_EOS` and issues `DeviceIoControl`. The older detailed
`SESSION_AUTH` model—PID + nonce + service-image SHA-256 + signed challenge +
session GUID, signer/public-key validation, and a pool-allocated per-session
context—is an **inference**, not byte-proven behavior of `0x1400576E6`.
`extract/audit_ioctl_22e04b.py` proves only that label's next-dispatch formula
(24/24 checks). It does not validate any auth blob, process identity, key,
challenge, pool tag, or `AuthorizedEprocess` transition. See
`IOCTL_22E04B_EVIDENCE_BOUNDARY.md`.

**Codes are not plain immediates.** The 15 IOCTL codes are not
present in the driver image as plain `0x22E0xx` constants; they are
reconstructed by VM / decoded at use site (`ARCHITECTURAL_FACTS.md`
§10). This historically led reversers to miscount or mis-attribute
the IOCTL set.

**Flow (byte-level):**

1. `svc` (`EasyAntiCheat_EOS.exe`, LocalSystem, i386) opens the device.
2. `svc` issues `SESSION_AUTH` (`0x22E04B`) with the opaque auth blob;
   on success the driver stores `svc`'s `EPROCESS` as
   `session.AuthorizedEprocess`.
3. All subsequent IOCTLs from `svc` are authorised by the
   `PsGetCurrentProcess()` identity check in the prologue.
4. Results are drained to user-mode by `svc`'s main loop (see
   [`./39_telemetry_channel.md`](./39_telemetry_channel.md)
   for the onward path to the DataRouter endpoints).
5. Game-process access to the driver goes **through `svc`** (via the
   named section `Global\EasyAntiCheat_EOSBin` and pipe/section
   plumbing in `EAC_IPC_ARCHITECTURE_CRACKED.md`, see
   [`./30_usermode_module_layout.md`](./30_usermode_module_layout.md));
   the game process is not itself the `AuthorizedEprocess`.

### What the pinned build does NOT do (common misconceptions)

- There is **no** `magic / version / session-id / MAC / body_len`
  framing-header struct enforced at the IOCTL boundary.
- There is **no** session-key negotiation that gates subsequent
  IOCTLs via MAC verification per request.
- There is **no** "APC + shared section" driver-to-game signalling
  on top of the IOCTL surface — the game process reaches the
  driver indirectly via `svc`, not via direct APC from the driver.
- There is **no** "three re-handshakes → poisoned session" counter in
  the authenticated prologue; authorisation is a single `EPROCESS`
  identity check.

Those claims, which appear in older write-ups, are **not accurate for
this build**.

### Generic / historical model (labelled, for reference only) **[ext]**

Earlier EAC titles and some older write-ups describe a framed
protocol roughly like this:

```
struct eac_ioctl_hdr_GENERIC_ONLY {
    uint32_t magic;          // build-specific
    uint32_t version;        // bumped per driver release
    uint32_t session_id;
    uint32_t request_id;     // monotonic
    uint8_t  mac[16];        // keyed MAC over request_id + body
    uint32_t body_len;
    // body follows
};
```

...plus a session-key handshake, APC-based driver→game signalling,
and session poisoning after repeated authentication failures.

This section reflects the public model for pre-EOS EAC and still appears
in community write-ups. For the pinned Fortnite EAC-EOS Nov-2026 driver,
the Pinned-build surface section above is what the bytes show.

## Full 15-handler walk

The **full per-handler walk** — every one of the 15 handlers in
`0x22E0xx` with VA, file offset, 16-byte prologue, and byte-grounded
semantic classification — is in
[`./27_ioctl_handlers_full_walk.md`](./27_ioctl_handlers_full_walk.md).

Summary table (handler → owning doc):

| IOCTL | Handler VA | Semantic | Detail |
|---|---|---|---|
| `0x22E007` / `0x00F` / `0x017` | `0x1400C79C0` / `0xC74A3` / `0xCAEC2` | VM micro-ops in shared parent | §4.1–4.3 of 27 |
| `0x22E01B` / `0x01F` | `0xCB391` / `0xCB637` | Per-byte iterator / safe-dispatch callback | §4.4–4.5 of 27 |
| `0x22E023` | `0xCC32F` | VM-context handler (`[r12+0xE8]`) | §4.6 of 27 |
| `0x22E043` | inline | Constant-reply / ping | §4.7 of 27 |
| **`0x22E047`** | containing `0xCC694`; parser `0xCC729` | **Native PE section parser (11/11 probes); resolver unresolved** | `IOCTL_22E047_WALKER.md` |
| `0x22E04B` | `0x576E6` | VMProtect VM-handler (KEY3 = `0x7D138C06E585A82F`) | §4.9 of 27 |
| `0x22E04F` / `0x053` | `0xCD26C` / `0xCD4FA` | Integer comparator / status-reply wrappers | §4.10–4.11 of 27 |
| `0x22E05B` | `0xCD89E` | Path-scan primitive | §4.12 of 27 |
| `0x22E063` / `0x067` / `0x06B` | `0xCDD2E` / `0xCE12D` / `0xCE405` | Signature-scan + module iteration | §4.13–4.15 of 27 |

The dispatcher prologue itself runs the fmix64 hash kernel on
`(DeviceObject, Irp)` — see
[`./24_murmur_fmix64_dispatch_catalog.md`](./24_murmur_fmix64_dispatch_catalog.md).

## Detection Vectors

- Unauthorised attempts to open `\\.\EasyAntiCheat_EOS` → refused at
  create by the device's security descriptor; caller PID + image are
  observable by audit-side plumbing.
- Caller process identity mismatch in the IOCTL prologue →
  `PsGetCurrentProcess() != session.AuthorizedEprocess` short-circuits
  the handler. The observed shape of the rejection is uniform; probing
  the code range by brute force is itself a signal recorded by `svc`
  via driver-return draining.
- IOCTLs issued without a prior successful `SESSION_AUTH` → rejected;
  `svc` is the only expected `AuthorizedEprocess` on this build.
- Any user-mode process other than `svc` holding a handle to the
  device → anomalous (handle-table / `\Device` enumeration crosscheck).

## Known Bypass Surface (historical/public)

- **Reversing the IOCTL protocol.** Partial public fragments exist
  (older EAC titles); for the EAC-EOS pinned build the corpus pins
  2 of 15 handlers and RVA-maps the rest, which is the state of
  the public-research surface for this driver.
- **Broker a device open via a trusted process.** Defeated by the
  per-`EPROCESS` authorisation check in the IOCTL prologue —
  possessing the handle is not enough; the caller process itself has
  to be `session.AuthorizedEprocess`.
- **Replay a captured `SESSION_AUTH`.** The auth blob is signature-
  validated at handler `0x576E6`; without the signing key / live
  challenge material, replay does not yield a new
  `AuthorizedEprocess`.
- **Pretend to be `svc` by image name.** Refused — identity is by
  `EPROCESS`, not by image name.

## References

- Local corpus (byte-verified): `CORRECTIONS.md` §5
  ("IOCTL-set shape and the one near-high-confidence handler"),
  `ARCHITECTURAL_FACTS.md` §10/§11,
  `EAC_FINAL_DOSSIER.md` §4.8,
  `EAC_MASTER_DOSSIER.md` §15 (RVA/arg map of all 15 handlers),
  `EAC_IPC_ARCHITECTURE_CRACKED.md` (svc↔game plumbing).
- Microsoft Docs — `IRP_MJ_DEVICE_CONTROL`, `METHOD_BUFFERED`,
  `IoCreateDevice` / security descriptors,
  `ObReferenceObjectByHandle`, `PsGetCurrentProcess`.
  <https://learn.microsoft.com/windows-hardware/drivers/>
- Cross-links:
  [`./30_usermode_module_layout.md`](./30_usermode_module_layout.md),
  [`./39_telemetry_channel.md`](./39_telemetry_channel.md),
  [`./36_launcher_and_easy_services.md`](./36_launcher_and_easy_services.md).
- UnknownCheats — EAC subforum IOCTL discussions (thread index in
  [`./45_references_and_sources.md`](./45_references_and_sources.md)).
