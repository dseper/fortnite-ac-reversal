---
title: In-Process Internal Observations (44.10)
layer: user
status: final
last_updated: 2026-12-19
---

# 66 — In-process internal observations (44.10)

**Pin:** Fortnite 44.10 (CL-61568780), observed against a private
in-process internal mapped at `0x40000000` by a kernel loader
(build artefacts not redistributed; only the detection-facing
observations below were extracted).
**Companion docs:** [./65_fortnite_44_10_client_surface.md](./65_fortnite_44_10_client_surface.md)
(client-side layout), [./59_cheat_architectures.md](./59_cheat_architectures.md)
Part 2.5 / Part 3 (call-stack detection, hook patterns),
[./31_usermode_hooks.md](./31_usermode_hooks.md),
[./32_process_environment_scans.md](./32_process_environment_scans.md).

> **Scope:** what a working 44.10 internal reveals about the *detectors*
> it has to satisfy — page-protection watch, exception-handler audit,
> call-stack/unwind walks, and the server-visible RPC surface. The
> internal itself (features, menu, aim math) is out of scope and is
> not reproduced here.

---

## Overview

Four observations, each byte- or behaviour-anchored against the
44.10 client and each tightening a claim the earlier docs carry as
inference or community report:

1. **Page-protection changes on game image pages are watched.**
   `VirtualProtect` on an exe `.rdata` vtable page produced EAC
   internal error **`0xEAC02014`**. The working configuration makes
   **zero** user-mode `VirtualProtect` calls on exe/dxgi pages in
   the packed-loader path; dxgi `.text` integrity is restored
   kernel-side instead.
2. **The VEH list is audited.** `AddVectoredExceptionHandler`
   registrations are avoided entirely — EAC walks
   `LdrpVectorHandlerList` for handlers outside signed modules
   (corroborates doc 59 Part 3). Read-probing uses `VirtualQuery`
   gating instead.
3. **Doc 59 Part 2.5's stack-spoof requirements are satisfiable on
   44.10.** ProcessEvent is reached through an 80-frame synthetic
   caller chain built from real exe return addresses, validated
   offline with `RtlVirtualUnwind` (80 frames, all in-exe, clean
   terminator).
4. **Fortnite has its own client→server aimbot-detection RPC:**
   `FortPlayerPawn.ServerSetAimbotDetection(bool)` — sent exactly
   once per session by the observed internal, with value `0`.
   Whether the server audits the call itself is the open question.

## Internals

### 1. Page-protection watch — error `0xEAC02014` **[byte]**

- Trigger: user-mode `VirtualProtect` applied to a game exe
  `.rdata` page holding a vtable. Result: EAC internal error
  `0xEAC02014` surfaced in-game. **[byte]** (observed on 44.10)
- Avoidance in the working configuration: no `VirtualProtect` on
  exe or dxgi pages at runtime; the loader restores dxgi `.text`
  from the kernel side (packed-loader path marker
  `PP->_rsvA8 == 0x52535431`). The internal's own image is flipped
  RX by the loader and pinned with `VirtualLock` — the flip is
  loader-side, not a user-mode protection change on a game page.
  **[byte]**
- Reading **[inf]**: the watch is on *protection changes to signed
  image pages* (VAD protection + page hashes), which is cheaper
  and more robust for EAC than diffing every byte — a protection
  flip on `.rdata`/`.text` is itself the anomaly. This refines
  doc 31/32: byte-diff hook detection and protection-change
  detection are separate trips.

### 2. VEH audit avoidance **[byte]**

- No `AddVectoredExceptionHandler` registration. EAC audits
  `LdrpVectorHandlerList` for handlers pointing outside signed
  modules (doc 59 Part 3, dossier 16.12 still cites the same
  mechanism). **[byte]** (absence + stated reason in source
  comments) **[inf]** (audit scope)
- Substitute: `VirtualQuery`-gated reads with a small page-validity
  cache. Note also the measured cost: an in-game `VirtualQuery`
  was observed at ~100 µs (EAC-hooked import path), which is why
  the cache exists — a detection-relevant performance anchor for
  doc 32's import-hook discussion. **[byte]**

### 3. Stack-spoofed ProcessEvent — doc 59 Part 2.5 field confirmation **[byte]**

All reflected calls go through one trampoline
(`ProcessEvent` RVA `0x802E8`, doc 65 §6) that builds a synthetic
caller chain on the real thread stack before jumping to the
target:

- **Chain:** 80 frames total. Frame 0's return address is a real
  in-exe `jmp rbx` site (G0) inside a simple-unwind function;
  frames 1–79 are return addresses taken immediately after real
  `call` instructions in eligible functions.
- **Frame selection (build-time scan of the 44.10 image):**
  candidates are `.pdata` functions whose unwind info is
  push/alloc-only (no frame pointer, flags 0) with unwind delta
  in `{0x28, 0x38, 0x48, 0x58}` (stride keeps every slot at
  RSP ≡ 8 mod 16); return sites are picked after real calls;
  entries are spread across the image by region bucket.
- **Validation:** the constructed chain was walked offline with
  the real `RtlVirtualUnwind` against the 44.10 image — 80
  frames, all inside the exe, clean terminator. **[byte]**
- **Guard:** object/UFunction pointers are sanity-checked
  (vtable inside the exe image) before dispatch; a stale object
  otherwise crashes inside ProcessEvent's obfuscated dispatch
  lookup. **[byte]**

Against doc 59 Part 2.5's requirements list: every frame in-exe
✔, unwind-consistent return addresses ✔, alignment preserved ✔.
This upgrades Part 2.5 from "requirements for a working spoofer"
(community-reported) to "demonstrated satisfiable on 44.10"
(single-source observation, not independently reproduced here —
tier accordingly). The scanner that builds the pool is a
pure-Python `.pdata` walk; the mechanism, not the code, is the
evidence.

### 4. `ServerSetAimbotDetection` — Fortnite's own aim RPC **[byte]**

- Reflected surface: `FortPlayerPawn.ServerSetAimbotDetection(bool)`
  exists in the 44.10 SDK (absent from earlier corpus notes in
  this repo — first recorded here). **[byte]**
- Observed behaviour: an in-process client resolves it by encoded
  name (XOR-0xA5, §5) and calls it **once per session, with `0`**,
  on first aimbot activation. **[byte]**
- **UNRESOLVED:** server handling. Options: (a) no-op / telemetry
  only, (b) server audits *that the client sent it at all* — a
  client volunteering an aimbot-detection RPC is inherently
  anomalous, (c) the flag is normally set by EAC/Fortnite code
  paths the internal is pre-empting. No server-side evidence in
  this corpus distinguishes these. Recorded because doc 65 §4's
  reflected-class table should grow by this RPC once its
  direction (client-writable flag vs. server-set state) is pinned.

### 5. Supporting hygiene (what string/VAD scans see) **[byte]**

Corroborating details for docs 31/32, all observed in the source:

- Mapped image at fixed `0x40000000` (allocation
  `0x40000000..0x4003FFFF`), flipped RX loader-side; PE
  header/exports wiped when the loader allows; mutable state only
  in RW side pages — no mutable statics in the RX image.
- Entry is a **vtable shadow**: the `UGameViewportClient` vtable
  is copied (512 slots), the `DrawTransition` slot is matched by
  exact RVA `0x5EA6E6` (doc 65 §6's slot-102 body) and swapped
  in the *copy*; the stub then jumps to the original with the
  caller's stack, so no return address points into the mapped
  image. Consistent with doc 65 §2's finding that the
  virtual-dispatch surface carries zero glue-section xrefs.
- All UE object/function names are stored XOR-0xA5 encoded —
  no plaintext `ProcessEvent`/`StaticFindObject` strings in the
  image, against doc 32's string-scan surface.
- `PlayerController.ClientWasKicked` reason text is rewritten via
  a `UFunction->Func` (+0xE0) data hook (same hook family as
  doc 58's client-visible kick map): the displayed text changes
  ("ban" wording only when the reason contains "ban"); the kick
  itself is unaffected. **[byte]** (mechanism) **[inf]** (no
  server effect — text is client-side by construction)

## Detection Vectors

- **Protection flips are a tripwire of their own** (§1):
  changing the protection of a signed image page — even without
  writing a byte — produced a hard EAC error. Any loader strategy
  messing with game VAD protections is observable before any
  integrity diff runs.
- **VEH list membership is identity-checked** (§2): handlers must
  live in signed modules; the workaround (VirtualQuery probing)
  is itself slow (~100 µs/call observed), which shapes what
  in-process code can afford per frame.
- **Call-stack shape is checked, and the check is passable**
  (§3): in-exe return addresses with consistent unwind deltas
  satisfy both frame-counting (doc 59 Mechanism 1) and
  `RtlVirtualUnwind` walks (Mechanism 2) on 44.10. The bar is
  "synthetic but indistinguishable", with the pool-selection
  constraints above as the measurable criteria.
- **Client-volunteered AC RPCs are self-incriminating surface**
  (§4): `ServerSetAimbotDetection(0)` is the only aim-side RPC
  in the observed internal, and it is also the most obviously
  anomalous packet a client can send. Kick-risk ranking in the
  source puts server-RPC misuse (moderator/creative/build
  batches) at greater kick risk than any read-only feature —
  server validation, not code detection, is the binding
  constraint for those paths. **[inf]** (single-source audit)

## Known Bypass Surface (historical / public)

No new bypass claims. This doc records detector behaviour
observations from one 44.10 internal; the historical record
stays in [./23_historical_bypass_surface_kernel.md](./23_historical_bypass_surface_kernel.md),
[./44_historical_bypass_surface_usermode.md](./44_historical_bypass_surface_usermode.md),
[./59_cheat_architectures.md](./59_cheat_architectures.md), and
[./60_eac_emulation_reality.md](./60_eac_emulation_reality.md).
Open items **UNRESOLVED**:

1. `ServerSetAimbotDetection` server semantics (§4).
2. Independent reproduction of the §3 unwind validation.
3. Whether `0xEAC02014` also triggers on protection flips of
   other signed modules (dxgi tested via the restore path, not
   the error path) or only the exe image.
4. `LdrpVectorHandlerList` audit scope on current agent
   (allowlist contents, walk frequency).

## References

- [./65_fortnite_44_10_client_surface.md](./65_fortnite_44_10_client_surface.md)
  — client layout, slot-102 DrawTransition body, keystone RVAs.
- [./59_cheat_architectures.md](./59_cheat_architectures.md)
  Part 2.5 (call-stack/frame-counting) and Part 3 (hook patterns,
  VEH row) — §3 above is their field confirmation.
- [./31_usermode_hooks.md](./31_usermode_hooks.md) /
  [./32_process_environment_scans.md](./32_process_environment_scans.md)
  — hook-detection and scan surfaces refined by §1/§2/§5.
- [./58_cleaner_ban_traces.md](./58_cleaner_ban_traces.md) —
  client-visible kick/ban text map behind §5's last bullet.
- `STATUS.md` §H — rows added for §1/§3/§4 of this doc.
