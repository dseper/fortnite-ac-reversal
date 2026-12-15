---
title: BattlEye Coexistence
layer: meta
status: final
last_updated: 2026-12-05
---

# BattlEye Coexistence

## Overview

Fortnite is a two-anti-cheat title: it has shipped with both **BattlEye**
and **Easy Anti-Cheat (EOS)** integrations, with the active product
selected per platform/session. This document records what the local corpus
byte-proves about that relationship, how the two products coexist on one
title, and where each product's documentation lives in this folder set.

## Internals

### Byte-verified anchors **[byte]**

1. **EAC treats BattlEye as a conflicting-AC string.** a.dll's plaintext
   blacklist contains `BattlEye` alongside `ACE-BASE` (Tencent ACE),
   `EchoAC`, and `HideToolz` (`ARCHITECTURAL_FACTS.md` §6,
   `BLACKLIST_STRINGS.md`). Interpretation: EAC's pre-flight flags the
   *unexpected concurrent presence* of another AC's components — standard
   mutual-exclusion hygiene between AC products, not hostility toward the
   Fortnite BE build itself. **[byte]** (string) **[inf]** (purpose)
2. **The pinned sample set is the EAC-EOS build.** Launcher
   `FortniteClient-Win64-Shipping_EAC_EOS.exe`, service
   `EasyAntiCheat_EOS.exe`, modules a.dll/b.dll, driver
   `EasyAntiCheat_EOS.sys` (`BINARIES_PIN_MANIFEST.md`). No BattlEye
   binary (`BEService*`, `BEDaisy.sys`, `BEServices_fn.exe`-class) is part
   of this corpus. **[byte]**
3. **Game-side settings** (`fortnite_side/Settings.json`) carry the EOS
   deployment identity the launcher consumes — the switch surface by
   which Epic selects the AC stack per install/platform. **[byte]** (file)
   **[inf]** (switch semantics)

### Coexistence model **[ext]**

Public reporting and vendor behavior (Fortnite Chapter-era migrations were
covered publicly; easy.ac lists Fortnite; battleye.com lists Fortnite as a
protected title):

- **One active AC per session** — the launcher/bootstrap picks a stack;
  both are never simultaneously authoritative for one session. This is why
  "conflicting AC" detection makes sense: if EAC is live and finds BE
  components *active* (rather than merely installed), something is wrong
  with the environment.
- **Per-platform split** — BE historically covered core Windows
  matchmaking; EAC-EOS covers Epic's cross-platform/EOS-integrated path
  (and is the EOS-native choice for Linux/Steam Deck-adjacent scenarios,
  per Epic's public EOS anti-cheat positioning). Public sources checked
  2026-12-05 confirm Fortnite still ships **both** stacks concurrently (e.g.
  <https://shattered.io/eac-vs-battleye-vs-vanguard-tpm-2026/> FAQ
  "Can BattlEye and Easy Anti-Cheat run at the same time? Yes, Fortnite
  is a current example" and
  <https://voidexcheats.com/forum/anti-cheat-comparison-2026> "Fortnite
  runs EAC and BattlEye together"); which stack is authoritative for a
  given session remains server-driven and can change per season.
  **[ext]** (web-confirmed sources; neither is a vendor statement —
  Epic/BattlEye publish no per-platform matrix)
- **Shared backend** — regardless of client stack, verdicts surface
  through Epic account enforcement
  ([./40_backend_verdict_pipeline.md](./40_backend_verdict_pipeline.md));
  account enforcement is independent of which client product produced the
  conviction.

### Document ownership across this doc set

This numbered series documents the **EAC-EOS** stack. BattlEye internals
(kernel component `BEDaisy`-class, BE usermode master module) are out of
scope; where behaviors are parallel (handle callbacks, memory scans,
telemetry), the cross-reference is for comparison only. The kernel docs
([./10_architecture_overview.md](./10_architecture_overview.md)
through [./23_historical_bypass_surface_kernel.md](./23_historical_bypass_surface_kernel.md))
and this user-mode set (30–45) are all EAC-EOS.

## Detection Vectors

- **Conflicting-AC presence** — `BattlEye` (and `ACE-BASE`, `EchoAC`)
  strings consumed by a.dll's pre-flight detector cluster when the wrong
  combination is live. **[byte]**
- **Dual-stack residue** — both products installed is normal for
  Fortnite; both *active* is the anomaly. **[inf]**
- **Cross-product tamper** — tooling built for one product's process
  shape (e.g. a BE-specific injector) is foreign-module signal to the
  other. **[ext]**

## Known Bypass Surface (historical/public)

Conceptual only:

- **Stack confusion** — public attempts to force the "weaker" stack per
  patch cycle (launch-parameter or config tampering); answered by
  server-driven selection and settings validation
  ([./36_launcher_and_easy_services.md](./36_launcher_and_easy_services.md)). **[ext]**
- **BE-vs-EAC technique porting** — techniques publicized against one
  product were routinely tried against the other (the products share the
  *classes* — callbacks, scans, telemetry — not the implementations);
  per-build signature differences make direct ports unreliable. **[ext]**

## References

- Local corpus (byte-verified): `ARCHITECTURAL_FACTS.md` §6,
  `BLACKLIST_STRINGS.md`, `BINARIES_PIN_MANIFEST.md`,
  `fortnite_side/Settings.json`, `EAC_FINAL_DOSSIER.md`
- Cross-links: [./36_launcher_and_easy_services.md](./36_launcher_and_easy_services.md),
  [./32_process_environment_scans.md](./32_process_environment_scans.md),
  [./40_backend_verdict_pipeline.md](./40_backend_verdict_pipeline.md)
- Vendor sites: <https://easy.ac>, <https://www.battleye.com>
- Public BattlEye internals background (different product, same classes):
  vmcall's BattlEye series at secret.club —
  <https://secret.club/2019/02/10/battleye-anticheat.html> ("BattlEye
  anti-cheat: analysis and mitigation") and
  <https://secret.club/2020/01/12/battleye-hypervisor-detection.html>
  ("BattlEye Hypervisor Detection") — web-confirmed 2026-12-05
