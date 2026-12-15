---
title: Backend Verdict Pipeline
layer: backend
last_updated: 2026-12-05
---

# Backend Verdict Pipeline

## Overview

Client-side EAC never decides a ban. It produces **events**; Epic's backend
produces **verdicts**. This document describes the server-side pipeline:
ingestion of client telemetry, correlation, verdict issuance, and
enforcement back down to the client. The client half of this pipeline is
byte-verified in the corpus; the server half is Epic infrastructure and is
documented from the public EOS contract and observable behavior — those
claims are **[ext]** and marked.

## Internals

### Pipeline stages

```
[game process]  a.dll / b.dll / stub findings
      |  (named pipe / shared section)
      v
[svc.exe]  event assembly, AntiCheat.* schema, TPM-attested identity
      |  HTTPS JSON  (./39_telemetry_channel.md)
      v
[DataRouter ingestion]  api.epicgames.dev / datarouter.ol.epicgames.com
      |                                              [ext]
      v
[detection analytics]  per-event rules + cross-session correlation
      |                                              [ext]
      v
[verdict store]  account / HWID / session-scoped actions
      |                                              [ext]
      v
enforcement paths:
  (a) live: EOS_AntiCheatServer -> AddNotifyClientActionRequired -> kick
  (b) deferred: ban applied to account/HWID, surfaces at next auth
  (c) wave: verdicts batched and applied en masse (public EAC pattern)
```

### What the client contributes (byte-verified anchors)

- **Event taxonomy**: 24 `AntiCheat.*` event names (count anchored in
  `FMIX64_PREIMAGES_RECOVERED.md`); detection-category →
  event mapping in `DETECTION_CATEGORY_TO_EVENT.md` /
  `DETECTION_trigger_to_event_xref.md`. **[byte]**
- **Identity fields**: `entId`, `OSName`, `OSVer`, `BuildId`,
  `SessionId`, EOS identity GUIDs (`ARCHITECTURAL_FACTS.md` §5). **[byte]**
- **Attestation**: svc TPM machinery (tbs.dll/ncrypt.dll; only
  `TPM2_EvictControl` `0x120` is assembled in-process — quotes/certify
  delegated to the Microsoft Platform Crypto Provider via NCrypt,
  `DETECTION_tpm_attestation.md`) gives the backend a hardware-anchored
  identity claim
  ([./42_hwid_fingerprinting.md](./42_hwid_fingerprinting.md)). **[byte]**
  (machinery) / **[inf]** (field binding)
- **Live enforcement channel**: `EOS_AntiCheatServer_*` ↔
  `EOS_AntiCheatClient_*` message path with
  `AddNotifyClientActionRequired` / `AddNotifyPeerActionRequired`
  callbacks (`EOS_ANTICHEAT_EXPORTS_FULL.md`,
  [./37_eos_sdk_touchpoints.md](./37_eos_sdk_touchpoints.md)). **[byte]**

### What the backend does (public contract) **[ext]**

1. **Ingest**: DataRouter is Epic's general event-ingestion service
   (EOS SDK events use the same rail) — schema-validated, session-keyed.
2. **Correlate**: events are joined per `SessionId`, per account, per
   HWID composite, and across sessions. A single ambiguous event
   (e.g. one blacklisted-driver residue string) scores; reproducible
   corroborating events convict.
3. **Decide**: verdicts range from session-only (kick) to permanent
   account + HWID enforcement — taxonomy in
   [./41_ban_taxonomy.md](./41_ban_taxonomy.md).
4. **Enforce**:
   - **Live**: a game server can receive `AddNotifyClientActionRequired`
     through the EOS AC integration. The public
     `EOS_EAntiCheatCommonClientActionReason` contract includes
     `ClientViolation`, `BackendViolation`, `TemporaryCooldown`,
     `TemporaryBanned`, and `PermanentBanned` (11 values total). These names
     and integers come from Epic's official API reference, **not** from enum
     strings byte-carved out of EOSSDK. **[ext]**
   - **Deferred/wave**: bans applied at the account store surface at next
     login/matchmaking, which decouples the cheat's signal from the
     detection that caused it. Ban waves are longstanding public EAC/Epic
     behavior.

   The captured client independently emitted one `Core.PlayerKicked` event
   labelled `PartyKickPlayerCheating`, but no artifact maps that host-game
   string to a numeric EOS reason or proves persistent enforcement. See
   [./BAN_KICK_CLIENT_VISIBLE_MAP.md](./BAN_KICK_CLIENT_VISIBLE_MAP.md).
   **[observed]**.
5. **Feed back**: verdict outcomes update client-side rules — module
   updates via the CDN channel
   ([./36_launcher_and_easy_services.md](./36_launcher_and_easy_services.md))
   ship new detection content without a game patch.

### Why server-side conviction (design rationale) **[ext]**

Client-side conviction is attacker-visible: an instant kick on detection X
tells the cheat developer exactly what was caught. Deferred, correlated,
server-side verdicts break the feedback loop — this is the public design
philosophy EAC states (easy.ac) and the reason so much of the local client
is *telemetry production* rather than *local adjudication*.

## Detection Vectors

The pipeline's power is in correlation primitives invisible to any single
client:

- **Cross-session joins** — same HWID composite appearing with rotating
  accounts (ban-evasion pattern). **[ext]**
- **Fleet-wide rarity** — a memory-hash mismatch or module hash seen on N
  machines total vs. millions of clean ones. **[ext]**
- **Attestation-consistency** — TPM-attested identity disagreeing with
  presented HWID fields (spoofer tell). **[inf/ext]**
- **Heartbeat shape** — event-cadence anomalies (suppressed telemetry,
  selective event loss). **[ext]**

## Known Bypass Surface (historical/public)

Conceptual only:

- **Telemetry starvation** — blocking the channel entirely; becomes the
  signal itself (absence + kick-on-heartbeat-loss). **[ext]**
- **Event forgery at scale** — emulating a "clean" client; attestation and
  per-session nonces are the designed counter. **[inf/ext]**
- **Identity laundering** — new account + spoofed HWID; countered by
  composite fingerprints (multiple independent hardware anchors) and
  behavioral analytics. See [./42_hwid_fingerprinting.md](./42_hwid_fingerprinting.md). **[ext]**
- **Staying below conviction threshold** — "legit" cheat tuning to avoid
  behavioral conviction; a real phenomenon publicly, addressed by
  delayed-wave enforcement that removes the tuning signal. **[ext]**

## References

- Local corpus (byte-verified): `DETECTION_CATEGORY_TO_EVENT.md`,
  `DETECTION_trigger_to_event_xref.md`, `SVC_TELEMETRY_ENDPOINTS.md`,
  `SVC_TPM_MANUAL_WALKTHROUGH.md`, `EOS_ANTICHEAT_EXPORTS_FULL.md`,
  `ARCHITECTURAL_FACTS.md` §5
- Cross-links: [./39_telemetry_channel.md](./39_telemetry_channel.md),
  [./41_ban_taxonomy.md](./41_ban_taxonomy.md),
  [./42_hwid_fingerprinting.md](./42_hwid_fingerprinting.md),
  [./37_eos_sdk_touchpoints.md](./37_eos_sdk_touchpoints.md)
- Official: <https://dev.epicgames.com/docs/game-services/anti-cheat>;
  EOS Anti-Cheat enums (public SDK headers, e.g.
  `eos_anticheatcommon_types.h`); <https://easy.ac>
