---
title: Ban Taxonomy
layer: backend
last_updated: 2026-12-05
---

# Ban Taxonomy

## Overview

EAC/Epic enforcement in Fortnite is not a single "ban" — it is a family of
actions differing in scope (session, account, hardware), duration
(cooldown, temporary, permanent), and attribution (client-observed
violation vs. backend correlation). This document enumerates the taxonomy
as exposed through the public EOS Anti-Cheat contract, byte-verified local
payload handling, and publicly observable Fortnite enforcement behavior.

## Internals

### Reason codes (`EOS_EAntiCheatCommonClientActionReason`) **[ext]**

The 11-member enum comes from Epic's official public API reference, not from
strings carved out of the release EOSSDK. `BAN_PAYLOAD_CARVE.md` §4 records the
source URLs and provenance.

| Value | Reason | Official contract meaning, abbreviated |
|---:|---|---|
| `0`  | `EOS_ACCCAR_Invalid`              | not used |
| `1`  | `EOS_ACCCAR_InternalError`        | internal error |
| `2`  | `EOS_ACCCAR_InvalidMessage`       | corrupt/invalid AC message |
| `3`  | `EOS_ACCCAR_AuthenticationFailed` | AC authentication failed |
| `4`  | `EOS_ACCCAR_NullClient`           | AC module failed to load at startup |
| `5`  | `EOS_ACCCAR_HeartbeatTimeout`     | AC heartbeat not received |
| `6`  | `EOS_ACCCAR_ClientViolation`      | failed a client runtime check |
| `7`  | `EOS_ACCCAR_BackendViolation`     | failed a backend runtime check |
| `8`  | `EOS_ACCCAR_TemporaryCooldown`    | temporarily blocked from this game server |
| `9`  | `EOS_ACCCAR_TemporaryBanned`      | temporarily banned |
| `10` | `EOS_ACCCAR_PermanentBanned`      | permanently banned |

The companion `EOS_EAntiCheatCommonClientAction` contract has `Invalid=0` and
`RemovePlayer=1`. These contracts do not reveal Fortnite's duration, account,
or hardware-enforcement policy.

### Client-observed enforcement

- Pinned bytes verify `EOS_AntiCheatClient_AddNotifyPeerActionRequired` at
  client vtable `+0x20` and server
  `EOS_AntiCheatServer_AddNotifyClientActionRequired` at server vtable `+0x10`.
  The former concerns a remote peer; the latter notifies a game server about a
  client. **[byte]** + **[ext]** for public semantics.
- One decrypted client DataRouter record is `Core.PlayerKicked` with
  `KickReason=PartyKickPlayerCheating`. It contains no EOS action/reason,
  detection ID, ban duration, or account/HWID scope. **[observed]**
- `BAN_PAYLOAD_CARVE.md` verifies the separate optional NetProtect
  `EOS_AntiCheatServer_UnprotectMessage` wrapper; it is not evidence that every
  action/ban message traverses that export. **[byte]** + **[ext]**.
- The causal join from SDK/server action to Fortnite host kick and then to the
  captured telemetry is not traced. See
  [./BAN_KICK_CLIENT_VISIBLE_MAP.md](./BAN_KICK_CLIENT_VISIBLE_MAP.md).

### Ban scopes (public behavior) **[ext]**

1. **Session action** — kick from the current match; no persistent mark.
2. **Account ban** — the EOS/Epic account is barred from matchmaking;
   timed or permanent. Appealable through Epic support.
3. **HWID ban** — the hardware composite
   ([./42_hwid_fingerprinting.md](./42_hwid_fingerprinting.md)) is barred
   regardless of account; new accounts on the same machine are banned on
   entry. Publicly reported for repeat/severe offenders.
4. **"Shadow"/restricted matchmaking** — publicly *claimed* for Fortnite
   (cheaters queued together) but **not officially documented**; community
   taxonomy, not a confirmed mechanism. **[verify]** (web search
   2026-12-05 inconclusive — no Epic statement found; shadow-banning is
   documented for *RICOCHET*, not Fortnite/EAC)

### Official policy anchor (web-confirmed 2026-12-05) **[ext]**

Epic's public anti-cheat policy update of 2025-02-27 (effective from
April 2025) sets the current enforcement ladder:

- **First-time cheating offense** → **one-year matchmaking ban**
  (replacing the old immediate lifetime ban).
- **Second offense** → **lifetime ban**.
- Legacy lifetime bans older than one year were lifted under the
  "second chance" policy.
- **Tournament cheating** → one-year matchmaking ban **plus** permanent
  tournament ban; PC competitive play additionally requires TPM 2.0 +
  Secure Boot enabled.

Sources: [The Verge, 2025-02-27](https://www.theverge.com/news/621046/a-reboot-for-fortnite-cheaters),
[PCGamer, 2025-02-27](https://www.pcgamer.com/games/battle-royale/epic-will-give-fortnite-cheaters-a-second-chance-with-a-new-more-forgiving-ban-policy-as-long-as-they-didnt-do-anything-too-awful-or-illegal/),
[Dexerto, 2025-02-27](https://www.dexerto.com/fortnite/fortnite-offers-second-chance-for-players-who-received-lifetime-bans-3149647/),
[tracker.gg summary incl. TPM/Secure-Boot tournament requirement](https://tracker.gg/fortnite/articles/fortnites-new-anti-cheat-jarvis-unbanned-lawsuits-and-more).

### Timing classes (public behavior) **[ext]**

- **Immediate** — live `ClientViolation` enforcement mid-session.
- **Deferred** — ban lands hours/days after the detecting session.
- **Wave** — verdicts accumulated and applied in bulk, a long-standing
  public EAC pattern that destroys the cheat-dev feedback loop (a passed
  test today does not mean undetected).

### Launcher-side refusal (pre-game enforcement) **[byte]**

Distinct from bans: the 62 byte-verified `launcher_error.error_*` keys
(`EAC_COMPLETE_DETECTION_MAP.md`) refuse to launch for environment reasons
(debugger present, kernel modified, DSE off, blacklisted driver loaded,
conflicting AC, …). A launch refusal is not a ban and carries no account
mark.

## Detection Vectors

Ban-relevant signal sources, mapped to their owning docs:

| Signal | Source doc |
|---|---|
| Memory hash mismatch | [./14_memory_integrity_scans.md](./14_memory_integrity_scans.md), [./35_dxgi_and_gpu_surface.md](./35_dxgi_and_gpu_surface.md) |
| Blacklisted process/driver/tool | [./32_process_environment_scans.md](./32_process_environment_scans.md), [./23_historical_bypass_surface_kernel.md](./23_historical_bypass_surface_kernel.md) |
| Hook/syscall anomalies | [./31_usermode_hooks.md](./31_usermode_hooks.md) |
| Input forgery | [./33_input_device_integrity.md](./33_input_device_integrity.md) |
| Telemetry absence/shape | [./39_telemetry_channel.md](./39_telemetry_channel.md) |
| Backend correlation | [./40_backend_verdict_pipeline.md](./40_backend_verdict_pipeline.md) |
| HWID composite | [./42_hwid_fingerprinting.md](./42_hwid_fingerprinting.md) |

## Known Bypass Surface (historical/public)

Conceptual only:

- **Account churning** — new Epic accounts per ban; answered by HWID
  enforcement and phone/credential signals. **[ext]**
- **HWID spoofing** — rotating the composite's components; answered by
  multi-anchor fingerprints + TPM attestation
  ([./42_hwid_fingerprinting.md](./42_hwid_fingerprinting.md)). **[ext]**
- **Appeal/social engineering** — public history of unbans via support;
  orthogonal to the technical pipeline. **[ext]**
- **"Testing on alts"** — the standard cheat-dev workflow; ban waves exist
  specifically to poison this signal. **[ext]**

## References

- Local corpus (byte-verified): `EOS_ANTICHEAT_EXPORTS_FULL.md`,
  `BAN_PAYLOAD_CARVE.md`, `EAC_COMPLETE_DETECTION_MAP.md`,
  `DETECTION_CATEGORY_TO_EVENT.md`
- Cross-links: [./40_backend_verdict_pipeline.md](./40_backend_verdict_pipeline.md),
  [./42_hwid_fingerprinting.md](./42_hwid_fingerprinting.md),
  [./37_eos_sdk_touchpoints.md](./37_eos_sdk_touchpoints.md),
  [./39_telemetry_channel.md](./39_telemetry_channel.md)
- Public: EOS SDK `eos_anticheatcommon_types.h` (public SDK headers);
  <https://dev.epicgames.com/docs/game-services/anti-cheat>;
  <https://easy.ac>; Epic Games support ban-appeal pages
  <https://www.epicgames.com/help/> (Fortnite account-ban articles)
