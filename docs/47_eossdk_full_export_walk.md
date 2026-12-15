---
title: EOSSDK Full Export Walk
layer: usermode
status: final
last_updated: 2026-12-05
---

# EOSSDK Full Export Walk

## Overview

This doc lifts the full byte-anchored export table from
`EOS_ANTICHEAT_EXPORTS_FULL.md` into contract-compliant doc form. It
enumerates every `EOS_AntiCheat*` export in the pinned
`EOSSDK-Win64-Shipping.dll`, its RVA / VA, the C-ABI vtable slot the
runtime binds it to, and the slot collisions between the Client and
Server interfaces. Companion to
[`./37_eos_sdk_touchpoints.md`](./37_eos_sdk_touchpoints.md) (which
describes the shape and purpose of each surface).

Byte-anchor: `EOSSDK-Win64-Shipping.dll`, ImageBase `0x180000000`,
`EOS_AntiCheat*` export count **55** (27 Client + 28 Server, 0
Common). `EOS_AntiCheatCommon_*` is header-only in this binary —
the common action/reason enums are carried in the Client / Server
surfaces (see [`./41_ban_taxonomy.md`](./41_ban_taxonomy.md) §Reason
codes for the carved 11-member enum).

## Internals

### `EOS_AntiCheatClient_*` — 27 exports, 27 unique slots **[byte]**

| slot | export | RVA | VA |
|---:|---|---|---|
| `0x00` | `AddNotifyMessageToServer` | `0xe74c00` | `0x180e74c00` |
| `0x08` | `RemoveNotifyMessageToServer` | `0xe74c70` | `0x180e74c70` |
| `0x10` | `AddNotifyMessageToPeer` | `0xe74cd0` | `0x180e74cd0` |
| `0x18` | `RemoveNotifyMessageToPeer` | `0xe74d40` | `0x180e74d40` |
| `0x20` | `AddNotifyPeerActionRequired` | `0xe74da0` | `0x180e74da0` |
| `0x28` | `RemoveNotifyPeerActionRequired` | `0xe74e10` | `0x180e74e10` |
| `0x30` | `AddNotifyPeerAuthStatusChanged` | `0xe74e70` | `0x180e74e70` |
| `0x38` | `RemoveNotifyPeerAuthStatusChanged` | `0xe74ee0` | `0x180e74ee0` |
| `0x40` | `AddNotifyClientIntegrityViolated` | `0xe74f40` | `0x180e74f40` |
| `0x48` | `RemoveNotifyClientIntegrityViolated` | `0xe74fb0` | `0x180e74fb0` |
| `0x50` | `BeginSession` | `0xe75010` | `0x180e75010` |
| `0x58` | `EndSession` | `0xe75080` | `0x180e75080` |
| `0x60` | `PollStatus` | `0xe750f0` | `0x180e750f0` |
| `0x68` | `GetSystemConfig` | `0xe75160` | `0x180e75160` |
| `0x70` | `Reserved02` | `0xe751d0` | `0x180e751d0` |
| `0x78` | `GetModuleBuildId` | `0xe75240` | `0x180e75240` |
| `0x80` | `GetSystemRequirementStatus` | `0xe752b0` | `0x180e752b0` |
| `0x88` | `GetPersistentSetting` | `0xe75330` | `0x180e75330` |
| `0x90` | `SetPersistentSetting` | `0xe753a0` | `0x180e753a0` |
| `0x98` | `AddExternalIntegrityCatalog` | `0xe75410` | `0x180e75410` |
| `0xa0` | `ReceiveMessageFromServer` | `0xe75480` | `0x180e75480` |
| `0xa8` | `GetProtectMessageOutputLength` | `0xe754f0` | `0x180e754f0` |
| `0xb0` | `ProtectMessage` | `0xe75560` | `0x180e75560` |
| `0xb8` | `UnprotectMessage` | `0xe755e0` | `0x180e755e0` |
| `0xc0` | `RegisterPeer` | `0xe75660` | `0x180e75660` |
| `0xc8` | `UnregisterPeer` | `0xe756d0` | `0x180e756d0` |
| `0xd0` | `ReceiveMessageFromPeer` | `0xe75740` | `0x180e75740` |

All 27 exports use the `call-return` prologue shape except the six
`Remove*` thunks which use the `call-return-nostd` ABI variant
(mirrored subroutine without the retguard tail). Pattern discipline
is structural: every `Add*` export is paired with a `Remove*` at
`slot + 0x8`.

### `EOS_AntiCheatServer_*` — 28 exports, 28 unique slots **[byte]**

| slot | export | RVA | VA |
|---:|---|---|---|
| `0x00` | `AddNotifyMessageToClient` | `0xe757b0` | `0x180e757b0` |
| `0x08` | `RemoveNotifyMessageToClient` | `0xe75820` | `0x180e75820` |
| `0x10` | `AddNotifyClientActionRequired` | `0xe75880` | `0x180e75880` |
| `0x18` | `RemoveNotifyClientActionRequired` | `0xe758f0` | `0x180e758f0` |
| `0x20` | `AddNotifyClientAuthStatusChanged` | `0xe75950` | `0x180e75950` |
| `0x28` | `RemoveNotifyClientAuthStatusChanged` | `0xe759c0` | `0x180e759c0` |
| `0x30` | `BeginSession` | `0xe75a20` | `0x180e75a20` |
| `0x38` | `EndSession` | `0xe75a90` | `0x180e75a90` |
| `0x40` | `RegisterClient` | `0xe75b00` | `0x180e75b00` |
| `0x48` | `UnregisterClient` | `0xe75b70` | `0x180e75b70` |
| `0x50` | `ReceiveMessageFromClient` | `0xe75be0` | `0x180e75be0` |
| `0x58` | `SetClientDetails` | `0xe75c50` | `0x180e75c50` |
| `0x60` | `SetGameSessionId` | `0xe75cc0` | `0x180e75cc0` |
| `0x68` | `SetClientNetworkState` | `0xe75d30` | `0x180e75d30` |
| `0x70` | `GetProtectMessageOutputLength` | `0xe75da0` | `0x180e75da0` |
| `0x78` | `ProtectMessage` | `0xe75e10` | `0x180e75e10` |
| `0x80` | `UnprotectMessage` | `0xe75e80` | `0x180e75e80` |
| `0x88` | `RegisterEvent` | `0xe75f00` | `0x180e75f00` |
| `0x90` | `LogEvent` | `0xe75f70` | `0x180e75f70` |
| `0x98` | `LogGameRoundStart` | `0xe75fe0` | `0x180e75fe0` |
| `0xa0` | `LogGameRoundEnd` | `0xe76050` | `0x180e76050` |
| `0xa8` | `LogPlayerSpawn` | `0xe760c0` | `0x180e760c0` |
| `0xb0` | `LogPlayerDespawn` | `0xe76130` | `0x180e76130` |
| `0xb8` | `LogPlayerRevive` | `0xe761a0` | `0x180e761a0` |
| `0xc0` | `LogPlayerTick` | `0xe76210` | `0x180e76210` |
| `0xc8` | `LogPlayerUseWeapon` | `0xe76280` | `0x180e76280` |
| `0xd0` | `LogPlayerUseAbility` | `0xe762f0` | `0x180e762f0` |
| `0xd8` | `LogPlayerTakeDamage` | `0xe76360` | `0x180e76360` |

### Slot-collision table (Client vs Server interface overlap) **[byte]**

The two interfaces share the slot numeric space — they are distinct
vtables but the same offsets are used by both. `EOS_AntiCheatClient`
and `EOS_AntiCheatServer` are intentionally parallel interfaces; a
binding-time mismatch (Server function invoked on a Client vtable or
vice versa) produces an immediate type-confusion crash rather than a
silent wrong-call. All 27 slots `0x00..0xd0` have Client+Server
collisions; slot `0xd8` is Server-only.

### Semantic groups

- **Session lifecycle** — `Begin/EndSession` (Client `0x50/0x58`,
  Server `0x30/0x38`). Opens / closes the EOS AC session pair
  required before any Protect/Unprotect traffic.
- **Message protection** — `GetProtectMessageOutputLength` /
  `ProtectMessage` / `UnprotectMessage` on both sides (Client
  `0xa8/0xb0/0xb8`, Server `0x70/0x78/0x80`). AES-GCM authenticated
  envelope over the AC protocol frames.
- **Client-side peer trust** — `RegisterPeer` / `UnregisterPeer` /
  `AddNotifyPeerActionRequired` (Client `0xc0/0xc8/0x20`). Used for
  peer-to-peer trust fabric in games where clients also validate
  each other (Fortnite Save-the-World coop was historical use).
- **Server-side telemetry** — all `LogPlayer*` / `LogGameRound*`
  slots (Server `0x88..0xd8`). Server pipes gameplay events into
  the AC correlation pipeline; see
  [`./40_backend_verdict_pipeline.md`](./40_backend_verdict_pipeline.md).
- **Client integrity reporting** — `AddNotifyClientIntegrityViolated`
  (Client `0x40`). The channel through which the AC module reports
  local hash / scan violations back into game code; see
  [`./41_ban_taxonomy.md`](./41_ban_taxonomy.md) §Client-observed
  enforcement.

### Pointer-reference counts

All 55 exports' VAs were scanned for 64-bit occurrences anywhere else
in the DLL — **0 hits per export**. No in-module indirect dispatch
table references its own exports; dispatch is always through the
caller-provided vtable, never through a self-reference in `.rdata`.
This is the opposite of the pattern in `b.dll`, where splitmix64-m2
pointer obfuscation ties ~1,973 call sites into internal dispatch
tables.

### Vendor baseline comparison — stock SDK v1.20.1.2 (2026-12-14) **[pkg][dll][hdr]**

The stock `EOSSDK-Win64-Shipping.dll` shipped in the EAC-site SDK
package (`EOS-SDK-61032899-Release-v1.20.1.2.zip`, CL 61032899, 19,926,968 B,
version string `1.20.1.2-61032899@Public`) carries **685 exports in 52
families** vs Fortnite's 1,086 — but all **55 anti-cheat export names
match 1:1** and the slot map above is identical (`AddNotifyMessageToServer`
0x00, client `BeginSession` 0x50, server `BeginSession` 0x30, `Reserved02`
0x70, server `LogPlayerTakeDamage` 0xd8). Stock lacks Fortnite's extra
families (K3S, Matchmaking, TextChatClient, Inventory, Mercury,
BroadcastAudio, Audio, ...), which is where the ~400-export gap comes from.

- Stock `EOS_AntiCheatClient_Reserved02` (RVA `0x692210`) has the same
  body as Fortnite's: `test rcx/rdx` -> `mov rcx,[rcx]; mov rax,[rcx];
  call [rax+0x70]`; null-arg -> `0xA` `EOS_InvalidParameters`. The vendor
  header comment ("reserved for future use and must not be called",
  "EOS_NotImplemented - Always") is stale relative to both shipped DLLs.
- Vendor headers pin what the Fortnite DLL strings could not: numeric
  `EOS_AntiCheat_*` results 12000..12011 (`eos_result.h`), full
  `EOS_ACCVT_*` violation enum 0..15, `AuthenticationTimeout` 40..120 s /
  `RegisterTimeoutSeconds` 10..120 (rec 60), 512-byte message caps,
  `EOS_ANTICHEATCLIENT_PEER_SELF = -1`, and per-call API versions
  (client BeginSession v3, RegisterPeer v3; server BeginSession v3,
  RegisterClient v4, LogGameRoundStart v2, LogPlayerUseWeapon v2,
  LogPlayerTick v3, LogPlayerTakeDamage v4).
- Stock `.eos` section (0xa4 B): `"1.20.1.2"` @0x00, `"Win64"` @0x40,
  changelist u32 61032899 @0x80, zero pad to 0xa4. Fortnite's EOSSDK has
  the same 0xa4 section size.
- The stock public PDB (`EOSSDK-Win64-Shipping.pdb`, RSDS GUID
  `0D62555E5F26D649826F03E54D614E8B` age 1) binds to the stock DLL only
  and is anonymised (`EOS_Internal_*`, 931 AntiCheat symbols) — boundary
  map, not names.

Full tables: `research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md`.

## Detection Vectors

- **Vtable hook in game process.** A cheat that replaces an
  `EOS_AntiCheat*` slot with a trampoline is visible at (a) the
  export RVA diverging from the module base + slot, (b) the slot
  pointing into a region that is not `.text` of
  `EOSSDK-Win64-Shipping.dll`. The AC module can audit both.
- **`Reserved02` slot** (Client `0x70`). Export name reserved,
  unused in the public SDK contract; any call through this slot
  from the game is unexpected and can be treated as a tampering
  signal (SDK consumers never hit reserved exports).
- **Begin/EndSession asymmetry.** A `BeginSession` without a
  corresponding `EndSession`, or vice-versa, is a strong
  session-tampering signal — the AC module tracks the pairing
  and backend correlates (see
  [`./40_backend_verdict_pipeline.md`](./40_backend_verdict_pipeline.md)).
- **Protect/Unprotect flow discrepancy.** The three protect-family
  slots are the message-authentication envelope. A session where
  the server receives `UnprotectMessage` input that doesn't balance
  the client's `ProtectMessage` output count is a protocol-layer
  anomaly.

## Known Bypass Surface (historical/public)

- **Replacing EOSSDK-Win64-Shipping.dll with a stub** that simulates
  the 55 exports — historically attempted, blocked in practice
  because the Protect/Unprotect family requires the live session
  key derived inside the AC module, which a stub cannot forge.
  Backend verdict pipeline sees the message stream fall silent and
  bans on correlation.
- **In-process vtable swap** — detected by the AC module's own
  periodic export-RVA check against the module's `EDT`
  (export directory table). Public UC threads from the 2022-2024
  era document multiple failed attempts.
- **Thread-of-execution replay via hooked `ProtectMessage`** — a
  cheat hook that re-encrypts normal game traffic as cover for
  injected commands. Defeated by server-side nonce + sequence
  counter validation in the correlation pipeline (server-side
  behaviour; [ext]).

## References

- Local corpus: `EOS_ANTICHEAT_EXPORTS_FULL.md` (byte source for
  the 55-export table); `EAC_MASTER_DOSSIER.md` §EOS SDK
  integration; `BAN_PAYLOAD_CARVE.md` §6 (companion action/reason
  enum carving).
- Public: Epic EOS SDK header `eos_anticheatclient_types.h` /
  `eos_anticheatserver_types.h` / `eos_anticheatcommon_types.h`
  — <https://dev.epicgames.com/docs/game-services/anti-cheat>.
- Vendor baseline (stock SDK v1.20.1.2, 2026-12-14):
  `research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md`.
- Cross-links:
  [`./37_eos_sdk_touchpoints.md`](./37_eos_sdk_touchpoints.md),
  [`./40_backend_verdict_pipeline.md`](./40_backend_verdict_pipeline.md),
  [`./41_ban_taxonomy.md`](./41_ban_taxonomy.md),
  [`./39_telemetry_channel.md`](./39_telemetry_channel.md).
