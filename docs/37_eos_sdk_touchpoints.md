---
title: EOS SDK Touchpoints
layer: user
status: final
last_updated: 2026-12-05
---

# EOS SDK Touchpoints

## Overview

Fortnite talks to EAC through the **Epic Online Services SDK**
(`EOSSDK-Win64-Shipping.dll`, 47,839,632 bytes, SHA-256
`7c3310271c39c19b140554f7263813853ce3c116636f7cb1c85ba35c056811e2`).
The SDK hosts the `EOS_AntiCheatClient_*` and `EOS_AntiCheatServer_*`
C-API surface — the contract between the game (UE5), the EAC modules, and
Epic's backend. This document maps that surface as pinned in the corpus
(`EOS_ANTICHEAT_EXPORTS_FULL.md`, `EOS_PLATFORM_INTERFACE_TREE.md`,
`EOS_API_NAMES.md`, `BAN_PAYLOAD_CARVE.md`). All structural claims
**[byte]**.

## Internals

### Interface discovery **[byte]**

`EOS_Platform_GetAntiCheatClientInterface` → platform vtable slot `0xe0`;
`EOS_Platform_GetAntiCheatServerInterface` → slot `0xe8`. Each
`EOS_Platform_Get*Interface` export is a thin thunk
`test rcx,rcx; mov rax,[rcx]; mov rax,[rax]; call [rax+SLOT]`
(`EOS_PLATFORM_INTERFACE_TREE.md`).

### Export census **[byte]**

- `EOS_AntiCheatClient_*`: **27** exports
- `EOS_AntiCheatServer_*`: **28** exports
- `EOS_AntiCheatCommon_*`: **0** (common types are enums/structs only, no
  functions)
- Total with parsed vtable slots: **55** (57 AntiCheat-prefixed symbols
  found by the ban-payload carve scan)

Client interface (vtable slot offsets in parentheses, from
`EOS_ANTICHEAT_EXPORTS_FULL.md`):

| Family | Exports |
|---|---|
| Session | `BeginSession` (0x50), `EndSession` (0x58), `PollStatus` (0x60) |
| Config | `GetSystemConfig` (0x68), `GetModuleBuildId` (0x78), `GetSystemRequirementStatus` (0x80), `GetPersistentSetting` (0x88), `SetPersistentSetting` (0x90), `AddExternalIntegrityCatalog` (0x98) |
| Game-server messages | `AddNotifyMessageToServer` (0x0) / `Remove…` (0x8), `ReceiveMessageFromServer` (0xa0) |
| Peer messages | `AddNotifyMessageToPeer` (0x10) / `Remove…` (0x18), `RegisterPeer` (0xc0), `UnregisterPeer` (0xc8), `ReceiveMessageFromPeer` (0xd0) |
| Peer auth | `AddNotifyPeerActionRequired` (0x20) / `Remove…` (0x28), `AddNotifyPeerAuthStatusChanged` (0x30) / `Remove…` (0x38) |
| Integrity | `AddNotifyClientIntegrityViolated` (0x40) / `Remove…` (0x48) |
| Message protection | `GetProtectMessageOutputLength` (0xa8), `ProtectMessage` (0xb0), `UnprotectMessage` (0xb8) |

Server interface mirrors client (`AddNotifyMessageToClient`,
`AddNotifyClientActionRequired`, `BeginSession`, `EndSession`,
`RegisterClient`/`UnregisterClient`, `ProtectMessage`/`UnprotectMessage`,
…, 28 exports) — used by Fortnite's dedicated-server build, not the
client shipping binary. **[byte]**

### Data flow

```
UE5 game code
   |  EOS_Platform_GetAntiCheatClientInterface()   [slot 0xe0]
   v
EOS_AntiCheatClient_BeginSession(...)  <-- registers callbacks:
   |    AddNotifyMessageToServer / AddNotifyMessageToPeer /
   |    AddNotifyClientIntegrityViolated / AddNotifyPeerActionRequired
   v
EAC client modules (a.dll/b.dll, ./30_usermode_module_layout.md)
   |  anti-cheat messages via ReceiveMessageFromServer/Peer
   v
Fortnite game server (EOS_AntiCheatServer_* on the server side)
   |  server receives action-required/auth-status notifications about clients
   v
Host-game removal and client-visible telemetry
```

`ProtectMessage`/`UnprotectMessage` are the optional NetProtect game-message
protection surface, separate from `ReceiveMessageFromClient` AC message input.
The `BAN_PAYLOAD_CARVE.md` disasm of
`EOS_AntiCheatServer_UnprotectMessage` (`0x180e75e80`) shows the export shape: a
vtable call (`call [rax+0x80]`) on the interface object, with an early-exit
returning integer `0xa` when a global feature byte (`[rip+0x1e9aa90]`) is below
2. **[byte]** Epic's official result enum names `0xa` as `EOS_InvalidParameters`.
The three action-notification wrappers require non-null handle/options/callback,
leave `ClientData` optional, and return 0 on their invalid path; the instruction
probe passes 33/33 checks.

The captured `Core.PlayerKicked` / `PartyKickPlayerCheating` telemetry is a
host-game observation, not a captured EOS callback or numeric reason. No causal
join is claimed; see `BAN_KICK_CLIENT_VISIBLE_MAP.md`. **[observed]**

### EOS-wide context

The SDK binary contains **3,104** unique `EOS_*` identifiers
(`EOS_API_NAMES.md`) — the AntiCheat surface is 55 of them, but sessions
ride on the platform's Auth/Connect identity: bans and action-required
notifications key off the EOS account identity established by Auth, which
is what makes account + HWID enforcement composable (see
[./41_ban_taxonomy.md](./41_ban_taxonomy.md) and
[./42_hwid_fingerprinting.md](./42_hwid_fingerprinting.md)). The svc-side
identity GUIDs (`1f676c76-…` etc., `ARCHITECTURAL_FACTS.md` §5) are the
service's own EOS telemetry identity tuple. **[byte/inf]**

## Expansion (deep pass 2026-12-05) — full export walk

The complete byte-anchored catalog of all **55 `EOS_AntiCheat*`
exports** (27 Client + 28 Server + 0 Common) with per-export RVA
/ VA / vtable slot, plus the 27-slot collision table showing how
Client and Server share the slot numeric space, now lives in
[`./47_eossdk_full_export_walk.md`](./47_eossdk_full_export_walk.md).

Export-family highlights from the deep walk:

- **Session lifecycle** — `Begin/EndSession` (Client `0x50/0x58`, Server `0x30/0x38`).
- **Message protection (AES-GCM)** — `GetProtectMessageOutputLength`/`ProtectMessage`/`UnprotectMessage` on both sides.
- **Client integrity reporting** — `AddNotifyClientIntegrityViolated` (Client `0x40`).
- **Server-side telemetry** — all `LogPlayer*`/`LogGameRound*` slots (Server `0x88..0xd8`).

## Detection Vectors

- **Session presence**: no live `BeginSession` + heartbeat → server-side
  `AddNotifyClientActionRequired` fires (kick). **[ext]** (public EOS
  contract) + **[byte]** (export surface)
- **Integrity catalog**: `AddExternalIntegrityCatalog` lets the game
  register extra modules for protection; tampered catalogs are an
  integrity violation surfaced via `AddNotifyClientIntegrityViolated`.
  **[byte]** (API) / **[ext]** (semantics per public docs)
- **Message auth**: unprotected or unprotectable game messages are
  rejected server-side. **[byte]** (API) / **[ext]** (semantics)
- **Build pinning**: `GetModuleBuildId` ties the AC module build to the
  game build — stale modules after a patch are a launch-time rejection.
  **[byte]**

## Known Bypass Surface (historical/public)

Conceptual only:

- **Callback neutering** — stubbing `AddNotifyClientIntegrityViolated`
  handlers so violations never reach game logic; visible because the
  backend independently stops receiving heartbeats. **[ext]**
- **ProtectMessage replay/forwarding** — forwarding protected blobs from a
  clean session; session nonces exist precisely to kill replay (public EOS
  design). **[ext]**
- **Fake-session shims** — reimplementing the client interface; fails at
  server `AddNotifyClientActionRequired`/auth-status checks that expect
  backend-signed state. **[ext]**

## References

- Local corpus (byte-verified): `EOS_ANTICHEAT_EXPORTS_FULL.md`,
  `EOS_PLATFORM_INTERFACE_TREE.md`, `EOS_API_NAMES.md`,
  `BAN_PAYLOAD_CARVE.md`, `ARCHITECTURAL_FACTS.md` §5
- Cross-links: [./30_usermode_module_layout.md](./30_usermode_module_layout.md),
  [./38_ue5_antitamper_integration.md](./38_ue5_antitamper_integration.md),
  [./40_backend_verdict_pipeline.md](./40_backend_verdict_pipeline.md),
  [./41_ban_taxonomy.md](./41_ban_taxonomy.md)
- Official EOS Anti-Cheat API reference:
  <https://dev.epicgames.com/docs/api-ref> (Anti-Cheat interfaces);
  integration guide <https://dev.epicgames.com/docs/game-services/anti-cheat>
- Vendor baseline (stock SDK v1.20.1.2 headers/samples/tools, 2026-12-14):
  `research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md`


---

## EOS variant delta vs classic EAC


`EasyAntiCheat_EOS.*` is architecturally similar to classic EAC — if you've reversed classic, reversing EOS is maybe 30% additional work for the deltas. This doc is the diff.

---

## What changed

### Driver

`EasyAntiCheat_EOS.sys` live image is 46,171,808 B (SHA256 `3eabcfe9…c5d2b`, TDS 2026-11-20). Byte-verified IOCTL surface (cycle 1 G019 + G005 kit) is **15 IOCTLs in the range `0x22E007..0x22E06B`, all METHOD_NEITHER**. Only two codes are byte-anchored by semantic right now; the rest still need a live game + WinDbg dynamic kit to resolve handler shape.

| IOCTL code | Semantic (as byte-verified) | Status |
|-|-|-|
| `0x22E043` | `Nt*VirtualMemory` arbitrate channel (log-and-override; 40-byte record in/out). Called from each of the 8 stub trampolines in `eac_usermode_<rand>.dll`. | Byte-verified cycle 1 G010 |
| `0x22E007..0x22E06B` (13 others) | Shape not yet byte-anchored | Handler decode pending dynamic kit |

> *Correction vs. prior community notes:* `0x22E043` was previously described as an inline/constant-reply probe; it is in fact the `Nt*VirtualMemory` arbitrate channel. The community IOCTL-name table (`READ_MEM`, `GET_VAD`, `PATTERN_SCAN`, `CALLBACK_DUMP`, `PHYS_READ`, etc.) carried over from classic-EAC reversing is **[unverified against current corpus]** for the EOS variant — the names are a reasonable priors list but not one of them except `0x22E043` has been bound to a specific code in the EOS driver's dispatch table yet. Treat it as a hypothesis map, not a fact map.

### Transient kernel loader, persistent user-mode service

The kernel driver and the user-mode service are two separate things, and that distinction trips people up:

- **Kernel service `EasyAntiCheat_EOSSys` does NOT exist in the registry at rest** (live-verified cycle 3). The `.sys` file sits on disk inside the Fortnite install, and the user-mode service calls `NtLoadDriver` at game launch, then unloads at game exit. There is no `CurrentControlSet\Services\EasyAntiCheat_EOSSys` key between runs.
- **User-mode service `EasyAntiCheat_EOS` DOES persist** (live-verified cycle 3): `WIN32_OWN_PROCESS`, 32-bit (`IMAGE_FILE_MACHINE_I386` = `0x14C`), `SERVICE_DEMAND_START`, `LocalSystem`. `PROTECTION_LEVEL=NONE` (not PPL), `SERVICE_SID_TYPE=NONE`, `RequiredPrivileges` empty, `FailureActions` empty, default-inherited ACL.
- **SCM SDDL has a non-default ACE** `(A;;RPWPRC;;;WD)` granting Everyone `SERVICE_START + SERVICE_STOP + READ_CONTROL` — which is why the Epic Launcher can start it without a UAC prompt, and why `sc stop EasyAntiCheat_EOS` works from an unelevated prompt.

So `sc query EasyAntiCheat_EOS` **does** return state for the user-mode service; it just won't tell you whether the kernel driver is currently loaded. For that you want `!drvobj` in WinDbg or an `NtQuerySystemInformation(SystemModuleInformation)` walk.

Persistent cross-reboot anchors under `HKLM\SOFTWARE\WOW6432Node\EasyAntiCheat_EOS` (live-verified cycle 3):

- `ErrRpt_LastInitInfo1` — last driver kernel VA (survives reboot).
- `ErrRpt_LastInitInfo2` — loaded driver image size.
- `Attestation\QuoteKeyStatus = 0x2` — TPM AIK provisioned.
- `Attestation\QuoteKeyStatusCode = 0x0` — `TPM_RC_SUCCESS`.

### Symbolic link + device name

- EOS driver's user-visible DOS-device name is `\\.\EasyAntiCheat_EOS` (byte-verified cycle 1 G010 — `CreateFileW` call inside the usermode stub's IPC dispatcher at VA `0x180002902` opens this path per IOCTL).
- Classic uses `\\DosDevices\\EasyAntiCheat → \\Device\\EasyAntiCheat_<random>` [unverified against current corpus — prior community note].

### ObCallbacks altitude

Different number from classic (picked so both can be loaded simultaneously for games that integrate both). Exact altitude value is **[unverified against current corpus]** — not resolved in the driver register-callback path yet.

### Pipe name

Historical community notes record:

- Classic: `\\.\pipe\EasyAntiCheat_<session>`
- EOS: `\\.\pipe\EOS_EAC_<session>`

[unverified against current corpus — carried over from prior community notes]. The primary kernel↔user IPC in the EOS variant observed on-host is the `\\.\EasyAntiCheat_EOS` IOCTL channel (above), not a named pipe; pipe usage, if any, is between the user-mode service and the game process and has not been byte-anchored.

---

## Transport

Through the EOS SDK.

- **Endpoint:** `api.epicgames.dev` (public EOS-SDK transport endpoint).
- **Pin set:** two tables at runtime — (a) a baked-in SPKI-SHA256 table inside the agent DLL used for direct `*.easyanticheat.*` / backend-telemetry pins (same mechanism described in [04 — kernel-user bridge § Part 8](04-kernel-user-bridge.md) and [08 — agent DLL § IAT protection via name hashing](08-agent-dll.md)), and (b) a second table carried inside the EOS SDK `.rdata` used for `api.epicgames.dev` and other `*.epicgames.dev` endpoints that the EOS transport owns. The symbol-name anchors below (`EOS_HTTP::VerifyPeerCertificate`, `EOS_Platform_Tick`, `EOS_HTTPClient_Impl::OnHandshake`) are **[unverified against current corpus — carried over from prior community notes]**; EOSSDK-Win64-Shipping.dll has no stripped-symbol xrefs, and the live installed EOSSDK build on the reference host is post-2026-11-26 and has drifted from the pinned community reference. The xref-by-string-constant approach for locating pin table (b) is still structurally sound; the specific internal method names are the unverified part.
- **No legacy `easyanticheat.net` endpoints.**

The pin-patching technique is the same (`memcmp` → `mov al, 1; ret`); only the location differs from classic. Agent-baked pins (table a) still live where [04](04-kernel-user-bridge.md) and [08](08-agent-dll.md) describe them; EOS-SDK pins (table b) are what this section is about.

---

## What stayed the same

For completeness, so you know where to re-use your classic reversing:

- All kernel callbacks + semantics (`PsSetCreateProcessNotifyRoutineEx`, thread, image, `ObRegisterCallbacks`, `CmRegisterCallbackEx`).
- Handle-strip mechanism + strip masks.
- VAD walker approach (same `EPROCESS` offsets, same lock acquisition).
- Module / VAD diff logic.
- Rules engine file format (same `pbrules.bin` layout — see [06 — pbrules.bin § Layout](06-rules-bin.md)).
- Window scanner / overlay detection.
- Hook detector (with the same bundled baseline approach).
- Integrity timer + jittered interval.

---

## Things specific to EOS SDK integration

### EOS SDK handle propagation

EOS Anti-Cheat Client is exposed through:

```c
EOS_HAntiCheatClient EOS_Platform_GetAntiCheatClientInterface(EOS_HPlatform);
```

Classic EAC has its own C API that doesn't go through this handle pattern. If the game integrates via EOS SDK, the exports exposed by `EasyAntiCheat_EOS_x64.dll` match the public EOS AntiCheat Client interface signatures — the PoC in [13](13-eac-emulation.md) targets this interface.

### Trust level

**CORRECTED 2026-12-14 (vendor SDK v1.20.1.2 headers, `[hdr]`).** There is
no `EOS_AntiCheatClient_AddNotifyMessageToClient` and no public
`AntiCheatTrustLevel` type in the stock SDK. The previous snippet
conflated the server-side callback name with the client interface. What
actually exists on the client (`eos_anticheatclient.h`):

```c
EOS_NotificationId EOS_AntiCheatClient_AddNotifyMessageToServer(
    EOS_HAntiCheatClient, const EOS_AntiCheatClient_AddNotifyMessageToServerOptions*,
    void* ClientData, EOS_AntiCheatClient_OnMessageToServerCallback NotificationFn);   /* ClientServer mode */

EOS_NotificationId EOS_AntiCheatClient_AddNotifyMessageToPeer(...);                    /* PeerToPeer mode */

EOS_NotificationId EOS_AntiCheatClient_AddNotifyPeerAuthStatusChanged(
    EOS_HAntiCheatClient, const EOS_AntiCheatClient_AddNotifyPeerAuthStatusChangedOptions*,
    void* ClientData, EOS_AntiCheatClient_OnPeerAuthStatusChangedCallback NotificationFn);
```

The server-side equivalent is `EOS_AntiCheatServer_AddNotifyMessageToClient`.
Callback registration uses the `AddNotify*` / `RemoveNotify*` pair family
(not `Set*Callback`); all callbacks fire inside `EOS_Platform_Tick` on
the calling thread. Peers' state is the header enum
`EOS_EAntiCheatCommonClientAuthStatus`: `LocalAuthComplete = 1` (validated
by the game server) / `RemoteAuthComplete = 2` (validated by the AC
backend); the server sees the same via
`AddNotifyClientAuthStatusChanged`, plus `ClientType`
(Protected/Unprotected/AIBot), `ClientInput` (MouseKeyboard/Gamepad/Touch)
and `ClientFlags.Admin`. Enforcement is the action/reason pair
(`ClientAction = RemovePlayer`; reasons 1..10 incl. `NullClient = 4`,
`HeartbeatTimeout = 5`, `ClientViolation = 6`, `TemporaryBanned = 9`,
`PermanentBanned = 10`). See `research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md`
§5-§6.

The "transitive trust" behavioural claim is not backed by any public SDK
type — treat it as unverified.

---

## Running EOS variant in a research VM

Same cautions as classic (see [14 — workflow](14-workflow-and-checklist.md)) but with one addition: `sc stop EasyAntiCheat_EOS` *does* work — it stops the user-mode service — but it does **not** unload the kernel driver, because the driver isn't a persistent kernel service in the first place (see § Transient kernel loader, persistent user-mode service above). The driver is loaded via `NtLoadDriver` at game launch and unloaded on game exit.

If you want to examine the driver at rest, copy the `.sys` from the Fortnite install's `EasyAntiCheat_EOS\` directory (on the live reference host that is `...\FortniteGame\Binaries\Win64\EasyAntiCheat\EasyAntiCheat_EOS.sys` — the containing folder has a mix of launcher binaries, driver, and `Settings.json`) before the game ever launches. Once Fortnite launches the EOS variant, it loads the driver; on game exit the driver unloads, but the file on disk may have been swapped if EAC's auto-update ran. Settings live alongside at `...\FortniteGame\Binaries\Win64\EasyAntiCheat\Settings.json` (352 B, 10 flat string-typed keys, live-verified cycle 3) — **not** under `%AppData%`.

---

**Next:** [10 — Cleaner & ban traces](10-cleaner-ban-traces.md)
