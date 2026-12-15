---
title: EOS SDK v1.20.1.2 (CL 61032899) — Vendor Baseline Cross-Check
layer: usermode
status: final
captured: 2026-12-14
source: >
  EOS-SDK-61032899-Release-v1.20.1.2.zip (552,859,987 B, 987 entries),
  downloaded from the Easy Anti-Cheat site. Stock SDK release built
  2026-11-18; version string `1.20.1.2-61032899@Public`.
evidence_tags:
  "[hdr]":  vendor header text shipped in the zip (SDK/Include/*.h)
  "[dll]":  stock SDK shipping DLL (SDK/Bin/EOSSDK-Win64-Shipping.dll, 19,926,968 B, PE walk / disasm)
  "[tool]": output of an Epic tool shipped in the zip (AntiCheatTools 2.4.2)
  "[pdb]":  public symbol file shipped in the zip (SDK/Symbols/Win64/)
  "[pkg]":  file metadata inside the zip (size, SHA-256, RSDS, strings)
---

# EOS SDK v1.20.1.2 (CL 61032899) — Vendor Baseline Cross-Check

This dossier records what the vendor SDK release from the Easy Anti-Cheat
site confirms, corrects, or adds relative to the Fortnite pins in this
repo. It is the stock/public baseline, not a Fortnite build: the zip is
CL 61032899 (2026-11-18), the repo's Fortnite pin is
`++Fortnite+Release-44.00-CL-61084164` (binaries Nov 17-26, 2026).

Tags used below: `[hdr]` vendor header, `[dll]` stock SDK DLL bytes,
`[tool]` Epic tool output, `[pdb]` symbol file, `[pkg]` package metadata.
This dossier does not override any Fortnite byte-verified claim; it
annotates the vendor-side `[inf]` rows in
`EAC_EOS_SDK_INTEGRATION.md` and the reconstructed catalogue sections in
`docs/57` / `docs/62` / `EAC_SERVER_PROTOCOL.md`.

---

## §1 — Stock DLL profile vs Fortnite's EOSSDK-Win64-Shipping.dll

| Property | Stock SDK v1.20.1.2 | Fortnite EOSSDK (Nov 2026 pin) |
|-|-|-|
| Size | 19,926,968 B | 47,839,632 B |
| Exports | **685** named, 52 families | **1,086** named |
| `EOS_AntiCheatClient_*` | **27** | 27 (identical names) |
| `EOS_AntiCheatServer_*` | **28** | 28 (identical names) |
| Version string | `1.20.1.2-61032899@Public` | (Fortnite build) |
| RSDS GUID+age | `0D62555E5F26D649826F03E54D614E8B` (1) | `1BF165FC...` / `9B104251...` per `EAC_BINARY_ARCHITECTURE.md` |
| `.eos` section | 0xa4 B; see §12 | 0xa4 B |

`[dll]` All 55 anti-cheat export names match the Fortnite DLL 1:1 and the
vtable slot mapping is identical (`AddNotifyMessageToServer` 0x00,
client `BeginSession` 0x50, server `BeginSession` 0x30, `Reserved02`
0x70). Stock lacks Fortnite's extra families (K3S, Matchmaking,
TextChatClient, Inventory, Mercury, BroadcastAudio, Audio, ...) which
are why the Fortnite DLL carries ~400 more exports.

Stock sections (`[dll]`): `.text` 0xf32dac, `.rdata` 0x2d02d4, `.data`
0xd34a8, `.pdata` 0xb6364, `.eos` 0xa4, `_RDATA` 0x2208, `.rsrc` 0x68a0,
`.reloc` 0x15ff4.

Stock platform getters: 27 (includes `GetSanctionsInterface`,
`GetIntegratedPlatformInterface`). Stock families: AntiCheatClient 27,
AntiCheatServer 28, Connect 28, Platform 42, Sanctions 5, Sessions 33
(top families).

---

## §2 — Corrections to `EAC_EOS_SDK_INTEGRATION.md`

| Item | Repo said | Vendor SDK v1.20.1.2 | Verdict |
|-|-|-|-|
| Server-mode platform flag | `Flags \|= EOS_PF_IS_SERVER` (§B.2) | **No such macro.** `EOS_Platform_Options::bIsServer` (`EOS_Bool`); flags are only overlay/editor bits (0x1..0x100, `EOS_PLATFORM_OPTIONS_API_LATEST 15`) `[hdr]` | **CORRECTED** |
| Numeric `EOS_AntiCheat_*` codes | 12000..12009 doc-inferred; 12004↔12005 shifted between 1.15/1.16 (§1 #9, §A.4) | Pinned in `eos_result.h` `[hdr]`: 12000..12011 exact (table §3) | **PINNED** |
| `ViolationType` numeric mapping | `[inf]`, gap in §I | Full enum 0..15 in `eos_anticheatclient_types.h` `[hdr]` (table §4) | **CLOSED** |
| Peer auth timeout name | `PeerAuthenticationTimeoutSeconds` (§C.5) | Field is **`AuthenticationTimeout`** in `EOS_AntiCheatClient_RegisterPeerOptions` (v3); min 40, max 120 s `[hdr]` | **CORRECTED** |
| Server register timeout | named only | `RegisterTimeoutSeconds` min 10, max 120, recommended 60 `[hdr]` | **ADDED** |
| `Reserved02` role | header says "reserved, don't call, returns NotImplemented" vs Fortnite body dispatches `[rax+0x70]` (§B.6, §I) | Stock DLL body is **identical to Fortnite's**: `test rcx/rdx` → `mov rcx,[rcx]; mov rax,[rcx]; call [rax+0x70]`; null-arg returns `0xA` `EOS_InvalidParameters`. The header comment contradicts the shipped binary too `[hdr][dll]` | **UPDATED** — not a Fortnite deviation |
| Server `BeginSessionOptions.LocalUserId` | "must be null" from docs | Header: "Dedicated servers **should** set this to null" `[hdr]` | **UPDATED** |
| `EOS_ANTICHEATCLIENT_PEER_SELF` | absent | `(EOS_AntiCheatCommon_ClientHandle)-1`; special self peer handle delivered to `OnPeerActionRequiredCallback` `[hdr]` | **ADDED** |

---

## §3 — Result codes (`eos_result.h`) `[hdr]`

| Code | Name |
|-:|-|
| 12000 | `EOS_AntiCheat_ClientProtectionNotAvailable` |
| 12001 | `EOS_AntiCheat_InvalidMode` |
| 12002 | `EOS_AntiCheat_ClientProductIdMismatch` |
| 12003 | `EOS_AntiCheat_ClientSandboxIdMismatch` |
| 12004 | `EOS_AntiCheat_ProtectMessageSessionKeyRequired` |
| 12005 | `EOS_AntiCheat_ProtectMessageValidationFailed` |
| 12006 | `EOS_AntiCheat_ProtectMessageInitializationFailed` |
| 12007 | `EOS_AntiCheat_PeerAlreadyRegistered` |
| 12008 | `EOS_AntiCheat_PeerNotFound` |
| 12009 | `EOS_AntiCheat_PeerNotProtected` |
| 12010 | `EOS_AntiCheat_ClientDeploymentIdMismatch` |
| 12011 | `EOS_AntiCheat_DeviceIdAuthIsNotSupported` |

The enum order matches the `.rdata` string order listed in
`EAC_EOS_SDK_INTEGRATION.md` §A.4.

---

## §4 — `EOS_EAntiCheatClientViolationType` (`eos_anticheatclient_types.h`) `[hdr]`

| Value | Name | Meaning |
|-:|-|-|
| 0 | `EOS_ACCVT_Invalid` | not used |
| 1 | `IntegrityCatalogNotFound` | integrity catalog file missing |
| 2 | `IntegrityCatalogError` | catalog file corrupt/invalid |
| 3 | `IntegrityCatalogCertificateRevoked` | catalog certificate revoked |
| 4 | `IntegrityCatalogMissingMainExecutable` | primary catalog has no entry for the game main exe (required) |
| 5 | `GameFileMismatch` | disallowed game file modification |
| 6 | `RequiredGameFileNotFound` | disallowed game file removal |
| 7 | `UnknownGameFileForbidden` | disallowed game file addition |
| 8 | `SystemFileUntrusted` | system file failed integrity check |
| 9 | `ForbiddenModuleLoaded` | disallowed code module loaded into game process |
| 10 | `CorruptedMemory` | memory modification detected |
| 11 | `ForbiddenToolDetected` | disallowed tool running in the system |
| 12 | `InternalAntiCheatViolation` | internal AC integrity check failed |
| 13 | `CorruptedNetworkMessageFlow` | client↔server / peer message integrity failed |
| 14 | `VirtualMachineNotAllowed` | running inside a disallowed VM |
| 15 | `ForbiddenSystemConfiguration` | forbidden OS configuration |

Nothing above 15 exists. The deleted "18 = No violation" claim stays dead.

---

## §5 — Common enums (`eos_anticheatcommon_types.h`, client types) `[hdr]`

- `EOS_EAntiCheatCommonClientType`: `ProtectedClient=0`, `UnprotectedClient=1`, `AIBot=2`.
- `EOS_EAntiCheatCommonClientPlatform`: Unknown=0, Windows=1, Mac=2, Linux=3, Xbox=4, PlayStation=5, Nintendo=6, iOS=7, Android=8.
- `EOS_EAntiCheatCommonClientAction`: Invalid=0, `RemovePlayer=1`.
- `EOS_EAntiCheatCommonClientActionReason`: Invalid=0, InternalError=1, InvalidMessage=2, AuthenticationFailed=3, NullClient=4, HeartbeatTimeout=5, ClientViolation=6, BackendViolation=7, TemporaryCooldown=8, TemporaryBanned=9, PermanentBanned=10.
- `EOS_EAntiCheatCommonClientAuthStatus`: Invalid=0, `LocalAuthComplete=1` (validated by game server), `RemoteAuthComplete=2` (validated by AC backend).
- `EOS_EAntiCheatCommonClientFlags`: None=0, Admin=1<<0.
- `EOS_EAntiCheatCommonClientInput`: Unknown=0, MouseKeyboard=1, Gamepad=2, TouchInput=3.
- `EOS_EAntiCheatCommonEventType`: Invalid=0, GameEvent=1, PlayerEvent=2.
- `EOS_EAntiCheatCommonEventParamType`: Invalid=0, ClientHandle=1, String=2, UInt32=3, Int32=4, UInt64=5, Int64=6, Vector3f=7, Quat=8, Float=9.
- `EOS_EAntiCheatCommonGameRoundCompetitionType`: None=0, Casual=1, Ranked=2, Competitive=3.
- `EOS_EAntiCheatCommonPlayerMovementState`: None=0, Crouching=1, Prone=2, Mounted=3, Swimming=4, Falling=5, Flying=6, OnLadder=7.
- `EOS_EAntiCheatCommonPlayerTakeDamageSource`: None=0, Player=1, NonPlayerCharacter=2, World=3.
- `EOS_EAntiCheatCommonPlayerTakeDamageType`: None=0, PointDamage=1, RadialDamage=2, DamageOverTime=3.
- `EOS_EAntiCheatCommonPlayerTakeDamageResult`: None=0, `Downed_DEPRECATED=1`, `Eliminated_DEPRECATED=2`, `NormalToDowned=3`, `NormalToEliminated=4`, `DownedToEliminated=5`.
- `EOS_EAntiCheatClientMode`: Invalid=0, `ClientServer=1`, `PeerToPeer=2`.
- `EOS_EAntiCheatCommonClientSystemConfig` (bitmask, used by `GetSystemConfig` out and server `RegisterClient.RequiredSystemConfig` in):
  `None=0`, bit0 `CryptoProcessor` (TPM / hardware security device active), bit1 `SecureBoot`, bit2 `KernelCodeIntegrity`, bit3 `IOMMU`, bit4 `StableOSVersion` (non-insider/pre-release OS), bit5 `StrictInjectionPolicy` (blocks 3rd-party injection into game process), bit6 `SecureFirmware` (AMD PSP / Intel Boot Guard and no vulnerable firmware), bit7 `DmaRemapping`, bit8 `NoOutdatedOS`.
- `EOS_EAntiCheatClientSystemRequirementStatus`: `NotMet=0`, `MetWithWarning=1`, `FullyMet=2`.
- `EOS_EAntiCheatClientPersistentSetting`: `Invalid=0`, `StrictInjectionPolicy=1` (bool, default `EOS_FALSE`; "all third party libraries non essential to the function of the game are prevented from being injected"). Storage is local to machine + product + deployment, not account-bound, not backend-synced. Windows only (`EOS_NotImplemented` elsewhere).

---

## §6 — API versions, struct deltas, caps and timeouts (`[hdr]`)

Client (`*_API_LATEST`): BeginSession **3**, EndSession 1, GetSystemConfig 1,
Reserved02 1, GetModuleBuildId 1, GetSystemRequirementStatus 1,
GetPersistentSetting 1, SetPersistentSetting 1, AddExternalIntegrityCatalog 1,
ReceiveMessageFromServer 1, GetProtectMessageOutputLength 1, ProtectMessage 1,
UnprotectMessage 1, RegisterPeer **3**, UnregisterPeer 1, ReceiveMessageFromPeer 1,
all Add/RemoveNotify 1, PollStatus 1 (deprecated via `_deprecated.inl`, replaced by
`AddNotifyClientIntegrityViolated`; returns `EOS_InvalidRequest` if the callback is bound).

Server (`*_API_LATEST`): BeginSession **3**, EndSession 1, RegisterClient **4**,
UnregisterClient 1, ReceiveMessageFromClient 1, SetClientDetails 1,
SetGameSessionId 1, SetClientNetworkState 1, GetProtectMessageOutputLength 1,
ProtectMessage 1, UnprotectMessage 1, RegisterEvent 1, LogEvent 1,
LogGameRoundStart **2**, LogGameRoundEnd 1, LogPlayerSpawn 1, LogPlayerDespawn 1,
LogPlayerRevive 1, LogPlayerTick **3**, LogPlayerUseWeapon **2**,
LogPlayerUseAbility 1, LogPlayerTakeDamage **4**.

Struct highlights:

- `EOS_AntiCheatClient_BeginSessionOptions` (v3): ApiVersion, LocalUserId, Mode.
- `EOS_AntiCheatClient_RegisterPeerOptions` (v3): ApiVersion, PeerHandle, ClientType, ClientPlatform, `AuthenticationTimeout` (40..120), AccountId_DEPRECATED, IpAddress, PeerProductUserId.
- `EOS_AntiCheatServer_BeginSessionOptions` (v3): ApiVersion, RegisterTimeoutSeconds (10..120, rec 60), ServerName, bEnableGameplayData, LocalUserId (null for dedicated).
- `EOS_AntiCheatServer_RegisterClientOptions` (v4): ApiVersion, ClientHandle, ClientType, ClientPlatform, AccountId_DEPRECATED, IpAddress, `UserId`, `RequiredSystemConfig`, `Reserved02` (int32, must be 0).
- `EOS_AntiCheatClient_GetSystemRequirementStatusOptions`: ApiVersion, ClientSystemConfig (set exactly one flag), OutReasonLength (recommended 512).
- `EOS_AntiCheatClient_PersistentSettingValue`: ValueType (`EOS_AT_BOOLEAN`=0 / `EOS_AT_INT64`=1 / `EOS_AT_STRING`=3), bIsDefaultValue, union { AsBool, AsInt64, AsUtf8 }.
- `EOS_AntiCheatClient_AddExternalIntegrityCatalogOptions`: ApiVersion, `PathToBinFile` (UTF-8 path to a `.bin` catalog "from outside the game directory, for example to support mods that load from elsewhere").
- `EOS_AntiCheatClient_PollStatusOptions` (deprecated): ApiVersion, OutMessageLength (rec 256).
- `Reserved02Options`: ApiVersion, Reserved1 (int64), Reserved2 (uint32), Reserved3 (uint32), Reserved4 (const void*).

Caps / constants:

- `EOS_ANTICHEATCLIENT_ONMESSAGETOSERVERCALLBACK_MAX_MESSAGE_SIZE` = **512**; `..._ONMESSAGETOPEERCALLBACK_MAX_MESSAGE_SIZE` = **512**; `EOS_ANTICHEATSERVER_ONMESSAGETOCLIENTCALLBACK_MAX_MESSAGE_SIZE` = **512**.
- `EOS_ANTICHEATCLIENT_PEER_SELF` = `(EOS_AntiCheatCommon_ClientHandle)-1`.
- `EOS_ANTICHEATCLIENT_REGISTERPEER_MIN_AUTHENTICATIONTIMEOUT` 40 / `MAX` 120.
- `EOS_ANTICHEATSERVER_BEGINSESSION_MIN_REGISTERTIMEOUT` 10 / `MAX` 120.
- `EOS_ANTICHEATCOMMON_REGISTEREVENT_CUSTOMEVENTBASE` 0x10000000; `..._MAX_PARAMDEFSCOUNT` 12.
- `EOS_ANTICHEATCOMMON_LOGEVENT_STRING_MAX_LENGTH` 39; `..._LOGPLAYERUSEWEAPON_WEAPONNAME_MAX_LENGTH` 32; `EOS_ANTICHEATCLIENT_PERSISTENTSETTING_MAX_VALUE_LENGTH` 256.
- `EOS_PLATFORM_OPTIONS_API_LATEST` 15; `EOS_INITIALIZE_API_LATEST` 5; `EOS_INITIALIZE_THREADAFFINITY_API_LATEST` 4.
- Module-not-loaded semantics (`[hdr]`): `GetSystemConfig` / `GetSystemRequirementStatus` / `GetModuleBuildId` return `EOS_NotImplemented` when no AC module is loaded (failsafe NullClient mode, launched without bootstrapper, module too old) or `EOS_NotFound` when supported but none loaded. `Get/SetPersistentSetting` work without a module loaded (read at any time; write applies at next AC client start).
- `BeginSession` documented failure results: InvalidParameters, `EOS_AntiCheat_InvalidMode`, NotConfigured (mandatory notify handler unbound), AlreadyConfigured, InvalidUser, InvalidAuth, NotImplemented, IncompatibleVersion.

---

## §7 — `Reserved02`, header vs shipped bytes

`eos_anticheatclient.h` labels the export "reserved for future use and
must not be called" / "EOS_NotImplemented - Always". The stock v1.20.1.2
DLL body at RVA `0x692210` (`[dll]`):

```
sub rsp,0x28 ; test rcx,rcx ; je null ; test rdx,rdx ; je null
mov rcx,[rcx] ; mov rax,[rcx] ; call qword ptr [rax+0x70]
... ret
null: cmp byte ptr [rip+0xbdd95d],2 ; jb   ; call log ; mov eax,0xa ; ret
```

Same slot (`0x70`), same `0xA` error return as the Fortnite DLL. The
header text is stale relative to the shipped implementation, so the
Fortnite bytes are not a Fortnite-specific deviation.

---

## §8 — Logging surface (`eos_logging.h`, `eos_logging_categories.h`) `[hdr]`

- Category `LogEOSAntiCheat` → enum `EOS_LC_AntiCheat = 24`.
- `EOS_ELogLevel`: Off=0, Fatal=100, Error=200, Warning=300, Info=400, Verbose=500, VeryVerbose=600.
- `EOS_Logging_SetCallback(EOS_LogMessage* {Category, Message, Level})` + `EOS_Logging_SetLogLevel(EOS_LC_AntiCheat, EOS_LOG_VeryVerbose)` (or `EOS_LC_ALL_CATEGORIES`).
- The official AntiCheat sample does exactly this (`Samples/AntiCheat/Server/Source/EosSdk.cpp`): set callback, then `SetLogLevel(EOS_LC_ALL_CATEGORIES, EOS_LOG_VeryVerbose)`.

Use as a runtime probe for SDK-side AC session logs; not anchored to
Fortnite's build yet.

---

## §9 — `EOS_Sanctions` surface (`eos_sanctions.h`, `eos_sanctions_types.h`) `[hdr]`

`EOS_Platform_GetSanctionsInterface` → `QueryActivePlayerSanctions`,
`GetPlayerSanctionCount`, `CopyPlayerSanctionByIndex`,
`CreatePlayerSanctionAppeal`.

`EOS_Sanctions_PlayerSanction`: ApiVersion, `TimePlaced` (POSIX),
`Action` (string), `TimeExpires` (0 = permanent), `ReferenceId`.
`QueryActivePlayerSanctionsOptions`: TargetUserId, LocalUserId (dedicated
servers set null). This is the client-facing ban query surface alongside
the backend verdict pipeline in `docs/40`.

---

## §10 — Server gameplay telemetry schema (`eos_anticheatcommon_types.h`) `[hdr]`

None of these field names appear elsewhere in the repo.

- `LogGameRoundStartOptions` (v2): SessionIdentifier, LevelName, ModeName, RoundTimeSeconds, CompetitionType.
- `LogPlayerSpawnOptions` / `LogPlayerDespawnOptions` / `LogPlayerReviveOptions`: TeamId, CharacterId / handles.
- `LogPlayerTickOptions` (v3): PlayerHandle, PlayerPosition (Vec3f*), PlayerViewRotation (Quat*), bIsPlayerViewZoomed, PlayerHealth (float), PlayerMovementState, `PlayerViewPosition` (Vec3f*).
- `LogPlayerUseWeaponData`: PlayerHandle, PlayerPosition, PlayerViewRotation, bIsPlayerViewZoomed, bIsMeleeAttack, WeaponName (32 max).
- `LogPlayerUseWeaponOptions` (v2): ApiVersion, UseWeaponData*.
- `LogPlayerUseAbilityOptions`: PlayerHandle, AbilityId, AbilityDurationMs, AbilityCooldownMs.
- `LogPlayerTakeDamageOptions` (v4): VictimPlayerHandle, VictimPlayerPosition, VictimPlayerViewRotation, AttackerPlayerHandle, AttackerPlayerPosition, AttackerPlayerViewRotation, `bIsHitscanAttack`, `bHasLineOfSight`, `bIsCriticalHit`, HitBoneId_DEPRECATED, DamageTaken, HealthRemaining, DamageSource, DamageType, DamageResult, PlayerUseWeaponData*, `TimeSincePlayerUseWeaponMs`, `DamagePosition` (Vec3f*), `AttackerPlayerViewPosition` (Vec3f*).
- `EOS_AntiCheatCommon_Vec3f` (UE left-handed) x/y/z; `..._Quat` w/x/y/z.
- `RegisterEventOptions`: EventId >= 0x10000000, EventName, EventType, ParamDefs (<=12), ParamDefsCount. `LogEventOptions`: ClientHandle (0 if N/A), EventId, Params (union: ClientHandle/String/u32/i32/u64/i64/Vec3f/Quat/float), ParamsCount.
- `BeginSession.bEnableGameplayData` gates whether these gameplay-data APIs are enabled.

---

## §11 — Tools shipped in the zip (`SDK/Tools/EOS_AntiCheatTools-win32-x64-2.4.2.zip`)

Package `.version` = `91700405e3c51ec654fa3bd7db6fd57427ef0d21`. Files:
`devtools/anticheat_integritytool.exe` + `.cfg`, `dist/start_protected_game.exe`,
`dist/EasyAntiCheat/{EasyAntiCheat_EOS_Setup.exe, Settings.json, SplashScreen.png, Localization/*.cfg, Licenses/*}`.

### §11.1 `anticheat_integritytool.exe` — Anti-Cheat Integrity Tool v3.0.1 `[pkg][tool]`

- Size 518,584 B; SHA-256 `9C1D96B013C8810F00C9B0F2A30FE40C03E25D2CED7782A8544710D4F2783E1A`.
- RSDS GUID `9D46694AE8FFBF47A4B320B890C5214F` age 1; PDB path
  `C:\jenkins\workspace\eos_sdk_tools_windows\Tools\EAC Integrity Tool\Bin\anticheat_integritytool.pdb`.
- Three modes: **generate** (default) builds the hash catalogue + signed
  runtime config; **verify** `verify <game_dir>`; **list** prints every
  path in a `.bin` catalogue or the options in a `.conf`.
- Args: `-productid`, `-v`, `-inkey` (default `base_private.key`),
  `-incert` (default `base_public.cer`), `-incrl` (optional CRL to block
  revoked mod certs, base catalogue only), `-outname` (default `base`),
  `-target_game_dir`, `-target_file` (single-file catalogue for packed
  mods), `-config_file` (default `anticheat_integritytool.cfg`).
- Mod flow: a non-base certificate (`-incert mod1.cer -inkey mod1_private.key -outname mod1`)
  creates only the catalogue, no runtime config — the shipped
  `AddExternalIntegrityCatalog` / "mods from outside the game directory"
  path.
- Config (`anticheat_integritytool.cfg`, version 2): `exclude_size_threshold`,
  `exclude_paths`, `include_paths` (mutually exclusive with exclude),
  `alias_paths`, `exclude_extensions` (default list: .bak .bat .bmp .cfg
  .db .ico .inf .ini .jpg .last .log .manifest .mdb .pdb .png .pubkey .txt
  .vdf .xml), `ignore_files_without_extension`; `runtime_configuration`:
  `max_active_game_instances`, `crash_reporter_name`,
  `anti_tamper_solution_name` (supported names: Arxan, Denuvo, Themida,
  StarForce, VMProtect, SteamDRM, AppSign, Theia, Generic).
- Strings in the tool include both real CA templates
  `Anti-Cheat Integrity Intermediate CA1` and `Anti-Cheat Integrity CA1`
  (the `CA11` / `CA10` printable runs are the DER tag-byte adjacency the
  repo already flagged in `docs/62` §7.2) — independent corroboration
  from a non-Fortnite Epic binary.
- Tool error-code strings: `CertificateExpired`, `CertificateCNMismatch -
  check ProductId`, `CertificateRevoked`, `CertificateRLInvalid`,
  `CertificateRLExpired`, `CatalogueFileVersionUnsupported`,
  `MbedTlsKeyVersionError`, ... (MbedTLS statically linked).

### §11.2 `integritytool list` on the repo's own `corpus/binaries/eac_config/base.bin` `[tool]`

```
Anti-Cheat Integrity Tool v3.0.1 Copyright (C) Epic Games, Inc.
[Info] Provided catalogue is version 5.0.
[Info] 162 files in catalogue:
```

- No key, certificate, or TPM material is requested by `list`; the tool
  parses the catalogue directly. (Paths and hashes are not plaintext in
  the file — the 162 paths contain no readable `FortniteGame/...`
  strings and no zlib/gzip magic; decoding lives in the vendor tool.)
- That **refutes** the old note in `EAC_SERVER_PROTOCOL.md` §4.5 that
  `base.bin` is a sealed pbrules bundle whose content can only be
  decrypted inside `b.dll` with a TPM/NCrypt key: it is the **integrity
  hash catalogue** (`EAC\0` + u32 version 5 at offset 0), and the vendor
  tool reads it without any key.
- Manifest (162 paths) saved at `corpus/binaries/eac_config/base.bin.manifest.txt`.
  Totals: 151 dll, 9 exe, 3 bin, 1 dat, 1 no-ext.
  Top dirs: `FortniteGame/Binaries/Win64` 68, `Engine/Binaries/Win64` 59,
  `Engine/Binaries/ThirdParty` 20, `Engine/Plugins/Runtime` 6,
  `FortniteGame/Binaries/ThirdParty` 5, then single-plugin dirs.
- Notable entries: `FortniteGame/Binaries/Win64/FortniteClient-Win64-Shipping.exe`,
  `.../EOSSDK-Win64-Shipping.dll`, `.../EasyAntiCheat/EasyAntiCheat_EOS_Setup.exe`,
  `.../FortniteBootstrapper.exe`, `.../FortniteClient-Win64-Shipping_EAC_EOS.exe`,
  `.../FortniteClient-Win64-Test_PRE.exe`, `.../FortniteLauncher.exe`,
  `.../configrules.bin`, `.../NvmlWrapper.dll`, `.../dbghelp.dll`,
  CEF/Chromium 147.0.14 build files, D3D12Core, DirectML, NGX DLSS,
  Streamline, XeSS, discord-rpc, tbb, msquic, VC runtime DLLs, and a
  large block of `api-ms-win-*` stubs. The catalogue even hashes the EAC
  installer exe (`EasyAntiCheat_EOS_Setup.exe`) itself.
- `list` on `corpus/binaries/eac_config/runtime.conf`:
  `Anti-cheat client configuration: Version: 1; Maximum amount of active
  client instances: 1; Crash reporter name: N/A; Game binary anti tamper
  solution: None`.
- This closes the `STATUS.md` F rows for the catalogue layout and the
  `base.cer` open question: `base.cer` (subject `CN=prod-fn`, issuer
  `Anti-Cheat Integrity Intermediate CA1`) is the catalogue signing cert
  ("Check that %s is a certificate issued from your game's hash catalogue
  CA"). `game.bin` is the same catalogue type, renamed per title; the
  Fortnite file is `base.bin` in `EasyAntiCheat/Certificates/`.

### §11.3 `dist/start_protected_game.exe` — stock EOS Bootstrapper `[pkg]`

- 6,537,144 B; SHA-256 `64D023869EE179C174DB0F41F4BC080429E04D8A125E31DA4D415692E607E5CB`;
  RSDS GUID `C6BB4D14197F7BAA4C4C44205044422E` age 1, `start_protected_game.pdb`.
- Strings: `Easy Anti-Cheat EOS Bootstrapper/2.0.0`,
  `EasyAntiCheatBootstrapperSemaphore`, env vars
  (`EOS_USE_ANTICHEATCLIENTNULL`, `EOS_ANTICHEAT_BOOTSTRAPPER_IMMEDIATE_EXIT_ON_ERROR`,
  `EOS_ANTICHEAT_BOOTSTRAPPER_PROMPT_RESPONSE`, `EOS_ANTICHEAT_BOOTSTRAPPER_RUN_IN_HEADLESS_MODE`),
  module CDN URLs (`modules-cdn.eac-prod.on.epicgames.com` / `eac-gamedev`),
  datarouter endpoints (`AppID=EOSSDK.AntiCheatExt.Launcher` and `easyanticheat`),
  `Settings.json` keys (`allow_null_client`, `wait_for_game_process_exit`,
  `hide_bootstrapper`, `hide_gui`, `hide_logo_animation`, `productid`,
  `sandboxid`, `deploymentid`), telemetry keys `AntiCheat.Info.Bootstrapper*`.
- Extra strings not in the Fortnite launcher notes: "The anti-cheat module
  does not support interface version %i, retrying with version 2.",
  "Module signature verification failed but is being overridden by '%s'.",
  "Anti-cheat service disabled on backend."
- Same PDB name (`start_protected_game.pdb`) as Fortnite's
  `FortniteClient-Win64-Shipping_EAC_EOS.exe` (GUID `3A5268D3...` in
  `EAC_BINARY_ARCHITECTURE.md`) -> public sibling build of the reversed
  launcher wrapper, usable as a diff base.
- `dist/EasyAntiCheat/Settings.json` is the generic template ("Example
  Game", placeholder ids) — no `allow_null_client` key in the template.

### §11.4 `dist/EasyAntiCheat/EasyAntiCheat_EOS_Setup.exe` — same binary as the repo's service anchor `[pkg]`

- 1,041,336 B (PE32 i386); SHA-256
  `0BBE6D48F45FC155F1C1D029DF8DE67F221B7329010164EDA2DD06D7978340B9`.
- Byte-identical SHA to the `EasyAntiCheat_EOS.exe` service EXE pinned in
  `EAC_EOS_SDK_INTEGRATION.md` frontmatter (Service/1.5.9; RSDS
  `EFA69A70108010184C4C44205044422E`, `EasyAntiCheat_EOS_Setup.pdb`).
- The Nov-23 1.6.0 service (SHA prefix `8f4a4434...`, `docs/64`) is a
  newer private build; this package gives the public 1.5.9 baseline for a
  byte diff.

### §11.5 `Localization/en_us.cfg` delta `[pkg]`

Repo Fortnite copy: 10,942 B. Package copy: 11,260 B.
Sections in the package file: `bugreport` 11, `game_error` 18,
`launcher` 18, `launcher_error` 96, `setup_error` 7, `windows_fonts` 0.

Keys present in the package file and absent from `docs/48` +
`08_eossdk.md`:

| Key | String |
|-|-|
| `error_application` | Game client encountered an application error. Error code: {0} |
| `error_bitset_32` | Please use the 32-bit version of the game |
| `error_disk_space_ex` | Insufficient disk space, needed {0} bytes. |
| `error_empty_executable_field` | The path to the game binary was not provided. |
| `error_launch_ex` | Launch Error: {0} |
| `error_service_required` | Easy Anti-Cheat service required. |
| `error_service_update_failed` | The Easy Anti-Cheat service could not be updated. Please launch the game again. |
| `error_untrusted_boot_signer` | This game only recognizes the Secure Boot keys of supported Linux distributions. This system's boot keys are not among them. |
| `success_initialized` | Easy Anti-Cheat successfully initialized |
| `success_loaded` | Easy Anti-Cheat successfully loaded in-game |

`game_error`: package adds `error_missing_secure_core_feature_list = "{0} are required to play."`
(repo tables list only the singular form); `error_virtual` reads "Cannot
run under Virtual Machine." with a trailing period.

`setup_error` (7 keys, not documented in the repo):
`error_encrypted`, `error_not_installed`, `error_registry`,
`error_rights`, `error_service`, `error_service_ex`, `error_system`.

---

## §12 — `.eos` section layout (stock DLL, 164 B) `[dll]`

| Offset | Field |
|-:|-|
| 0x00 | ASCII version string `1.20.1.2`, NUL-padded to 0x40 |
| 0x40 | ASCII platform `Win64`, NUL-padded to 0x80 |
| 0x80 | uint32 LE changelist `61032899` (`0x03A349C3`, equals the zip's CL) |
| 0x84 | 32 zero bytes to 0xa4 |

The repo previously recorded only the section's existence and size for
Fortnite's EOSSDK. Same 0xa4 size here; Fortnite's copy was not
re-dumped in this pass.

---

## §13 — Public PDB `SDK/Symbols/Win64/EOSSDK-Win64-Shipping.pdb` `[pdb]`

- 6,684,672 B; MSF 7.00; PDB info stream GUID `0D62555E5F26D649826F03E54D614E8B`,
  age 1 — matches the stock DLL's RSDS (same GUID/age), so it binds to the
  stock 1.20.1.2 DLL only.
- Public symbols only; names are anonymised: 36,657 distinct
  `EOS_Internal_<Family>_<hex>` names (e.g. `EOS_Internal_AntiCheat_00B792_5DDF92`,
  `..._Lambda_...`), 21,028 other distinct `EOS_*` names (public API
  exports). No source paths, no MSVC-mangled names, no type info.
- 931 distinct `EOS_Internal_AntiCheat_*` names; family histogram top:
  Core 12,244; RTC 8,210; Lobby 2,320; Auth 2,280; Sessions 2,099;
  Connect 1,411; AntiCheat 931; Achievements 875; Stats 794; Friends 724;
  Presence 656; Ecom 554.
- Use: function-boundary/RVA map for the stock AC implementation; no
  name recovery and no binding to Fortnite's build (different PDB GUIDs).

---

## §14 — `Samples/AntiCheat/{Client,Server}` reference source `[pkg]`

Epic's official sample source (C++, ~30 files + shared utils) is shipped
in the zip and turns the `[inf]` flow steps in `EAC_EOS_SDK_INTEGRATION.md`
§C.5 / §D.2 into vendor source:

- **Server platform**: `PlatformOptions.bIsServer = EOS_TRUE`,
  `Flags = EOS_PF_DISABLE_OVERLAY`, `EOS_Platform_GetAntiCheatServerInterface`.
- **Server session**: `AddNotifyMessageToClient`, `AddNotifyClientActionRequired`,
  `BeginSession` with `RegisterTimeoutSeconds = EOS_ANTICHEATSERVER_BEGINSESSION_MAX_REGISTERTIMEOUT`,
  `ServerName`, `bEnableGameplayData = EOS_FALSE`, `LocalUserId = nullptr`.
- **Registration**: client sends `RegistrationInfo { ProductUserId, EOSConnectIdTokenJWT, ClientPlatform }`;
  server runs `EOS_Connect_VerifyIdToken` then `EOS_AntiCheatServer_RegisterClient`
  with `UserId = verified PUID`; `ClientType` = Protected for Windows/Mac/Linux, else Unprotected.
- **Transport framing** (sample TCP, not EOS wire): `FMessageType` enum
  `{Opaque, RegistrationInfo, ClientActionRequired}` (4 bytes) + `uint32`
  payload length + payload. Client `Opaque` payload max 4096 B. Server
  closes the client connection on `OnClientActionRequired`.
- **Client session**: `EOS_Platform_GetAntiCheatClientInterface`,
  `AddNotifyMessageToServer`, `BeginSession({ LocalUserId, Mode=EOS_ACCM_ClientServer })`,
  then sends registration info. P2P path binds `AddNotifyMessageToPeer`,
  `AddNotifyPeerActionRequired`, `AddNotifyPeerAuthStatusChanged`,
  `BeginSession(Mode=EOS_ACCM_PeerToPeer)`, `RegisterPeer`/`UnregisterPeer`,
  `ReceiveMessageFromPeer`.
- **Logging**: `EOS_Logging_SetCallback` then
  `EOS_Logging_SetLogLevel(EOS_LC_ALL_CATEGORIES, EOS_LOG_VeryVerbose)`.
- The sample confirms `EOS_ACCM_ClientServer` / `EOS_ACCM_PeerToPeer` usage,
  the `EOS_Connect_VerifyIdToken` → `RegisterClient` ordering, and the
  `AuthenticationTimeout`/`RegisterTimeoutSeconds` bounds above.

---

## §15 — What this does NOT change

- No Fortnite byte-verified claim is contradicted: driver / `a.dll` /
  `b.dll` / service / EOSSDK anchors, IOCTL tables, export RVAs, hash
  dispatch constants, PoCs, ban pipeline, HWID docs stay as pinned.
- The stock DLL is not a substitute for Fortnite's EOSSDK for export-level
  work (685 vs 1,086 exports); only the 55 AC exports and the slot
  mapping are identical.
- The PDB does not name Fortnite's AC internals.
- `integritytool` reading `base.bin` does not decrypt `pbrules.bin`
  (`docs/57` rules blob is a separate artifact still absent from the
  corpus); `base.bin` is the integrity hash catalogue, not the rules
  bundle.

---

## §16 — Reproduction commands

```
# stock DLL export census
python -c "import pefile; pe=pefile.PE('EOSSDK-Win64-Shipping.dll', fast_load=True); \
 pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']]); \
 n=[s.name.decode() for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name]; \
 print(len(n), len([x for x in n if x.startswith('EOS_AntiCheat')]))"

# Reserved02 body (stock)
python -c "import pefile; from capstone import *; pe=pefile.PE('EOSSDK-Win64-Shipping.dll'); \
 pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']]); \
 a=[s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'EOS_AntiCheatClient_Reserved02'][0]; \
 md=Cs(CS_ARCH_X86, CS_MODE_64); print('\n'.join(f'{i.address:x} {i.mnemonic} {i.op_str}' for i in md.disasm(pe.get_data(a,64), pe.OPTIONAL_HEADER.ImageBase+a)))"

# .eos section
python -c "import struct; d=open('EOSSDK-Win64-Shipping.dll','rb').read(); \
 pe=struct.unpack_from('<I',d,0x3c)[0]; n=struct.unpack_from('<H',d,pe+6)[0]; so=pe+24+struct.unpack_from('<H',d,pe+20)[0]; \
 [print(d[struct.unpack_from('<IIII',d,so+i*40+8)[3]:][:164]) for i in range(n) if d[so+i*40:so+i*40+4]==b'.eos']"

# catalogue ground truth (AntiCheatTools devtools/anticheat_integritytool.exe)
anticheat_integritytool.exe list corpus/binaries/eac_config/base.bin
anticheat_integritytool.exe list corpus/binaries/eac_config/runtime.conf
```
