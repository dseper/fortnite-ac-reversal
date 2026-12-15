---
title: EAC + EOS SDK Integration — Byte-Grounded Dossier

status: rework-r1
revision: 2
captured: 2026-12-07
vendor_baseline: 2026-12-14 — EOS SDK v1.20.1.2 (CL 61032899) headers/tools cross-check; see EOS_SDK_1_20_1_2_VENDOR_BASELINE.md and §M below
scope: >
  How EasyAntiCheat (the EOS-variant service + driver + launcher) is wired
  into the Epic Online Services SDK (EOSSDK-Win64-Shipping.dll) at the
  binary level, the identity level, the wire level, and the bypass level.
  Everything in this revision was re-derived from the local on-disk
  binaries on 2026-12-07; prior-revision claims that could not be
  anchored at the byte level were either downgraded to [inf] or deleted.
tier_legend:
  "[byte]": byte-exact (VA + file-off + opcodes or string; a re-verifier can grep)
  "[net]":  seen over the wire or derivable from one observable network fact
  "[inf]":  inferred from vendor docs, community research, or structural reasoning — not byte-anchored here
binaries_verified_on_disk:
  EasyAntiCheat_EOS.sys:    46171808 B  SHA-256 3EABCFE97E8A2BDE0B3DB1AB1645C66C8183F053588699D3409D93D2235C5D2B
  EasyAntiCheat_EOS.dll:    24245760 B  SHA-256 C4D06EE450C2770588416228A5692265C68E9AE7CB199B19C19C8AF8784B5DC0
  EasyAntiCheat_EOS.exe:     1041336 B  SHA-256 0BBE6D48F45FC155F1C1D029DF8DE67F221B7329010164EDA2DD06D7978340B9
  EOSSDK-Win64-Shipping.dll:47839632 B  SHA-256 7C3310271C39C19B140554F7263813853CE3C116636F7CB1C85BA35C056811E2
prior_dossiers_consumed:
  - FORTNITE_EAC_COMPLETE.md            (service DLL + driver + launcher map)
  - BAN_PIPELINE_WALKTHROUGH.md         (detection → ban trace)
  - HANDBOOK_INVENTORY_FACTSHEET.md     (cross-cutting facts)
  - OKTA_CLIENTID_CATALOG.md            (plane separation — EAS ≠ EOS)
  - EPIC_IDENTITY_PLANES.md             (Okta / CF-Access / EAS / EOS)
  - ADLL_NAMEDOBJ_INVENTORY.md          (preflight probes, a.dll)
  - TLS_PIN_HARNESS.md                  (service + setup pins = dead code)
  - EAC_FOLDER_FINAL.md                 (binary inventory)
---

# EAC + EOS SDK Integration — Byte-Grounded Dossier

## §0 — Thesis

The EOS SDK (`EOSSDK-Win64-Shipping.dll`) is the **only** binary in the
stack that carries the EOS AntiCheat vocabulary. EAC's service
(`EasyAntiCheat_EOS.exe`), worker DLL (`EasyAntiCheat_EOS.dll`, b.dll)
and kernel driver (`EasyAntiCheat_EOS.sys`) hold **zero** `EOS_*`
strings on disk and operate downstream of the SDK on opaque buffers and
a product/sandbox/deployment/client tuple delivered at install and
launch time [byte, §A]. Every seam that an emulator must either spoof,
blind, or avoid lives either in-process inside the SDK (the AC session,
the ProtectMessage envelope) or in the EAC service's backend leg on
`api.easyanticheat.net` [byte+inf, §G].

## §1 — Headlines (re-derived 2026-12-07)

| # | claim                                                                                  | tier   |
|---|----------------------------------------------------------------------------------------|--------|
| 1 | `EOSSDK-Win64-Shipping.dll` exports **1086** named functions (NumberOfFunctions = NumberOfNames = 1086 in the export directory). | [byte] |
| 2 | Of those, **27** names begin with `EOS_AntiCheatClient_` and **28** with `EOS_AntiCheatServer_`. Full list in §A.4. Previous drafts' 48/39 and 43/37 counts were wrong. | [byte] |
| 3 | `EasyAntiCheat_EOS.dll` (b.dll) has **106** raw `0F 05` opcodes inside `.text` (rawsize `0x291c00`) and **0** classic `49 89 CA B8 ?? ?? ?? ?? 0F 05` SysWhispers stubs. The oft-cited "237" figure is `.text` 106 + VMP-blob 131; the 131 are inside an opaque VMP section and are not confirmed syscall sites. | [byte] |
| 4 | `EasyAntiCheat_EOS.sys` is **46,171,808 B = 44.03 MiB**, not 46 MiB. Byte-count ≈ 46 M conflated with MiB in earlier drafts. | [byte] |
| 5 | `EOS_AntiCheatClient_Reserved02` is a **real vtable dispatch**, not a `NotImplemented` stub. The export at VA `0x180e751d0` returns `EOS_InvalidParameters` (0xA) on the null-arg error branch and calls `[[rcx]+0x70]` on the happy path. Earlier claim it "returns EOS_NotImplemented (16)" is wrong. `EOS_AntiCheatClient_Reserved01` **does not exist** in the export table. | [byte] |
| 6 | The two strings previously framed as byte-anchors — `EOS_AntiCheatServer_BeginSessionOptions.LocalUserId reason: must be null …` and `EOS_AntiCheatServer_ReceiveMessageFromClientOptions.ClientHandle reason: cannot be zero …` — **have 0 hits** in `EOSSDK-Win64-Shipping.dll`. Downgraded to [inf] / deleted. | [byte-neg] |
| 7 | The P2P socket name `EOSAntiCheat` previously cited as a byte fact has **0 hits** in `EOSSDK-Win64-Shipping.dll`. It is a convention from Epic's Unreal plugin reference, not a byte-anchor; downgraded to [inf]. | [byte-neg] |
| 8 | The `ViolationType=18 → "No violation"` claim has no byte anchor and contradicts the enum's own `0 = Invalid` row; deleted. The full enum is left as `[inf]` because only the string `IntegrityCatalog` (2 hits) and no `IntegrityCatalog{NotFound,Error,…}` substrings are in the DLL. **Update 2026-12-14:** vendor `eos_anticheatclient_types.h` in SDK v1.20.1.2 pins the full `EOS_ACCVT_*` enum 0..15 (see §M, §I). | [byte-neg + hdr] |
| 9 | The 12 `EOS_AntiCheat_*` error-enum strings (`ClientProtectionNotAvailable` … `DeviceIdAuthIsNotSupported`) are all present (1 hit each) at the file offsets listed in §A.4. Numeric codes (12000..12009) are **doc-inferred** — downgraded to [inf] because the 12004 ↔ 12005 slot shifted once between SDK 1.15 and 1.16. **Update 2026-12-14:** vendor `eos_result.h` in SDK v1.20.1.2 pins 12000..12011 (see §M and `EOS_SDK_1_20_1_2_VENDOR_BASELINE.md` §3). | [byte + hdr] |
| 10 | `EOS_USE_ANTICHEATCLIENTNULL` is present exactly once in `EOSSDK-Win64-Shipping.dll` at file-off `0x1bb7f20`. | [byte] |
| 11 | svc.exe byte-anchored strings at file-off `0xafc2c` / `0xafce0` / `0xafd85` / `0xafec6` / `0xafe4d` / `0xafba8…0xafbf8` / `0xbba97` — all re-verified in this rev. Values unchanged from R1. | [byte] |

---

## §A — Byte evidence in the on-disk binaries

### §A.1  `EasyAntiCheat_EOS.dll` (b.dll, 24,245,760 B, AMD64, ImageBase 0x180000000)

PE section walk, re-derived in this rev:

```
.text   vaddr=0x001000  vsize=0x291a1a  rawsize=0x291c00
.rdata  vaddr=0x293000  vsize=0x076fec  rawsize=0x077000
.data   vaddr=0x30a000  vsize=0x076f94  rawsize=0x000200
<unnamed VMP>  vaddr=0x381000  vsize=0x00834c  rawsize=0x008400
_RDATA  vaddr=0x38a000  vsize=0x0001f8  rawsize=0x000200
.reloc  vaddr=0x38b000  vsize=0x004698  rawsize=0x004800
<unnamed VMP>  vaddr=0x390000  vsize=0x1401000 rawsize=0x1400e00
.pdata  vaddr=0x1791000 vsize=0x009000  rawsize=0x008800
```
[byte] (pefile over on-disk image).

String scan over the full image for the EOS vocabulary:

| pattern                                      | hits |
|----------------------------------------------|------|
| `EOS_[A-Za-z_]+`                             | 0    |
| `EpicGames[A-Za-z0-9_\-/.:]*`                | 0    |
| `epicgames\.`                                | 0    |
| `productUserId`, `EpicAccountId`             | 0    |
| `ProductId`, `SandboxId`, `DeploymentId`     | 0    |
| `start_protected_game`                       | 0    |
| `EOSSDK`                                     | 0    |
| `EasyAntiCheat/Certificates/` (NTIC path)    | 1    |
| `EasyAntiCheat\Localization\`                | 1    |

[byte] b.dll is EOS-identity-blind at the string level.

Raw `0F 05` opcode count (candidate direct-syscall sites):

```
section              size        0F 05 count   classic SysWhispers stub   mov eax,imm32;0F 05
.text               0x291c00         106                 0                          1
.rdata              0x077000          28                 0                          0
<unnamed VMP blob>  0x1400e00        131                 0                          3
```
[byte]. The 131 hits inside the VMP opaque blob are not confirmed
syscall sites (they are likely encoded data bytes, consistent with a
`0F 05` false-positive rate inside a ~20 MiB random-looking region).
Earlier drafts' "237 direct syscalls" was `.text + blob` summed and
treated as all-real; the floor supportable by this evidence is 106 in
`.text`, with 0 confirmed classic stubs — the actual dispatch logic is
custom and not directly countable without devirtualization [inf].

### §A.2  `EasyAntiCheat_EOS.exe` (service EXE, 1,041,336 B, i386, ImageBase 0x00400000)

PE section walk, re-derived in this rev (adds two small sections the
R1 draft omitted):

```
.text     vaddr=0x001000  vsize=0x0aee5c  rawoff=0x000400
.rdata    vaddr=0x0b0000  vsize=0x0210f4  rawoff=0x0af400
.data     vaddr=0x0d2000  vsize=0x0038e8  rawoff=0x0d0600
.fptable  vaddr=0x0d6000  vsize=0x000080  rawoff=0x0d2200
.tls      vaddr=0x0d7000  vsize=0x000009  rawoff=0x0d2400
.rsrc     vaddr=0x0d8000  vsize=0x0221d8  rawoff=0x0d2600
.reloc    vaddr=0x0fb000  vsize=0x0070d4  rawoff=0x0f4800
```
[byte] (pefile).

VA from file-off: `VA = 0x400000 + 0xb0000 + (file_off − 0xaf400)`.
Re-verified anchors (read `d[off:d.find(0x00, off)]` from disk):

| file_off  | VA         | string (verbatim, truncated at NUL)                                       | role                          |
|-----------|------------|---------------------------------------------------------------------------|-------------------------------|
| `0xafba8` | `0x4b07a8` | `{"Events":[`                                                              | telemetry batch opener [byte] |
| `0xafbb4` | `0x4b07b4` | `{"EventName":"`                                                           | per-event key    [byte]       |
| `0xafbdc` | `0x4b07dc` | `"ProductId":"`                                                            | EOS product id   [byte]       |
| `0xafbea` | `0x4b07ea` | `"SandboxId":"`                                                            | EOS sandbox id   [byte]       |
| `0xafbf8` | `0x4b07f8` | `"DeploymentId":"`                                                         | EOS deployment id[byte]       |
| `0xafc2c` | `0x4b082c` | `https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data?AppVersion=1.0.0&AppEnvironment=Production&UploadType=sdkevents&AppID=EOSSDK.AntiCheatExt.Service&SessionId=` | EOS datarouter leg  [byte+net] |
| `0xafce0` | `0x4b08e0` | `https://datarouter.ol.epicgames.com/datarouter/api/v1/public/data?AppVersion=1.0.0&AppEnvironment=Production&UploadType=eteventstream&AppID=easyanticheat&SessionId=` | legacy EAC leg      [byte+net] |
| `0xafd85` | `0x4b0985` | `Service/1.5.9`                                                            | EAC service UA / version [byte] |
| `0xafdee` | `0x4b09ee` | `application/json`                                                         | Content-Type     [byte]       |
| `0xafe4d` | `0x4b0a4d` | `AntiCheat.Error.Bugcheck`                                                 | telemetry key    [byte]       |
| `0xafe66` | `0x4b0a66` | `AntiCheat.Error.BugcheckDetailed`                                         | telemetry key    [byte]       |
| `0xafea1` | `0x4b0aa1` | `AntiCheat.Error.GameApplicationError`                                     | telemetry key    [byte]       |
| `0xafec6` | `0x4b0ac6` | `AntiCheat.Error.IntegrityViolation`                                       | violation key    [byte]       |
| `0xaff50` | `0x4b0b50` | `AntiCheat.Warning.AbnormalShutdown`                                       | svc shutdown     [byte]       |
| `0xbba97` | `0x4bc697` | `EOS_Setup.exe install 95e760e6a6a447c28dc50db3e78d060f` + continuation    | setup CLI usage  [byte]       |

[byte] grep of the on-disk EXE. Zero hits for any `EOS_AntiCheat*Client_` /
`EOS_AntiCheat*Server_` symbol — those live only in the SDK DLL.

### §A.3  `EasyAntiCheat_EOS.sys` (kernel driver, 46,171,808 B, AMD64)

- Size 46,171,808 B = 44.03 MiB (46,171,808 / 1,048,576) — **not** 46
  MiB [byte].
- SHA-256 `3EABCFE97E8A2BDE0B3DB1AB1645C66C8183F053588699D3409D93D2235C5D2B`
  (re-computed with `sha256sum` in this rev) [byte].
- String scan for `EOS_*`, `EpicGames*`, `ProductId`, `SandboxId`,
  `DeploymentId`: **0 hits each** [byte].
- NTIC cert chain and SPKI blob counts: cross-ref to
  `HANDBOOK_INVENTORY_FACTSHEET.md` (12 RSA SPKIs + 2 ECDSA-P256;
  `0x14260f9b8..0x142613d17`). Not re-derived in this rev — **[inf]**
  on the exact VA range in this document.

Conclusion: the kernel plane is blind to the EOS identity triplet on
disk [byte].

### §A.4  `EOSSDK-Win64-Shipping.dll` (47,839,632 B, AMD64, SHA-256 `7C3310271C39…11E2`)

Export directory counts, re-derived with `pefile` in this rev:

```
NumberOfFunctions = 1086
NumberOfNames     = 1086
```
[byte]. Earlier drafts' "exports 680+ EOS_* functions" understated this
by ~400.

Filter by prefix:

```
EOS_AntiCheatClient_*   count = 27
EOS_AntiCheatServer_*   count = 28
```
[byte]. Earlier drafts' 48/39 and 43/37 were wrong.

**Full byte-anchored AntiCheat client export list** (VA = ImageBase
`0x180000000` + RVA):

```
RVA         VA               name
0x00e75410  0x180e75410      EOS_AntiCheatClient_AddExternalIntegrityCatalog
0x00e74f40  0x180e74f40      EOS_AntiCheatClient_AddNotifyClientIntegrityViolated
0x00e74cd0  0x180e74cd0      EOS_AntiCheatClient_AddNotifyMessageToPeer
0x00e74c00  0x180e74c00      EOS_AntiCheatClient_AddNotifyMessageToServer
0x00e74da0  0x180e74da0      EOS_AntiCheatClient_AddNotifyPeerActionRequired
0x00e74e70  0x180e74e70      EOS_AntiCheatClient_AddNotifyPeerAuthStatusChanged
0x00e75010  0x180e75010      EOS_AntiCheatClient_BeginSession
0x00e75080  0x180e75080      EOS_AntiCheatClient_EndSession
0x00e75240  0x180e75240      EOS_AntiCheatClient_GetModuleBuildId
0x00e75330  0x180e75330      EOS_AntiCheatClient_GetPersistentSetting
0x00e754f0  0x180e754f0      EOS_AntiCheatClient_GetProtectMessageOutputLength
0x00e75160  0x180e75160      EOS_AntiCheatClient_GetSystemConfig
0x00e752b0  0x180e752b0      EOS_AntiCheatClient_GetSystemRequirementStatus
0x00e750f0  0x180e750f0      EOS_AntiCheatClient_PollStatus           (deprecated — kept)
0x00e75560  0x180e75560      EOS_AntiCheatClient_ProtectMessage
0x00e75740  0x180e75740      EOS_AntiCheatClient_ReceiveMessageFromPeer
0x00e75480  0x180e75480      EOS_AntiCheatClient_ReceiveMessageFromServer
0x00e75660  0x180e75660      EOS_AntiCheatClient_RegisterPeer
0x00e74fb0  0x180e74fb0      EOS_AntiCheatClient_RemoveNotifyClientIntegrityViolated
0x00e74d40  0x180e74d40      EOS_AntiCheatClient_RemoveNotifyMessageToPeer
0x00e74c70  0x180e74c70      EOS_AntiCheatClient_RemoveNotifyMessageToServer
0x00e74e10  0x180e74e10      EOS_AntiCheatClient_RemoveNotifyPeerActionRequired
0x00e74ee0  0x180e74ee0      EOS_AntiCheatClient_RemoveNotifyPeerAuthStatusChanged
0x00e751d0  0x180e751d0      EOS_AntiCheatClient_Reserved02           (private — see §B.6)
0x00e753a0  0x180e753a0      EOS_AntiCheatClient_SetPersistentSetting
0x00e755e0  0x180e755e0      EOS_AntiCheatClient_UnprotectMessage
0x00e756d0  0x180e756d0      EOS_AntiCheatClient_UnregisterPeer
```

Shape: 17 non-notify + 5 Add/Remove pairs (= 10) = 27. `Reserved01`
is **not** in the export table; only `Reserved02` is [byte].

**Full byte-anchored AntiCheat server export list**:

```
RVA         VA               name
0x00e75880  0x180e75880      EOS_AntiCheatServer_AddNotifyClientActionRequired
0x00e75950  0x180e75950      EOS_AntiCheatServer_AddNotifyClientAuthStatusChanged
0x00e757b0  0x180e757b0      EOS_AntiCheatServer_AddNotifyMessageToClient
0x00e75a20  0x180e75a20      EOS_AntiCheatServer_BeginSession
0x00e75a90  0x180e75a90      EOS_AntiCheatServer_EndSession
0x00e75da0  0x180e75da0      EOS_AntiCheatServer_GetProtectMessageOutputLength
0x00e75f70  0x180e75f70      EOS_AntiCheatServer_LogEvent
0x00e76050  0x180e76050      EOS_AntiCheatServer_LogGameRoundEnd
0x00e75fe0  0x180e75fe0      EOS_AntiCheatServer_LogGameRoundStart
0x00e76130  0x180e76130      EOS_AntiCheatServer_LogPlayerDespawn
0x00e761a0  0x180e761a0      EOS_AntiCheatServer_LogPlayerRevive
0x00e760c0  0x180e760c0      EOS_AntiCheatServer_LogPlayerSpawn
0x00e76360  0x180e76360      EOS_AntiCheatServer_LogPlayerTakeDamage
0x00e76210  0x180e76210      EOS_AntiCheatServer_LogPlayerTick
0x00e762f0  0x180e762f0      EOS_AntiCheatServer_LogPlayerUseAbility
0x00e76280  0x180e76280      EOS_AntiCheatServer_LogPlayerUseWeapon
0x00e75e10  0x180e75e10      EOS_AntiCheatServer_ProtectMessage
0x00e75be0  0x180e75be0      EOS_AntiCheatServer_ReceiveMessageFromClient
0x00e75b00  0x180e75b00      EOS_AntiCheatServer_RegisterClient
0x00e75f00  0x180e75f00      EOS_AntiCheatServer_RegisterEvent
0x00e758f0  0x180e758f0      EOS_AntiCheatServer_RemoveNotifyClientActionRequired
0x00e759c0  0x180e759c0      EOS_AntiCheatServer_RemoveNotifyClientAuthStatusChanged
0x00e75820  0x180e75820      EOS_AntiCheatServer_RemoveNotifyMessageToClient
0x00e75c50  0x180e75c50      EOS_AntiCheatServer_SetClientDetails
0x00e75d30  0x180e75d30      EOS_AntiCheatServer_SetClientNetworkState
0x00e75cc0  0x180e75cc0      EOS_AntiCheatServer_SetGameSessionId
0x00e75e80  0x180e75e80      EOS_AntiCheatServer_UnprotectMessage
0x00e75b70  0x180e75b70      EOS_AntiCheatServer_UnregisterClient
```

Shape: 22 non-notify + 3 Add/Remove pairs (= 6) = 28 [byte].

**Platform-interface accessors** (byte-anchored in the same table):

```
0x00e8fc40  0x180e8fc40      EOS_Platform_GetAntiCheatClientInterface
0x00e8fca0  0x180e8fca0      EOS_Platform_GetAntiCheatServerInterface
```
Also present: `EOS_Initialize`, `EOS_Platform_Create`, `EOS_Shutdown`,
`EOS_Platform_Release`, `EOS_Connect_Login`, `EOS_Connect_VerifyIdToken`
(all 1 hit each in the export name table, [byte]).

**Error-enum strings in `.rdata`** — first byte offset for each (file-off):

```
0x1bf1bb8  EOS_AntiCheat_ClientProtectionNotAvailable
0x1bf1cc8  EOS_AntiCheat_InvalidMode
0x1bf1ca0  EOS_AntiCheat_ClientProductIdMismatch
0x1bf1c78  EOS_AntiCheat_ClientSandboxIdMismatch
0x1bf1de8  EOS_AntiCheat_ClientDeploymentIdMismatch
0x1bf1c48  EOS_AntiCheat_ProtectMessageSessionKeyRequired
0x1bf1d68  EOS_AntiCheat_ProtectMessageValidationFailed
0x1bf1d30  EOS_AntiCheat_ProtectMessageInitializationFailed
0x1bf1d08  EOS_AntiCheat_PeerAlreadyRegistered
0x1bf1ce8  EOS_AntiCheat_PeerNotFound
0x1bf1e18  EOS_AntiCheat_PeerNotProtected
0x1bf1db8  EOS_AntiCheat_DeviceIdAuthIsNotSupported
```
[byte]. All 12 strings present, 1 hit each.

The numeric codes attached to those names (`12000..12009`, with
`PeerNotProtected` / `DeviceIdAuthIsNotSupported` floating outside the
first ten) are **not** in the DLL as literal `12000`..`12009`
characters — they come from Epic's public SDK-Error-Codes page and the
`12004 ↔ 12005` slot shifted once between SDK 1.15 and 1.16. Treat the
names as [byte] and the numbers as [inf].

**Env-var literal**:

```
0x1bb7f20   EOS_USE_ANTICHEATCLIENTNULL     (1 hit) [byte]
```

**Strings that earlier drafts framed as byte-anchors but which have 0
hits in the DLL** (deletions in this rev):

```
"ClientHandle"          0 hits
"LocalUserId"           0 hits
"cannot be zero"        0 hits
"must be null"          0 hits
"EOSAntiCheat"          0 hits   (P2P socket name — Unreal plugin pattern, [inf])
"IntegrityCatalogNotFound" / "IntegrityCatalogError" /
  "IntegrityCatalogCertificateRevoked" /
  "IntegrityCatalogMissingMainExecutable" /
  "IntegrityCatalogMissingFile" / "IntegrityCatalogCorruptFile"
                         0 hits each
"IntegrityCatalog" (bare)    2 hits  (file-off 0x1bb9abf, 0x2c5227b)
"ViolationType"         0 hits
"EOS_ACCClientViolationType" 0 hits
"EOS_PF_IS_SERVER"      0 hits
"EOS_ACCM_ClientServer" / "EOS_ACCM_PeerToPeer"  0 hits each
```
[byte-neg]. The platform-flag and enum names appear in the public SDK
headers; they are not in the shipped DLL as readable strings, so claims
about them are [inf] here.

### §A.5  What the byte evidence says, one sentence

> The EOS SDK is the only binary in the stack that holds the EOS
> AntiCheat vocabulary on disk; EAC's service, worker DLL and kernel
> driver are string-blind to it and operate on opaque buffers plus the
> (ProductId, SandboxId, DeploymentId) tuple handed in at install /
> launch time [byte].

---

## §B — EOS SDK AntiCheat public surface

Paraphrased from Epic's current developer docs (`dev.epicgames.com/docs/
epic-online-services/trust-and-safety/anti-cheat-interfaces/*`) and
cross-checked against the local DLL's export table [byte] and string
set [byte]. Statements that depend on the docs rather than the bytes
are tagged [inf].

### §B.1  Two interfaces, one platform handle

```c
EOS_HPlatform plat = EOS_Platform_Create(&opts);                       // [byte: EOS_Platform_Create export]
EOS_HAntiCheatClient ac_c = EOS_Platform_GetAntiCheatClientInterface(plat);  // [byte: export]
EOS_HAntiCheatServer ac_s = EOS_Platform_GetAntiCheatServerInterface(plat);  // [byte: export]
```

Neither AC interface is instantiated with a `_Create` call; both are
obtained from the platform handle [byte on accessor exports, inf on
semantics].

### §B.2  Operating modes (SDK headers, no byte anchor in DLL)

| Mode                              | Who talks to who                     | Header enum (not in DLL string table) |
|-----------------------------------|--------------------------------------|---------------------------------------|
| Client-Server (dedicated)         | 1× Client ↔ 1× authoritative Server  | `EOS_ACCM_ClientServer`               |
| Peer-to-Peer (listen-server)      | N× Clients; one host also a peer     | `EOS_ACCM_PeerToPeer`                 |

A server-mode platform is created with
`EOS_Platform_Options::bIsServer = EOS_TRUE` (**CORRECTED 2026-12-14** —
vendor SDK v1.20.1.2 headers have no `EOS_PF_IS_SERVER` macro; server
mode is the `bIsServer` field. `Flags` carries only overlay/editor bits
`0x1..0x100`. See §M and `EOS_SDK_1_20_1_2_VENDOR_BASELINE.md` §2. The
field is not in the shipped DLL as a readable string [byte-neg].)

The constraint that `BeginSessionOptions.LocalUserId` must be null in
server mode comes from Epic's docs [inf]. The specific error text
quoted in prior revisions as byte-anchored does **not** appear in
`EOSSDK-Win64-Shipping.dll` (`"LocalUserId"` 0 hits, `"must be null"`
0 hits [byte-neg]). Callers that violate the constraint land on a
generic `EOS_InvalidParameters` return path [inf].

### §B.3  Platform / tick / shutdown contract

- Threading. The EOS SDK is not thread-safe [inf, Epic docs]. All AC
  callbacks fire inside `EOS_Platform_Tick(plat)`, on whichever thread
  called tick.
- Init order. `EOS_Platform_Create` must be called before D3D11 / D3D12
  / Vulkan device creation so the EOS Overlay hook can see
  `IDXGIFactory::CreateSwapChain` [inf].
- Shutdown order. `EOS_AntiCheatClient_EndSession` →
  `EOS_Platform_Release` → `EOS_Shutdown` [byte on all three exports;
  inf on ordering].

### §B.4  Credential policies

Assigned in the EOS Dev Portal on the key pair the game ships with
[inf]. Two prebuilt policies matter for anti-cheat:

| Policy          | Grants                                                                 |
|-----------------|------------------------------------------------------------------------|
| `GameClient`    | Client interface use + Connect auth. Required on the client key. [inf] |
| `TrustedServer` | Server interface use + `createRoomToken`, `removeParticipant`. Required on dedi. [inf] |

Wrong policy → `_BeginSession` returns `EOS_InvalidCredentials` or
`EOS_AntiCheat_InvalidMode` [inf; `InvalidMode` string present [byte]].

### §B.5  Platform support matrix

- EOS AC refuses to initialize on Linux ARM64 client (server fine),
  Android, iOS, PS4/PS5/Xbox One/Series/Switch, 32-bit Windows [inf].
- `ClientIntegrityViolated` callback requires SDK ≥ 1.15 [inf]. The
  `AddNotifyClientIntegrityViolated` export is present in the local
  DLL [byte]; `PollStatus` export is also still present [byte],
  functioning as a backwards-compat wrapper [inf].

### §B.6  Deprecated / live surface

| Symbol                                    | Status                                                                 |
|-------------------------------------------|------------------------------------------------------------------------|
| `EOS_AntiCheatClient_PollStatus`          | Present in exports [byte]; deprecated in 1.15 per Epic docs [inf].     |
| `*_RegisterPeerOptions.AccountId` v1      | Deprecated per docs [inf]; replaced by `PeerProductUserId`.            |
| `*_RegisterClientOptions.AccountId` v1    | Deprecated per docs [inf]; replaced by `UserId` (EOS_ProductUserId) with `ApiVersion ≥ 2`. |
| `EOS_AntiCheatClient_Reserved01`          | **Not in the export table** [byte-neg].                                |
| `EOS_AntiCheatClient_Reserved02`          | Present [byte, VA `0x180e751d0`]; body is a real vtable dispatch (see below). |

**`Reserved02` body, disassembled in this rev** (file-off `0xe745d0`,
VA `0x180e751d0`, Capstone x86-64):

```
0x180e751d0:  48 83 ec 28          sub    rsp, 0x28
0x180e751d4:  48 85 c9             test   rcx, rcx
0x180e751d7:  74 13                je     0x180e751ec
0x180e751d9:  48 85 d2             test   rdx, rdx
0x180e751dc:  74 0e                je     0x180e751ec
0x180e751de:  48 8b 09             mov    rcx, qword ptr [rcx]
0x180e751e1:  48 8b 01             mov    rax, qword ptr [rcx]
0x180e751e4:  ff 50 70             call   qword ptr [rax + 0x70]
0x180e751e7:  48 83 c4 28          add    rsp, 0x28
0x180e751eb:  c3                   ret
0x180e751ec:  80 3d 4d b7 e9 01 02 cmp    byte ptr [rip + 0x1e9b74d], 2
0x180e751f3:  72 05                jb     0x180e751fa
0x180e751f5:  e8 16 00 00 00       call   0x180e75210    ; logging/trace
0x180e751fa:  b8 0a 00 00 00       mov    eax, 0xa        ; EOS_InvalidParameters
0x180e751ff:  48 83 c4 28          add    rsp, 0x28
0x180e75203:  c3                   ret
```
[byte]. So `Reserved02` is **not** a NotImplemented stub — it is a real
interface entrypoint that dereferences the handle, pulls a vtable, and
calls `[vtable+0x70]`. The only "stub-like" path is the null-arg
error-return branch that yields `EOS_InvalidParameters` (`0x0a`), not
`EOS_NotImplemented` (`0x10`). Earlier drafts' claim of "stub returning
`EOS_NotImplemented` (16)" is contradicted by the bytes.
**Vendor cross-check (2026-12-14):** the stock SDK v1.20.1.2 DLL
(`SDK/Bin/EOSSDK-Win64-Shipping.dll`, RVA `0x692210`) carries the same
body — `mov rcx,[rcx]; mov rax,[rcx]; call [rax+0x70]`, null-arg -> `0xA`
— while the vendor header text still says "reserved for future use and
must not be called" / "EOS_NotImplemented - Always". So this is not a
Fortnite-specific deviation; the header comment is stale relative to the
shipped implementation. See `EOS_SDK_1_20_1_2_VENDOR_BASELINE.md` §7.

---

## §C — The protected-message channel between SDK layers

The hard part of the integration, and the one that gates most emulator
work. Everything here is split into [byte] (held in the shipped DLL)
and [inf] (reasoned from docs, the symbol surface, or community work).

### §C.1  Message channels per mode

```
Client-Server mode:
  client — AddNotifyMessageToServer → ProtectMessage → game netcode → server
  server — ReceiveMessageFromClient ← UnprotectMessage ← game netcode ← client
  server — AddNotifyMessageToClient  → ProtectMessage → game netcode → client
  client — ReceiveMessageFromServer  ← UnprotectMessage ← game netcode ← server

P2P mode:
  client — AddNotifyMessageToPeer    → ProtectMessage → game netcode → peer
  client — ReceiveMessageFromPeer    ← UnprotectMessage ← game netcode ← peer
```

Every AC payload rides the **game's** network layer; EOS AC does not
open its own socket in Client-Server mode [inf]. The Unreal plugin
reference pattern dedicates a separate `EOS_P2P` socket for AC traffic
in P2P builds — the exact socket name (`EOSAntiCheat` in community
write-ups) does **not** appear as a string in the shipped SDK DLL
[byte-neg], so treat the name as [inf] / configurable.

### §C.2  Buffer shape — bytes held, inferences marked

Byte-anchored:

1. Length-discovery call is required. `GetProtectMessageOutputLength`
   export is present at VA `0x180e754f0` (client) / `0x180e75da0`
   (server) [byte]. That by itself establishes a variable-length
   wrapper around the plaintext (if the envelope were fixed-size, no
   length function would be exported).
2. Session-key dependency is held as a readable error string:
   `EOS_AntiCheat_ProtectMessageSessionKeyRequired` at file-off
   `0x1bf1c48` [byte]. From that + the export surface you can state
   that there is a per-session key and that `ProtectMessage` /
   `UnprotectMessage` must be called after it is established.
3. Validation failure is also a readable string:
   `EOS_AntiCheat_ProtectMessageValidationFailed` at file-off
   `0x1bf1d68` [byte]. Treat validation-failed as a real wire-level
   failure mode rather than an inferred one.

Inferred, flagged so:

4. The AC session key is almost certainly AEAD (AES-GCM) under an
   ECDH-P256-derived shared secret [inf — based on Epic's
   advanced-services docs mentioning Protected Message layer
   verification, the driver-side SPKI set (2× ECDSA-P256 per
   HANDBOOK_INVENTORY_FACTSHEET cross-ref, not re-derived here), and
   the community pattern of identity-copy Protect/Unprotect shims
   passing offline but failing the server verifier]. Not held at the
   byte level in this dossier.
5. `MessageType` discriminator shape (first byte after envelope being
   a small enum covering keying material, client reports, server
   challenge, action request, log/telemetry) — **not** locked to a byte
   in local captures [inf]. Removed from §C in this rev.

### §C.3  Why zero `sha256//` TLS pins exist in the service

Cross-ref to `TLS_PIN_HARNESS.md`:

- `b.dll`: zero `sha256//` strings [byte, prior dossier].
- `EasyAntiCheat_EOS.exe`: pin wrapper at VA `0x441c00` has one
  caller at `0x462875` passing `NULL` from an uninitialised stack slot
  [byte, cross-ref].
- `EasyAntiCheat_EOS_Setup.exe`: pin wrapper at VA `0x43f790` with both
  candidate pin pointers `[reg+0x9c0]` / `[reg+0x9c4]` holding `0` and
  no writers [byte, cross-ref].

Consequence: the **outer** TLS to Epic's backends is not pinned by the
EAC side. Tamper detection that survives mitmproxy lives **inside** the
opaque `ProtectMessage` envelope, not at the TLS layer [inf].

### §C.4  `ClientHandle` — what the bytes don't say, and what the docs do

The `ClientHandle` value returned by `RegisterClient` is used
throughout the server surface:

```
RegisterClient → ClientHandle
  ReceiveMessageFromClient(handle, data, len)
  SetClientNetworkState(handle, state)
  SetClientDetails(handle, details)
  UnregisterClient(handle)
```

[byte, from the export names]. The constraints that the handle must be
non-zero and that the backend maps `(DeploymentId, GameSessionId,
ClientHandle) → EOS_ProductUserId` are **not** held as readable strings
in the DLL (`ClientHandle` 0 hits, `cannot be zero` 0 hits [byte-neg])
— they come from Epic's docs and are [inf] here.

### §C.5  `EOS_Connect_VerifyIdToken` flow (recommended server pattern)

Post-March-2024 recommended pattern from Epic's anti-cheat sample
[inf], supported by [byte] presence of `EOS_Connect_Login` and
`EOS_Connect_VerifyIdToken` in the export table:

```
client:  EOS_Connect_Login → EOS_ProductUserId + ID token (signed by Epic)
client → server (over game netcode): send ID token
server:  EOS_Connect_VerifyIdToken → verified EOS_ProductUserId
server:  EOS_AntiCheatServer_RegisterClient({ UserId = verified_puid, ClientHandle = non-zero })
```

Timeouts (vendor headers, 2026-12-14): server `RegisterTimeoutSeconds`
min 10 / max 120 / recommended 60 (`EOS_ANTICHEATSERVER_BEGINSESSION_*`,
API v3); client RegisterPeer field is **`AuthenticationTimeout`** (not
`PeerAuthenticationTimeoutSeconds`) min 40 / max 120 s
(`EOS_ANTICHEATCLIENT_REGISTERPEER_*`, API v3). Header-confirmed, not
byte-held strings in the DLL [hdr].

---

## §D — End-to-end flows (chronological)

Cross-refs to `BAN_PIPELINE_WALKTHROUGH.md` where that dossier owns the
detection→ban path; this dossier anchors to the integration surface.

### §D.1  Flow 1 — Game startup → EAC bootstrap → `EOS_Platform_Create`

```
1. user launches FortniteClient-Win64-Shipping_EAC_EOS.exe
     (cross-ref: HANDBOOK_INVENTORY_FACTSHEET for launcher SHA-256 '70AB63C1…';
      launcher not in the local eac/ directory — treat SHA as [inf] here.)

2. launcher reads EasyAntiCheat/Settings.json (ProductId, SandboxId,
   DeploymentId, ClientId, CertificatePath, WaitForGameProcessExit, HideGUI)
   [inf — standard EAC launcher configuration]

3. launcher ensures service is installed / running. If not, invokes
   EasyAntiCheat_EOS_Setup.exe verify-and-install <productid>
   (CLI contract at svc.exe VA 0x4bc697+ [byte]; Setup.exe itself not
   re-verified in this rev — [inf] on its CLI parsing internals).

4. service manager starts EasyAntiCheat_EOS.exe
   svc hosts b.dll in its own address space [inf]
   svc loads EasyAntiCheat_EOS.sys (NTIC-signed) if not loaded [inf]
   driver opens \Device\EasyAntiCheat_EOS and primes IOCTL handlers
   (13 IOCTLs, 11 VMP-wrapped — cross-ref FORTNITE_EAC_COMPLETE §9)

5. launcher spawns real game exe with stdout handshake pipe
   adll preflight runs (named-object probes — cross-ref
   ADLL_NAMEDOBJ_INVENTORY §2; r11 seed site at 0x18009b98b [inf
   here — not re-derived in this rev]).

6. game main() runs; pre-D3D it calls:
     EOS_Initialize({ ProductName, ProductVersion })               [byte: export]
     EOS_Platform_Create({ ProductId, SandboxId, DeploymentId,
                           ClientCredentials={ClientId,ClientSecret},
                           ... Flags = 0 or EOS_PF_IS_SERVER })    [byte: export]

7. game: EOS_HAntiCheatClient ac =
           EOS_Platform_GetAntiCheatClientInterface(plat);          [byte: export]

8. game registers mandatory callbacks:
     EOS_AntiCheatClient_AddNotifyMessageToServer(...)              [byte: export]
     EOS_AntiCheatClient_AddNotifyClientIntegrityViolated(...)      [byte: export]
     EOS_AntiCheatClient_AddNotifyPeerActionRequired(...)  // P2P   [byte: export]

9. game enters menu; no BeginSession yet. Platform_Tick drives idle
   keepalive [inf].
```

Service-telemetry endpoints hit during this flow (svc.exe VAs):

- `0x4b082c` — `https://api.epicgames.dev/telemetry/.../AppID=EOSSDK.AntiCheatExt.Service` [byte+net]
- `0x4b08e0` — `https://datarouter.ol.epicgames.com/.../AppID=easyanticheat` [byte+net]

### §D.2  Flow 2 — Match join → server-side `RegisterClient` + client `BeginSession`

```
1. matchmaker hands game session info to client (GameSessionId, ServerAddr,
   local EOS_ProductUserId, ID-token-to-send) [inf]

2. client opens netcode to dedi; first packet is the ID token [inf]

3. dedi:
     EOS_HAntiCheatServer sv = EOS_Platform_GetAntiCheatServerInterface(plat); [byte]
     EOS_AntiCheatServer_BeginSession({ Mode = ClientServer,
                                        RegisterTimeoutSeconds = 90,
                                        ServerName })                        [byte]
     EOS_Connect_VerifyIdToken(idtoken) → verified_puid                      [byte]
     handle = new_non_zero_client_handle()                                   [inf]
     EOS_AntiCheatServer_RegisterClient({ ClientHandle = handle,
                                          ClientType, ClientPlatform,
                                          UserId = verified_puid, ... })    [byte]

4. dedi signals client "AC ready" via a gameplay-level RPC [inf]

5. client:
     EOS_AntiCheatClient_BeginSession({ Mode = ClientServer,
                                        LocalUserId = local_puid })          [byte]

6. first outbound AC message (keying material) fires
     OnMessageToServer(cb_outbound)                                          [inf]
   — the export AddNotifyMessageToServer is byte-present; the
     keying-material claim about *this specific* first message is [inf]
     (see §C.2 note 4).

7. dedi: EOS_AntiCheatServer_ReceiveMessageFromClient(handle, data, len)    [byte]
         server replies via OnMessageToClient(cb_outbound_server)             [inf]

8. client: EOS_AntiCheatClient_ReceiveMessageFromServer(data, len)           [byte]
         OnClientAuthStatusChanged(auth = Authenticated) on dedi              [inf]
         OnPeerAuthStatusChanged on peers in P2P                              [inf]

9. gameplay proceeds; AC traffic continues in background [inf].
```

Timeout / kick paths (all [inf] in this rev — the specific
transitions are from Epic's docs, not from strings in the DLL):

- Handshake delay > `RegisterTimeoutSeconds` →
  `OnClientActionRequired(AuthenticationFailed)` → dedi kicks.
- `HeartbeatTimeout` after missed AC messages → same kick.
- Envelope tamper → `ClientValidationFailed` →
  `AntiCheat.Error.IntegrityViolation` to telemetry (svc.exe
  `0x4b0ac6` [byte]) via the EAC datarouter leg.

### §D.3  Flow 3 — Steady-state bidirectional loop

```
client side, every Platform_Tick:
  outbound AC detection → OnMessageToServer(opaque)                [inf]
                        → game sends over netcode                   [inf]
  on inbound AC RPC:
    EOS_AntiCheatClient_ReceiveMessageFromServer(buf)              [byte: export]

server side, every Platform_Tick:
  on inbound AC RPC:
    EOS_AntiCheatServer_ReceiveMessageFromClient(ch, buf)          [byte: export]
  server emits replies via OnMessageToClient                        [inf]
  gameplay-event logging (all exports [byte]):
    LogPlayerTick, LogPlayerUseWeapon, LogPlayerTakeDamage,
    LogPlayerUseAbility, LogGameRoundStart, LogGameRoundEnd,
    LogPlayerSpawn, LogPlayerDespawn, LogPlayerRevive, LogEvent, RegisterEvent

network state ([byte] export, state-enum names [inf]):
  EOS_AntiCheatServer_SetClientNetworkState({ ClientHandle, State })

ancillary details:
  EOS_AntiCheatServer_SetClientDetails({ ClientHandle, ClientFlags,
                                         ClientInputMethod })      [byte: export]
```

### §D.4  Flow 4 — Violation path

```
1. client-side detection fires inside the game process
   (SDK-resident scan or EAC-service signal via local IPC — §C)
   surfaces as:
     OnClientIntegrityViolatedCallback(ViolationType, OutMessage)  [inf on struct;
                                                                    [byte on export]
2. client enters terminal state — subsequent BeginSession calls on the
   same process return the latched violation [inf].
   If the game doesn't exit, the EAC service kills it (cross-ref
   FORTNITE_EAC_COMPLETE §7).

3. server-side notification arrives on dedi:
     OnClientActionRequiredCallback(ClientActionRequired,
                                    ActionReason,
                                    ActionReasonDetailsString)      [inf on struct;
                                                                    [byte on export]

4. dedi:
     EOS_AntiCheatServer_UnregisterClient(ClientHandle)             [byte: export]
     game-level kick                                                [inf]
     optional: Reports interface → sanction via Web API              [inf]

5. telemetry: service.exe emits AntiCheat.Error.IntegrityViolation
   (svc.exe 0x4b0ac6 [byte]) to the datarouter leg at
   svc.exe 0x4b082c (api.epicgames.dev/telemetry/... AppID=
   EOSSDK.AntiCheatExt.Service [byte+net]).
   Backend ban-evaluation worker then decides HWID ban / account ban
   / session kick (cross-ref BAN_PIPELINE_WALKTHROUGH §9).
```

**`ViolationType` enum.** The specific integer values (0..N) for
`Invalid`, `IntegrityCatalogNotFound`, `IntegrityCatalogError`,
`IntegrityCatalogCertificateRevoked`, etc. are **not** held as
readable strings in the shipped SDK DLL — only `IntegrityCatalog`
(bare) appears, 2 hits at file-off `0x1bb9abf` and `0x2c5227b`
[byte]. The individual sub-enum names are [inf, from public EOS
headers]. The prior-revision claim that `ViolationType = 18` means
"no violation" has been **deleted** in this rev: it has no byte
anchor, it contradicts the enum's own `0 = Invalid` slot, and the
local POC (`pocs/eac-blinder-integrated/response_faker` — cross-ref
only, not re-verified here) does not demonstrably return that value.

### §D.5  Flow 5 — Teardown

```
client-exit-clean:
  EOS_AntiCheatClient_EndSession(ac)             [byte: export]
  EOS_AntiCheatClient_RemoveNotify* (all)         [byte: exports]
  EOS_Platform_Release(plat)                      [byte: export]
  EOS_Shutdown()                                  [byte: export]

dedi-match-end:
  for each registered ch: EOS_AntiCheatServer_UnregisterClient(ch)  [byte]
  EOS_AntiCheatServer_EndSession(sv)                                 [byte]
  EOS_AntiCheatServer_LogGameRoundEnd(...)                           [byte]
  EOS_Platform_Release(plat); EOS_Shutdown()                         [byte]
```

Missing `UnregisterClient` is not fatal — backend times out — but
emits `AntiCheat.Warning.AbnormalShutdown` (svc.exe VA `0x4b0b50`
[byte]).

---

## §E — EAS client_id vs EOS ClientId

From the cross-cutting fact-sheet, the three known **EAS** (consumer
OAuth plane, `www.epicgames.com/id/*`) client_ids:

| client_id                              | Owner           | Role                              |
|----------------------------------------|-----------------|-----------------------------------|
| `xyza7891REBVsEqSJRRNXmlS7EQHM459`     | Fab             | Fab web auth (python-social-auth) |
| `b8e66790fe244b89a47f4e2c7ed77047`     | UnrealEngine.com| UE.com marketing site             |
| `1412c33087cc452283d371665a8e5fbc`     | dev.epicgames.com| Nimbus / developer portal        |

[inf, cross-ref `OKTA_CLIENTID_CATALOG.md` and
`FAB_LIVE12_AUTH_INVENTORY.md`.]

### §E.1  Verdict: none of those is the EAC/EOS SDK client

- Plane separation [inf]: EAS (`/id/*`) is the consumer-login plane;
  EOS AC authenticates game clients against `api.epicgames.dev` with
  `ClientCredentials` (UUID `ClientId` + secret, issued per deployment
  in the Dev Portal), not an EAS OAuth user code flow.
- Byte-side [byte]: none of the three EAS client_ids appears anywhere
  in the EAC binaries. The service telemetry URL at svc.exe
  `0x4b082c` carries `AppID=EOSSDK.AntiCheatExt.Service` with no
  OAuth client_id.
- Role check [inf]: Fab + UE.com + Nimbus are unrelated web-auth
  paths, documented in sibling dossiers.

### §E.2  What an EOS ClientId actually looks like

```
ProductId     (UUID)
SandboxId     (UUID)
DeploymentId  (UUID)
ClientId      (UUID)      — platform-scope, not EAS/Okta
  + ClientSecret          — baked into EOS_Platform_Options
```

For Fortnite the known tuple (cross-ref
`HANDBOOK_INVENTORY_FACTSHEET.md` cross-cutting-facts block; not
re-derived from any installed game cache in this rev — **[inf]**):

```
ProductId     1f676c76-80e1-4239-95bb-83d0f6d0da78
SandboxId     35138b9a-5d96-4fbd-8e2d-a2440225f93a
DeploymentId  4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38
ClientId      e2011457-1546-43c5-a5fe-008deee3d3f0
```

### §E.3  Distinguishing them in a capture

- EAS client_ids: 32-char lowercase hex (`b8e66790…`) or Base58-ish
  (`xyza7891…`).
- Okta client_ids: 20 chars starting with `0oa…`.
- EOS platform ClientIds: canonical dashed UUIDs
  (`e2011457-1546-43c5-a5fe-008deee3d3f0`).
- Endpoint cue: EOS lands on `api.epicgames.dev/auth/v1/*` with
  `grant_type=client_credentials`; EAS lands on
  `www.epicgames.com/id/api/login`.

All [inf] on structure; the EOS telemetry URL cue is [byte+net] from
svc.exe `0x4b082c`.

---

## §F — Setup CLI (byte-anchored) and productid-scoped install

### §F.1  Setup CLI usage text

`EasyAntiCheat_EOS.exe`'s `.rdata` holds the setup CLI usage text
starting at file-off `0xbba97` (VA `0x4bc697`). Verbatim excerpt
re-read from disk in this rev:

```
EOS_Setup.exe install 95e760e6a6a447c28dc50db3e78d060f
  uninstall: (requires admin privileges)
    Uninstalls the Easy[Anti-Cheat …]
```
[byte, truncated here]. Example productid
`95e760e6a6a447c28dc50db3e78d060f` is Epic's demo-SDK productid shipped
in the sample; seeing it in a real log means the setup ran against the
sample product, not a live game.

### §F.2  Known triplets

| Title                 | ProductId                               | SandboxId                               | DeploymentId                            | tier |
|-----------------------|-----------------------------------------|-----------------------------------------|-----------------------------------------|------|
| Fortnite              | `1f676c76-80e1-4239-95bb-83d0f6d0da78`  | `35138b9a-5d96-4fbd-8e2d-a2440225f93a`  | `4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38`  | [inf, cross-ref factsheet; not re-verified against an installed game cache in this rev] |
| EOS Getting Started (sample) | `95e760e6a6a447c28dc50db3e78d060f` (32-hex) | n/a                            | n/a                                     | [byte: Setup CLI usage text]         |

### §F.3  Install-path side effects

`install <productid>` writes [inf, structural]:

```
%ProgramFiles(x86)%\EasyAntiCheat_EOS\<productid>\EasyAntiCheat_EOS.dll
%ProgramFiles(x86)%\EasyAntiCheat_EOS\<productid>\EasyAntiCheat_EOS.sys
HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS
```

`uninstall <productid>` removes the per-productid directory; the last
`uninstall` also removes the service root and `%AppData%\EasyAntiCheat\`
cache [inf]. `qa-factory-reset` forces both regardless of refcount
[byte, from the setup usage text continuation at `0xbba97`+; full text
is in `EasyAntiCheat_EOS.exe.strings.txt`].

### §F.4  DeploymentId gating in the modules CDN

Cross-ref factsheet [inf]:

```
https://modules-cdn.eac-gamedev.on.epicgames.com/modules/{productid}/{deploymentid}/{system}
https://modules-cdn.eac-prod.on.epicgames.com/modules/{productid}/{deploymentid}/{system}
```

Both require a matching `(productid, deploymentid)` tuple in Epic's
catalog or they 404 [inf, community].

---

## §G — Three sessions in play, not one

### §G.1  The three sessions

| Layer                 | Issuer                                   | Form                                           | Lifetime                                            |
|-----------------------|------------------------------------------|------------------------------------------------|-----------------------------------------------------|
| EOS Platform session  | `EOS_Platform_Create` [byte: export]     | `EOS_HPlatform` opaque in-proc handle          | Entire game run                                     |
| EOS AntiCheat session | `EOS_AntiCheatClient_BeginSession` [byte] | Session key derived during first OnMessage pair [inf] | One match (BeginSession → EndSession)        |
| EAC backend session   | EAC backend over api.easyanticheat.net   | Server-side session cookie / blob (opaque)     | Service-process lifetime [inf]                     |

### §G.2  How they chain

```
boot:   svc starts → opens EAC backend session (TLS, not pinned)
          svc loads driver; driver-side keys sign attestation → ships
          through svc backend session.                                 [inf]

game:   EOS_Platform_Create → EOS Platform session (in-proc).          [byte on export]

match:  EOS_AntiCheatClient_BeginSession → AC session key established  [byte on export;
                                                                       inf on crypto]
          every inner buffer wrapped by ProtectMessage                  [byte on export;
                                                                       inf on AEAD model]
            path (a): game-process AC → netcode → dedi → dedi EOS AC server
            path (b): local IPC → EAC svc → api.easyanticheat.net
          backend correlates (ProductUserId, DeploymentId, HWID).      [inf]
```

**The seam that matters.** Path (b) is why a game-process-only emulator
can pass `BeginSession` but still fail ~30 s later: the dedi's view
never hears from the EAC backend's integrity decision and times out
with `HeartbeatTimeout` [inf]. An emulator must either (a) take the
game into a mode where path (b) is believed absent, or (b) blind path
(b) locally and keep path (a) self-consistent, or (c) own both ends
(own-the-backend — §H.7).

---

## §H — Bypass / emulation taxonomy

Six classes observed in community work + the local POC set. Each
scored on *effort*, *detectability in production*, *survivability
under remote attestation*.

### §H.1  Class 0 — Null Client (debug env var)

- How: set `EOS_USE_ANTICHEATCLIENTNULL=1` before launch. SDK loads a
  no-op null-client module that returns
  `EOS_AntiCheat_ClientProtectionNotAvailable` (12000 / the string is
  byte-present at file-off `0x1bf1bb8` [byte]).
- Env-var string byte-present at file-off `0x1bb7f20` (1 hit) [byte].
- Works only in dev builds not protected by `anticheat_integritytool`
  [inf].
- Effort trivial; detectability 100% in production [inf]; attestation
  survival none.

### §H.2  Class 1 — SDK-shim (user-mode in-process)

- How: hook / replace the game's delay-import of EOSSDK. Implement
  a fake `EOS_Platform_GetAntiCheatClientInterface` returning a fake
  handle; implement the 27 AC-client exports as no-ops / clean
  answers [byte on count 27].
- Byte-level shim shape:
  - `AddNotifyMessageToServer` / etc. → return increasing valid
    notification id; never fire the callback → `BeginSession` stays
    "happy" [inf].
  - `BeginSession` → `EOS_Success` (0) [inf].
  - `ProtectMessage` / `UnprotectMessage` → identity copy (fails
    server-side verifier on real backend, works offline) [inf].
  - `AddNotifyClientIntegrityViolated` → valid id, fire callback with
    whatever the game treats as "no violation" (see §D.4 — the real
    "no-violation" enum value is **not byte-anchored**; blind copy
    from the local POC) [inf].
  - `Reserved02` → Shim can return `EOS_InvalidParameters` (`0x0a`) on
    the null-arg path to match the real body [byte on real body
    behaviour].
- Works: games using EOS AC for matchmaking but **not** the EAC kernel
  driver (MCC on PC is the canonical case) [inf].
- Fails: anything with EAC kernel driver active in parallel; the
  kernel ships to EAC backend regardless of what the game process
  sees [inf].
- Effort ~1 day with template, ~1 week from scratch [inf].

### §H.3  Class 2 — Launcher-wrapper replacement (a.dll preflight stub)

- How: replace `EasyAntiCheat.packed.dll` (a.dll, preflight) with a
  stub that performs the handshake with the launcher but doesn't run
  real preflight checks [inf].
- Local POC: `pocs/eac-launcher-wrapper/` [inf, factsheet cross-ref].
- Byte details for the preflight probe (r11 seed site at a.dll
  `0x18009b98b`, 4 encrypted named-object checks) are cross-ref to
  `ADLL_NAMEDOBJ_INVENTORY.md §2` — **not re-derived** in this rev,
  tier [inf].
- Mid-game scans from the service still fire [inf].
- Detectability moderate (integrity-catalog hash of real vs stub
  a.dll is one checksum away) [inf]; attestation survival none.

### §H.4  Class 3 — Service / worker emulator (b.dll + svc.exe replacement)

- How: replace `EasyAntiCheat_EOS.exe` and `EasyAntiCheat_EOS.dll`
  with a service that answers kernel-driver and launcher IPC
  plausibly, ships expected service-telemetry keys
  (`AntiCheat.Info.DriverInitResult`, `AntiCheat.Generic.TestValue`,
  then keepalives — all byte-present in svc.exe `.rdata` [byte]) to
  the datarouter at svc.exe `0x4b082c` [byte+net], but never ships
  real integrity reports.
- Local POC: `pocs/eac-service-emu/` + `pocs/eac-emu-stub/` [inf,
  factsheet cross-ref].
- Fails: path (a) still terminates at the real EOS backend, which
  expects consistent signed telemetry correlated with the service
  session [inf].
- Effort high. Must reproduce b.dll syscall dispatch (**floor 106 in
  `.text`** [byte]; prior drafts' "237" treated the VMP blob 131 as
  real syscall sites, which this rev does not support) or stub each
  syscall convincingly.
- Attestation survival: partial only if driver-side keys are replaced
  and backend accepts (it does not, for live Fortnite) [inf].

### §H.5  Class 4 — Kernel blinder (response_faker + driver blinder)

- How: load a small signed driver that hooks EAC driver's
  `DriverEntry` / `IRP_MJ_DEVICE_CONTROL` and returns pre-baked clean
  responses to the 13 IOCTLs [inf; 13 IOCTLs cross-ref
  `FORTNITE_EAC_COMPLETE §9`]. Companion user-mode `response_faker`
  keeps the service's view consistent [inf].
- Local POC: `pocs/eac-blinder-integrated/` (driver `blinder.sys`
  and NULL variant) [inf, factsheet cross-ref — the repo's POCs, not EAC].
- Fails: blinder must load before EAC's driver (or EAC's driver be
  denied load); 11 of the 13 IOCTLs are VMP-wrapped and must be
  inferred dynamically; any new IOCTL added by an EAC update will
  stall or be answered inconsistently [inf].
- Attestation survival: depends on title; blocked on Linux EAC2 with
  TPM attestation unless §H.6 is added [inf].

### §H.6  Class 5 — TPM / remote-attestation defeat (EAC2 Linux)

- How: either (a) hardware-pin-reset the motherboard TPM at runtime
  while replaying a captured known-good measurement log, or (b)
  substitute a USB-SPI external TPM module (~$20 part) programmed
  with trusted-looking PCR values [inf, community].
- Where it works: EAC2 on Linux, where attestation is TPM-mediated
  [inf]. Windows path not enforced yet (`AttestationKey` writer VA
  unknown — cross-ref `NEXT_DOCS.md` open gaps).
- Detectability: very low per event, high when scaled (correlation on
  repeated identical TPM fingerprints across accounts) [inf].

### §H.7  Class 6 — Own-the-backend (register your own EOS product)

- How: register a new EOS product in the Dev Portal, obtain your own
  `(ProductId, SandboxId, DeploymentId, ClientId, ClientSecret)`,
  run the real EOS SDK against your own infrastructure [inf].
- You lose connection to the real game servers but keep a working
  client that passes AC against your own backend [inf].
- Effort low (config swap), but only useful for private-server
  reconstructions [inf].

### §H.8  Summary matrix

| Class                       | Local POC                                           | Blocks live Fortnite        | Blocks Linux EAC2           | Effort     |
|-----------------------------|-----------------------------------------------------|-----------------------------|-----------------------------|------------|
| 0 Null Client               | n/a (env var)                                       | yes (immediate kick)        | yes                         | trivial    |
| 1 SDK-shim                  | `pocs/eac-emu-stub` (partial)                       | yes (kernel active)         | yes                         | low        |
| 2 Launcher-wrapper          | `pocs/eac-launcher-wrapper`                         | partial (preflight only)    | partial                     | moderate   |
| 3 Service-emu               | `pocs/eac-service-emu` + `eac-emu-stub`             | partial (telemetry only)    | partial                     | high       |
| 4 Kernel blinder            | `pocs/eac-blinder-integrated` (the repo's POCs)           | works per update cycle      | no (Linux EAC2 TPM)         | very high  |
| 5 TPM reset                 | none local                                          | n/a                         | **yes** (defeats)           | hw-moderate|
| 6 Own-backend               | none local                                          | yes (irrelevant)            | n/a                         | low        |

All rows [inf] on detectability / effort; POC paths are factsheet
cross-refs, not re-verified against a running stack in this rev.
Publicly-demonstrated combo in late-2026 community work is Class 2 +
Class 4 with careful IPC fidelity, running through a non-EAC HWID
spoof [inf].

---

## §I — Honest gaps (what this dossier cannot ground)

- Byte layout of the `ProtectMessage` envelope. Everything community
  still treats it opaque. Breaking it requires an instrumented live
  dump of the first OnMessage pair with the session-key derivation
  hooked. Not attempted in this rev — even sampling the Protect
  output-buffer alignment (observable without decryption) is a gap
  that was flagged in prior revs and remains open.
- `ViolationType` numeric mapping. Only the bare string
  `IntegrityCatalog` is in the DLL (2 hits [byte]); the specific
  sub-enum names and values, and the "clean / no violation" sentinel,
  are [inf] from public headers. The prior claim `ViolationType = 18
  = "No violation"` has been deleted.
- `Reserved02` semantic role. The body is now byte-disassembled
  (`[rcx]→vtable→+0x70` dispatch, null-arg returns `0x0a`
  `EOS_InvalidParameters`) [byte], but the **function it dispatches
  to** and its wire payload are still unknown.
- Session-key rotation period. Epic doc states "one match"; no
  intra-match rotation observed in prior captures. Not re-captured
  in this rev.
- Fortnite's (ProductId, SandboxId, DeploymentId, ClientId) tuple.
  Cited [inf] from factsheet; no local install cache was walked in
  this rev to re-verify against a running client. Fortnite rotates
  `DeploymentId` on major seasons.
- NTIC cert-chain VAs in the driver (`0x14260f9b8..0x142613d17`, 12
  RSA + 2 ECDSA-P256). Factsheet cross-ref only; VAs not re-derived
  in this rev.
- EasyAntiCheat_EOS launcher SHA-256 (`70AB63C1…`). Launcher is not
  in the local `eac/` inventory; cross-ref only.
- a.dll preflight VA / r11 seed. Cross-ref to
  `ADLL_NAMEDOBJ_INVENTORY.md §2`; not re-derived here.
- Setup.exe install-root per-productid computation. Only the CLI
  usage text is byte-anchored in this rev; the actual argument
  parser is not disassembled.
- EAC2 / Windows TPM path (`AttestationKey` registry writer VA).
  Still unknown; open gap carried from `NEXT_DOCS.md`.

**Gaps closed by the vendor SDK v1.20.1.2 drop (2026-12-14)** — see §M
and `EOS_SDK_1_20_1_2_VENDOR_BASELINE.md`:

- `ViolationType` numeric mapping: full enum 0..15 pinned in
  `eos_anticheatclient_types.h` (0 = Invalid, 1..4 catalog errors,
  5..7 game-file add/remove/modify, 8 SystemFileUntrusted,
  9 ForbiddenModuleLoaded, 10 CorruptedMemory, 11 ForbiddenToolDetected,
  12 InternalAntiCheatViolation, 13 CorruptedNetworkMessageFlow,
  14 VirtualMachineNotAllowed, 15 ForbiddenSystemConfiguration).
  Nothing above 15.
- `Reserved02` role: header says reserved/NotImplemented; stock DLL body
  matches Fortnite's `[rax+0x70]` dispatch (see §B.6 note above).
- Numeric `EOS_AntiCheat_*` result codes: `eos_result.h` pins
  12000..12011 (table in baseline dossier §3).
- Timeout names/bounds: `AuthenticationTimeout` 40..120 s (client),
  `RegisterTimeoutSeconds` 10..120 (server, rec 60).
- Server-mode flag: `bIsServer` field, not `EOS_PF_IS_SERVER`.

Still open: envelope byte layout, session-key rotation period,
Fortnite identity tuple, driver cert-chain VAs, launcher SHA, a.dll
preflight VA, Setup.exe install-root computation, TPM path.

---

## §J — Cross-references

- `FORTNITE_EAC_COMPLETE.md §4` — b.dll zero-IAT, custom syscall
  dispatch. Syscall count is a floor of **106 in `.text`** here; the
  "237" historical figure is the sum of `.text` + VMP blob and is
  not supported by byte evidence against the blob.
- `FORTNITE_EAC_COMPLETE.md §9` — 13 IOCTL table, 11 VMP-wrapped.
- `FORTNITE_EAC_COMPLETE.md §21` — `response_faker` POC.
- `BAN_PIPELINE_WALKTHROUGH.md §9` — kernel scan →
  `AntiCheat.Error.*` → backend decision → ban class.
- `ADLL_NAMEDOBJ_INVENTORY.md §2` — a.dll preflight probes.
- `TLS_PIN_HARNESS.md` — svc + Setup pins dead-code; no outer TLS
  pin on the EAC side.
- `EPIC_IDENTITY_PLANES.md` — EOS is a fourth plane distinct from
  EAS / Okta / CF-Access.
- `OKTA_CLIENTID_CATALOG.md` — confirms no EAS/Okta ↔ EOS client_id
  overlap.
- `HANDBOOK_INVENTORY_FACTSHEET.md` — binary inventory, SHA-256s,
  cross-cutting facts (NTIC cert chain, Fortnite tuple).

---

## §K — One-page cheat sheet (re-grounded)

```
EOS SDK side (in-process, in game):
   EOSSDK-Win64-Shipping.dll   (47,839,632 B, SHA-256 7C331027…11E2)
      EOS_Initialize                                           [byte]
      EOS_Platform_Create(opts{ ProductId, SandboxId,
                                DeploymentId, ClientCredentials }) [byte]
      EOS_Platform_GetAntiCheatClientInterface                 [byte: VA 0x180e8fc40]
      EOS_Platform_GetAntiCheatServerInterface                 [byte: VA 0x180e8fca0]
      AC Client exports: 27  (17 non-notify + 5 Add/Remove pairs = 10)   [byte]
      AC Server exports: 28  (22 non-notify + 3 Add/Remove pairs =  6)   [byte]
      Named exports total: 1086                                [byte]
      Error-enum strings EOS_AntiCheat_* — 12 present in .rdata [byte]
      Numeric codes 12000..12009 — [inf, not byte-held literals]
      Env var EOS_USE_ANTICHEATCLIENTNULL — 1 hit at 0x1bb7f20  [byte]
      Reserved02 — real vtable dispatch (null-arg returns 0x0a) [byte]

EAC side (out-of-process service + driver):
   EasyAntiCheat_EOS_Setup.exe   {install,uninstall,repair,
                                  qa-factory-reset,
                                  verify-installation,
                                  verify-and-install} <productid>   [byte @ svc.exe 0xbba97+]
   EasyAntiCheat_EOS.exe   1,041,336 B   i386    SHA-256 0BBE6D48…340B9   [byte]
   EasyAntiCheat_EOS.dll (b.dll)   24,245,760 B  AMD64  SHA-256 C4D06EE4…5DC0   [byte]
      .text rawsize 0x291c00, 106 raw 0F 05 opcodes (floor), 0 classic stubs [byte]
   EasyAntiCheat_EOS.sys   46,171,808 B (44.03 MiB)  AMD64  SHA-256 3EABCFE9…5C5D2B [byte]

Install path:   C:\Program Files (x86)\EasyAntiCheat_EOS\<productid>\
Cache path:     %AppData%\EasyAntiCheat\

Telemetry URLs (byte-anchored in svc.exe .rdata):
   svc.exe 0x4b082c   https://api.epicgames.dev/telemetry/.../AppID=EOSSDK.AntiCheatExt.Service
   svc.exe 0x4b08e0   https://datarouter.ol.epicgames.com/.../AppID=easyanticheat
   svc.exe 0x4b0985   Service/1.5.9    (UA / service version)
   svc.exe 0x4b0ac6   AntiCheat.Error.IntegrityViolation
   svc.exe 0x4b0a4d   AntiCheat.Error.Bugcheck

Fortnite's live EOS Service Identity (cross-ref factsheet, [inf] here):
   ProductId     1f676c76-80e1-4239-95bb-83d0f6d0da78
   SandboxId     35138b9a-5d96-4fbd-8e2d-a2440225f93a
   DeploymentId  4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38
   ClientId      e2011457-1546-43c5-a5fe-008deee3d3f0

Dead TLS pin barriers (service, setup): both stubs, pass NULL. [byte+cross-ref]
Real barrier: ProtectMessage envelope — [inf: AEAD under ECDH-P256-derived
session key], not re-anchored to bytes in this rev.

Known-good public-research bypass combo (late-2026): Class 2 + Class 4 +
HWID spoof, optionally against Class 6 (own-the-backend) side product. [inf]
```

---

## §L — Reproduction commands (so this rev is re-verifiable)

```bash
# 1. hashes
sha256sum EasyAntiCheat_EOS.sys EasyAntiCheat_EOS.dll EasyAntiCheat_EOS.exe
sha256sum binaries/EOSSDK-Win64-Shipping.dll

# 2. EOSSDK export counts
python -c "
import pefile
pe = pefile.PE('binaries/EOSSDK-Win64-Shipping.dll', fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
exp = pe.DIRECTORY_ENTRY_EXPORT
names = [s.name.decode('ascii','ignore') for s in exp.symbols if s.name]
print('total exports:', exp.struct.NumberOfFunctions, exp.struct.NumberOfNames)
print('client:', len([n for n in names if n.startswith('EOS_AntiCheatClient_')]))
print('server:', len([n for n in names if n.startswith('EOS_AntiCheatServer_')]))
"

# 3. b.dll syscall count (.text only)
python -c "
import pefile, re
pe = pefile.PE('EasyAntiCheat_EOS.dll', fast_load=True)
for s in pe.sections:
    if s.Name.startswith(b'.text'):
        d = s.get_data()
        print('.text 0F 05 count:', d.count(b'\\x0f\\x05'))
        print('classic stubs:', len(re.compile(rb'\\x49\\x89\\xca\\xb8....\\x0f\\x05', re.DOTALL).findall(d)))
"

# 4. Reserved02 disasm
python -c "
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
pe = pefile.PE('binaries/EOSSDK-Win64-Shipping.dll', fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
for s in pe.DIRECTORY_ENTRY_EXPORT.symbols:
    if s.name and s.name == b'EOS_AntiCheatClient_Reserved02':
        off = pe.get_offset_from_rva(s.address)
        with open('binaries/EOSSDK-Win64-Shipping.dll','rb') as f:
            f.seek(off); b = f.read(64)
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        va = pe.OPTIONAL_HEADER.ImageBase + s.address
        for i in md.disasm(b, va):
            print(hex(i.address), i.mnemonic, i.op_str)
"

# 5. byte-anchor presence (expect 1 or more for each)
python -c "
with open('binaries/EOSSDK-Win64-Shipping.dll','rb') as f: d = f.read()
for s in [b'EOS_USE_ANTICHEATCLIENTNULL',
          b'EOS_AntiCheat_ProtectMessageSessionKeyRequired',
          b'EOS_AntiCheat_ClientProtectionNotAvailable',
          b'ClientHandle', b'LocalUserId', b'cannot be zero', b'must be null',
          b'EOSAntiCheat']:
    i = d.find(s); print(hex(i) if i!=-1 else 'MISS', s)
"
```

---

## §M — Vendor SDK v1.20.1.2 cross-check (2026-12-14)

The EOS SDK release from the Easy Anti-Cheat site
(`EOS-SDK-61032899-Release-v1.20.1.2.zip`, CL 61032899, 2026-11-18) is
the stock/public baseline. Full tables live in
`EOS_SDK_1_20_1_2_VENDOR_BASELINE.md`; summary of what it changes here:

- **§B.2 `EOS_PF_IS_SERVER` -> `bIsServer`** (field on
  `EOS_Platform_Options`); flags are overlay/editor bits only.
- **§A.4 numeric result codes** pinned 12000..12011 by `eos_result.h`.
- **`ViolationType` 0..15** pinned by `eos_anticheatclient_types.h`.
- **§C.5 timeout names** fixed: `AuthenticationTimeout` (40..120 s),
  `RegisterTimeoutSeconds` (10..120, rec 60).
- **`Reserved02`**: stock v1.20.1.2 DLL body equals Fortnite's
  (`[rax+0x70]` dispatch, null-arg -> `0xA`); the header's
  "must not be called / NotImplemented" comment is stale.
- **Result / enums / constants confirmed in headers**: 512-byte message
  caps on all three `*_ONMESSAGE*CALLBACK_MAX_MESSAGE_SIZE` macros;
  `EOS_ANTICHEATCLIENT_PEER_SELF = -1`;
  `REGISTEREVENT_CUSTOMEVENTBASE 0x10000000`, max 12 param defs,
  string cap 39, weapon name cap 32; API versions (client BeginSession
  v3 / RegisterPeer v3; server BeginSession v3 / RegisterClient v4 /
  LogGameRoundStart v2 / LogPlayerUseWeapon v2 / LogPlayerTick v3 /
  LogPlayerTakeDamage v4) with field deltas.
- **New surfaces not covered anywhere in the repo**: `ClientSystemConfig`
  bitmask (TPM, SecureBoot, KernelCodeIntegrity, IOMMU, StableOSVersion,
  StrictInjectionPolicy, SecureFirmware, DmaRemapping, NoOutdatedOS) +
  `GetSystemRequirementStatus`; `PersistentSetting`
  (`StrictInjectionPolicy = 1`, local per machine/product/deployment,
  Windows-only, applied at next AC client start); `ClientActionReason`
  0..10; `EOS_Sanctions` interface; server gameplay-telemetry schema
  (`LogPlayerTick`, `LogPlayerUseWeapon`, `LogPlayerTakeDamage` with
  hitscan / line-of-sight / crit / damage position); `EOS_LC_AntiCheat =
  24` log category + `EOS_Logging_Set*`.
- **Stock vs Fortnite DLL**: 685 exports (52 families) vs 1,086; all 55
  AC export names and slot numbers match 1:1. `Reserved02` body check
  done at stock RVA `0x692210`.
- **`.eos` section layout** (stock): `"1.20.1.2"` @0x00, `"Win64"` @0x40,
  changelist u32 @0x80 (61032899), zeros to 0xa4.
- **Public PDB**: stock-only, anonymised (`EOS_Internal_<Family>_<hex>`,
  36,657 names, 931 AntiCheat), GUID matches stock DLL — boundary map,
  not a name source.
- **Vendor tools/samples**: integrity tool v3.0.1 + `base.bin` ground
  truth -> `docs/62` Part 14; `start_protected_game.exe` stock
  bootstrapper; package `EasyAntiCheat_EOS_Setup.exe` SHA = this
  dossier's service anchor (1.5.9); `en_us.cfg` delta -> `docs/48`;
  `Samples/AntiCheat` source confirms §C.5/§D.2 flows.

Status. Final for the 2026-12-07 state of the Fortnite binary set
(SHA-256s above), with the 2026-12-14 vendor SDK v1.20.1.2 cross-check
recorded in §M and `EOS_SDK_1_20_1_2_VENDOR_BASELINE.md`. Re-verify
after any EOS SDK >= 1.20 drop or EasyAntiCheat_EOS service version >
1.5.9 — the UA string lives at svc.exe `0x4b0985`.
