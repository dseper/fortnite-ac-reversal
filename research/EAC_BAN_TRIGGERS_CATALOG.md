---
title: EAC Ban-Triggers Catalog — What EAC Detects and Reports
subtitle: Byte-anchored where possible, community-research-anchored otherwise
pin: EAC-EOS, Nov–Dec 2026 (Fortnite build)
read_before: BAN_PIPELINE_WALKTHROUGH.md
scope: >
  Catalog of signals EAC collects and reports that can lead to a kick, a
  deferred ban, a hardware ban, or an account ban. Every claim carries an
  inline evidence citation; byte anchors are ImageBase-relative RVAs or file
  offsets of the binary that holds them.
sources:
  - BAN_PIPELINE_WALKTHROUGH.md
  - FORTNITE_EAC_COMPLETE.md            (§13 HWID, §15 blacklists, §16 taxonomy)
  - EAC_BYPASS_SURFACE_ANALYSIS.md
  - ADLL_NAMEDOBJ_INVENTORY.md
  - TLS_PIN_HARNESS.md
  - HANDBOOK_INVENTORY_FACTSHEET.md
  - EasyAntiCheat_EOS.exe.strings.txt   (byte-anchored string table)
  - recon/EPIC_EAC_RECON_REPORT.md      (DataRouter error namespace)
  - UC thread 781475 "Full Reversal of EAC" (MinaMeow, trust 70; Nov 14 2026) [comm]
  - UC thread 775634 "Staying undetected on EAC" (Oct 7 2026)                  [comm]
  - UC thread 783199 "EAC HWID inputs and kernel collection paths" (Nov 22 2026) [comm]
---

# EAC Ban-Triggers Catalog

This catalog indexes the *signals*; `BAN_PIPELINE_WALKTHROUGH.md` covers the
*flow* those signals ride on (how a detection travels from kernel scan to
user-visible error). This document covers what EAC detects at each stage and
where byte evidence exists for it.

The signals divide cleanly along a time/severity axis:

| Class | Verdict shape | Reason-code candidate |
|---|---|---|
| §A Immediate kick | `EOS_ACCCAR_ClientViolation (6)` or `PermanentBanned (10)` same session | `AntiCheat.Error.IntegrityViolation` (case 5) emitted; Fortnite `Core.PlayerKicked{PartyKickPlayerCheating}` observed |
| §B Delayed ban | `EOS_ACCCAR_BackendViolation (7)` or `PermanentBanned (10)` hours–days later | Ban-wave; HWID correlation; server-side aggregation |
| §C Hardware ban | HWID composite stored server-side, re-evaluated on each session | TPM AIK + SMBIOS + disk + MAC + GPU + MachineGuid |
| §D Account ban | `productUserId` + `EpicAccountId` flagged; downstream social-graph flagging | ProductId / AccountId / IP correlation |
| §E Error-string surface | 62 `error_*` launcher refusals + 23 `AntiCheat.*` events + `errors.com.epicgames.*` server errors | What strings appear on the wire / on-screen when a trigger fires |

The driver-side scan rules that decide *why* a signal fires sit inside a 42 MB
VMP exec blob at `0x14038d000` and are not statically recoverable
([BAN_PIPELINE_WALKTHROUGH §10 gap 14]). Every byte-anchored claim below is
either a **collector** (what EAC reads), a **reporter** (what event name / error
string it emits), or a **persistor** (what it writes). The statistical /
server-side correlation that turns these into a ban is `[ext]`, not visible in
the client bytes.

---

## §A Immediate-kick triggers (in-match, same session)

The immediate-kick path is: driver flag fires → one of 15 IOCTLs crosses
user/kernel → svc dispatcher at `0x00413440` fires `AntiCheat.Error.
IntegrityViolation` (case 5, emitter `0x00413798` `[byte]` svc) → Fortnite
host emits `Core.PlayerKicked{KickReason=PartyKickPlayerCheating}` `[byte:
observed]`. The exact reason mapped to the EOS SDK is `EOS_ACCCAR_ClientViolation`
= 6 for client-side rule match, or a ClientActionCode via
`EOS_AntiCheatClient_AddNotifyClientIntegrityViolated` vtable offset `+0x40`
at `EOSSDK-Win64-Shipping.dll 0x180E74F40` `[byte]`.

### §A.1 Signature match in process memory

**Collector**: IOCTL `0x22E067` (svc code `0x819`) → handler VA
`0x1400CE12D` `[byte]` driver. Body: three masked-byte-match loops against a
0x100-byte signature template at `[rsp+0x190]`, three zero-wipes via
`__memset(0x14027C200, 0, ...)`. Buffer ptr at `[rsp+0x128]`, mask at
`[rsp+0x120]`, accumulator at `[rsp+0x40]`, memcmp callback at `[rsp+0x140]`.
Setup template: IOCTL `0x22E063` (svc code `0x818`) handler `0x1400CDD2E`
spills ~20 decrypted constants into `[rsp+0x98..0x1C8]`.
[BAN_PIPELINE_WALKTHROUGH §2.2]

**Rules fed in**: rule section types `0x30` (memory byte pattern + mask,
also kernel driver SHA256 in some builds) and `0x50` (generic byte pattern +
mask) from `pbrules.bin` [FORTNITE_EAC_COMPLETE §15.4]. The ruleset is
AES-GCM encrypted + RSA-signed + Zstd-compressed with magic `0x28B52FFD` +
8 KB dict. Pattern bytes themselves are not in-binary; they ship via
`modules-cdn.eac-prod.on.epicgames.com/modules/{productid}/{deploymentid}/{system}`
[byte: URL at svc `0x000afca0`] on each session start.

**Scanner hit → ban**: case 5 `AntiCheat.Error.IntegrityViolation` emitter
`0x00413798` `[byte]` svc. Server contract is `OnClientIntegrityViolated`
notification on the host side.

### §A.2 Known-bad module loaded (SHA256 or signer cert)

**Collector**: rule section types `0x03` (module SHA256), `0x04` (DLL/module
PE signature), `0x60` (Authenticode signer SHA256 whitelist), `0x10` (driver
SHA256), `0x32` (driver signer cert SHA1 thumbprint) from `pbrules.bin`
[FORTNITE_EAC_COMPLETE §15.4] `[byte]`.

**IOCTL path**: IOCTL `0x22E06B` (svc code `0x81A`) → handler `0x1400CE405`
`[byte]` driver iterates loaded modules with stride `0x128`, name-offset struct
`+0x26`, inline `strlen`, encrypted fn-ptr table at `[rip+0x246EC1]`. The
module list it walks is produced via `PsSetLoadImageNotifyRoutine` callback
`NtFL` at driver `0x13790A` → image-load handler `0x1403FA0F5` `[byte]`
[FORTNITE_EAC_COMPLETE §kernel callbacks].

**28-entry adll static driver blacklist** (`adll 0x180092c72..0x180096383`)
`[byte]` — these are the strings the user-mode agent uses to label a driver
as blacklisted after device-object enumeration, independent of the signed-
hash list in `pbrules.bin`:

```
RWDrv, WinDivert, WinPmem, WinIO, TermDD, MyhProt2, HideToolz,
Xenos Injector, Process Hacker, WinDbg, LiveKD,
Windows Kernel Explorer, PCHunter64, PowerTool X64, WIN64AST,
WinD64, CPU-Z, Cheat Engine, Global Hack, Moonlight Engine,
VirtualBox Exploit, Iuebesks, VirtualHardwares,
BattlEye, EchoAC, ACE-BASE
```

**Known-vulnerable BYOVD driver SHA256 list** (`rules.bin 0x30/0x31/0x32`)
[FORTNITE_EAC_COMPLETE §15.1] `[byte: name list; dyn: hash binding]`:

```
RTCore64.sys    (CVE-2019-16098)
GPC-U64.sys
ATSZIO64.sys    (CVE-2024-33222)
GDRV.sys        (CVE-2018-19320)
DBUTIL_2_3.sys  (CVE-2021-21551)
WinRing0*.sys   (CVE-2020-14979)
AsIO*.sys       (CVE-2021-28685/28686)
EneIo.sys       (CVE-2020-12446)
NalDrv.sys      (\Device\Nal)
iqvw64e.sys     (CVE-2015-2291)
AMDRyzenMasterDriver.sys  (CVE-2023-20564 / CVE-2020-12928)
cpuz141.sys / cpuz149.sys
GLCKIO2.sys
HwRwDrv.sys
rzpnk.sys       (CVE-2017-14398 / CVE-2017-9769)
piddrv64.sys
```

**User-visible refusal**: `error_forbidden_driver` (rules.bin match),
`error_unsigned_driver`, `error_deleted_driver` (service exists, image file
missing — common BYOVD unload pattern), `error_unrecognized_blacklisted_driver`
(heuristic bucket, NEW Nov-2026), `error_incompatible_driver_version`
[FORTNITE_EAC_COMPLETE §launcher_error section] `[byte: strings; inf: fire
conditions]`.

**Known bad process names** (same list, filtered on `SystemProcessInformation`
image-name compare → `error_forbidden_tool`): `Cheat Engine, Xenos Injector,
HideToolz, Global Hack, Iuebesks, Moonlight Engine, Process Hacker, WinDbg,
LiveKD, PCHunter64, PowerTool X64, WIN64AST, Windows Kernel Explorer, BlEM,
CAIs, WinD64, TermDD` plus active-scan launcher processes `DS4Windows.exe,
InputMapper.exe` [FORTNITE_EAC_COMPLETE §15.2].

**Opaque vendor-IDs in the same list** (short-codes / Base64-adjacent,
semantics unresolved): `B957, S10, S11, S12, S13, N11, N14, XT15, UZF1, 2RT5,
99fT, 2r@W, 01DB42, W2U8_ERROR` `[byte: strings]`. Likely p2c-vendor
fingerprints — specific attribution not statically recoverable.

### §A.3 Named-object fingerprint match

**Collector**: four encrypted named-object probes at adll
`0x18009bd6d..0x18009bea2` [ADLL_NAMEDOBJ_INVENTORY §1] `[byte: shape; emu:
names]`:

| Probe | API | VA | Role |
|---|---|---|---|
| 1 | `OpenEventW` | `0x18009bd6d` | event-handle fingerprint |
| 2 | `OpenEventW` | `0x18009be1f` | event-handle fingerprint |
| 3 | `OpenEventW` | `0x18009be78` | event-handle fingerprint |
| 4 | `OpenFileMappingW` | `0x18009bea2` | file-mapping fingerprint |

**Decryption shape**: multiplicative-hash of persistent `r11` seed · 11 imm64
constants; seed load site `mov r11, [rbp-0x58]` at adll `0x18009b98b`
`[byte]`. The plaintext names (what EAC is looking for) are recoverable only
under Unicorn/Frida emulation. Each `OpenEventW` success → "known cheat
handle exists in session"; `OpenFileMappingW` success → "known shared-memory
IPC channel exists". Both are classic cheat-coord patterns.

**Known Easy Anti-Cheat–internal named objects** (NOT blacklist targets —
these are EAC's own IPC primitives, present as string literals in both
adll and svc) `[byte]`:

- `EasyAntiCheatLauncherSemaphore` — single-instance launcher guard; if held
  on next launch → `error_already_running`.
- `Global\EasyAntiCheat_EOSEventDriver` — svc ↔ driver IPC event.

### §A.4 Hook detected (API prolog mutation)

**Collector**: b.dll's `integrity_worker` thread runs ~2 s jittered,
re-hashes its own `.text`, the game's `.text`, and system DLL `.text`
sections [FORTNITE_EAC_COMPLETE §b.dll worker threads] `[byte: thread
scheduling; inf: specific targets].

**Specific self-integrity primitive**: 265 direct `0F 05` syscall sites in
b.dll (237 real = 106 main `.text` + 131 anon exec section + 28 .rdata FPs)
`[byte]` — each `0F 05` is a locally-computed SSN via
`SSN = ((V · C1 ⊕ C2) · K) ⊕ (V · C3) ⊕ C4` with `V = 0x94D049BB133111EB`.
Any hook that patches the prolog of a `ntdll.Nt*` export doesn't affect
these sites (b.dll never calls through `ntdll` on this path). Hooks that
rewrite SSDT entries are caught by the parallel kernel-side driver.

**SSDT / HalDispatchTable integrity**: driver uses hash-dispatched API
resolving (`0x9E3779B185EBCA87` constant at 1071 call sites; 1176× hits of
VMP mixer `0xFF51AFD7ED558CCD`) [UC thread 781475, MinaMeow, trust 70]
`[comm] + [byte: constant frequency]`. Hooking any resolved API is caught by
the resolver's own hash chain.

**User-visible refusal**: `error_patched` (self-hash mismatch against baked
hashes) or `error_kernel_modified` (ntoskrnl/HAL `.text` hash compare, NEW
Nov-2026). Both strings at launcher `.rdata`.

### §A.5 Debugger / verifier / DSE probe

**Byte-anchored primitives** [FORTNITE_EAC_COMPLETE §kernel integrity +
§launcher_error] `[byte]`:

| Signal | Primitive | Error key |
|---|---|---|
| `KdDebuggerEnabled` true | `NtQSI(SystemKernelDebuggerInformation=0x23)` + BCD `debug=on` | `error_kernel_debug` |
| `g_CiOptions` byte-flipped | `NtQSI(SystemCodeIntegrityInformation=0x67)` bit `0x02` | `error_kernel_dse` |
| User-mode debugger | `NtQIP(ProcessDebugPort=0x07 / DebugFlags=0x1F / DebugObjectHandle=0x1E)`, `PEB->BeingDebugged`, `CheckRemoteDebuggerPresent` | `error_debugger` |
| Driver Verifier on EAC | `NtQSI(SystemVerifierInformation=0x33)` + `VerifyDrivers` reg | `error_driver_verifier_enabled` (NEW) |
| DTrace for Windows | BCD `BCDE_OSLOADER_TYPE_DTRACE_ENABLED` + `\Driver\Dtrace` | `error_dtrace_enabled` (NEW) |
| `.local` DLL redirection | `.local` dir + `<exe>.local` file + IFEO `DevOverrideEnable` | `error_dotlocal` (NEW) |
| Safe-Mode boot | `GetSystemMetrics(SM_CLEANBOOT=67)` + `HKLM\...\Control\SafeBoot\Option` | `error_safe_mode` |
| Boot-loader patched | TPM PCR 4/5/7/8 via `Tbsi_Get_TCG_Log` + WBCL parse | `error_patched_boot_loader` (NEW) |
| ntoskrnl / HAL patched | hash compare of ntoskrnl/HAL `.text` | `error_kernel_modified` (NEW) |

### §A.6 Hypervisor detected

**CPUID 0x40000000 vendor-leaf compare** at driver `0x140272010` (primary
CPU-ID site, dual-sited vs adll `0x18022b994` XOR-compare, etc.) `[byte]`
[FORTNITE_EAC_COMPLETE §1.1]. Vendor-string blocklist:

```
Microsoft Hv, KVMKVMKVM, VMwareVMware, VBoxVBoxVBox,
XenVMMXenVMM, TCGTCGTCGTCG, bhyve bhyve , QEMU
```

**MAC-address OUI blocklist** [FORTNITE_EAC_COMPLETE §13.1] `[byte]`:
```
00:05:69 / 00:0C:29 / 00:50:56   VMware
08:00:27                          VBox
00:03:FF                          Hyper-V
00:1C:42                          Parallels
```

**MSR latency probes** (24 RDMSR + WRMSR sites in driver `.text`; 150 in
Section 7) `[byte]` [FORTNITE_EAC_COMPLETE §13.3]:

```
IA32_FEATURE_CONTROL  0x3A
IA32_VMX_BASIC        0x480
LSTAR                 0xC0000082
IA32_PERF_CTR0        0xC1
IA32_TSC_ADJUST       0x3B
IA32_DEBUGCTL         0x1D9
VM_CR                 0xC0010114   (AMD)
HV_X64_MSR_*          Hyper-V TLFS
```

Plus specifically: `rdmsr ECX=0x834 (IA32_X2APIC_LVT_PMI)` at driver
`0x140385232` AND `0x140389e16` — **dual sites**; a single-site PMI hook
does not cover both. `[byte]`

**Timing brackets** [byte]:
- SGDT @ driver `0x14038773e` → RDTSC @ `0x140387741`
- SIDT [rax] @ b.dll `0x18009fe56` → RDTSCP @ `0x18009fe5e` (RDTSCP's ECX =
  `IA32_TSC_AUX`, per-CPU; HVs spoof it with different strategies than RDTSC)

**VM instruction footprint** `[byte]`: 23 RDTSC/RDTSCP in `.text`, 566 in
Section 7; 23 INVD/WBINVD in `.text`, 702 in Section 7; 22 SIDT/SGDT in
`.text`, 127 in Section 7; 24 VMCALL (`0F 01 C1`) in Section 7; 16 SwapGS
(`0F 01 F8`) in Section 7.

**PCI-device blocklist** [UC thread 781475 post by NotATrap, trust 87;
2026-11-30 update]: EAC now enumerates PCI devices to catch RedHat device +
QEMU device IDs, and reads via `gpumgrGetGpu` to verify the GPU isn't a
passed-through virtual adapter. `[comm] + [inf]`. No `OUT 0xCF8 / IN 0xCFC`
port-I/O in `.text` or Section 7 (`[byte: negative]`) — the driver uses
`HalGetBusDataByOffset` / Pci.sys IRP instead.

**User-visible refusal**: `error_virtual` (CPUID 0x40000000 vendor brand or
MAC OUI hit), composite `error_missing_secure_core_feature`
(`NtQSI(SystemIsolatedUserModeInformation=0xA5)` + `Tbsi_GetDeviceInfo` +
`SystemSecureBootInformation` + `SystemDmaGuardPolicyInformation=0xCA`).

### §A.7 UNC-path / environment hijack

| Signal | Primitive | Error key |
|---|---|---|
| Game image on UNC (SMB / WebDAV) | `PathIsUNCW` match | `error_uncpath_forbidden` |
| CLR profiling / CoreCLR / symbol-path hijack | `COR_ENABLE_PROFILING` / `MI_CORECLR_GUEST` / `_NT_SYMBOL_PATH` env-var scan | `error_set_environment_variables` |
| Competing AC launcher on-system | BattlEye / Vanguard presence | `error_another_launcher` |
| Signature chain on game binary fails | `WinVerifyTrust` + DigiCert thumbprint `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8` | `error_certificate_validation` |
| CDN response referenced forbidden path | module-fetch path validation | `error_disallowed_cdn_path` |

### §A.8 What a kick looks like on the wire (observed)

From the project pcap `pass5/target_endpoints.md` [byte: observed]:

- `POST /datarouter/api/v1/public/data` on `datarouter.ol.epicgames.com`
  (`AppID=easyanticheat`, `UploadType=eteventstream`)
- `POST /telemetry/data/datarouter/api/v1/public/data` on `api.epicgames.dev`
  (`AppID=EOSSDK.AntiCheatExt.Service`, `UploadType=sdkevents`)
- One Fortnite-host emit: `Core.PlayerKicked{KickReason=PartyKickPlayerCheating}`
  `[byte: observation]` — host-game string, NOT an EOS SDK enum member
  [BAN_PIPELINE_WALKTHROUGH §10 gap 7]. Do not translate to numeric
  `EOS_EAntiCheatCommonClientActionReason` without captured mapping.

Common payload fields byte-pinned: `entId`, `OSName`, `OSVer`, `BuildId`,
`SessionId`, `ProductId`, `SandboxId`, `DeploymentId`, `BuildTime`, `Source`,
`EventName`. Format strings at svc `0xAFBA8..0xAFC2C`. `[byte]`

---

## §B Delayed-ban triggers (ban wave, hours–days later)

Delayed-ban verdicts arrive as `EOS_ACCCAR_BackendViolation` (reason=7) or
`PermanentBanned` (reason=10), issued by server-side correlation that runs
off aggregated telemetry. The client bytes are **collectors and reporters**
for these — the correlation itself is `[ext]`.

The transit paths are the same four endpoints [BAN_PIPELINE_WALKTHROUGH §3.2;
byte]:

1. `POST api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data`
   (AppID `EOSSDK.AntiCheatExt.Service`, UploadType `sdkevents`)
2. `POST datarouter.ol.epicgames.com/datarouter/api/v1/public/data`
   (AppID `easyanticheat`, UploadType `eteventstream`)
3. Launcher-scoped variant of the above (AppID `EOSSDK.AntiCheatExt.Launcher`)
4. `GET modules-cdn.eac-prod.on.epicgames.com/modules/{productid}/{deploymentid}/{system}`
   (ruleset manifest, UA `EasyAntiCheat-Client/1.0`)

Plus the AGS-paired fleet from HANDBOOK_INVENTORY_FACTSHEET: `api.easyanticheat.net`,
`gossip.easyanticheat.net` (N-way reconciliation), `scout.easyanticheat.net`
(pre-emptive scan), `hydra.easyanticheat.net` (multi-head detection). Gossip
and scout are independent out-of-band channels — a single-channel MITM does
not blind these [EAC_BYPASS_SURFACE_ANALYSIS §A.2].

### §B.1 Statistical anomalies in gameplay telemetry

This surface is **almost entirely server-side** — the client-side bytes carry
inputs and events that the backend later correlates. What the client *does*
ship, byte-anchored:

**Input telemetry** (b.dll `input_worker` thread, continuous mouse/keyboard
hooks) [FORTNITE_EAC_COMPLETE §b.dll worker threads] `[byte: thread
scheduling; dyn: shipped values]`:

- Raw mouse deltas (pre-acceleration), capture via low-level mouse hooks
- Mouse-click burst timing (p99 inter-click intervals)
- Key-release jitter (down-up delta distributions)
- Mouse-vs-camera deltas (Y / X ratio over N frames)
- `REPORT_INPUT_STATS` agent → launcher opcode on the AES-128/256-GCM named-pipe
  `\\.\pipe\EasyAntiCheat_EOS_<PID>` [FORTNITE_EAC_COMPLETE §11 Step 10]
  `[byte: handshake + opcode table]`

**Why this matters for memory-aim detection** [UC thread 775634 bigslim04,
trust 70, post 4823864, 2026-10-08] `[comm]`: "memory aim is detected, they
likely check the difference of how much your mouse should have moved the
position and understand someone just wrote a value, probably a good mouse
movement wouldn't hurt" — the correlator compares physical mouse-input delta
against the view-angle delta game-side. A zero-input snap is the signature.

**Frame-capture telemetry** (`capture_worker`, server-gated) `[byte]`:
- `DXGI OutputDuplication` + `Windows.Graphics.Capture` for screenshot
  requests on command
- `REPORT_SCREENSHOT` opcode, JPEG/AVIF payload, encrypted + Zstd'd on the
  pipe [byte]

**Environmental drift** (`env_worker`, ~30 s) `[byte]`:
- Re-reads SMBIOS, MAC, disk serial, MachineGuid at 30-s intervals
- `REPORT_ENV_DRIFT` opcode if any changes mid-session

### §B.2 Hardware-ID associations with previously-banned users

Same-HWID flagging is the primary delayed-ban vector. The composite HWID is
built from everything in §C below; the server stores the composite per
session and re-checks on every connect. Mechanism is `[ext]` but the inputs
are all byte-anchored (§C).

**Community corroboration** [UC thread 775634 uncleron1337 OP, 2026-10-07;
multi-author replies]: "first account lasted around 1-2 months and the
second account only lasted like one and a half weeks" — the deferred-ban
clock shortens on each reinstance of the same HWID composite, consistent
with a backend scoring function that increases risk with HWID-cluster size.
`[comm]`

### §B.3 Timeout-batch reviews

Not a single event; a backend windowing policy. The client contributes:

**Session bookends** `[byte]`:
- `EOS_AntiCheatCommon_BeginSession` / `EndSession`: vtable offsets `+0x280`
  / `+0x288` [FORTNITE_EAC_COMPLETE §EOS SDK]
- `EOS_AntiCheatServer_SetGameSessionId`: vtable `+0x2b0`, VA `0x181bb4be0`
  [byte]

**Abnormal shutdown / termination** `[byte]`:
- case 7 `AntiCheat.Warning.GameTerminationAbnormal` emitter `0x004134e6`
- case 9 `AntiCheat.Warning.AbnormalShutdown` emitter `0x00413779`
- case 1 `AntiCheat.Error.Bugcheck` emitter `0x00413636`
- case 2 `AntiCheat.Error.BugcheckDetailed` emitter `0x00413664`

A single abnormal termination is noise; a clustered batch (same HWID, same
rough time-of-detection across many sessions) is the delayed-ban signal.

**ChunkFailure signal**: case 6 `AntiCheat.Warning.ChunkFailure` emitter
`0x00413765` [byte] — specifically fires when a server-pushed ruleset chunk
fails to load or validate. Known correlation with "attacker modified the
module-CDN response" — not proof, but a tell.

### §B.4 Server-pushed REMOTE_MODULE_LOAD scanner

**Flag family `0x1Dxx`** [FORTNITE_EAC_COMPLETE §16.1] — "Server-pushed
REMOTE_MODULE_LOAD scanner" `[byte]`. The launcher → agent opcode
`REMOTE_MODULE_LOAD` [FORTNITE_EAC_COMPLETE §11 Step 10] lets the backend
push a brand-new scan module into a running session. If a session suddenly
sees a REMOTE_MODULE_LOAD followed by a REPORT_FLAG a few ticks later, the
backend has correlated this machine with a fresh detection rule it added
between the match starting and now.

**The rules themselves are not statically recoverable**; they ship encrypted
from `modules-cdn.eac-prod.on.epicgames.com` on demand.

### §B.5 Flag families and severities (what ends in a delayed ban vs a kick)

[FORTNITE_EAC_COMPLETE §16.1, §16.2] `[byte: family bytes; inf: severity assignment]`:

| Family | What it covers |
|---|---|
| `0x10xx` | Module / VAD / Shellcode / Injection |
| `0x11xx` | Thread anomalies |
| `0x12xx` | Handle / API-access abuse |
| `0x13xx` | Window / Overlay |
| `0x14xx` | Hook / Integrity |
| `0x15xx` | Driver / Signing |
| `0x16xx` | Process / Parent |
| `0x17xx` | Debugger |
| `0x18xx` | VM / Hypervisor |
| `0x19xx` | Registry / BCD |
| `0x1Axx` | Input anomaly |
| `0x1Bxx` | Frame-capture overlay |
| `0x1Cxx` | Environmental fingerprint drift |
| `0x1Dxx` | Server-pushed REMOTE_MODULE_LOAD scanner |

**Severity levels**:

| Lvl | Name | Response |
|---|---|---|
| 0 | Info | baseline telemetry; never-ban |
| 1 | Soft Warning | silent; feeds correlation |
| 2 | Hard Flag | kick immediate / **deferred ban** |
| 3 | Fatal Violation | immediate terminate |

**Enforcement ladder** (8 tiers) [FORTNITE_EAC_COMPLETE §16.3]:

```
1. Kick (immediate)
2. Soft Ban (temporary matchmaking restriction)
3. Shadow Ban (silent flagged queue)
4. Account Hard Ban
5. Platform Hard Ban (Epic-wide)
6. HWID Ban (TPM / SMBIOS / Disk / MAC / GUID composite)
7. IP / Subnet Ban (via WFP)
8. Payment / Fraud Ban
```

Tiers 2 (soft), 3 (shadow), and 4–8 (hard) are the delayed-ban surface.
Tier 1 kicks fire on severity 2–3 immediately; tiers 2–3 hold a silent
flag that aggregates across sessions.

---

## §C Hardware-ban triggers (HWID composite collection)

The HWID composite is the canonical "what machine is this" signal. A ban
tied to the composite persists across reinstalls, new accounts, new IPs —
anything that doesn't change the composite. This section inventories every
HWID input EAC collects, with byte anchors and kernel-collection-path
detail.

### §C.1 CPU

**Six independent collectors across binaries** — a cheater hooking one
leaves the other five untouched and the delta is itself a signal
[BAN_PIPELINE_WALKTHROUGH §1.1] `[byte]`:

| # | Signal | driver | bdll | adll | svc | launcher | eossdk |
|---|---|---|---|---|---|---|---|
| CPUID 0 vendor | `GenuineIntel / AuthenticAMD` | `0x140272010` | `0x18022b994` (XOR-compare) | `0x1800c88b8` | `0x40af17` | `0x1400c5fd4` | `0x1809d17a6` |
| CPUID 1 feature | stepping/family/model, feat flags | `0x140272029` | `0x18022b9ba` (mask `0xfff3ff0`) | `0x1800c88da` | `0x407918`, `0x40af0c` | `0x14011f5d2` | `0x1809d1881` |
| CPUID 7/0, 7/1 | ext features incl AVX512_BF16 | `0x140272255` | `0x18022ba3c`, `0x18022ba61` | `0x1800c8981` | — | `0x14011f654`, `0x14011f679` | — |
| CPUID 0x24 | AVX10 / APX | — | `0x18022ba71` | `0x1800c8991` | — | — | — |
| CPUID 0x80000002..4 | 48-byte brand string | — | — | — | — | — | `0x1809d1801..0x1809d1835` |
| CPUID 0x80000001/5/8 | ext feat, L1, phys/virt addr, cores | — | — | — | — | `0x1400c5bdf, 0x1400c6086, 0x1400c6096` | `0x180664149..0x180664eb6` |

**Raw instrumentation count** [FORTNITE_EAC_COMPLETE §13.1]: driver 130× raw
CPUID, b.dll 62×, a.dll 15×, svc 8×, launcher 19×, eossdk 86×.

**No canonical HWID lives in a single collector** — the composite is
assembled from all six readings; the combiner lives inside the VMP exec
blob `[inf]`.

### §C.2 TPM 2.0 (hardware-rooted identity)

**Full byte-anchored chain** [BAN_PIPELINE_WALKTHROUGH §1.4,
FORTNITE_EAC_COMPLETE §13.1] `[byte]`:

- `Tbsip_Submit_Command` → `TPM2_GetCapability(TPM_CAP_HANDLES)` for handle
  `0x810eac00`, then `TPM2_ReadPublic` on `0x810eac00`
- `tbs.dll!Tbsi_GetDeviceInfo` at svc IAT `0x4cc310`, call gate `0x433c26`
  — **requires TPM v2** to proceed
- EK cert via dyn-resolve `TpmCoreProvisioning.dll!TpmRetrieveEkCertificate`
  (`LoadLibraryW` + `GetProcAddress`)
- AIK persist chain: `NCryptImportKey "PcpTpmPersistentKeyBlob"` →
  `NCryptExportKey "OpaqueKeyBlob"` → `TPM2_EvictControl (CC=0x120)` under
  `TPM_RH_OWNER` with `TPM_RS_PW`
- Persisted at `HKLM\SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys\EacQuoteKey`
  (REG_BINARY)
- Delete-then-reprovision at svc `0x41f421 → 0x41f47f` (`RegDeleteValueW`)
- Attestation state record: magic `0x1eac92f3`, DWORD fields `QuoteKeyStatus`
  + `QuoteKeyStatusCode`, magic cmp at svc `0x432c69`
- Stored at `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation`
- PCRs 4/5/7/8 + WBCL driven through Microsoft Platform Crypto Provider;
  feeds `error_patched_boot_loader`

**UC thread 775634 uncleron1337 OP** noted "does Fortnite ban more than just
TPM on tournies or is that the only extra identifier they target on
tournies" `[comm]` — the client bytes show TPM is one anchor of many, not an
isolated tournament-mode-only signal. In-session TPM collection runs on the
same `env_worker` 30-s cadence as every other HWID input.

### §C.3 SMBIOS

**Collection paths** [FORTNITE_EAC_COMPLETE §13.1] `[byte: primitive
imports; inf: specific class usage]`:

```
GetSystemFirmwareTable('RSMB')                        (user-mode)
NtQSI(SystemFirmwareTableInformation=76)              (user-mode)
Physical-memory scan                                   (kernel)
```

**Specific SMBIOS types read**:

| Type | Content |
|---|---|
| 1 | System UUID / SKU / serial / manufacturer / product |
| 2 | Baseboard serial / asset tag |
| 3 | Chassis serial |
| 4 | CPU serial / features |
| 17 | RAM SPD |

**Filler blocklist** (if the firmware string is one of these, the field is
treated as empty and the composite falls back to another anchor) `[byte]`:
```
"To be filled by O.E.M."
"Default string"
```

**Caveat: BAN_PIPELINE_WALKTHROUGH §1.8 records a `[byte: negative]` for `RSMB` /
`SystemFirmwareTable` / `EnumSystemFirmwareTables` etc. in the pinned
driver+service sample.** FORTNITE_EAC_COMPLETE §13.1 lists these as
collection *capabilities* — the primitive exists (`svc` dyn-resolves
`NtQuerySystemInformation` at `0x432004..0x432031`), and
`SystemFirmwareTableInformation` is a trivial argument to that primitive,
but **usage with that specific class is inferred capability, not
byte-observed in the pinned build** [BAN_PIPELINE_WALKTHROUGH §10 gap 11].

UC thread 783199 gamerman123123 OP (2026-11-22) raised the same question —
"does the kernel driver read SMBIOS from the raw table in physical memory,
or via a usermode GetSystemFirmwareTable call" `[comm]`. Given the
byte-negative result in the pinned sample, the usermode primitive is present
but current-session SMBIOS collection appears to be deferred to b.dll's
`env_worker` or another runtime path not captured statically.

### §C.4 ACPI tables (34 total)

[FORTNITE_EAC_COMPLETE §13.1] `[byte: marker strings; inf: full table set]`:

```
XSDT, RSDT, DSDT, SSDT, DMAR, IVRS, MCFG, BGRT, TPM2, SLIC,
MSDM, FPDT, OEM1..4, WSMT, + 14 others
```

Marker strings in binary: `@TPM62l` (TPM), `3NDMI` (SMBIOS/DMI),
`OVCYefi`, `Y~z+_wefI` (EFI/UEFI), `GPU# AO`, `GPuCuY` (GPU/VBIOS hash)
`[byte]`.

### §C.5 NVMe / SATA / Disk serials

[FORTNITE_EAC_COMPLETE §13.1] `[byte]`:

```
Direct IOCTL path:
  IOCTL_STORAGE_QUERY_PROPERTY (StorageDeviceProperty = 0x2D1400)
  SMART_RCV_DRIVE_DATA
  IOCTL_STORAGE_PROTOCOL_COMMAND  (NVMe: EUI64, NGUID, NQN)
  IOCTL_ATA_PASS_THROUGH          (ATA IDENTIFY)

Format strings on-image:
  ":lun=%llx"
  "MBR:%08x"
  "Part:%u"
  "CD:%u"

Other anchors:
  $MFT entry 0
  GPT GUIDs
  SMART data
```

**UC thread 783199 OP asked "which of the *_DIRECT variants show up"**
`[comm]`. The _DIRECT variants are kernel-side preparation; the actual
IOCTL primitive used is the plain variant, per the format-string anchors
above. `IOCTL_DISK_GET_DRIVE_GEOMETRY (0x70000)` is `[byte: negative]` in
the pinned sample [BAN_PIPELINE_WALKTHROUGH §1.8] — if disk-geometry
spoofing is a concern, it is not currently a vector.

### §C.6 MAC address (4 independent collection paths)

[FORTNITE_EAC_COMPLETE §13.1] `[byte]`:

```
1. NDIS OID_802_3_PERMANENT_ADDRESS via IOCTL_NDIS_QUERY_GLOBAL_STATS
2. ARP table own-entry
3. ExUuidCreate / ExAllocateUuids node bytes
4. PCIe Config Space DSN (Device Serial Number, cap 0x0003)
```

Plus the eossdk-side IPHLPAPI path: `GetAdaptersAddresses` with flags `0x3e`
(AF_INET6 | AF_INET), reads full `PhysicalAddress[0..5]` at eossdk
`0x181726aa0` and `0x181a58737` `[byte]`.

Four paths means four places EAC can detect a MAC spoofer that only hooks
one — a classic strategy of hooking `GetAdaptersAddresses` is insufficient
when the kernel-side NDIS OID query returns the real address.

### §C.7 GPU / Monitor EDID / Audio / PnP

[FORTNITE_EAC_COMPLETE §13.1] `[byte]`:

```
GPU:
  IDXGIAdapter::GetDesc1 LUID
  NvAPI_GPU_GetVbiosVersionString
  PCI config VID/DID vs HKLM\...\Control\Video
Monitor EDID:
  HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY\*\Device Parameters\EDID
Audio:
  IMMDeviceEnumerator endpoint GUIDs
PnP:
  HKLM\System\CurrentControlSet\Enum\<bus>\<device>\<instance>\Properties\{GUID}\<index>
Property GUIDs:
  {b3f8fa53-0004-438e-9003-51a46e139bfc} DEVPKEY_Device_InstanceId
  {d1885396-39d8-4777-bcff-5e3241483416} DEVPKEY_Device_HardwareIds
```

**HID / peripheral fingerprint** (launcher-side) `[byte]`:
- `SetupDiEnumDeviceInfo` launcher `0x1402150e5`
- `SetupDiEnumDeviceInterfaces` `0x140215047`, `0x140215427`
- `SetupDiGetDeviceInterfaceDetailA` `0x14021507c`, `0x1402150b2`
- `DeviceIoControl @ 0x140214ca3` with `IOCTL_HID_GET_FEATURE (0xB0192)`
- `GetRawInputDeviceInfoA` with cmd `0x2000000b` (`RIDI_DEVICEINFO`) at
  launcher `0x1401a346b` + 7 adjacent sites — returns vendor/product/
  HID-usage-page/keyboard subtype

**Aimbot-adjacent mouse-driver blocklist** (`pbrules.bin` rule section type
`0x80` — "aimbot-related mouse driver blocklist / HID anomalies") — contents
AES-GCM encrypted in `pbrules.bin`, not statically recoverable
[FORTNITE_EAC_COMPLETE §15.4] `[byte: section type exists; inf: exact rule
set]`.

### §C.8 Windows identity

[FORTNITE_EAC_COMPLETE §13.1] `[byte]`:

```
HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid      — eossdk 0x1809eff5a
HKLM\...\CurrentVersion\CurrentBuild / ProductName /
  ReleaseId / UBR                                      — svc 0x4127d7,
                                                         launcher 0x14001abdf,
                                                         eossdk 0x18171026c
MachineSid, SqmClient\MachineId                        — [inf: anchors]
CurrentVersion\InstallDate vs InstallTime              — drift tell
ProductId, DigitalProductId                            — reg path
Volume serials per-drive                               — IOCTL_STORAGE
```

### §C.9 Epic / EAC identity anchors (software-side)

[FORTNITE_EAC_COMPLETE §13.1] `[byte]`:

- Epic hardware fingerprint (launcher-derived)
- EAC hardware ID (EAC-derived — not SMBIOS-equivalent, a hash the
  launcher ships separately)
- EOS device ID at `%LOCALAPPDATA%\EpicOnlineServices` (per-user file)
- Payment fingerprint (card-number BIN, billing name, billing address)
- IP + ASN clustering
- Social graph (friends-of-banned signal)

### §C.10 Linux HWID path

[FORTNITE_EAC_COMPLETE §13.5] `[byte: file path`]:
```
/sys/kernel/security/tpm0/binary_bios_measurements
  parsed via tpm2_eventlog
  filters EV_EFI_VARIABLE_AUTHORITY for shim/GRUB authority entries
```

### §C.11 HWID-ban recovery surface (static reference)

[FORTNITE_EAC_COMPLETE §13.4] — enumerates which composite inputs the
system binds to and which anchors change under a reinstall vs survive it.
`[byte: anchor list; ext: ban-recovery practice]`:

```
Firmware: 4 SMBIOS tables + DMI UUID       (firmware / HV)
Disk serial: NVMe reflash OR HV IOCTL hook (hardware / HV)
GPU VBIOS hash: physical swap              (hardware)
MACs: driver filter                        (kernel)
Windows: fresh install                     (MachineGuid, vol serials, SID)
TPM: reset                                 (new EK)
EOS device ID: delete file                 (user)
Epic account: new account/email/payment    (backend)
IP: residential + ASN                      (network)
Social graph: 30+ days off old friends     (backend)
```

Map of input bindings, not a procedure. The actual HWID-ban
recovery decisions (which anchors Epic weights how) are `[ext]`.

### §C.12 Hardware-instruction footprint (per binary section)

[FORTNITE_EAC_COMPLETE §13.3] `[byte]`:

| Instr | .text | Section 7 (VMP blob) |
|-|-:|-:|
| `CPUID (0F A2)` | 27 | 83 |
| `RDTSC/RDTSCP` | 23 | 566 |
| `RDMSR/WRMSR` | 24 | 150 |
| `INVD/WBINVD` | 23 | 702 |
| `MOV reg, CR0/CR3/CR4` | 64 | 5 |
| `MOV reg, DRx` | 12 | 1,259 |
| `SIDT/SGDT` | 22 | 127 |
| `VMCALL (0F 01 C1)` | 0 | 24 |
| `SwapGS (0F 01 F8)` | 0 | 16 |
| `OUT 0xCF8 / IN 0xCFC` | 0 | 0 |

Note the asymmetric distribution: `INVD/WBINVD` fires 702 times inside the
VMP blob vs 23 in `.text` — the primitive is exposed to the VM interpreter,
not to native code. Same with `MOV reg, DRx` (hardware breakpoint
read/write).

---

## §D Account-ban triggers (ID correlation surface)

### §D.1 Epic Account identifiers on the wire

[HANDBOOK_INVENTORY_FACTSHEET: EOS identity] `[byte]`:

```
ProductId:   1f676c76-80e1-4239-95bb-83d0f6d0da78
SandboxId:   35138b9a-5d96-4fbd-8e2d-a2440225f93a
DeploymentId:4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38
ClientId:    e2011457-1546-43c5-a5fe-008deee3d3f0
```

These are fleet-wide IDs, NOT per-player. The per-player anchors ride in
the `entId` payload field (BAN_PIPELINE_WALKTHROUGH §3.3) and in Epic's
own auth plane:

- `productUserId` — 32-char hex, the EOS-side player handle
- `EpicAccountId` — the EAS-side player handle (consumer plane,
  account-public-service-prod03.ol.epicgames.com)
- `MachineId` from `HKLM\...\SqmClient\MachineId`
- `SessionId` — `META3_README.md` lists the pattern set tracked:
  `{SessionId, AccountId, MachineId, Destination-IP}`

### §D.2 IP correlation

**Not an in-binary string** — the backend sees source IP on every POST to
`api.epicgames.dev` and `datarouter.ol.epicgames.com`. `X-Forwarded-For` is
ignored on the ingest side [FORTNITE_EAC_COMPLETE §12.1] `[byte: XFF
ignored via header-response check]`. ASN clustering is `[ext]`.

### §D.3 Payment / fraud fingerprint

Not in the client binaries — these live in Epic Games Store's purchase
plane. Mentioned in FORTNITE_EAC_COMPLETE §13.1 as a composite input, and
tier 8 of the enforcement ladder is "Payment/Fraud Ban" (§16.3). `[ext]`

### §D.4 Social-graph correlation

Not in the client binaries. Friend list rides EOS presence plane
(`/epic/presence/v1/{deployment_id}/{user_id}/presence/{connection_id}`)
and ban-propagation through friends-of-banned is an Epic-backend policy.
`[ext]`

### §D.5 Account-ban client-visible strings

[FORTNITE_EAC_COMPLETE §12 Epic auth] `[byte]`:

- `errors.com.epicgames.account.oauth.invalid_token`
- `errors.com.epicgames.common.oauth.token_verification_failed`
- `errors.com.epicgames.fortnite.player_banned_from_sub_game` — **the
  canonical account-ban error string from the public contract**
- `errors.com.epicgames.common.throttled`
- `errors.com.epicgames.common.concurrent_modification_error`
- `errors.com.epicgames.social.party.ping_not_found`

### §D.6 Kick / disconnect strings

[FORTNITE_EAC_COMPLETE §16.3] `[byte: observed]`:

```
ClientWasKicked
Core.PlayerKicked PartyKickPlayerCheating
Core.Disconnect Kicked
```

---

## §E Known trigger strings in EAC binary

A grep index of every ban-trigger-adjacent string recoverable from the
pinned sample. Byte offsets are from the primary binary where the string
lives; the string table lives in `.rdata` for each.

### §E.1 Full `AntiCheat.*` event-name table (svc)

[BAN_PIPELINE_WALKTHROUGH §3.3, EasyAntiCheat_EOS.exe.strings.txt]
`[byte]` — all 23 cases including the sentinel default:

| case | event name | emitter VA | file offset of string |
|---:|---|---|---|
| `-1` | `AntiCheat.*.Undefined` | `0x004137cb` | `0x000b00fe` |
| `0` | `AntiCheat.Generic.TestValue` | `0x004136ea` | `0x000afe31` |
| `1` | `AntiCheat.Error.Bugcheck` | `0x00413636` | `0x000afe4d` |
| `2` | `AntiCheat.Error.BugcheckDetailed` | `0x00413664` | `0x000afe66` |
| `3` | `AntiCheat.Error.GameTrust` | `0x0041364d` | `0x000afe87` |
| `4` | `AntiCheat.Error.GameApplicationError` | `0x0041356b` | `0x000afea1` |
| `5` | **`AntiCheat.Error.IntegrityViolation`** | `0x00413798` | `0x000afec6` |
| `6` | `AntiCheat.Warning.ChunkFailure` | `0x00413765` | `0x000afee9` |
| `7` | `AntiCheat.Warning.GameTerminationAbnormal` | `0x004134e6` | `0x000aff08` |
| `8` | `AntiCheat.Error.GameHardError` | `0x004137b7` | `0x000aff32` |
| `9` | `AntiCheat.Warning.AbnormalShutdown` | `0x00413779` | `0x000aff50` |
| `10` | `AntiCheat.Error.Launch` | `0x0041360e` | `0x000aff73` |
| `11` | `AntiCheat.Warning.BadOSVersion` | `0x00413701` | `0x000aff8a` |
| `12` | `AntiCheat.Error.ValidateError` | `0x00413683` | `0x000affa9` |
| `13` | `AntiCheat.Info.DriverInitResult` | `0x00413497` | `0x000affc7` |
| `14` | `AntiCheat.Error.ServiceUpdateFailed` | `0x0041372f` | `0x000affe7` |
| `15` | `AntiCheat.Info.DriverInitTime` | `0x004136b1` | `0x000b000b` |
| `16` | `AntiCheat.Info.DriverUnloadDuration` | `0x0041359d` | `0x000b0029` |
| `17` | `AntiCheat.Error.GameException` | `0x00413718` | `0x000b004d` |
| `18` | `AntiCheat.Error.NetworkProtocol` | `0x0041369a` | `0x000b006b` |
| `19` | `AntiCheat.Error.Theia` | `0x00413523` | `0x000b008b` |
| `20` | `AntiCheat.Info.SandboxInfo` | `0x00413751` | `0x000b00a1` |
| `21` | `AntiCheat.Info.SandboxEventInfoFile` | `0x000b00bc` | `0x000b00bc` |
| `22` | `AntiCheat.Info.SandboxProcess` | `0x004135da` | `0x000b00e0` |

**Launcher-side bootstrap events** (fire the 62 `error_*` keys as
`LaunchResult` co-field) `[byte]`:

- `AntiCheat.Info.BootstrapperResult`
- `AntiCheat.Info.BootstrapperInitPerf`
- `AntiCheat.Info.BootstrapperDownloadPerf`
- `AntiCheat.Info.BootstrapperGameWindowVisibilityCheckDuration`

### §E.2 Full 62/63 launcher `error_*` key table

[FORTNITE_EAC_COMPLETE §launcher_error, BAN_PIPELINE_WALKTHROUGH §7]
`[byte: strings; inf: fire conditions]`. **63 unique keys** by grep count;
some summaries say 62 (off-by-one on `error_tool_forbidden` which is
spelled both ways in different builds).

**Debugger / integrity (11)**: `error_kernel_modified`, `error_kernel_debug`,
`error_kernel_dse`, `error_debugger`, `error_patched`,
`error_patched_boot_loader`, `error_dtrace_enabled`,
`error_driver_verifier_enabled`, `error_dotlocal`,
`error_set_environment_variables`, `error_safe_mode`.

**Driver / tool blacklists (8)**: `error_forbidden_driver`,
`error_unsigned_driver`, `error_deleted_driver`,
`error_unrecognized_blacklisted_driver`, `error_incompatible_driver_version`,
`error_forbidden_tool`, `error_game_security_violation`, `error_driver_handle`.

**UNC / environment (2)**: `error_uncpath_forbidden`, `error_another_launcher`.

**Virtualization (2)**: `error_virtual`, `error_missing_secure_core_feature`.

**Game-binary / path integrity (10)**: `error_game_binary_is_directory`,
`error_game_binary_not_found`, `error_game_binary_not_found_wine`,
`error_unknown_game`, `error_bad_exe_format`, `error_invalid_executable_path`,
`error_case_sensitive_game_path`, `error_missing_binary_path`,
`error_missing_directory_path`, `error_failed_path_query`.

**Process management (9)**: `error_game_running`, `error_already_running`,
`error_instance_count_limit`, `error_create_process`, `error_failed_to_execute`,
`error_process_crash`, `error_start`, `error_unknown_process`,
`error_game_binary_is_dot_app` (Mac).

**Platform / arch (5)**: `error_unsupported_arm64`,
`error_arm64_not_supported_for_game`, `error_win10_22h2_required`,
`error_configuration_validation`, `error_bitset_64`.

**CDN / module delivery (9)**: `error_disallowed_cdn_path`,
`error_module_loading`, `error_module_initialize`, `error_module_not_found`,
`error_http_response`, `error_dns`, `error_dns_connection_failed`,
`error_dns_resolve_failed`, `error_connection_failed`.

**Certificates / service (3)**: `error_certificate_validation`,
`error_service_update_timeout`, `error_incompatible_service`.

**Resource / internal (7)**: `error_disk_space`, `error_memory`,
`error_memory_ex`, `error_internal`, `error_generic`, `error_generic_ex`,
`error_cancelled`.

**Registry / rights / state (7)**: `error_encrypted`, `error_not_installed`,
`error_rights`, `error_service_ex`, `error_registry`, `error_service`,
`error_system`.

**Composite / other (10)**: `error_certificate_revoked`, `error_file_version`,
`error_system_configuration`, `error_system_version`, `error_violation`,
`error_tool_forbidden`.

### §E.3 EOS SDK ClientActionReason enum (11 values, `[ext]` contract)

[BAN_PIPELINE_WALKTHROUGH §5.1] — the server-contract values that flow back
through the EOS vtable:

| val | name | semantic | ban class |
|---:|---|---|---|
| 0 | `Invalid` | sentinel | — |
| 1 | `InternalError` | server plumbing | retry |
| 2 | `InvalidMessage` | malformed client | retry |
| 3 | `AuthenticationFailed` | session invalid | retry |
| 4 | `NullClient` | client ref stale | retry |
| 5 | `HeartbeatTimeout` | client quiet | retry |
| 6 | **`ClientViolation`** | driver scan hit / kernel integrity | **§A kick** |
| 7 | **`BackendViolation`** | server-side correlation | **§B delayed** |
| 8 | `TemporaryCooldown` | short timeout | match restriction |
| 9 | `TemporaryBanned` | short ban | temp account suspend |
| 10 | **`PermanentBanned`** | the terminal one | **§B delayed or §C HWID** |

**`EOS_EAntiCheatCommonClientAction`** has 2 values: `0=Invalid`, `1=RemovePlayer`
`[ext]`.

**Vtable entry points** (`EOSSDK-Win64-Shipping.dll`, byte-anchored) `[byte]`:

| Export | VA | Vtable |
|---|---|---|
| `EOS_AntiCheatClient_AddNotifyPeerActionRequired` | `0x180E74DA0` | `+0x20` |
| `EOS_AntiCheatClient_AddNotifyClientIntegrityViolated` | `0x180E74F40` | `+0x40` |
| `EOS_AntiCheatServer_AddNotifyClientActionRequired` | `0x180E75880` | `+0x10` |
| `EOS_AntiCheatServer_UnprotectMessage` | `0x180E75E80` | `+0x80` |

`UnprotectMessage` invalid-branch returns `0xA` (`EOS_InvalidParameters`) at
`0x180E75EB7` `[byte]`.

### §E.4 DataRouter `errors.com.epicgames.*` response surface

[recon/EPIC_EAC_RECON_REPORT §datarouter, FORTNITE_EAC_COMPLETE §12.1]
`[byte: observed over the wire]`. The DataRouter ingest is normally
one-way (204 No Content), but validation errors surface the namespace:

```
Query-string validation:
  missingAppIdQueryParameter          — AppID missing
  missingAppVersionQueryParameter     — AppVersion missing
  missingEnvironmentQueryParameter    — AppEnvironment missing
  unknownUploadType                   — UploadType not recognized
  badContentTypeForUploadType         — wrong Content-Type (415)

Spring-style Epic error family (seen on sibling endpoints):
  errors.com.epicgames.common.not_found
  errors.com.epicgames.unauthorized
  errors.com.epicgames.forbidden
  errors.com.epicgames.common.method_not_allowed
  errors.com.epicgames.bad_request
  errors.com.epicgames.common.rejection.ExpectedWebSocketRequestRejection$
  errors.com.epicgames.playerlease.lease_not_enabled

Response-header shape:
  X-Epic-Error-Name: errors.com.epicgames.*
  body = {
    "errorCode": "errors.com.epicgames.<service>.<reason>",
    "errorMessage": "<human>",
    "numericErrorCode": <int>,
    "messageVars": [...],
    "originatingService": "com.epicgames.<svc>-service",
    "intent": "prod"
  }

Numeric error-code table (DataRouter):
  1001 missing param
  1002 unauthorized
  1003 forbidden
  1004 not found
  1006 badContentType
  1009 method_not_allowed
  1032 authentication_failed
```

### §E.5 Named-pipe handshake opcodes

[FORTNITE_EAC_COMPLETE §11 Step 10, byte: frame header + opcode table]
`[byte]` — the b.dll ↔ service IPC. A REPORT_FLAG seen on this channel is
the client-side ban-trigger emission:

**Agent → Launcher opcodes**:
```
HEARTBEAT
REPORT_FLAG            ← per-detection flag emission
REPORT_MODULE_LIST
REPORT_VAD
REPORT_DRIVERS
REPORT_CALLBACKS
REPORT_SCREENSHOT      ← on-command JPEG/AVIF capture
REPORT_INPUT_STATS     ← mouse/keyboard telemetry (§B.1)
REPORT_ENV_DRIFT       ← HWID drift (§B.1)
PIPE_LOG
BAIL                   ← agent-side "I'm giving up" signal
```

**Launcher → Agent opcodes**:
```
RULES_UPDATE
REQUEST_SCAN
REQUEST_SCREENSHOT
KICK
HARD_KILL
REMOTE_MODULE_LOAD     ← server-pushed detection rule (§B.4)
```

Frame header (16 B): `uint32_t magic='EACP'`, `uint16_t opcode`,
`uint16_t flags` (0x1 ENCRYPTED AES-GCM, 0x2 ACK_REQUIRED, 0x4 FRAGMENT),
`uint32_t payloadLen`, `uint32_t crc32`, `uint8_t payload[]`.

### §E.6 Pre-flight env-gate error-key wire shape

**On the wire**: `error_*` key flows as `LaunchResult` co-field on
`AntiCheat.Info.Bootstrapper*` events (`[byte]` BAN_PIPELINE_WALKTHROUGH
§3.4). Co-fields in the payload: `LaunchResult`, `DownloadDurationMs`,
`DownloadBytesTotal`, `DownloadBytesCompleted`, `DownloadRateKBPS`,
`DownloadCancelledByUser`.

### §E.7 Integrity-fingerprint strings (Anti-Cheat PKI)

[byte]:
```
Anti-Cheat Integrity CA11                   (root)
Anti-Cheat Integrity Intermediate CA1       (embedded a.dll 0xf4d50,
                                             b.dll 0x2f46c0)
Anti-Cheat Integrity Intermediate CA10
EasyAntiCheat/Certificates/                 (path prefix)
```

Driver / kernel keys in `.rdata` `[byte]`:
- 12 RSA SPKI blobs (OID `06 09 2A 86 48 86 F7 0D 01 01 01`) at
  `0x14260f9b8..0x142613d17`
- 2 ECS1 ECDSA-P256 keys at `0x1402eaff0`, `0x1402fec70`
- secp256r1 OID at `0x1402d059e`
- 0 Ed25519 OIDs

DigiCert driver cert thumbprint `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`
(SHA-256), serial `098C9339B51A60B6D52F36B70B5FAAA7`, CN=Epic Games Inc.
(Cary, NC), valid 2026-02-01..2029-02-01 `[byte]`.

### §E.8 Embedded Easy Anti-Cheat strings (greppable surface)

[byte]:
```
Service/1.5.9                             HTTP User-Agent
Easy Anti-Cheat EOS/1.0.0                 Alt UA on classic path
EasyAntiCheat-Client/1.0                  UA for modules-cdn fetches
EasyAntiCheat Oy                          CompanyName (.rsrc 0x370118)
Easy Anti-Cheat (EOS)                     ProductName (.rsrc 0x3701E0)
EasyAntiCheat_EOS.sys                     InternalName (.rsrc 0x3702C0)
Core.pdb                                  Driver PDB (debug dir leftover)
```

### §E.9 pbrules.bin rule-section-type index

[FORTNITE_EAC_COMPLETE §15.4] `[byte]` — the wire-format byte that prefixes
each rule inside the server-shipped ruleset:

| Type | Content |
|---|---|
| `0x01` | process UTF-16 name |
| `0x02` | process path |
| `0x03` | module SHA256 |
| `0x04` | DLL/module PE signature |
| `0x10` | driver SHA256 |
| `0x11` | driver name |
| `0x20` | window class name |
| `0x21` | window title substring |
| `0x30` | memory byte pattern + mask (also kernel driver SHA256) |
| `0x31` | driver name |
| `0x32` | driver signer cert SHA1 thumbprint |
| `0x40` | generic ASCII/UTF-16 strings |
| `0x50` | generic byte pattern + mask |
| `0x60` | Authenticode signer SHA256 whitelist |
| `0x70` | SMBIOS anomaly list |
| `0x71` | firmware BIOS version blocklist |
| `0x80` | aimbot-related mouse driver blocklist / HID anomalies |

Container format: AES-GCM encrypted + RSA-signed + Zstd-compressed, magic
`0x28B52FFD` + 8 KB dictionary.

---

## §F Cross-reference: trigger → enforcement tier mapping

Typical trigger-to-tier map `[inf from byte]`:

| Trigger class | Tier | Timing | Reason code |
|---|---|---|---|
| Driver SHA256 / signer match on blacklist | **1 Kick** | Same session | `ClientViolation (6)` |
| User-mode tool name match | **1 Kick** | Same session | `ClientViolation (6)` |
| Hypervisor CPUID vendor hit | **1 Kick** | Same session | `ClientViolation (6)` |
| Debugger / Driver Verifier | **1 Kick** | Pre-flight (via `error_*`) | N/A |
| Self-hash mismatch (`error_patched`) | **1 Kick** | Pre-flight | N/A |
| `AntiCheat.Error.IntegrityViolation` emit | **1 Kick** | Same session | `ClientViolation (6)` |
| Severity-1 soft-flag aggregation | **2–3 Soft/Shadow Ban** | Hours–days | `BackendViolation (7)` |
| Input-stat anomaly cluster | **4 Account Hard Ban** | Days | `BackendViolation (7)` / `PermanentBanned (10)` |
| HWID composite match of banned user | **6 HWID Ban** | On next login | `PermanentBanned (10)` |
| Shared payment with banned account | **8 Payment/Fraud Ban** | Days | `PermanentBanned (10)` |

---

## §G Gaps — what this catalog does NOT recover

Each gap is a place where the client bytes stop and the server/backend begins.

1. **The actual correlation functions** that turn Severity-1 soft flags into
   a `BackendViolation (7)` ban are server-side `[ext]`. The inputs
   (REPORT_FLAG, REPORT_INPUT_STATS, Abnormal* events) and output
   (vtable callback firing with reason=7 or 10) are visible; the function
   between them is Epic-side.
2. **The HWID weighting** — which of the 10+ anchors in §C the composite
   leans on hardest — lives in the backend. The client ships them all.
3. **Statistical aimbot / wallhack thresholds** — p99 inter-click timing
   bounds, view-angle snap tolerances, through-wall-line-of-sight
   rejection rates. The client ships raw deltas. Thresholds are `[ext]`.
4. **Ruleset contents** inside `pbrules.bin` — the section-type
   schema (§E.9) and container crypto (AES-GCM + Zstd + 8 KB dict) are known;
   the plaintext rules themselves are not. `[dyn]` to extract.
5. **The 13 of 15 IOCTL semantics behind VMP** — only `0x22E047` (PE
   section walker) and `0x22E04B` (VMP next-handler template) are
   byte-recoverable; the other 13 need dynamic tracing [BAN_PIPELINE_
   WALKTHROUGH §10 gap 3].
6. **Per-detection-VA event binding** — 1,730 of 2,493 driver/bdll
   detection VAs cannot be statically bound to a concrete `AntiCheat.*`
   event name; they are labeled "cross-binary IPC" only
   [BAN_PIPELINE_WALKTHROUGH §10 gap 2].
7. **`BackendViolation (7)` wire shape** — zero occurrences of
   `[AntiCheatServer] [ClientActionRequired]`,
   `ClientActionRequired Client:%p Action:%i ActionReason:%i Details:%s`,
   `ApplyLocalTemporaryBan`, `TemporaryBan`, `QueuePeerKick` in the pinned
   DLLs [BAN_PIPELINE_WALKTHROUGH §5.3]. These may live in the dedicated-
   server build or in Fortnite host.
8. **PCI RedHat / QEMU device blocklist specifics** — community-reported
   late 2026 addition [UC 781475 NotATrap post 4888251, 2026-11-30] but
   not byte-verified in the pinned sample yet. `[comm]`
9. **`gpumgrGetGpu` kernel probe** — community-reported ([UC 781475
   realcpfreak67 post 4888269]), function name matches an NVIDIA GPU
   manager kernel call; adds a hypervisor-passthrough-GPU detection.
   `[comm]` only.
10. **The 24-rule in-driver signature DB** — byte patterns at `.rdata
    0x2dd020..0x312850` are concrete; which module each rule targets
    requires dynamic correlation [BAN_PIPELINE_WALKTHROUGH §10 gap 16].
11. **Named-object probe plaintext names** — four encrypted probes
    (§A.3), decryption shape known, runtime `r11` seed unknown [ADLL_
    NAMEDOBJ_INVENTORY gaps].
12. **TLS pin values** — `CURLOPT_PINNEDPUBLICKEY` is architecturally
    sound; pin values not in plaintext (`sha256//` strings `[byte:
    negative]`). Pin check in `service.exe` is byte-anchored dead code
    [TLS_PIN_HARNESS] — see note.

---

## §H Reference — what the community says (UC thread index)

Community research threads consulted. Reasons they remain relevant: the
pinned sample is a Nov 2026 snapshot and EAC updates mid-month; some trigger
facts are observable only across multiple ban waves; the community corpus
names things (ban-wave timing, tournament-mode extras) absent from the
client bytes.

| Thread | Author (trust) | Date | What it adds |
|---|---|---|---|
| [781475 Full Reversal of EAC](https://www.unknowncheats.me/forum/anti-cheat-research/781475-reversal-eac-detection-dma-driver-hwid-collection.html) | MinaMeow (70) | 2026-11-14 | Independent byte-reversal of the driver; matches the pinned ImageBase and the 0x9E3779B185EBCA87 constant frequency |
| [781475 reply post 4888251](https://www.unknowncheats.me/forum/anti-cheat-research/781475-reversal-eac-detection-dma-driver-hwid-collection.html?page=2#post4888251) | NotATrap (87) | 2026-11-30 | "PCI enumerate RedHat + QEMU devices"; `gpumgrGetGpu` added |
| [775634 Staying undetected on EAC](https://www.unknowncheats.me/forum/anti-cheat-research/775634-staying-undetected-eac.html) | uncleron1337 (15) | 2026-10-07 | Ban-wave lived experience: 2nd account lasted 1.5 wks vs 1st 1-2 mo (HWID cluster weight) |
| [775634 reply post 4823864](https://www.unknowncheats.me/forum/anti-cheat-research/775634-staying-undetected-eac.html#post4823864) | bigslim04 (70) | 2026-10-08 | Memory aim detection: "they check how much your mouse should have moved" — input-vs-view-angle delta |
| [775634 reply post 4823630](https://www.unknowncheats.me/forum/anti-cheat-research/775634-staying-undetected-eac.html#post4823630) | mattdevs (69) | 2026-10-08 | BYOVD is "basically a dead concept" — supports §A.2 claim that known-vuln driver SHA256 is a reliable kick vector |
| [783199 HWID inputs and kernel collection paths](https://www.unknowncheats.me/forum/anti-cheat-research/783199-eac-fortnite-hwid-inputs-kernel-collection-paths.html) | gamerman123123 (−1) | 2026-11-22 | OP enumerates the HWID question; answered inline in §C above |

**Freshness caveats**: all three threads are within 2026 but the most
recent reply on 781475 is 2026-11-30 — so the pinned sample's `[byte:
negative]` for SMBIOS physical-table scanning may already be stale, with
PCI RedHat/QEMU and `gpumgrGetGpu` being recent additions. The pinned
sample's build-date header is Nov 2025 [UC 781475 OP: "Signed by Epic Games
Inc. through a DigiCert Trusted G4 chain, timestamped Nov 2025"], and the
driver cert's validity is `2026-02-01..2029-02-01` — so the shipping build
is ~12 months into its cert lifecycle. Mid-cert-cycle module updates ship
via `modules-cdn.*` on demand.

---

## §Z Scope limits

- **Not a bypass guide.** The signal list maps what gets reported, not what
  to hide. Statistical detectors in §B flag behavior that remains when §A
  signals are hidden.
- **`[byte: negative]` is build-specific.** It means the signal was not
  observed in the pinned sample; a later mid-cycle module update over
  `modules-cdn.*` can add it (see the §A.6 note on PCI RedHat / QEMU).
- **Flow reference:** `BAN_PIPELINE_WALKTHROUGH.md` covers how a detection
  travels; this catalog is the inverse index of what is detected against
  that pipeline.
- **Severity assignment is not ground truth here.** The severity table in
  §B.5 is `[byte: family bytes]` plus `[inf: severity binding]`; the
  policy of "family 0x1Axx + subtype N → severity 2" is server-pushed in
  the ruleset and changes with `RULES_UPDATE`.
