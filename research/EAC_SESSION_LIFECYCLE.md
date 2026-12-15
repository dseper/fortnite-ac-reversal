---
title: EAC Session Lifecycle — process state machine from launch to clean exit
pin: EAC-EOS, Nov 2026 (Fortnite)
evidence_tiers: [byte] / [emu] / [dyn] / [inf] / [ext] / [observed]
last_updated: 2026-12-07
---

# EAC Session Lifecycle — Integrated Walkthrough

**Purpose.** `BAN_PIPELINE_WALKTHROUGH.md` traces **one detection** vertically
from kernel scan to banner. This document traces **one session** horizontally —
every process-level state from `FortniteClient-Win64-Shipping_EAC_EOS.exe`
spawning to `EasyAntiCheat_EOS.exe` idling back to `SERVICE_START_PENDING`.
Twelve named states, byte-anchored transitions, the APIs fired at each edge,
every IPC rail that carries the message, every heartbeat and timeout, and the
failure fork at every edge.

**Companion to.** `BAN_PIPELINE_WALKTHROUGH.md` (vertical trace),
`FORTNITE_EAC_COMPLETE.md` §§10-16, 36, 39, 47 (component reversal),
`source_mds/EAC_IPC_ARCHITECTURE_CRACKED.md`,
`source_mds/SVC_SERVICE_BODY_SINGLETON.md`,
`source_mds/SVC_MAINLOOP_PIPELINE_SEMANTICS.md`,
`source_mds/SVC_PIPE_READERS_DEEP.md`,
`source_mds/SVC_PIPE_QUEUE_GLOBAL.md`,
`source_mds/37_eos_sdk_touchpoints.md`,
`source_mds/47_eossdk_full_export_walk.md`,
`source_mds/36_launcher_and_easy_services.md`,
`source_mds/39_telemetry_channel.md`,
`source_mds/40_backend_verdict_pipeline.md`,
`source_mds/LIVE_LAUNCHER_LOG_SESSION_TIMELINE.md`,
`source_mds/EAC_USERMODE_STUB_IPC_DISPATCHER.md`,
`source_mds/META2_GAME_SIDE_IPC_DOSSIER.md`.

**Pinned sample.** `EasyAntiCheat_EOS.sys` (SHA-256 `3EABCFE9…5C5D2B`,
ImageBase `0x140000000`) + `EasyAntiCheat_EOS.dll` / b.dll (SHA-256
`C4D06EE4…`, ImageBase `0x180000000`) + `EasyAntiCheat_EOS.exe` / svc
(SHA-256 `0BBE6D48F45FC155…`, ImageBase `0x400000`, I386) +
`EasyAntiCheat.packed (1).dll` / a.dll (SHA-256 `28B0756D…`) +
`FortniteClient-Win64-Shipping_EAC_EOS.exe` / launcher (SHA-256
`70AB63C1…`) + `EOSSDK-Win64-Shipping.dll` (SHA-256 `7C331027…11E2`,
ImageBase `0x180000000`).

**Evidence conventions.** Same as `BAN_PIPELINE_WALKTHROUGH.md`:
- `[byte: file @ VA]` — statically byte-verified in the pinned sample.
- `[byte: negative]` — confirmed absent after targeted search.
- `[inf]` — inference from byte evidence, not a direct byte observation.
- `[ext]` — external / public contract (EOS API ref, DataRouter semantics).
- `[dyn]` — only observable with runtime tracing; open work.
- `[observed]` — pulled from this host's live log corpus / pcap.

---

## §0 — The state machine in one picture

```
                              EAC-EOS SESSION LIFECYCLE
   ═══════════════════════════════════════════════════════════════════════

   §A UNLAUNCHED   (service installed, SERVICE_STOPPED or START_PENDING;
       ▲ ▼         no FortniteClient_EAC_EOS.exe process)
       │ │
   ┌───┘ └───← nominal exit path ────────────────────────────┐
   ▼                                                         │
   §B BOOTSTRAP                                              │
       launcher.exe launched by user or Epic Games Launcher  │
       ├─ acquire EasyAntiCheatLauncherSemaphore             │
       ├─ Settings.json parse                                │
       ├─ module CDN fetch (modules-cdn.eac-{prod,gamedev})  │
       ├─ module signature verify (CA11 chain)               │
       ├─ open \\.\EasyAntiCheat_EOS via CreateFileW         │
       └─ wait on Global\EasyAntiCheat_EOSBin                │
          │                                                  │
          ▼                                                  │
   §C SERVICE_START  (Session 0, LocalSystem)                │
       svc main @ 0x42b650 (ServiceMain)                     │
       ├─ singleton init @ 0x424350 writes 0x4d45e0+0..+0x18 │
       ├─ SetServiceStatus(SERVICE_RUNNING) at [0x4d4674]=4  │
       ├─ CreateFileMappingW "Global\EasyAntiCheat_EOSBin"   │
       ├─ CreateEventW "Global\EasyAntiCheat_EOSEventDriver" │
       ├─ CreateEventW "Global\EasyAntiCheat_EOSEventGame"   │
       ├─ CreateEventW "Global\EasyAntiCheat_EOSEventModule" │
       ├─ TPM provision (if not already): tbs/ncrypt         │
       └─ run() @ 0x425570: main event dispatcher spins      │
          │                                                  │
          ▼                                                  │
   §D GAME_LOAD                                              │
       FortniteClient-Win64-Shipping.exe starts              │
       ├─ LoadLibrary("EOSSDK-Win64-Shipping.dll")           │
       ├─ EOS_Platform_Create                                │
       ├─ EOS_Platform_GetAntiCheatClientInterface (slot 0xe0)│
       ├─ Game opens Global\EAC_EOSEventGame                 │
       └─ a.dll/b.dll manual-mapped into game (from CDN)     │
          │                                                  │
          ▼                                                  │
   §E SDK_INIT                                               │
       Game calls AntiCheatClient_* pre-session exports:     │
       ├─ GetSystemConfig (slot 0x68)                        │
       ├─ GetSystemRequirementStatus (slot 0x80)             │
       ├─ GetModuleBuildId (slot 0x78)                       │
       ├─ Add… notify callbacks (slots 0x0/0x10/0x20/0x30/0x40)
       └─ BeginSession (slot 0x50)  ───────── session HELLO  │
          │                                                  │
          ▼                                                  │
   §F MATCH_JOIN                                             │
       Dedicated-server side calls:                          │
       ├─ EOS_AntiCheatServer_BeginSession (slot 0x30)       │
       ├─ EOS_AntiCheatServer_RegisterClient (slot 0x40)     │
       ├─ ReceiveMessageFromClient (slot 0x50) burst exchange│
       └─ Protect/UnprotectMessage AES-GCM envelope opens    │
          │                                                  │
          ▼                                                  │
   §G ACTIVE_SCAN  (steady state — can last hours)           │
       ├─ Driver 24-rule signature DB walks at 0x14030xxxx   │
       ├─ b.dll 237 direct 0F05 syscalls poll kernel state   │
       ├─ 15 IOCTLs cycle: 0x22E007..0x22E06B               │
       ├─ Game loop calls PollStatus (Client slot 0x60)      │
       ├─ svc telemetry POST cadence (sdkevents/eteventstream)
       └─ heartbeat shape tracked by server [ext]            │
          │                                                  │
          ├────── nominal: no violation → §J                 │
          │                                                  │
          └────── violation flag: → §H                       │
                        │                                    │
                        ▼                                    │
   §H VIOLATION_DETECTED                                     │
       ├─ Driver sets kernel-side flag (VMP-encoded offset)  │
       ├─ b.dll reads via IOCTL, bridges to svc              │
       ├─ svc dispatcher @ 0x413440 case 5                   │
       │     → AntiCheat.Error.IntegrityViolation emitter    │
       │     @ 0x413798                                      │
       ├─ Game receives AddNotifyClientIntegrityViolated     │
       │     callback (Client slot 0x40)                     │
       └─ Server receives AddNotifyClientActionRequired      │
             (Server slot 0x10) with ActionReasonCode        │
          │                                                  │
          ▼                                                  │
   §I KICK_PENDING  (short, 50ms-5s window)                  │
       ├─ Game disconnects from match                        │
       ├─ Launcher-side error_* key resolves                 │
       └─ Local artifact writes: ErrRpt_*, QuoteKeyStatus    │
          │                                                  │
          ▼                                                  │
   §J MATCH_END                                              │
       ├─ EOS_AntiCheatServer_UnregisterClient (slot 0x48)   │
       ├─ EOS_AntiCheatServer_EndSession (slot 0x38)         │
       ├─ Game UI returns to lobby                           │
       └─ Session can transition back to §F or continue to §K│
          │                                                  │
          ▼                                                  │
   §K GAME_EXIT                                              │
       ├─ Game calls EOS_AntiCheatClient_EndSession (0x58)   │
       ├─ Remove… notify callbacks fire (slots 0x8..0x48)    │
       ├─ EOS_Platform_Release decrements refcounts          │
       ├─ FortniteClient exits                               │
       ├─ launcher.exe observes via WaitForGameProcessExit   │
       ├─ launcher writes "Terminating with: <N>." to log    │
       └─ launcher releases EasyAntiCheatLauncherSemaphore   │
          │                                                  │
          ▼                                                  │
   §L SERVICE_STOP (rare — only on explicit SCM stop or      │
       uninstall; service normally idles forever)            │
       ├─ svc ServiceMain exits run loop                     │
       ├─ Teardown @ 0x424520 reads 0x4d45e0+0/+c/+10        │
       ├─ SetServiceStatus(SERVICE_STOPPED)                  │
       └─ CloseHandle on all 4 Global\ objects               │
          │                                                  │
          └────────→ back to §A                              │
```

Edges that re-enter instead of forward-exiting:
- `§F ↔ §G ↔ §J`: a single lobby → match → lobby → match cycle. Each match
  is one `Begin/EndSession` pair with per-match client register/unregister.
- `§G → §H → §I → §J`: violation path, converges with nominal `§J`.
- `§K → §A`: normal exit. `§L` almost never fires in a Fortnite session; the
  service was designed to persist across games.

---

## §A — UNLAUNCHED

### Entering state
System has rebooted into a logged-on user session. The EAC service is
installed under `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS`
`[byte]` with `Start=2` (SERVICE_AUTO_START) or `Start=3` (SERVICE_DEMAND_START);
exact value is install-time and not byte-pinned in the service image. Service
is in one of three states:
- `SERVICE_STOPPED` — install completed but never started.
- `SERVICE_START_PENDING` — SCM processing a start request.
- `SERVICE_RUNNING` — idle, no game sessions attached.

The `EasyAntiCheat_EOS.exe` process itself can be absent from the process
list in the stopped case; the driver `EasyAntiCheat_EOS.sys` is either loaded
or not depending on its own start type (typically `SERVICE_SYSTEM_START`,
loads at boot).

### Live observables on this host
Service is installed at `C:\Program Files (x86)\EasyAntiCheat_EOS\` `[byte]`
with the 1 MB I386 `EasyAntiCheat_EOS.exe` and the 46 MB AMD64
`EasyAntiCheat_EOS.sys`. No launcher logs reference an UNLAUNCHED ↔
BOOTSTRAP edge directly; the log line that marks it is:

```
[HH:MM:SS:mmm] [Windows] [EAC Bootstrapper] [Info] Log file open, <DATETIME>.
```
`[observed]` from `source_mds/LIVE_LAUNCHER_LOG_SESSION_TIMELINE.md` §3.1
(62 instances across 62 files).

### APIs fired at the exit edge
None from EAC itself. The exit edge is a user action (double-click Fortnite
icon, Epic Games Launcher invoking Fortnite) that causes Windows to spawn
`FortniteClient-Win64-Shipping_EAC_EOS.exe`.

### Server traffic
None. `[byte: negative]` — no network activity is attributable to EAC while
in §A; the service may still send periodic heartbeat telemetry (see §O), but
that is §C idle-loop activity, not a lifecycle event.

### Timeout / heartbeat
None.

### Transition out
`§A → §B` on launcher process spawn.

### Failure fork
None. UNLAUNCHED cannot fail — it has no active surface.

---

## §B — BOOTSTRAP

### Entering state
`FortniteClient-Win64-Shipping_EAC_EOS.exe` (launcher) started by user or by
Epic Games Launcher. Self-identifies as `Easy Anti-Cheat EOS Bootstrapper/2.0.0`
in the User-Agent header `[byte]` (`source_mds/LAUNCHER_STRINGS.md`,
`source_mds/36_launcher_and_easy_services.md` §Launcher pipeline).

### APIs called (byte-anchored where in launcher)
Pipeline per `source_mds/36_launcher_and_easy_services.md` §Launcher §1-7
and `source_mds/EAC_IPC_ARCHITECTURE_CRACKED.md`:

1. **Single-instance semaphore.** `OpenSemaphoreW` → `EasyAntiCheatLauncherSemaphore`
   (ASCII). If held → `error_already_running` (key #18 in `48_launcher_strings_and_errors.md`). `[byte]`

2. **Settings parse.** `CreateFileW` → `Settings.json` (in-folder) or
   `DefaultSettings.json`. On failure: `error_configuration_validation` /
   `error_generic`. `[byte]`
   Fields consumed: `ProductTitle`, `ExecutablePath`, `ProductId`, `SandboxId`,
   `DeploymentId`, `RequestedSplashScreen`, `WaitForGameProcessExit`,
   `HideGUI`, `HideBootstrapper`. `[byte]` (every setting line byte-matched
   in 62/62 live log files, `LIVE_LAUNCHER_LOG_SESSION_TIMELINE.md` §3.1).

3. **Embedded localization + resource load.** Localization file selected by
   `User locale: '<STR>'.` `[byte]`

4. **Module CDN fetch.** HTTP GET to one of:
   - `https://modules-cdn.eac-gamedev.on.epicgames.com/modules/{productid}/{deploymentid}/{system}`
   - `https://modules-cdn.eac-prod.on.epicgames.com/modules/{productid}/{deploymentid}/{system}`

   User-Agent: `EasyAntiCheat-Client/1.0`. Logged as `Connecting to URL: <URL>`
   then `Connect result: <STR> (<N>) Response Code: <N> Destination IP: <IP>`.
   `[byte]` + `[observed]`

   Fortnite deployment pulls from `13.35.78.0/24` (AWS CloudFront primary) +
   `3.170.152.0/24` (secondary), 304 cache-hit for a stable
   `easyanticheat_x64.eac` (SHA1 `c3a7405ae8ca5d05d17b0a1f81a0626fd4adfc7a`,
   ETag `9e51f0644912b57e926ffaad292092fb`, size `36,403,128` bytes)
   `[observed]` from `LIVE_LAUNCHER_LOG_SESSION_TIMELINE.md` §2.1.

5. **Module signature verify.** Cert chain = **Anti-Cheat Integrity CA11** →
   intermediate `Anti-Cheat Integrity Intermediate CA1` → leaf. Private PKI
   outside standard Windows roots. Dev-override format string
   `"Module signature verification failed but is being overridden by '%s'."`
   lives at `.rdata 0x41662a` / VA `0x14041722a` `[byte]`. On failure:
   `error_certificate_validation` (key #22).

6. **Pre-flight environment scan.** The 62 `launcher_error.error_*` keys fire
   here `[byte]`. The scan surface includes:
   - `KdDebuggerEnabled` → `error_kernel_debug`
   - `CI!g_CiOptions` byte-flip → `error_kernel_dse`
   - `IsDebuggerPresent` family → `error_debugger`
   - Self-hash mismatch → `error_patched`
   - PCR 4/5/7/8 + WBCL → `error_patched_boot_loader`
   - 28-entry driver blacklist at adll `0x180092c72..0x180096383` (`RWDrv`,
     `WinDivert`, `WinPmem`, `WinIO`, `TermDD`, `MyhProt2`, `HideToolz`,
     `Xenos Injector`, `Process Hacker`, `WinDbg`, `LiveKD`, `Windows Kernel
     Explorer`, `PCHunter64`, `PowerTool X64`, `WIN64AST`, `WinD64`, `CPU-Z`,
     `Cheat Engine`, `Global Hack`, `Moonlight Engine`, `VirtualBox Exploit`,
     `Iuebesks`, `VirtualHardwares`, `BattlEye`, `EchoAC`, `ACE-BASE`) →
     `error_forbidden_driver` `[byte]`
   - `DS4Windows.exe` / `InputMapper.exe` active-process scan @ launcher
     `0x1400d0f50` `[byte]`

7. **Service check / start.** Verify `EasyAntiCheat_EOS` service is runnable;
   if `SERVICE_STOPPED`, StartService via SCM. Failure → `error_incompatible_service`
   or `error_service_update_timeout`. `[byte: strings]`.

8. **Direct driver IOCTL handshake.** Launcher imports `DeviceIoControl`
   `[byte]` and opens `\\.\EasyAntiCheat_EOS` via `CreateFileW` — fast-path
   preliminary IOCTLs to driver. `source_mds/EAC_IPC_ARCHITECTURE_CRACKED.md`:
   > *"Launcher ↔ driver: direct IOCTL (fast path, early-stage checks)."*

9. **Wait on `Global\EasyAntiCheat_EOSBin`.** Named-object semaphore signals
   the service's binary/section is ready. `[byte]`

10. **Game process creation.** `CreateProcessW` on `FortniteClient-Win64-Shipping.exe`
    (resolved via `ExecutablePath` from settings). On success logs
    `Easy Anti-Cheat successfully loaded in-game` (status 301) `[observed]`.

### Inter-process messages flowing

| Peer A | Peer B | Mechanism | Byte-anchor |
|---|---|---|---|
| launcher | SCM | `OpenSCManagerW` + `OpenServiceW` + `StartServiceW` | launcher IAT |
| launcher | driver | `DeviceIoControl` on `\\.\EasyAntiCheat_EOS` | launcher IAT; direct kernel-side |
| launcher | svc | `Global\EasyAntiCheat_EOSBin` event (OpenEventW) | strings in svc only; launcher builds name on stack `[inf]` |
| launcher | modules-cdn | HTTPS GET for `easyanticheat_x64.eac` | launcher .rdata URL templates |
| launcher | api.epicgames.dev | HTTPS POST `BootstrapperResult` telemetry | 4 schema keys from `source_mds/39_telemetry_channel.md` §Expansion |

### Server traffic
- `POST` `https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data`
  with `AppID=EOSSDK.AntiCheatExt` (launcher scope), `UploadType=sdkevents`.
  `BootstrapperResult`, `BootstrapperInitPerf`, `BootstrapperDownloadPerf`,
  `BootstrapperGameWindowVisibilityCheckDuration` events carry `LaunchResult`
  = one of 62 `error_*` strings. `[byte]`

### Timeout / heartbeat
- Launcher log field `WinWait = <N> ms` tracks time from module load to
  game-window visibility. Observed range on this host: **6,205 ms** (min) to
  **9,192 ms** (max), p50 ≈ 6,500 ms `[observed]` from 15 clean sessions.
- No byte-pinned hard timeout for BOOTSTRAP as a whole; the launcher appears
  to wait indefinitely on `WaitForGameProcessExit` once §D begins.

### Transitions
- **Nominal.** `§B → §C` if service was stopped (fires `§C`), else `§B → §D`
  (service already running).
- **Failure.** One of 62 `error_*` keys fires, launcher logs
  `Launcher finished with: <N>, '<STR>'.` → launcher exits → process returns
  to `§A`. The 7 status-206 refusals observed on this host (sessions 3-9 in
  §2 of the launcher-log timeline) are the WinPmem + `QyqIMfzFuANpZHyRak`
  blacklist-propagation path.

### Failure fork details
| Error key (sample) | Byte anchor | What was in state |
|---|---|---|
| `error_forbidden_driver` | adll `0x180092c72..0x180096383` | Blacklist match at §B.6 |
| `error_debugger` | launcher prolog | IsDebuggerPresent set |
| `error_certificate_validation` | launcher mod-sig stage | §B.5 CA11 chain fail |
| `error_already_running` | launcher sem check | §B.1 semaphore held |
| `error_safe_mode` | launcher env probe | Windows in Safe Mode |
| `error_disallowed_cdn_path` | launcher sig stage | CDN path rule |

---

## §C — SERVICE_START

### Entering state
Either:
- First boot after install → SCM starts the service at boot (auto-start) or
  on launcher's `StartServiceW` (demand-start).
- Launcher detected `SERVICE_STOPPED` and started it.

### APIs called (byte-anchored in svc)

Service EXE is I386, 1 MB, LocalSystem, ImageBase `0x400000`.

**Service skeleton** (from `source_mds/SVC_SERVICE_BODY_SINGLETON.md`):

| Step | svc VA | Instruction / API | Effect |
|---|---|---|---|
| 1 | `0x42b650` | `ServiceMain` entry | Dispatched by SCM via `StartServiceCtrlDispatcherW` |
| 2 | `0x42b715` | `mov ecx, 0x4d45e0; call 0x424350` | Init singleton; writes `+0..+0x18` |
| 3 | `0x42b720` | `test al, al; je 0x42b86b` | Init-result check |
| 4 | `0x42b728` | `mov [0x4d4674], 4` | Set internal state = SERVICE_RUNNING (4) |
| 5 | — | `SetServiceStatus(SERVICE_RUNNING)` | SCM report; call site hidden behind IAT thunk |
| 6 | `0x42b76b` | `mov ecx, 0x4d45e0; call 0x425570` | Call `Run()` — main dispatcher |
| 7 | `0x42b775` | `mov ecx, 0x4d45e0; call 0x424520` | `Teardown()` — only reached on run-loop return |

**Note on zero direct IAT call-sites.** `source_mds/SVC_SERVICE_CONTROL_CALLSITES.md`
shows 0 direct callers for `RegisterServiceCtrlHandlerExW` (IAT `0x4cc218`),
`SetServiceStatus` (IAT `0x4cc228`), `StartServiceCtrlDispatcherW`
(IAT `0x4cc22c`), etc. This is because the service goes through them via
a shared dispatch wrapper (observed indirectly through `broker handle` global
at `0x4d4660`). The APIs are called — the call sites are just not direct E8
rel32.

**Named-object creation** (from `source_mds/EAC_IPC_ARCHITECTURE_CRACKED.md`):

```
CreateFileMappingW   "Global\EasyAntiCheat_EOSBin"     ← ~96 MiB section
CreateEventW         "Global\EasyAntiCheat_EOSEventDriver"
CreateEventW         "Global\EasyAntiCheat_EOSEventGame"
CreateEventW         "Global\EasyAntiCheat_EOSEventModule"
```

All four names are UTF-16LE plaintext in the svc binary `[byte]`. `Global\`
required because svc runs in Session 0 and game runs in Session 1+. Service
has `SeCreateGlobalPrivilege` by virtue of LocalSystem.

**Shared-section layout** (`source_mds/36_launcher_and_easy_services.md` §Service):
- `Global\EasyAntiCheat_EOSBin`: image at `+0x1C`. Drives the a.dll/b.dll
  binary delivery to the game process (manual-mapped; never on disk).

**Driver handle acquisition.** Svc imports `CreateFileW` and opens
`\\.\EasyAntiCheat_EOS` for `DeviceIoControl` traffic to the kernel driver
(the 15 IOCTLs at `0x22E007..0x22E06B`, all `DeviceType=0x22`, `Access=3`,
`Method=3`, dispatcher `0x1400877C5`). `[byte]`

**TPM provisioning (one-time per machine).** Svc dyn-imports:
- `tbs.dll!Tbsi_GetDeviceInfo` at svc IAT `0x4cc310`, call gate `0x433c26`
  **requires TPM v2 to proceed** `[byte]`
- `NCryptOpenStorageProvider("Microsoft Platform Crypto Provider")`
- `NCryptImportKey "PcpTpmPersistentKeyBlob"` → EK-anchored AIK
- `NCryptExportKey "OpaqueKeyBlob"` → persist
- `TPM2_EvictControl (CC=0x120)` under `TPM_RH_OWNER` with `TPM_RS_PW` — the
  **only** TPM2 command assembled in-process `[byte]`
- `TpmCoreProvisioning.dll!TpmRetrieveEkCertificate` dyn-resolve for the EK
  cert `[byte]`
- Writes to `HKLM\SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys\EacQuoteKey`
  (REG_BINARY) and `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation`
  with `QuoteKeyStatus`, `QuoteKeyStatusCode` (DWORD), magic `0x1eac92f3`,
  magic compare at `0x432c69` `[byte]`
- Delete-then-reprovision at svc `0x41f421 → 0x41f47f (RegDeleteValueW) →
  RegCloseKey` `[byte]`

### Inter-process messages

- svc → driver: `DeviceIoControl(\\.\EasyAntiCheat_EOS, ...)` for version
  negotiation + state sync.
- driver → svc: signaled via `Global\EasyAntiCheat_EOSEventDriver` whenever
  the driver has new data (kernel scan hit, callback fired). svc polls on
  the event in its `Run()` dispatcher.
- svc → launcher: `Global\EasyAntiCheat_EOSBin` set-signaled when section is
  mapped + image at `+0x1C` is valid.

### Pipe readers — what svc processes
`source_mds/SVC_PIPE_READERS_DEEP.md` catalogues 6 confirmed pipe-reader
functions in svc that call `ReadFile` on IAT slot `0x4cc0f4`:
- `0x4329c0` (104 insns, 1 RF site)
- `0x480940` (301 insns, 1 RF site, 3 byte-reads, 2 case branches)
- `0x496341` (291 insns, 1 RF site, 3 byte-reads, 4 case branches)
- `0x4968a1` (120 insns, 1 RF site, 7 byte-reads, 3 case branches)
- `0x4969f4` (157 insns, 1 RF site, 1 byte-read, 0 case branches)
- `0x49a7f5` (134 insns, 1 RF site, 0 byte-reads, 2 case branches)

Receive-buffer memory expressions (6/6 producers resolved):
`[ebp-0x10]`, `[ebp-0x110]`, `[ebp-0x18]`, `[ebp-0x10]`, `[ebp-0x14]`,
`[ebp-0x101c]`. Each reader parses one pipe message; the case-switch dispatch
inside the reader body produces the event-id consumed by the dispatcher at
`0x413440`.

**Producer-consumer decoupling.** `SVC_PIPE_QUEUE_GLOBAL.md`: zero `.data`
VAs shared between the 6 pipe readers and the consumer wrapper `0x425570`
beyond `__security_cookie`. The dispatcher's per-invocation event struct is
a 0x5f0-byte stack frame local to `0x425570` (`mov esi, esp` at `0x42557f`),
not a .data global. The "queue" is in-register hand-off plus writes to the
broker handle at `0x4d4660` (from writer fn `0x42b650`).

### Server traffic
None directly — the service dials out to telemetry endpoints only once it
has events to emit, which is later. But the service-side of the HTTPS stack
is wired up here: libcurl + Schannel linked statically (35 Winsock functions
cataloged in `source_mds/SVC_WINSOCK_FNS_DISASM.md`).

### Timeout / heartbeat
- **Service start timeout.** SCM gives the service **30 s** by default to
  report `SERVICE_RUNNING`. The `mov [0x4d4674], 4` at `0x42b728` must fire
  within that window. [ext] (Windows SCM contract).
- **Driver "ready" wait.** Launcher waits on `Global\EasyAntiCheat_EOSEventDriver`
  with no byte-pinned timeout; log-level fallback is `error_service_update_timeout`.

### Transitions
- **Nominal.** Service reaches `SetServiceStatus(SERVICE_RUNNING)` with the
  4 Global\ objects created → `§C → §D` once launcher spawns game.
- **Failure.** Any init path throws → `Teardown()` via `§L`, launcher sees
  `error_incompatible_service` or `error_service_update_timeout`.

---

## §D — GAME_LOAD

### Entering state
Launcher called `CreateProcessW` on `FortniteClient-Win64-Shipping.exe`.
The game process is now running; it has not yet touched EAC APIs.

### APIs called

1. **Game's own CRT init + UE5 init** — outside EAC scope.
2. **`LoadLibraryW("EOSSDK-Win64-Shipping.dll")`** — game dlopens the EOS SDK.
   The EOSSDK itself is a 47,839,632-byte DLL at ImageBase `0x180000000`.
3. **`GetProcAddress`** for a handful of EOS platform exports:
   - `EOS_Platform_Create`
   - `EOS_Platform_GetAntiCheatClientInterface`
   - `EOS_Platform_Release`
4. **`EOS_Platform_Create`** — allocates platform handle; thunk to vtable
   setup. Internally initiates SDK-level identity (Auth/Connect) state.
5. **`EOS_Platform_GetAntiCheatClientInterface`** — returns the Client
   interface vtable pointer; thunk at vtable slot `0xe0` on the platform
   object: `test rcx,rcx; mov rax,[rcx]; mov rax,[rax]; call [rax+0xe0]`
   `[byte]`.

### Module manual-map
Game-side a.dll / b.dll are **not** on disk. svc delivers them via
`Global\EasyAntiCheat_EOSBin` shared section (96 MiB), image starting at
`+0x1C`. The EOSSDK loader walks the section, maps it into the game
process with `NtMapViewOfSection`-equivalent primitives, and transfers
execution — classic manual-mapped reflective load. b.dll inside the game
process has zero IAT (`EAC_FOLDER_FINAL.md` / `HANDBOOK_INVENTORY_FACTSHEET.md`
fact-sheet) and uses 237 direct `0F 05` syscalls to reach kernel-mode without
going through `ntdll.dll`.

### Inter-process messages
- Game → svc: opens `Global\EasyAntiCheat_EOSEventGame`.
- Game → driver: opens its own handle to `\\.\EasyAntiCheat_EOS` for
  `DeviceIoControl` — same channel pattern as launcher's direct IOCTL path.
- Game → svc: reads shared section `Global\EasyAntiCheat_EOSBin` to acquire
  the b.dll image bytes for manual-mapping.

### Server traffic
None from EAC. The EOSSDK may fire `EOS_Platform_Create` lifecycle telemetry
to `https://api.epicgames.dev/telemetry/data/api/v1/public/data/clients`
(platform-level, not AC-specific).

### Timeout / heartbeat
None yet. The AC session hasn't opened.

### Transitions
- **Nominal.** Game reaches `GetAntiCheatClientInterface` return → `§D → §E`.
- **Failure.** EOSSDK load fails → game exits; launcher logs non-zero
  terminate code. Observed terminate codes on this host (62 files, 1,760
  lines): 0 (clean, 18), 3 (Fortnite normal, 10), 206 (blacklist, 7),
  0xC0000005 (access violation, 7), 0x00000001 (paired with `Err!` lines,
  2), `0x40010004` DBG_CONTROL_C (1), `0xFFFFFFFF` sentinel (1),
  `0xC00000FD` STACK_OVERFLOW (1).

---

## §E — SDK_INIT

### Entering state
Game holds a valid `EOS_HAntiCheatClient` handle from
`EOS_Platform_GetAntiCheatClientInterface`.

### APIs called (all byte-anchored by vtable slot in `EOSSDK-Win64-Shipping.dll`)

Pre-session configuration — slot numbers from
`source_mds/47_eossdk_full_export_walk.md`, VAs are RVA + `0x180000000`:

| Slot | Export | VA | Purpose |
|---|---|---|---|
| `0x68` | `EOS_AntiCheatClient_GetSystemConfig` | `0x180e75160` | Pulls per-game AC config (module spec, policy) |
| `0x80` | `GetSystemRequirementStatus` | `0x180e752b0` | Returns OS compatibility status |
| `0x78` | `GetModuleBuildId` | `0x180e75240` | Returns the AC module build ID (stale = reject) |
| `0x88` | `GetPersistentSetting` | `0x180e75330` | Reads persistent per-game setting |
| `0x98` | `AddExternalIntegrityCatalog` | `0x180e75410` | Register extra modules for integrity scanning |
| `0x00` | `AddNotifyMessageToServer` | `0x180e74c00` | Register callback: outbound AC messages to server |
| `0x10` | `AddNotifyMessageToPeer` | `0x180e74cd0` | Register callback: outbound AC messages to peer |
| `0x20` | `AddNotifyPeerActionRequired` | `0x180e74da0` | Register callback: peer-action notifications |
| `0x30` | `AddNotifyPeerAuthStatusChanged` | `0x180e74e70` | Register callback: peer-auth status |
| `0x40` | `AddNotifyClientIntegrityViolated` | `0x180e74f40` | **Register callback: self-reported violations** |

The 5 `Add*` callback registrations are the inversion-of-control glue:
when something happens later in `§G/§H`, the SDK invokes the game-supplied
callback instead of returning through a polled API.

**Then:**

| Slot | Export | VA | Effect |
|---|---|---|---|
| `0x50` | **`EOS_AntiCheatClient_BeginSession`** | `0x180e75010` | **Opens the AC session — the HELLO** |

`BeginSession` is the state transition. Before it, the SDK is initialized
but has no session identity; after it, the SDK maintains a session nonce
that pairs with the server's `BeginSession` on the far side and is used by
`ProtectMessage` / `UnprotectMessage` as the AES-GCM session key material.
`[byte]` (export) / `[ext]` (semantic).

### IPC fired by BeginSession
Internally, `BeginSession` invokes the AC module to:
1. Signal `Global\EasyAntiCheat_EOSEventGame` to let svc know a game session
   is live.
2. Trigger svc to flush its boot-time accumulated state to DataRouter under
   the new `SessionId` (the one BeginSession just allocated).
3. Begin driver IOCTL polling cadence from inside the game process (b.dll).

### Server traffic
- First `AntiCheat.Info.*` events get emitted:
  - `AntiCheat.Info.DriverInitResult` (dispatcher case 13, emitter `0x413497`)
  - `AntiCheat.Info.DriverInitTime` (case 15, emitter `0x4136b1`)
  - `AntiCheat.Info.SandboxInfo` (case 20, emitter `0x413751`)
  - `AntiCheat.Info.SandboxProcess` (case 22, emitter `0x4135da`)
- Endpoint: `https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data`
  with `AppID=EOSSDK.AntiCheatExt.Service`, `UploadType=sdkevents`.
- User-Agent: `Service/1.5.9`. Content-Type: `application/json`.

### Timeout / heartbeat
- No timeout on BeginSession itself (it's a local-only op from the client's
  perspective).
- The server-side `HeartbeatTimeout` (reason code 5 in
  `EOS_EAntiCheatCommonClientActionReason`) starts counting the moment the
  server completes its own BeginSession and RegisterClient (§F). If the
  client stops emitting telemetry for an unspecified-but-finite window, the
  server fires `AddNotifyClientActionRequired` with reason 5. The exact
  window is not byte-pinned client-side (it's server-side policy) — [ext]
  observation is **minutes, not seconds**.

### Transitions
- **Nominal.** BeginSession returns `EOS_Success` → `§E → §F`.
- **Failure.**
  - `EOS_InvalidParameters` (0xa) — return at `0x180e75eb7` in
    `UnprotectMessage` invalid-branch (same code path is reused by
    `BeginSession` for parameter rejection). `[byte]`
  - Module-side rejection (e.g., `GetModuleBuildId` returns stale) — game
    typically exits with a Launch Error dialog, resolves to
    `error_incompatible_service` in launcher log.

---

## §F — MATCH_JOIN

### Entering state
Game has an open AC session (client-side BeginSession OK). Player clicks
"Play"; Fortnite matchmaking finds a dedicated server; the game process is
now negotiating server-side state.

### APIs called

**Server side** (Fortnite dedicated server, not in this host's binaries but
contract defined by `source_mds/47_eossdk_full_export_walk.md`):

| Slot | Export | VA | Purpose |
|---|---|---|---|
| `0x30` | `EOS_AntiCheatServer_BeginSession` | `0x180e75a20` | Server opens its half of the session |
| `0x40` | **`EOS_AntiCheatServer_RegisterClient`** | `0x180e75b00` | **Server registers this player — the authoritative session-bind** |
| `0x50` | `ReceiveMessageFromClient` | `0x180e75be0` | Server consumes AC messages from client |
| `0x58` | `SetClientDetails` | `0x180e75c50` | Server attaches additional per-client metadata |
| `0x60` | `SetGameSessionId` | `0x180e75cc0` | Server binds a game-session ID (correlator) |
| `0x68` | `SetClientNetworkState` | `0x180e75d30` | Server records client network state |

**Client side.** The game calls:

| Slot | Export | VA | Purpose |
|---|---|---|---|
| `0x00` → via `AddNotifyMessageToServer` callback | — | — | Outbound: client → server AC messages |
| `0xa0` | `EOS_AntiCheatClient_ReceiveMessageFromServer` | `0x180e75480` | Inbound: server → client AC messages |
| `0xb0` | `EOS_AntiCheatClient_ProtectMessage` | `0x180e75560` | AES-GCM-encrypt outbound game message |
| `0xb8` | `EOS_AntiCheatClient_UnprotectMessage` | `0x180e755e0` | AES-GCM-decrypt inbound game message |

**Peer trust** (used only in modes with P2P trust, e.g., historical FN Save-the-World):

| Slot | Export | VA |
|---|---|---|
| `0xc0` | `EOS_AntiCheatClient_RegisterPeer` | `0x180e75660` |
| `0xc8` | `EOS_AntiCheatClient_UnregisterPeer` | `0x180e756d0` |
| `0xd0` | `EOS_AntiCheatClient_ReceiveMessageFromPeer` | `0x180e75740` |

### Inter-process messages
- Game → server: UDP/TCP (Fortnite netcode) carrying AES-GCM-wrapped AC
  frames via `ProtectMessage`.
- Server → game: inbound AC frames, delivered via `AddNotifyMessageToPeer`-
  registered callback path.
- Server → Epic backend (DataRouter): server emits its own
  `AntiCheat.*` telemetry (the `LogPlayer*` family, slots 0xa8..0xd8).

### Server traffic
This is where the volume picks up. In addition to the pre-session events
from §E, the client emits:
- `AntiCheat.Info.BootstrapperResult` (launcher-tied)
- `AntiCheat.Info.SandboxEventInfoFile` (case 21, emitter `0x4136c8`)
- Message burst exchange: `ProtectMessage` → network → server
  `UnprotectMessage` cycle. Each AES-GCM envelope is byte-opaque to any
  non-session observer (session keys derived at BeginSession).

### Timeout / heartbeat
- **Session-establishment window.** The time between client `BeginSession`
  and server `RegisterClient` is bounded — if the server doesn't see the
  client within some policy window, the player sees a matchmaking failure.
  Window is [ext].
- **ProtectMessage replay window.** AES-GCM nonce + session ID defeat replay
  — the client can't send a frame from an old session into a new one. [ext]
  (public EOS NetProtect design).

### Transitions
- **Nominal.** `RegisterClient` completes → `§F → §G` (active scan).
- **Failure.**
  - `EOS_InvalidParameters` on `RegisterClient` — session teardown; player
    kicked back to lobby.
  - Server-side `AddNotifyClientActionRequired` immediately fires with
    reason 2 (`InvalidMessage`), 3 (`AuthenticationFailed`), or 4
    (`NullClient`) — session never gets off the ground.

---

## §G — ACTIVE_SCAN

### Entering state
Full session is live. Client is in a match. All scan primitives are hot.
This is the steady state — can last anywhere from seconds (disconnect) to
hours (long match / afk-tolerant mode).

### Continuous APIs — the scan cadence

**Driver side** (`EasyAntiCheat_EOS.sys`, 46 MiB):
- 11 kernel-side scan rules execute on timer + event triggers.
- 24-rule signature DB walks against loaded modules via
  `.rdata 0x2dd020..0x312850` templates (`BAN_PIPELINE_WALKTHROUGH.md` §9).
- MSR reads at driver `0x140385232` and `0x140389e16` (both `rdmsr ECX=0x834`,
  `IA32_X2APIC_LVT_PMI`).
- SGDT + RDTSC timing bracket at `0x14038773e` → `0x140387741`.
- 12,956 VMENTER sites in the 42 MB VMP exec blob at `0x14038d000`
  (`FORTNITE_EAC_COMPLETE.md` §driver).

**b.dll side** (user-mode AC engine, inside the game process):
- 237 direct `0F 05` syscalls, SSN computed per-site via
  `SSN = ((V · C1 ⊕ C2) · K) ⊕ (V · C3) ⊕ C4` with `V = 0x94D049BB133111EB`.
- splitmix64-m2 PEB-walk hash dispatch to resolve ntdll APIs without IAT.
- SIDT + RDTSCP bracket at `0x18009fe56 → 0x18009fe5e`.
- 4 named-object probes at `0x18009bd6d..0x18009bea2` (3× `OpenEventW` + 1×
  `OpenFileMappingW`) — names constructed at runtime from encrypted seed.
  See `ADLL_NAMEDOBJ_INVENTORY.md`.

**svc side** (continues from `§C`):
- Pipe readers process messages from game and launcher.
- Dispatcher at `0x413440` fires one event per record consumed.
- Periodic worker `0x4253C0` drains queued results and POSTs to DataRouter.

**Game side** (via EOSSDK):
- Game loop calls `EOS_AntiCheatClient_PollStatus` (slot `0x60`, VA
  `0x180e750f0`) at a game-tick cadence.
- `PollStatus` returns `EOS_EAntiCheatCommonClientActionReason` encoding
  whether the SDK has anything to report back up to the game logic.

**IOCTL cadence** (driver ↔ svc / driver ↔ b.dll):

| IOCTL | Code | Handler VA | Behavior |
|---|---|---|---|
| `0x22E007` | `0x801` | `0x1400C79C0` | VM micro-op shared parent |
| `0x22E00F` | `0x803` | `0x1400C74A3` | Interior re-entry |
| `0x22E017` | `0x805` | `0x1400CAEC2` | VM-opcode trampoline |
| `0x22E01B` | `0x806` | `0x1400CB391` | Per-byte iterator |
| `0x22E01F` | `0x807` | `0x1400CB637` | `SafeDispatch_UserCallback` |
| `0x22E023` | `0x808` | `0x1400CC32F` | VM context slot reader |
| `0x22E043` | `0x810` | inline | Ping / constant-reply |
| **`0x22E047`** | `0x811` | `0x1400CC729` | **PE section walker — fully recovered** |
| **`0x22E04B`** | `0x812` | `0x1400576E6` | **VMP VM-handler template — fully recovered** |
| `0x22E04F` | `0x813` | `0x1400CD26C` | Integer comparator wrapper |
| `0x22E053` | `0x814` | `0x1400CD4FA` | Indirect-call wrapper |
| `0x22E05B` | `0x816` | `0x1400CD89E` | Path-scan primitive |
| `0x22E063` | `0x818` | `0x1400CDD2E` | Signature-scan setup |
| `0x22E067` | `0x819` | `0x1400CE12D` | Signature-scan body |
| `0x22E06B` | `0x81A` | `0x1400CE405` | Loaded-module iteration |

Dispatcher `0x1400877C5` is **VMProtect-encoded, not fmix64** — the
canonical fmix64 multiplier `0xC4CEB9FE1A85EC53` has zero occurrences.
`[byte]` + `[gap on dispatcher inversion]`.

### Server traffic — cadence
- Every drained event pack POSTed to DataRouter. Framing and batch size
  not byte-pinned; [inf] from periodic-worker call-site + `SVC_MAIN_LOOP_27_HELPERS.md`.
- `AntiCheat.Info.*` cadence events emit on game-session timers.
- Server-side correlation runs continuously; if cross-session joins hit a
  threshold, a deferred verdict queues.

### Heartbeat / timeout
- Server tracks client POST cadence. A multi-minute silence → reason 5
  (`HeartbeatTimeout`). [ext].
- Game loop expects `PollStatus` to return within tight (game-tick) bounds.
  If it stalls, UE5's own watchdog will log it; no byte-pinned EAC timeout.

### Transitions
- **Nominal.** Match ends → `§G → §J` (clean match-end).
- **Violation.** Any detection sets the kernel flag → `§G → §H`.
- **Disconnect** (network loss) → `§G → §J` with reason 5.

---

## §H — VIOLATION_DETECTED

### Entering state
One of the scan surfaces in `§G` has set a kernel-side detection flag. From
the client's perspective, nothing visible has happened yet — the flag is
inside a kernel struct whose offset lives in the VMP exec blob
(`FORTNITE_EAC_COMPLETE.md`).

### Propagation path (byte-anchored where possible)

1. **Driver flag set.** Kernel scan rule hits; writes to a VM-context slot.
   Specific offset `[gap]` — inside VMP (`BAN_PIPELINE_WALKTHROUGH.md` §10 item 2).

2. **b.dll polls driver.** One of 237 direct syscalls returns the flag via
   IOCTL. Most likely path for an integrity hit: IOCTL `0x22E063 / 0x22E067`
   (signature-scan setup + body) or `0x22E06B` (loaded-module iteration).

3. **b.dll crosses to svc via Global\EAC_EOSEventGame.** b.dll signals the
   event; svc's pipe-reader cluster picks up the record. Receive buffer at
   `[ebp-0x110]` in reader `0x480940` (the largest; 301 insns, 3 byte-reads,
   2 case branches — the integrity-violation reader by inference from the
   0x118-byte receive buffer size matching a filled detection record).

4. **svc dispatcher case 5 fires.**
   - Dispatcher: `0x413440`
   - Case 5 emitter: **`0x413798`**
   - Event name: **`AntiCheat.Error.IntegrityViolation`**
   - Payload: `entId`, `OSName`, `OSVer`, `BuildId`, `SessionId`, plus
     detection-specific fields (not byte-anchored — [inf]).

5. **HTTPS POST.** libcurl + Schannel emit:
   ```
   POST /telemetry/data/datarouter/api/v1/public/data HTTP/1.1
   Host: api.epicgames.dev
   User-Agent: Service/1.5.9
   Content-Type: application/json

   {
     "AppID": "EOSSDK.AntiCheatExt.Service",
     "AppVersion": "1.0.0",
     "AppEnvironment": "Production",
     "SessionId": "<guid>",
     "UploadType": "sdkevents",
     "Events": [{
       "entId": "<account-id|device-anchor>",
       "eventName": "AntiCheat.Error.IntegrityViolation",
       "eventType": "Error",
       "epoch_ms": <unix-ms>,
       "payload": { "OSName":"Windows", "OSVer":"10.0.19045",
                    "BuildId":"<launcher-build>", ... }
     }]
   }
   ```

6. **Game callback fires** via `AddNotifyClientIntegrityViolated`
   (Client slot `0x40`, VA `0x180e74f40`). The game-registered callback
   is invoked with a `ClientIntegrityViolatedCallbackInfo` struct. Game is
   expected to initiate graceful teardown (disconnect from match).

7. **Server-side correlate + decide.** DataRouter → analytics →
   verdict store. [ext] path.

8. **Server pushes verdict back.** `EOS_AntiCheatServer_AddNotifyClientActionRequired`
   (Server slot `0x10`, VA `0x180e75880`) fires on the server side with a
   `ClientActionRequiredCallbackInfo` struct (`+0x00` `ClientData` ptr,
   `+0x08` `ClientHandle` int64, `+0x10` `ClientAction` enum, `+0x14`
   `ActionReasonCode` enum, `+0x18` `ActionReasonDetailsString` const char*;
   size `0x20`). `[inf]` from EOS public API + x64 ABI alignment.

   Action reason codes (`EOS_EAntiCheatCommonClientActionReason`):
   | val | name |
   |---:|---|
   | 0 | `Invalid` |
   | 1 | `InternalError` |
   | 2 | `InvalidMessage` |
   | 3 | `AuthenticationFailed` |
   | 4 | `NullClient` |
   | 5 | `HeartbeatTimeout` |
   | 6 | **`ClientViolation`** ← this trigger |
   | 7 | `BackendViolation` |
   | 8 | `TemporaryCooldown` |
   | 9 | `TemporaryBanned` |
   | 10 | `PermanentBanned` |

9. **Server emits Protect-wrapped kick message.** Server crafts an
   AC-protocol frame via `EOS_AntiCheatServer_ProtectMessage` (slot `0x78`,
   VA `0x180e75e10`); client receives via `ReceiveMessageFromServer` and
   unwraps via `UnprotectMessage`.

### Inter-process messages
- driver → svc: one signaled `Global\EAC_EOSEventDriver` tick.
- b.dll → svc: one signaled `Global\EAC_EOSEventGame` tick + shared-memory
  record written via `Global\EasyAntiCheat_EOSBin` or an auxiliary section.
- svc → cloud: one HTTPS POST.
- cloud → server (out-of-band in the AC pipeline).
- server → game: one `AddNotifyClientActionRequired` dispatch via the EOS
  message rail.

### Server traffic
- One (or more) `POST /telemetry/data/datarouter/api/v1/public/data` with
  one or more Events[].
- Server-side: `LogPlayer*` calls for context.

### Timeout / heartbeat
- Not applicable — this state is reactive, not cadence-driven. The transition
  through §H typically completes in **sub-second** on the client side; the
  server-side verdict loop can be deferred (wave bans) up to arbitrary
  duration (days), but on-match kicks are immediate.

### Transitions
- **Nominal (kick).** `§H → §I` on `AddNotifyClientActionRequired`.
- **Deferred.** `§H → §J (ultimately K)` with no immediate user-visible
  effect; ban applies at next auth. Decoupling timescale is server-side
  policy — [ext].

---

## §I — KICK_PENDING

### Entering state
The server has issued `ClientActionRequired` with `ClientAction=1`
(`RemovePlayer`) and a reason code (most often 6 `ClientViolation`, less
often 7 `BackendViolation`, occasionally 10 `PermanentBanned` if a
previously-staged account ban snapped into effect this session).

### APIs called

1. **Game-side callback dispatch.** The game's registered callback fires
   (registered at `§E` via `AddNotifyPeerActionRequired` slot `0x20` for
   peer-case, or indirectly via the SDK for server-case).

2. **UE5 disconnect logic.** Fortnite's own disconnect path kicks in:
   `Core.PlayerKicked` with `KickReason=PartyKickPlayerCheating` fires as a
   **Fortnite** (host-game) telemetry event, **not** an EOS SDK enum member.
   `[observed]` from pcap (BAN_PIPELINE_WALKTHROUGH §4.3).

3. **Local artifact writes.** On the kick path, svc updates:
   - `HKLM\Software\Wow6432Node\EasyAntiCheat_EOS\ErrRpt_GameState` (writer
     gap — `[inf]`; adll reader cluster at `0x18007ee81`).
   - `HKLM\Software\Wow6432Node\EasyAntiCheat_EOS\ErrRpt_GameCrashInfo0*`
     (same writer-gap class).
   - `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation\QuoteKeyStatus`
     and `QuoteKeyStatusCode` — may update depending on whether this trigger
     touches the attestation path. Magic compare at `0x432c69`. `[byte]`.

4. **Launcher observes game termination.** `WaitForGameProcessExit` returns
   in launcher; launcher logs `Terminating with: <N>.` with N = Fortnite's
   own exit code (3, or `0xC0000005` on hard-crash, or 0 on clean disconnect).

### Inter-process messages
- Server → game: one AC-framed protected message carrying the
  `ClientActionRequired` struct. Client `UnprotectMessage` decrypts.
- Game → launcher: process termination observed via `WaitForGameProcessExit`
  (launcher waits on the game's process handle).

### Server traffic
- Client may emit one final `AntiCheat.Warning.GameTerminationAbnormal`
  (case 7, emitter `0x4134e6`) if the exit is hard.
- Server emits enforcement trace events (from the server-side
  `LogPlayerDespawn` / `LogGameRound*` family).

### Timeout / heartbeat
- **Teardown window.** Soft window; typically **50 ms – 5 s** between callback
  dispatch and process exit. Beyond that, the server marks the kick as hard
  and may apply an account-level session ban in addition to the kick.
- No byte-pinned hard timeout in the client; `[ext]`.

### Transitions
- **Nominal.** Game process exits → `§I → §K` (with intermediate `§J` if
  the match-end APIs are fired during the kick).
- **Hang.** If the game doesn't exit, launcher may force-kill at launcher's
  own discretion (not byte-pinned).

---

## §J — MATCH_END

### Entering state
Match over (match-end, player quit, kicked, disconnected). Session still
alive; player may rejoin matchmaking, quit to lobby, or exit the game.

### APIs called

**Server side:**

| Slot | Export | VA | Purpose |
|---|---|---|---|
| `0x48` | **`EOS_AntiCheatServer_UnregisterClient`** | `0x180e75b70` | Server drops this player from AC session roster |
| `0x38` | `EOS_AntiCheatServer_EndSession` | `0x180e75a90` | Server closes its half of session |

**Client side:**
- `EOS_AntiCheatClient_PollStatus` (slot `0x60`) may continue being called
  by game logic while in the lobby; no violation path active.
- Peer `UnregisterPeer` calls for any P2P peers that were registered.

### Inter-process messages
- Server → game: notify-callback signaling match end (via existing
  registered message channels).
- Server → DataRouter: `LogGameRoundEnd` (slot `0xa0`, VA `0x180e76050`).

### Server traffic
- Server emits `LogGameRoundEnd` per-match.
- Client may emit `AntiCheat.Info.*` match-summary events (`SandboxInfo`
  case 20, `SandboxEventInfoFile` case 21).

### Timeout / heartbeat
- Session continues; ACTIVE_SCAN cadence continues at a lower rate while in
  the lobby. Heartbeat clock doesn't stop; the server still expects periodic
  telemetry.

### Transitions
- **Lobby re-queue.** `§J → §F` (new match, new `RegisterClient`).
- **Quit to menu.** `§J → §G` continues (session still open, no match).
- **Quit game.** `§J → §K`.

---

## §K — GAME_EXIT

### Entering state
User quit Fortnite (menu "Exit Game"), or game crashed, or kick-path
teardown hit process-exit.

### APIs called

1. **`EOS_AntiCheatClient_EndSession`** (slot `0x58`, VA `0x180e75080`).
   Closes the client half of the AC session.

2. **`Remove*` notify-callback teardown.** Game calls the paired `Remove*`
   exports for every `Add*Notify*` registration from §E:
   - `RemoveNotifyMessageToServer` (slot `0x08`, VA `0x180e74c70`)
   - `RemoveNotifyMessageToPeer` (slot `0x18`, VA `0x180e74d40`)
   - `RemoveNotifyPeerActionRequired` (slot `0x28`, VA `0x180e74e10`)
   - `RemoveNotifyPeerAuthStatusChanged` (slot `0x38`, VA `0x180e74ee0`)
   - `RemoveNotifyClientIntegrityViolated` (slot `0x48`, VA `0x180e74fb0`)

3. **`EOS_Platform_Release`** — decrements platform refcount; releases
   AC client interface handle.

4. **Process termination.** Game process exits with its native exit code.

5. **Launcher-side teardown.**
   - `Launcher finished with: <N>, '<STR>'.` log line (where N = launcher
     status code — 301 nominal, 206 refusal, etc.).
   - `Unlocking the launch lock, allowing next game to launch to take place.`
     — releases `EasyAntiCheatLauncherSemaphore`.
   - `Terminating with: <N>.` — echoes game's exit code.
   - Log file rotates: current `anticheatlauncher.log` renamed to
     `anticheatlauncher-backup-YYYY.MM.DD-HH.MM.SS.log` at next boot.
   - Writes `ErrRpt_GameCrash*` registry values (14 values per
     `source_mds/SVC_ERROR_REPORT_STATE.md`) if exit was abnormal. Writer
     call-site `[gap]` — adll reader cluster at `0x18007ee81`.

### Inter-process messages
- Game → svc: `Global\EAC_EOSEventGame` signaled with "session closing"
  marker.
- Launcher → user: dialog or silent exit depending on launcher status code.

### Server traffic
- Final event batch flushed by svc periodic worker before process exit.
- `AntiCheat.Warning.AbnormalShutdown` (case 9, emitter `0x413779`) emitted
  if the exit path was abnormal.
- `AntiCheat.Info.DriverUnloadDuration` (case 16, emitter `0x41359d`)
  emitted if the driver lifecycle metric is requested.

### Timeout / heartbeat
- Server-side heartbeat clock stops when the last client event arrives.
  If no explicit `EndSession` was sent, server will eventually mark the
  session as `HeartbeatTimeout` (reason 5) after its policy window.

### Transitions
- **Nominal.** Game exit → launcher exit → `§K → §A` (service remains
  idle in `§C`, launcher process gone).
- **Service stop requested.** If user uninstalls or `sc stop EasyAntiCheat_EOS`
  fires → `§K → §L`.

---

## §L — SERVICE_STOP

### Entering state
Rare on a Fortnite player's machine. Fires when:
- User uninstalls EAC or Fortnite.
- `sc stop EasyAntiCheat_EOS` runs (admin/SYSTEM).
- System shutdown.

The service is NOT designed to stop per-game — it persists across games and
across sessions.

### APIs called

1. **SCM sends `SERVICE_CONTROL_STOP`.** Delivered to svc via the
   `RegisterServiceCtrlHandlerExW`-registered handler (IAT `0x4cc218`;
   `source_mds/SVC_SERVICE_CONTROL_CALLSITES.md` — call site indirect via
   broker wrapper).

2. **`Run()` dispatcher returns.** `0x425570` main loop exits.

3. **`Teardown()` at `0x424520`.** From `SVC_SERVICE_BODY_SINGLETON.md`:
   - Reads `0x4d45e0+0x0` (state[0]) at `0x424568`
   - Reads `0x4d45e0+0xc` (state[3]) at `0x424562`
   - Reads `0x4d45e0+0x10` (state[4]) at `0x424570`

4. **CloseHandle on Global\* objects.**
   - `Global\EasyAntiCheat_EOSBin` (shared section)
   - `Global\EasyAntiCheat_EOSEventDriver`
   - `Global\EasyAntiCheat_EOSEventGame`
   - `Global\EasyAntiCheat_EOSEventModule`

5. **`SetServiceStatus(SERVICE_STOPPED)`.** `[0x4d4674]` updated; broker at
   `0x4d4660` notified.

6. **Driver handle close.** Final `CloseHandle` on `\\.\EasyAntiCheat_EOS`.
   Driver stays loaded (its own lifecycle is bound to system boot/shutdown,
   not to the service process).

7. **Process exit.** `ExitProcess`.

### Inter-process messages
- svc → SCM: status transitions `SERVICE_STOP_PENDING → SERVICE_STOPPED`.
- svc → driver: no explicit shutdown IOCTL (driver remains loaded).

### Server traffic
- One last telemetry flush — `AntiCheat.Info.DriverUnloadDuration` if the
  driver is being unloaded in the same breath (typically system-shutdown).

### Timeout / heartbeat
- SCM 30s stop timeout.

### Transitions
- **Nominal.** → `§A`.
- **Failure.** Service hangs in `SERVICE_STOP_PENDING`; SCM eventually kills
  the process.

---

## §M — Inter-process communication inventory

This section consolidates every IPC rail named in `§§A-L`. Grouping is by
mechanism, not by state.

### M.1 Named kernel objects (Global\ namespace)

All four names are UTF-16LE plaintext in `EasyAntiCheat_EOS.exe` `.rdata`
(from `source_mds/EAC_IPC_ARCHITECTURE_CRACKED.md`):

| Name | Kind | Signaled by | Waited by | Role |
|---|---|---|---|---|
| `Global\EasyAntiCheat_EOSBin` | **File mapping (shared section)** | svc (creator) | launcher, game | Binary coordination; also carries the b.dll image for manual-map |
| `Global\EasyAntiCheat_EOSEventDriver` | Event | driver (indirectly via svc) | svc polling thread | New kernel data available |
| `Global\EasyAntiCheat_EOSEventGame` | Event | game b.dll | svc game-thread | New game data available |
| `Global\EasyAntiCheat_EOSEventModule` | Event | svc module manager | svc worker | Module operations signal |

Service runs in Session 0 (LocalSystem), game in Session 1+. `Global\`
required for cross-session visibility. Service has
`SeCreateGlobalPrivilege`; game opens by name.

**Primitives (byte-verified IAT):**
- svc imports: `CreateFileMappingW`, `MapViewOfFile`, `CreateEventW`,
  `CreateFileW`, `DeviceIoControl`.
- launcher imports: `CreateEventW` / `CreateEventA`, `CreateFileW`,
  `DeviceIoControl` — NO `CreateFileMappingW` (launcher doesn't create the
  shared section; it reads via a different path).
- game (via EOSSDK): opens `Global\EasyAntiCheat_EOSEventGame` and the
  shared section by name.

### M.2 Single-instance semaphore

| Name | Kind | Role |
|---|---|---|
| `EasyAntiCheatLauncherSemaphore` | Semaphore (ASCII, local namespace, not Global\) | Launcher single-instance guard; held during entire `§B` through `§K`. On hold-conflict launcher logs `error_already_running`. |

### M.3 Driver device

| Path | Kind | Openers |
|---|---|---|
| `\\.\EasyAntiCheat_EOS` | Device (driver `\Device\EasyAntiCheat_EOS` + symlink) | launcher, svc, game (all three via `CreateFileW`) |

### M.4 Named pipe surface (svc side)

Six pipe-reader functions (`source_mds/SVC_PIPE_READERS_DEEP.md`) consume
pipe messages via `ReadFile` (IAT `0x4cc0f4`):

| Reader | Body | Insns | Byte-reads | Case branches |
|---|---|---:|---:|---:|
| `0x4329c0` | 0x4329c0..0x432b00 | 104 | 0 | 0 |
| `0x480940` | 0x480940..0x480d70 | 301 | 3 | 2 |
| `0x496341` | 0x496341..0x4966cb | 291 | 3 | 4 |
| `0x4968a1` | 0x4968a1..0x4969f2 | 120 | 7 | 3 |
| `0x4969f4` | 0x4969f4..0x496bb2 | 157 | 1 | 0 |
| `0x49a7f5` | 0x49a7f5..0x49a9b9 | 134 | 0 | 2 |

**Producer-consumer decoupling.** Zero shared `.data` globals between the 6
readers and the consumer wrapper `0x425570` (modulo `__security_cookie`).
Hand-off is register-based or via callee at depth > 1. `[byte]`.

**Pipe name — not byte-pinned.** The exact pipe name is not visible as a
plaintext string in svc. The pipe is most likely created in `§C` by the
service's broker setup via `CreateNamedPipeW` (call-site resolved via dyn-
import or behind the broker wrapper at `0x4d4660`).

### M.5 Shared memory section

| Name | Size | Image offset | Role |
|---|---|---|---|
| `Global\EasyAntiCheat_EOSBin` | ~96 MiB | image at `+0x1C` | Driver/user-mode binary coordination + b.dll manual-map source |

### M.6 Direct IOCTL

| Caller | Direction | Device | Call-site |
|---|---|---|---|
| launcher | → driver | `\\.\EasyAntiCheat_EOS` | launcher imports `DeviceIoControl` directly |
| svc | → driver | same | svc imports `DeviceIoControl` + `CreateFileW` |
| game b.dll | → driver | same | via 237 direct `0F 05` syscalls — bypasses `DeviceIoControl` user-mode stub, hits kernel `NtDeviceIoControlFile` directly |

15 IOCTLs documented at §G. `DeviceType=0x22`, `Access=3`, `Method=3`.

### M.7 EOS SDK vtable rail

55 exports across Client (27) + Server (28) interfaces. VAs
`0x180e74c00..0x180e76360`. See `47_eossdk_full_export_walk.md` for the full
slot table. No in-module indirect references to these VAs (`[byte: negative]`
on 55/55 — dispatch is always caller-provided vtable, never a self-reference
in `.rdata`).

### M.8 HTTPS (outbound)

| Endpoint | AppID | UploadType | Firer |
|---|---|---|---|
| `https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data` | `EOSSDK.AntiCheatExt.Service` | `sdkevents` | svc |
| `https://datarouter.ol.epicgames.com/datarouter/api/v1/public/data` | `easyanticheat` | `eteventstream` | svc (legacy path) |
| Same with `AppID=EOSSDK.AntiCheatExt` | — | — | launcher (BootstrapperResult) |
| `https://modules-cdn.eac-gamedev.on.epicgames.com/modules/...` | — | — | launcher (CDN fetch) |
| `https://modules-cdn.eac-prod.on.epicgames.com/modules/...` | — | — | launcher (CDN fetch, prod) |
| `https://api.epicgames.dev/telemetry/data/api/v1/public/data/clients` | — | — | EOSSDK platform-level |
| `https://api.epicgames.dev/telemetry/data/` | — | — | svc (classic) |

Stack: statically-linked libcurl + Schannel. User-Agent `Service/1.5.9` or
`Easy Anti-Cheat EOS/1.0.0` (svc) / `EasyAntiCheat-Client/1.0` (launcher
CDN) / `Easy Anti-Cheat EOS Bootstrapper/2.0.0` (launcher telemetry). TLS
pinning: `CURLOPT_PINNEDPUBLICKEY` supported but `sha256//` strings are NOT
in plaintext in any binary (`[byte: negative]`). **Service.exe and Setup.exe
are statically dead-pin** (TLS_PIN_HARNESS.md): the lone caller `0x462875`
passes NULL from unwritten stack slot `[ebp-0x110]`; Setup.exe 3-arg cdecl
wrapper `0x43f790` has pin pointer from `[reg+0x9c0]/[reg+0x9c4]` both zero
writers. Bypass barrier = proxy routing + cert chain trust only.

### M.9 Event Log integration

Three Event Log sources registered by svc:
- `EasyAntiCheat_EOSEventDriver`
- `EasyAntiCheat_EOSEventGame`
- `EasyAntiCheat_EOSEventModule`

Correspond to the same-named Global\ events. svc logs structured events to
Windows Event Log while also signaling the user-mode components.

### M.10 Registry

Writer / reader map (from `BAN_PIPELINE_WALKTHROUGH.md` §6 + sources):

| Path | Writer | Reader | Role |
|---|---|---|---|
| `HKLM\Software\EasyAntiCheat_EOS` | svc `0x407aea`, `0x42c766`, `0x42d565`, `0x42d61d` | — | Install state |
| `HKLM\Software\Wow6432Node\EasyAntiCheat_EOS\ErrRpt_*` | **writer gap** (VMP-encoded or dyn-generated) | adll cluster `0x18007ee81` | 25 crash/init telemetry values |
| `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation` | svc `0x428b8f`, `0x432bc5`; magic cmp `0x432c69` | svc same | Attestation state; `AttestationKey` writer gap |
| `HKLM\SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys` | svc `0x425292/0x425300` | svc `0x41f421` delete + `0x41f47f` | TPM AIK persist (`EacQuoteKey`) |
| `HKLM\SOFTWARE\Microsoft\SystemCertificates\EasyAntiCheat_EOS\Certificates\` | — | driver (VMP callee) | Private PKI cert store |

### M.11 File system

| Path | Writer | Role |
|---|---|---|
| `C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.exe` | installer | service binary |
| `C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.sys` | installer | kernel driver |
| `C:\Users\<U>\AppData\Roaming\EasyAntiCheat\prod-fn\<deploymentid>\anticheatlauncher.log` | launcher | per-session launcher log (rotated on boot, 62 files observed) |
| `$HOME/.cache/com.epicgames.easyanticheat/allow_unsigned_module` | Wine-only override | Wine/Linux sig-verify override (template at `0x14041722a`) |

---

## §N — Ban-check flow (when EAC queries ban state)

When EAC checks whether an account/HWID is banned. Extends
`BAN_PIPELINE_WALKTHROUGH.md` §§5-7.

### N.1 There is no `isBanned()` client-side API

The client does not call an `isBanned`-shaped API. EAC's architecture is
one-way reporting with server-side verdict issuance. A ban is **delivered to
the client, not queried by it**.

### N.2 The three verdict-delivery paths

| Path | When | Reason codes it can carry |
|---|---|---|
| **A. Live, in-session** | `§H → §I` while player is in a match | 1-10 (any) |
| **B. Deferred at next auth** | Player logs in; EOS Auth/Connect rejects session creation | Not an AC reason code — handled by EAS/EOS Auth layer, then §B fails with `error_internal` or an auth-specific launcher error |
| **C. Wave ban** | Verdicts batched server-side, applied en masse at Epic's cadence | Typically 10 (`PermanentBanned`) |

### N.3 When path A fires (in-session)

- Entry: §E (session open) + §F (match active).
- Trigger: any of the 24 `AntiCheat.*` event names reaching the server with
  enough correlator weight.
- Transport: `EOS_AntiCheatServer_AddNotifyClientActionRequired` (slot `0x10`,
  VA `0x180e75880`).
- Latency: sub-second from client-side detection to callback firing (observed
  in cheat-dev literature; no byte-pinned latency in client).

### N.4 When path B fires (next-auth)

- Entry: `§B.4` module fetch returns successfully but game process creation
  fails or the game's own EOS Auth/Connect returns a rejection.
- Trigger: account-store record marks account as banned at the EAS layer.
- User sees: Fortnite error dialog "unable to connect" or similar; EAC launcher
  log shows status 301 (loaded) but game exits immediately with code 3 or
  `0xC0000005` (via its own auth failure path, not an EAC code).

### N.5 When path C fires (wave)

- Entry: next session after Epic applies the wave to the account.
- Trigger: server-side policy, not a client-side detection.
- Indistinguishable to the client from path B.

### N.6 Hardware ban vs account ban

- **Account ban.** `permanentBanned` applied against the EOS account GUID.
  Account-recovery allows the user to try new accounts on the same machine.
- **HWID ban.** Applied against the composite HWID fingerprint computed from
  (see `BAN_PIPELINE_WALKTHROUGH.md` §1):
  - 6 independent CPU collectors across driver/bdll/adll/svc/launcher/eossdk
  - MSR `0x834` dual-read (driver `0x140385232` + `0x140389e16`)
  - MachineGuid, `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`
  - OS build (`CurrentBuild`/`ProductName`/`ReleaseId`/`UBR`)
  - NIC MAC via `GetAdaptersAddresses` flags=`0x3e`
  - TPM EK cert + AIK via `Tbsi_GetDeviceInfo` + Microsoft Platform Crypto
    Provider
  - PCR 4/5/7/8 + WBCL
  - HID device info via `GetRawInputDeviceInfoA` command `0x2000000b`
    (RIDI_DEVICEINFO)
  - Monitor EDID (via HID feature IOCTL `0xB0192`)

  Hardware ban is **deferred** — the machine is blacklisted at the backend
  identity store; next session on this machine with any account surfaces as
  a reject. Cheater-visible signal is *absence of kick-per-detection*, which
  is the design.

### N.7 The byte-anchored negative — what EAC does NOT collect

`BAN_PIPELINE_WALKTHROUGH.md` §1.8 enumerates. Zero plaintext matches in the
pinned sample for:
- `SMBIOS`, `RSMB`, `SystemFirmwareTable`, `EnumSystemFirmwareTables`,
  `GetSystemFirmwareTable`
- `Enum\PCI\`, `Enum\USB\`, `PCI\VEN_`, `USB\VID_`
- `PhysicalDrive`, `IOCTL_STORAGE_QUERY_PROPERTY (0x2D1400)`,
  `IOCTL_DISK_GET_DRIVE_GEOMETRY (0x70000)`
- Direct `0xCF8/0xCFC` port I/O

The primitive exists — svc dyn-resolves `GetProcAddress(ntdll,
"NtQuerySystemInformation")` at `0x432004..0x432031` — and the
`SystemFirmwareTableInformation` class (76) is a trivial argument to it. But
**static evidence of actual use is absent**. `[inf]` capability only.

### N.8 The ban-check flow summarized

```
                  [svc-only cadence]       [game-tied cadence]
                          │                        │
   HWID identity ─────────┴── aggregated at ───────┴── POST to DataRouter
                                 session open
                                      │
                                      ▼
                            Server-side identity tuple:
                            (account_id, hwid_composite, session_id)
                                      │
                                      ├── match → clean record → continue
                                      │
                                      ├── match → banned record → reject
                                      │       at auth OR at RegisterClient
                                      │
                                      └── new detection → score accumulates
                                              │
                                              ▼
                                       threshold hit →
                                       ActionRequired dispatched
                                       (reason 6/7/10)
```

EAC asks the server "is this cheating?" every event. EAC asks the server
"is this account/HWID banned?" **implicitly, via session creation**. The
first explicit client-side check for a prior ban is the response to the
client's own `BeginSession` / the server's `RegisterClient`.

`BAN_PIPELINE_WALKTHROUGH.md` covers the vertical trace and the detection
half; this section covers the delivery half.

---

## §O — Timeout and heartbeat table (consolidated)

| Edge / State | Entity | Timeout | Source |
|---|---|---|---|
| `§A → §B` | Launcher spawn | None | — |
| `§B.1` | Semaphore acquire | Instantaneous | `[byte]` launcher |
| `§B.4` | CDN HTTP GET | libcurl default (`CURLOPT_TIMEOUT` not byte-pinned; practical ~30-60s) | `[inf]` |
| `§B.9` | Wait on `Global\EOSEventBin` | No byte-pinned bound; log fallback `error_service_update_timeout` | `[inf]` |
| `§C` | Service start | 30s SCM default | `[ext]` Windows SCM |
| `§D` | EOSSDK dlopen | None | — |
| `§E` | `BeginSession` | None client-side | — |
| `§F` | `RegisterClient` round-trip | Server-side matchmaking window (policy) | `[ext]` |
| `§G` | PollStatus game-loop cadence | Game-tick (~16 ms) | `[inf]` |
| `§G` | svc telemetry batch drain | periodic worker `0x4253C0` cadence, not byte-pinned | `[inf]` |
| `§G` | Server heartbeat timeout | multi-minute silence → reason 5 `HeartbeatTimeout` | `[ext]` |
| `§H` | Detection → callback dispatch | sub-second | `[observed]` cheat-dev lit |
| `§I` | Kick teardown window | 50 ms – 5 s | `[inf]` |
| `§J` | Lobby heartbeat | continues at reduced cadence | `[inf]` |
| `§K` | Game exit → launcher exit | `WaitForGameProcessExit` blocking | `[byte]` log |
| `§L` | Service stop | 30s SCM default | `[ext]` |

---

## §P — Transition matrix (nominal + failure)

Columns: from-state. Rows: to-state. Cell: edge trigger or N/A.

|         | A       | B       | C       | D       | E       | F       | G       | H       | I       | J       | K       | L       |
|---------|---------|---------|---------|---------|---------|---------|---------|---------|---------|---------|---------|---------|
| **A**   | —       | launcher exits (fail or clean) | svc exits | game exits before loading EOSSDK | game exits during init | match never joins | game exits | — | — | — | launcher exits | service stopped |
| **B**   | launcher spawn | — | — | — | — | — | — | — | — | — | — | — |
| **C**   | — | service not running | — | — | — | — | — | — | — | — | — | — |
| **D**   | — | service running + game spawn | — | — | — | — | — | — | — | — | — | — |
| **E**   | — | — | — | EOSSDK loaded + GetAntiCheatClientInterface | — | — | — | — | — | — | — | — |
| **F**   | — | — | — | — | BeginSession success | — | match rejoined | — | — | lobby→match | — | — |
| **G**   | — | — | — | — | — | RegisterClient OK | — | — | — | — | — | — |
| **H**   | — | — | — | — | — | — | Detection flag set | — | — | — | — | — |
| **I**   | — | — | — | — | — | — | — | ActionRequired dispatched | — | — | — | — |
| **J**   | — | — | — | — | — | — | nominal match end | — | kick teardown complete | — | — | — |
| **K**   | — | — | — | — | — | — | — | — | — | user exit from lobby | — | — |
| **L**   | — | — | — | — | — | — | — | — | — | — | SCM stop or uninstall | — |

Diagonal is `—` (same-state is not a transition).

Failure forks:
- `§B → §A`: any of 62 `error_*` keys fires → launcher prints status + exits.
- `§C → §A`: svc init fails at `0x424350` (`test al, al` at `0x42b720` jumps
  to `0x42b86b` bail path) → svc exits without calling `Run()`.
- `§E → §K`: `BeginSession` returns `EOS_InvalidParameters` (0xa) → game
  path depends on game's own error handling; typically shows Launch Error
  dialog and exits.
- `§F → §K`: `RegisterClient` fails → server returns reason 2/3/4; game
  shows matchmaking failure.
- `§G → §H`: detection flag set → always transitions to §H.
- `§H → §K`: deferred verdict path — no immediate kick, but §K fires at
  next explicit user exit with no §I in between.
- `§I → §J → §K`: nominal violation path: kick (reason 6/7/10) → match-end
  → game-exit.

---

## §Q — Gaps / open work

Each gap names what is missing, the dossier where it belongs, and the
dynamic step that would close it.

1. **Pipe name** — svc creates named pipe(s) consumed by the 6 reader
   functions, but the pipe name is not byte-pinned (not in svc .rdata). ETW
   `Microsoft-Windows-NamedPipe` tracing during `§C` would surface it.
   `[dyn]`

2. **Driver flag struct offset** — the byte written when a kernel scan rule
   fires is inside the VMP exec blob at `0x14038d000`. VMP devirt or
   kernel-side dynamic trace with the filter attached would recover it.
   `[dyn/VMP]`

3. **ErrRpt_\* writer VAs** — adll reader cluster `0x18007ee81` is the
   consumer; the writer call-site is not statically visible. Likely path:
   writer sits behind VMP in svc or in runtime-generated code (bdll's
   `NtSetValueKey` syscall emit sites are candidates). `[gap]`

4. **AttestationKey writer VA** — reader at `0x432c2f`; only two direct
   `RegSetValueExW` sites exist in svc, neither writes `AttestationKey`.
   `[gap]`

5. **svc pipe-reader → dispatcher causal join** — `SVC_PIPE_READERS_DEEP.md`
   proves zero depth-3 chain from any reader to the dispatcher. The actual
   hand-off is depth >3 or register-based. ETW trace + stack-walker during
   a known event emission would pin the path. `[dyn]`

6. **DeviceIoControl → svc receive binding** — `39_telemetry_channel.md`:
   `DeviceIoControl` is absent from svc IAT and strings. The driver →
   svc receive path is `[inf]` only. ETW `Microsoft-Windows-Kernel-File`
   + kernel IRP tracing would close it. `[dyn]`

7. **Session nonce format** — `BeginSession` allocates a session nonce used
   as AES-GCM session key material. Nonce format and derivation path not
   byte-recoverable (`sha256//` pin strings absent means the cryptographic
   constants are also obfuscated). `[dyn/mem-dump]`

8. **PollStatus return shape** — `EOS_EAntiCheatCommonClientActionReason`
   enum values are documented in public EOS SDK headers (11 values,
   `[ext]`) but not byte-carved from the pinned SDK. Enum 0xa only
   byte-pinned via `UnprotectMessage` invalid branch at `0x180e75eb7`.
   `[byte: 1/11]`

9. **b.dll → svc shared-memory layout** — the structure of the record
   b.dll writes into the shared section before signaling
   `Global\EAC_EOSEventGame` is not byte-anchored. Likely a tagged union
   keyed by case-id (the byte at offset 0 that the pipe readers switch on).
   `[dyn]`

10. **Launcher-only direct IOCTLs** — `EAC_IPC_ARCHITECTURE_CRACKED.md`
    establishes that the launcher sends IOCTLs directly to the driver, but
    which IoControlCodes it sends (and in what order) is not statically
    carved. Likely subset of the 15 enumerated in `§G`.
    `[dyn]`

11. **TLS pinning pinset** — `TLS_PIN_HARNESS.md` proves service.exe and
    Setup.exe are dead-pin (the pin pointer is always NULL). b.dll has
    zero `sha256//` strings. But b.dll uses WinHTTP/WinINET under the hood
    in some paths (mitmproxy capture established the worker flow).
    The exact TLS trust decision path in b.dll is not byte-anchored.
    `[byte: negative on sha256//]` `[gap on b.dll TLS decision]`

12. **svc main-loop cadence** — periodic worker `0x4253C0` is known; its
    sleep interval and wake triggers are not byte-pinned. `[inf]` only.

13. **Server-side `AddNotifyClientActionRequired` dispatch path on client** —
    client-side receive of the kick message goes through `ReceiveMessageFromServer`
    (slot `0xa0`); the handler that invokes the `AddNotify*` callback is
    inside EOSSDK + b.dll runtime glue. No byte-anchored dispatch trace.
    `[gap]`

14. **Session-end telemetry suppression** — if a player is kicked via §I,
    does the client get a chance to emit `AntiCheat.Warning.AbnormalShutdown`
    (case 9) before exit? Varies by exit-path speed. `[dyn]`

15. **CDN manifest format** — the `{productid}/{deploymentid}/{system}` URL
    structure is byte-pinned, but the response body format (manifest JSON?
    binary blob with signed header?) is not. `[dyn]`

---

## §R — Cross-references

| Topic | Document |
|---|---|
| Vertical trace: kernel scan → user-visible error | `BAN_PIPELINE_WALKTHROUGH.md` |
| Master component dossier (all 25 sections) | `FORTNITE_EAC_COMPLETE.md` |
| svc singleton + service skeleton | `source_mds/SVC_SERVICE_BODY_SINGLETON.md` |
| svc main-loop pipeline | `source_mds/SVC_MAINLOOP_PIPELINE_SEMANTICS.md` |
| svc pipe readers (6 fns) | `source_mds/SVC_PIPE_READERS_DEEP.md` |
| svc pipe queue decoupling | `source_mds/SVC_PIPE_QUEUE_GLOBAL.md` |
| svc service-control call sites | `source_mds/SVC_SERVICE_CONTROL_CALLSITES.md` |
| svc main-loop 27 helpers | `source_mds/SVC_MAIN_LOOP_27_HELPERS.md` |
| svc watchdog pattern | `source_mds/SVC_WATCHDOG_PATTERN.md` |
| svc TPM crypto disasm | `source_mds/SVC_TPM_SERVICE_CRYPTO_DISASM.md` |
| svc CRT startup | `source_mds/SVC_CRT_STARTUP_DISASM.md` |
| svc error-report composer | `source_mds/SVC_ERROR_REPORT_STATE.md` |
| Named-object inventory (byte-verified) | `source_mds/EAC_IPC_ARCHITECTURE_CRACKED.md` |
| Usermode stub IPC dispatcher | `source_mds/EAC_USERMODE_STUB_IPC_DISPATCHER.md` |
| Game-side IPC (meta2) | `source_mds/META2_GAME_SIDE_IPC_DOSSIER.md` |
| Launcher pipeline | `source_mds/36_launcher_and_easy_services.md` |
| Launcher log timeline (live) | `source_mds/LIVE_LAUNCHER_LOG_SESSION_TIMELINE.md` |
| Launcher log catalog | `source_mds/ANTICHEATLAUNCHER_LOG_CATALOG.md` |
| Launcher strings + 62 error keys | `source_mds/48_launcher_strings_and_errors.md` |
| Telemetry channel | `source_mds/39_telemetry_channel.md` |
| Telemetry endpoints | `source_mds/SVC_TELEMETRY_ENDPOINTS.md` |
| EOS SDK touchpoints (shape + purpose) | `source_mds/37_eos_sdk_touchpoints.md` |
| EOS SDK full export walk (VAs + slots) | `source_mds/47_eossdk_full_export_walk.md` |
| Backend verdict pipeline | `source_mds/40_backend_verdict_pipeline.md` |
| Ban taxonomy (`EOS_EAntiCheatCommonClientActionReason`) | `source_mds/41_ban_taxonomy.md` |
| HWID fingerprinting | `source_mds/42_hwid_fingerprinting.md` |
| Full IOCTL walk | `source_mds/27_ioctl_handlers_full_walk.md` |
| Adll named-object probes | `ADLL_NAMEDOBJ_INVENTORY.md` |
| TLS pin dead-check | `TLS_PIN_HARNESS.md` |
| Response faker POC | `pocs/eac-blinder-integrated/response_faker.c` + README |
| EAC emulator POC (b.dll) | `pocs/eac-emu-stub/` |
| Fake-service POC skeleton | `pocs/eac-service-emu/` |
| Launcher wrapper POC (a.dll replacement) | `pocs/eac-launcher-wrapper/` |
| Live-session dynamic forensic sweep | `source_mds/LIVE_SESSION_DYNAMIC_FORENSIC_SWEEP_20261206.md` |
| Live-session ETW analysis | `source_mds/LIVE_SESSION_ETW_ANALYSIS_20261206.md` |
| Live service process state | `source_mds/LIVE_SERVICE_PROCESS_STATE.md` |
| Live service SDDL + registry | `source_mds/LIVE_SERVICE_SDDL_AND_REG.md` |

---

## §S — Appendix: exact VAs cited in this document

Deduplicated, sorted. Every VA cited above is one of:

**EasyAntiCheat_EOS.sys** (driver, ImageBase 0x140000000):
- `0x140272010` — CPUID 0 vendor read site (6 collectors, driver copy)
- `0x140272029` — CPUID 1 feature read site
- `0x140272206` — XGETBV / XCR0 read
- `0x140272255` — CPUID 7/0, 7/1 reads
- `0x14030xxxx` — driver scan-rule call-site cluster
- `0x14031CB30` — sparse jump table (115 signed-i32 entries)
- `0x14031d40a` — cert-store enum format string
- `0x14038773e` — SGDT timing bracket start
- `0x140387741` — RDTSC timing bracket end
- `0x140385232` — rdmsr `IA32_X2APIC_LVT_PMI` site 1
- `0x140389e16` — rdmsr `IA32_X2APIC_LVT_PMI` site 2
- `0x14038d000` — VMP exec blob base (42 MB)
- `0x14041722a` — module-sig override format string
- `0x1400577E6` (via launcher/svc mapping) — IOCTL `0x22E04B` handler
- `0x14046acc0` — Wine allow_unsigned_module CreateFileW
- `0x1400C78xx..0x1400CA0C5` — VM opcode handlers
- `0x1400C74A3`, `0x1400C79C0`, `0x1400CAEC2`, `0x1400CB391`, `0x1400CB637`,
  `0x1400CC32F`, `0x1400CC729`, `0x1400CD26C`, `0x1400CD4FA`, `0x1400CD89E`,
  `0x1400CDD2E`, `0x1400CE12D`, `0x1400CE405` — IOCTL handlers
- `0x1400877C5` — top-level IOCTL dispatcher

**EasyAntiCheat_EOS.exe** (svc, ImageBase 0x400000, I386):
- `0x407a00` — error-report state loader
- `0x407aea` — HKLM\Software\EasyAntiCheat_EOS writer 1
- `0x40a9c0` — vector composer (0x50-byte records)
- `0x413440` — event-emit dispatcher (24 cases)
- `0x413497` — case 13 emitter (`DriverInitResult`)
- `0x4134e6` — case 7 emitter (`GameTerminationAbnormal`)
- `0x413523` — case 19 emitter (`Theia`)
- `0x41356b` — case 4 emitter (`GameApplicationError`)
- `0x41359d` — case 16 emitter (`DriverUnloadDuration`)
- `0x4135da` — case 22 emitter (`SandboxProcess`)
- `0x41360e` — case 10 emitter (`Launch`)
- `0x413636` — case 1 emitter (`Bugcheck`)
- `0x41364d` — case 3 emitter (`GameTrust`)
- `0x413664` — case 2 emitter (`BugcheckDetailed`)
- `0x413683` — case 12 emitter (`ValidateError`)
- `0x41369a` — case 18 emitter (`NetworkProtocol`)
- `0x4136b1` — case 15 emitter (`DriverInitTime`)
- `0x4136c8` — case 21 emitter (`SandboxEventInfoFile`)
- `0x4136ea` — case 0 emitter (`TestValue`)
- `0x413701` — case 11 emitter (`BadOSVersion`)
- `0x413718` — case 17 emitter (`GameException`)
- `0x41372f` — case 14 emitter (`ServiceUpdateFailed`)
- `0x413751` — case 20 emitter (`SandboxInfo`)
- `0x413765` — case 6 emitter (`ChunkFailure`)
- `0x413779` — case 9 emitter (`AbnormalShutdown`)
- `0x413798` — **case 5 emitter (`IntegrityViolation`)**
- `0x4137b7` — case 8 emitter (`GameHardError`)
- `0x4137cb` — default case emitter (`Undefined`)
- `0x41f421` — `RegDeleteValueW` on PlatformQuoteKeys (TPM delete)
- `0x41f47f` — `RegCloseKey`
- `0x4127d7` — OS build registry read
- `0x424120` — singleton string-field init (writes +0x20..+0x54)
- `0x4241e0` — singleton state-reader (reads +0..+0x1c)
- `0x424350` — singleton init method (ServiceMain-invoked, writes +0..+0x18)
- `0x424500` — singleton method reading `+0xc`
- `0x424520` — Teardown() method
- `0x425292` / `0x425300` — TPM OpaqueKeyBlob write sites
- `0x425570` — Run() main dispatcher (0x5f0-byte stack frame)
- `0x4253C0` — periodic worker
- `0x425570` — Run() body start
- `0x42557f` — `mov esi, esp` aliasing
- `0x4267a8` — dispatcher call inside consumer wrapper
- `0x428b8f` — Attestation reg write
- `0x42b650` — ServiceMain entry
- `0x42b715` — `mov ecx, 0x4d45e0; call 0x424350`
- `0x42b720` — `test al, al; je 0x42b86b`
- `0x42b728` — `mov [0x4d4674], 4`
- `0x42b76b` — `mov ecx, 0x4d45e0; call 0x425570`
- `0x42b775` — `mov ecx, 0x4d45e0; call 0x424520`
- `0x42c430`, `0x42c48c` — singleton reader call sites
- `0x42c680`, `0x42c683`, `0x42c766` — reg writes
- `0x42d565`, `0x42d61d` — reg writes
- `0x432004..0x432031` — `NtQuerySystemInformation` dyn-resolve
- `0x432bc5` — Attestation reg write
- `0x432c69` — magic compare `0x1eac92f3`
- `0x432c2f` — `AttestationKey` reader
- `0x433c26` — `Tbsi_GetDeviceInfo` call gate
- `0x44c724` — CRT/string helper
- `0x4329c0`, `0x480940`, `0x496341`, `0x4968a1`, `0x4969f4`, `0x49a7f5` —
  pipe reader bodies
- `0x462875` — lone caller of `Curl_pin_peer_pubkey` (passes NULL)
- `0x4cc0f4` — `ReadFile` IAT
- `0x4cc218` — `RegisterServiceCtrlHandlerExW` IAT (0 direct callers)
- `0x4cc228` — `SetServiceStatus` IAT (0 direct callers)
- `0x4cc22c` — `StartServiceCtrlDispatcherW` IAT (0 direct callers)
- `0x4cc310` — `Tbsi_GetDeviceInfo` IAT
- `0x4d2340` — `__security_cookie`
- `0x4d45e0` — service-body singleton
- `0x4d4660` — broker handle global (service-status handle)
- `0x4d4674` — internal state global (set to 4 on SERVICE_RUNNING)
- `0x4d54c4` — pipe-reader shared counter

**EasyAntiCheat_EOS.dll** (b.dll, unpacked, ImageBase 0x180000000):
- `0x180092c72..0x180096383` — 28-entry driver blacklist cluster
- `0x18007ee81` — ErrRpt_\* reader cluster
- `0x18009bd6d..0x18009bea2` — 4 named-object probes
- `0x18009fe56` — SIDT bracket start
- `0x18009fe5e` — RDTSCP bracket end
- `0x1800c88b8` — CPUID 0 vendor (adll)
- `0x1800c88da` — CPUID 1 feat (adll)
- `0x1800c8981` — CPUID 7/0, 7/1 (adll)
- `0x1800c8991` — CPUID 0x24 (adll)
- `0x18022b994` — CPUID 0 vendor (bdll, XOR-compare)
- `0x18022b9ba` — CPUID 1 feat (bdll, mask 0xfff3ff0)
- `0x18022ba3c`, `0x18022ba61` — CPUID 7/0, 7/1 (bdll)
- `0x18022ba71` — CPUID 0x24 (bdll)

**EOSSDK-Win64-Shipping.dll** (ImageBase 0x180000000):
All 55 `EOS_AntiCheat*` export VAs (`0x180e74c00..0x180e76360`) per
`47_eossdk_full_export_walk.md` tables above.
- `0x1809d17a6` — CPUID 0 vendor (eossdk)
- `0x1809d1881` — CPUID 1 feat (eossdk)
- `0x1809d1801..0x1809d1835` — CPUID 0x80000002..4 (brand string)
- `0x180664149..0x180664eb6` — CPUID 0x80000001/5/8 (ext features)
- `0x1809eff5a` — MachineGuid reg read
- `0x180e75eb7` — `UnprotectMessage` invalid branch (returns `0xa`
  `EOS_InvalidParameters`)
- `0x181141aad`, `0x18113711d` — EOS install state reg reads
- `0x181714c58` — default-browser reg read
- `0x18171026c` — OS build reg read
- `0x181726aa0`, `0x181a58737` — `GetAdaptersAddresses` flags=`0x3e`

**FortniteClient-Win64-Shipping_EAC_EOS.exe** (launcher, ImageBase 0x140000000):
- `0x14001abdf` — OS build reg read
- `0x1400c5bdf`, `0x1400c6086`, `0x1400c6096` — CPUID 0x80000001/5/8
- `0x1400c5fd4` — CPUID 0 vendor
- `0x1400d0f50` — DS4Windows/InputMapper process scan
- `0x14001abdf` — OS build reg read
- `0x14011f5d2` — CPUID 1 feat
- `0x14011f654`, `0x14011f679` — CPUID 7/0, 7/1
- `0x140042be0` — gatekeeper for Certificates/base.cer
- `0x14021346b`, `0x1401a346b` — raw-input `RIDI_DEVICEINFO` reads
- `0x140214ca3` — HID feature `IOCTL_HID_GET_FEATURE` (`0xB0192`)
- `0x1402150e5` — `SetupDiEnumDeviceInfo`
- `0x140215047`, `0x140215427` — `SetupDiEnumDeviceInterfaces`
- `0x14021507c`, `0x1402150b2` — `SetupDiGetDeviceInterfaceDetailA`

---

*Byte-anchors verified as of 2026-12-07. Dynamic observations beyond the §Q
gap list: see the `LIVE_SESSION_*` family in `source_mds/`.*
