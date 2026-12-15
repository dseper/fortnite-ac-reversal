---
title: Launcher and EasyAntiCheat Services
layer: user
status: final
last_updated: 2026-12-05
---

# Launcher and EasyAntiCheat Services

## Overview

Fortnite's EAC bootstrap has two halves: the **game-side launcher**
(`FortniteClient-Win64-Shipping_EAC_EOS.exe`, x64, 5,210,040 bytes,
SHA-256 `ece78de48adf5793902f312ea520822530120c2ab240e016531daab21024283b`)
and the **system service** (`EasyAntiCheat_EOS.exe`, "svc", i386,
1,041,336 bytes, LocalSystem). This document covers the launch pipeline,
the service lifecycle, and the module-update channel. Source dossiers:
`LAUNCHER_STRINGS.md`, `DETECTION_module_sig_verify.md`,
`EAC_VERSION_TIMELINE_AND_INSTALLATION.md`,
`ANTICHEATLAUNCHER_LOG_CATALOG.md`, `SVC_MAIN_LOOP_27_HELPERS.md`,
`SVC_WATCHDOG_PATTERN.md`. All claims **[byte]** unless marked.

## Internals

### Launcher (`FortniteClient-Win64-Shipping_EAC_EOS.exe`)

Self-identifies as `Easy Anti-Cheat EOS Bootstrapper/2.0.0` (User-Agent
string) / `Bootstrapper/2.0.0`. **[byte]** (`LAUNCHER_STRINGS.md`)

Pipeline, from byte-verified strings and confirmed xrefs:

1. **Single instance** — named semaphore `EasyAntiCheatLauncherSemaphore`;
   error: *"Only a single instance of Easy Anti-Cheat launcher is allowed
   to run at any given time."* **[byte]**
2. **Settings parse** — reads `Settings.json` / `DefaultSettings.json`
   (game-side copies pinned in `fortnite_side/`); failure:
   *"Failed to parse the settings file with: 0x%X."* Contains EOS
   `"DeploymentId"` etc. **[byte]**
3. **Module acquisition** — CDN URL templates, product/deployment/system
   parameterized: **[byte]**
   - `https://modules-cdn.eac-gamedev.on.epicgames.com/modules/{{productid}}/{{deploymentid}}/{{system}}`
   - `https://modules-cdn.eac-prod.on.epicgames.com/modules/{{productid}}/{{deploymentid}}/{{system}}`
4. **Module signature verification** — mandatory, with a deliberate
   operator override path: format string
   `"Module signature verification failed but is being overridden by '%s'."`
   (`.rdata 0x41662a`, VA `0x14041722a`, xref-confirmed). Code-signature
   identity string:
   `~Code signature EasyAntiCheat OyEpic Games, Inc.# DigiCert Trusted Root G4`.
   **[byte]** (`DETECTION_module_sig_verify.md`)
5. **Service check/start** — ensures `EasyAntiCheat_EOS` service; failure
   surfaces: *"Failed at essential procedures, please run the system
   repair."* **[byte]**
6. **Game process creation** — *"Failed to create the game process: {0}"*,
   Wine path note *"Failed to locate the game binary (Wine)"*; success log
   *"Easy Anti-Cheat successfully loaded in-game"*; the launch handshake
   surfaces as `Easy Anti-Cheat Launch Info` / `Launch Error` dialogs and
   the `ANTICHEATLAUNCHER_LOG_CATALOG.md` log keys. **[byte]**
7. **Pre-flight gate** — the launcher's environment checks (debuggers,
   DSE, safe mode, Driver Verifier, DTrace, `.local` hijack, path
   properties) run before/at process creation; 62 byte-verified
   `launcher_error.error_*` keys enumerate the failure taxonomy
   (`EAC_COMPLETE_DETECTION_MAP.md`). The launcher also runs the active
   process scan for `DS4Windows.exe`/`InputMapper.exe`
   (fn `0x1400d0f50`). **[byte]**

### Service (`EasyAntiCheat_EOS.exe`, "svc")

- **Architecture**: 32-bit I386 deliberately brokering the 64-bit
  game-side pair and the 64-bit driver cross-architecture via named pipes +
  shared sections. **[byte]** (`CORRECTIONS_V3.md`)
- **Install root**: `C:\Program Files (x86)\EasyAntiCheat_EOS\`
  (`svc_inst` pin in `DETECTION_*` target tables).
- **Service identity**: `SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS`;
  installer verbs `install` / `uninstall` / `verify-and-install` / `repair`
  / `qa-factory-reset`. **[byte: strings]**
- **Runtime shape**: normal service IAT (245 imports, 215 reachable) + 56
  runtime-linking sites; main loop + 27 helpers, periodic worker
  `0x4253C0`, watchdog pattern, named events, SEH helpers
  (`SVC_MAIN_LOOP_27_HELPERS.md`, `SVC_WATCHDOG_PATTERN.md`,
  `SVC_IAT_BY_CATEGORY.md`). **[byte]**
- **Duties**: driver image delivery via the 96 MiB section
  `Global\EasyAntiCheat_EOSBin` (image at `+0x1C`); driver IOCTL session
  broker (`\Device\EasyAntiCheat_EOS`, 0x22E0xx code class — see
  [./21_ioctl_surface.md](./21_ioctl_surface.md)); TPM-backed attestation
  (tbs.dll + ncrypt.dll static imports; the only TPM2 command assembled
  in-process is `TPM2_EvictControl` (`0x120`) — quotes/certify/PCR work is
  delegated to the Microsoft Platform Crypto Provider via NCrypt, EK cert
  via `TpmCoreProvisioning!TpmRetrieveEkCertificate`;
  `DETECTION_tpm_attestation.md`); telemetry sender (see
  [./39_telemetry_channel.md](./39_telemetry_channel.md)). **[byte]**
- **Identity GUIDs** (EOS ProductId/SandboxId/DeploymentId/ClientId shape):
  `1f676c76-80e1-4239-95bb-83d0f6d0da78`,
  `35138b9a-5d96-4fbd-8e2d-a2440225f93a`,
  `4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38`,
  `e2011457-1546-43c5-a5fe-008deee3d3f0`. **[byte]**
  (`ARCHITECTURAL_FACTS.md` §5)
- **Persisted error-report state**: service loader `0x407A00` reads 14
  `ErrRpt_GameCrash*` values plus 11 other `ErrRpt_*` values; layout and
  composer handoff pass 100/100 checks (`SVC_ERROR_REPORT_STATE.md`). Writer,
  write timing, and per-field upload remain **[unverified]**.

### Update model

Modules are pulled per `{{productid}}/{{deploymentid}}/{{system}}` from the
CDN templates above and verified against the private **Anti-Cheat Integrity
CA11** chain before load; the embedded launcher certificate is pinned
(`embedded_launcher_cert.der`, `epic_games_cert.der` in the corpus).
Version behavior is tracked in `EAC_VERSION_TIMELINE_AND_INSTALLATION.md`.
**[byte]**

## Launcher error-key catalog

The launcher refuses to launch on 62 `launcher_error.error_*` keys.
The full catalog — every key mapped to its refusal condition and
detection vector, grouped into eight categories (kernel/env
integrity, driver/tool blacklist, game binary/path,
architecture/platform, launcher/process mgmt, CDN, crypto/signing,
resource/internal) — lives in
[`./48_launcher_strings_and_errors.md`](./48_launcher_strings_and_errors.md).

The launcher PE's `.rdata` also carries the two module-CDN endpoint
templates (`modules-cdn.eac-gamedev` dev vs `modules-cdn.eac-prod`
prod) and the telemetry schema keys
(`AntiCheat.Info.BootstrapperResult`, `BootstrapperInitPerf`,
`BootstrapperDownloadPerf`). See doc 48 for the byte-anchored list.

## Detection Vectors

- Pre-flight environment gates (62 `launcher_error.error_*` keys) — see
  [./32_process_environment_scans.md](./32_process_environment_scans.md). **[byte]**
- Module signature enforcement + private CA11 trust anchor. **[byte]**
- Single-instance and settings tamper errors. **[byte]**
- Process scan (DS4Windows/InputMapper) at launch time. **[byte]**
- Service tampering (stopped/removed service) surfaces through the
  launcher's "essential procedures" error and backend heartbeat absence
  ([./40_backend_verdict_pipeline.md](./40_backend_verdict_pipeline.md)). **[inf]**

## Known Bypass Surface (historical/public)

Conceptual only:

- **Settings/argument tampering** — modified `Settings.json` to alter
  launch parameters; answered by signature checks and backend-side config
  validation. **[ext]**
- **Module replacement between download and load** — answered by the CA11
  signature verification above; the override string is an operator/QA
  facility, not a user-reachable switch. **[byte]** (mechanism) **[ext]**
  (abuse history)
- **Service impersonation / fake-svc shims** — answered by pipe/session
  authentication (`0x22E04B` SESSION_AUTH, per-EPROCESS authorization at
  the driver; see [./21_ioctl_surface.md](./21_ioctl_surface.md)). **[inf]**
- **Blocking the CDN** — produces only a clean launch failure; not a
  bypass. **[ext]**

## References

- Local corpus (byte-verified): `LAUNCHER_STRINGS.md`,
  `DETECTION_module_sig_verify.md`,
  `EAC_VERSION_TIMELINE_AND_INSTALLATION.md`,
  `ANTICHEATLAUNCHER_LOG_CATALOG.md`, `SVC_MAIN_LOOP_27_HELPERS.md`,
  `SVC_WATCHDOG_PATTERN.md`, `SVC_TPM_MANUAL_WALKTHROUGH.md`,
  `ARCHITECTURAL_FACTS.md` §5/§10, `CORRECTIONS_V3.md`
- Cross-links: [./30_usermode_module_layout.md](./30_usermode_module_layout.md),
  [./37_eos_sdk_touchpoints.md](./37_eos_sdk_touchpoints.md),
  [./39_telemetry_channel.md](./39_telemetry_channel.md),
  [./21_ioctl_surface.md](./21_ioctl_surface.md),
  [./19_driver_signature_and_cert_chain.md](./19_driver_signature_and_cert_chain.md)
- Official EOS Anti-Cheat service docs:
  <https://dev.epicgames.com/docs/game-services/anti-cheat>


---

## Launcher spawn / inject / session-token chain


Thin bridge between the Fortnite launcher, the EAC service, the driver, and the game. Its job is to spawn the game with the EAC forwarder stub (`EasyAntiCheat_EOS_x64.dll` on disk) preloaded, open a named pipe for the agent, and forward messages. The real scanner (`b.dll`) is **not** the on-disk forwarder: it is decrypted from a service-held ciphertext blob and manual-mapped into the game process by the EAC service at runtime (`bdll` is unsigned, META10). See [04 — User-mode agent, Part 2](04-user-mode-agent.md) and Part 7.5.

> Naming: the pre-EOS architecture uses `EasyAntiCheat.exe` / `EasyAntiCheat_x64.dll`; current builds (2026-11-26 Fortnite client signing) ship `EasyAntiCheat_EOS.exe` / `EasyAntiCheat_EOS_x64.dll`. The user-mode service's internal PE name is `EAC_EOS.exe` (G016 — resolver fn 0x431F50, caller 0x424D5E). In this document `EasyAntiCheat_EOS_x64.dll` refers to the on-disk forwarder stub, not the real scanner.

> Launcher signing anomaly (META10): the launcher PE carries a **20d 18h delay** between its `TimeDateStamp` and its Authenticode timestamp — flagged, cause unknown. Current leaf cert is "Epic Games Inc." (THP `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`, NotBefore 2026-02-02, NotAfter 2029-02-01), issued by DigiCert G4 CodeSigning CA1, CAB-F EV policy OID `2.23.140.1.3`. The "EasyAntiCheat Oy" leaf does not cover this binary; it remains only on `EasyAntiCheat_EOS_Setup.exe` (expired 2026-10-29, Authenticode-timestamp-valid).

The launcher holds the session-token chain that authenticates the agent to the driver.

---

## argv parsing

[unverified against current corpus]

- `argv[1]` — session token. Short-lived signed blob issued by `FortniteLauncher.exe`. Reported to contain expected game executable hash, timestamp, nonce. Signing authority and exact layout are not byte-verified in the current corpus.
- `argv[2]` — path to the game exe.
- `argv[3]` — the game's own command line (passed through).

---

## Flow

```
wmain:
  1. OpenSCManager + OpenService + StartService("EasyAntiCheat_EOS")
     wait for SERVICE_RUNNING
     (SCM SDDL carries a non-default (A;;RPWPRC;;;WD) ACE granting
      Everyone SERVICE_START + SERVICE_STOP + READ_CONTROL — this is
      how the Epic Launcher starts the service with no UAC prompt.
      Service is WIN32_OWN_PROCESS, 32-bit (WOW64=0x14C), DEMAND_START,
      LocalSystem, PROTECTION_LEVEL=NONE — live.)
  2. CreateFile("\\.\EasyAntiCheat_EOS"), probe with HEARTBEAT
     (Device name byte-confirmed from usermode-stub IPC dispatcher
      at VA 0x180002902, G010.)
  3. CreateNamedPipe("\\.\pipe\EasyAntiCheat_<guid>", ...)
       message-mode, overlapped, REJECT_REMOTE_CLIENTS
       [unverified — community-level claim, not byte-anchored in current corpus]
  4. CreateProcess game in CREATE_SUSPENDED
  5. inject the EAC forwarder stub (EasyAntiCheat_EOS_x64.dll) via
       VirtualAllocEx + WriteProcessMemory + CreateRemoteThread
       thread start = LoadLibraryW, arg = remote wchar path
       (this is the forwarder only — the real scanner is NOT loaded here;
        the EAC service decrypts its ciphertext blob and manual-maps it
        into the game later, with no LDR entry — see 04 Part 2)
  6. ResumeThread on the game's main thread
  7. ConnectNamedPipe, wait for the agent to come up and HELLO
  8. run the pipe server loop until the game exits
```

### Current-build injection hedge

Current builds also carry a secondary injection path using `NtCreateThreadEx` with a slightly different attribute list, as a hedge against `CreateRemoteThread` being filtered by third-party endpoint products. Both paths resolve to the same semantic: load the **forwarder stub** (`EasyAntiCheat_EOS_x64.dll`) in the game process before resume. The real scanner never goes through `LoadLibrary` on either path — it is decrypted and manual-mapped by the service after injection (see [04 Part 2](04-user-mode-agent.md)), which is why DllMain-triggered thread-creation heuristics never fire on the scanner itself.

---

## Injection method and session-token handoff

The shipped injection is `LoadLibrary` via `CreateRemoteThread`; the trust anchor is the **session token handoff**, not the injection method.

The chain (community-reported model; exact crypto not byte-anchored in current corpus):

1. `FortniteLauncher.exe` signs a session token with an Epic key.
2. The token is passed via argv to `EasyAntiCheat_EOS.exe`.
3. `EasyAntiCheat_EOS.exe` appends it to the game's command line.
4. The game's main thread starts, the forwarder stub is injected, agent reads the token from `GetCommandLineW()`.
5. Agent presents the token back to the launcher's pipe server during `HELLO`.
6. Launcher validates the token against a pinned Epic pubkey.

Only the real agent inside the game can present a valid token: only `FortniteLauncher.exe` mints one, and tokens include a short-lived timestamp preventing replay. Injected code running alongside `EasyAntiCheat_EOS_x64.dll` cannot produce the signed token the agent needs to reach the driver. Without driver IOCTLs (the arbitrate channel `0x22E043` plus the 14 other METHOD_NEITHER codes in `0x22E007..0x22E06B`, G019), the agent cannot perform its own scans, producing a broken session the backend rejects.

---

## Pipe server loop

Once the pipe is up and the agent has `HELLO`'d:

- Read framed messages from the agent.
- Dispatch by opcode (see [05 — pipe protocol](05-pipe-protocol.md)).
- Forward telemetry messages over a second named pipe to the **EAC service** (`EasyAntiCheat_EOS.exe` / internal PE `EAC_EOS.exe`), which owns the outbound libcurl + mbedTLS socket to the backend (see [04 Part 7.5](04-user-mode-agent.md)). TLS 1.2 PRF-label constants are byte-verified in `a.dll` (G014), consistent with that TLS stack living inside the scanner / service process trust boundary — not in this launcher.
- Forward `RULES_UPDATE` / `REMOTE_MODULE_LOAD` push messages from the backend (relayed back through the service) down to the agent.

The launcher does not inspect pipe payloads semantically. It is a demuxer between the agent and the service pipe, and a watchdog on the agent (if `HEARTBEAT` goes stale, it reports). The outbound TLS 1.2 session lives in the service process, not in the launcher and not in the agent.

---

## The launcher's own self-integrity

The launcher checks its own `.text` on startup (same pattern as the agent and driver — driver minifilter registration byte-verified at `0x140311e00`, G009), and the on-disk forwarder (`EasyAntiCheat_EOS_x64.dll`) is validated before injection. The exact hash algorithm and where the reference digest is stored inside the launcher are not byte-pinned in the current corpus; the community-observed behavior is that **replacing `EasyAntiCheat_EOS_x64.dll` with a modified copy causes the launcher to refuse to launch the game**.

This check covers only the on-disk forwarder: the real scanner image never touches disk as a loadable file. It is manual-mapped by the service from a decrypted in-memory ciphertext blob (see [04 Part 7.5](04-user-mode-agent.md)), so its integrity is enforced by the service, not by this launcher hash-check. The ciphertext primitive is behind a VMProtect stub at `0x18221a000` in `a.dll`; the "AES Rcon at `0x1800f3ee0` / `0x1800f3f38`" claim is byte-refuted (those sites are power-of-2 / saturating bitmask tables, G014).

For interoperability research, the direct-launch path — running `FortniteClient-Win64-Shipping_EAC_EOS.exe` outside the EAC launcher — is documented in [13 — EAC emulation](13-eac-emulation.md).

---

**Next:** [04 — User-mode agent](04-user-mode-agent.md)
