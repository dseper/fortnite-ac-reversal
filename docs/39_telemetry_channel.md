---
title: Telemetry Channel
layer: network
status: final
last_updated: 2026-12-21
---

# Telemetry Channel

## Overview

All EAC client-side findings leave the machine as **HTTPS JSON events**
sent by the 32-bit service (`EasyAntiCheat_EOS.exe`) to Epic's DataRouter
telemetry ingestion. The channel is byte-verified end to end at the string
level: endpoints, query parameters, User-Agent, content type, and schema
keys are all present in svc `.rdata`. Source dossiers:
`SVC_TELEMETRY_ENDPOINTS.md`, `SVC_TELEMETRY_SENDER.md`,
`SVC_STATICALLY_LINKED_LIBCURL.md`, `SVC_LIBCURL_PIN_ANALYSIS.md`,
`ARCHITECTURAL_FACTS.md` §4. All claims **[byte]** unless marked.

## Internals

### Endpoints **[byte]**

Two plaintext endpoints in svc:

| # | URL (query elided) | AppID | UploadType |
|---|---|---|---|
| 1 | `https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data` | `EOSSDK.AntiCheatExt.Service` | `sdkevents` |
| 2 | `https://datarouter.ol.epicgames.com/datarouter/api/v1/public/data` | `easyanticheat` | `eteventstream` |

Common query parameters (byte-verified): `AppVersion=1.0.0`,
`AppEnvironment=Production`, `SessionId=<session>`.

Endpoint 1 is the EOS-SDK-style DataRouter route; endpoint 2 is the legacy
classic-EAC DataRouter route. The launcher binary carries the same two
endpoint families with `AppID=EOSSDK.AntiCheatExt` (launcher) plus
`&SessionId=` composition — launcher and service both report.
**[byte]** (`LAUNCHER_STRINGS.md`)

The other `http://` URLs in svc are DigiCert CRL/OCSP URIs inside
Authenticode blobs — not operational. **[byte]**

### Transport **[byte]**

- **HTTP stack**: statically linked **libcurl** + **Schannel** (Windows
  native TLS), 35 Winsock functions cataloged (`SVC_WINSOCK_FNS_DISASM.md`).
- **Headers**: `User-Agent: Service/1.5.9` (svc version string; also seen
  as `Easy Anti-Cheat EOS/1.0.0`), `Content-Type: application/json`.
- **Certificate pinning**: static dead code in the service EXE and in
  `EasyAntiCheat_EOS_Setup.exe`. `sha256//` pin strings are absent from
  `.rdata`, and `Curl_pin_peer_pubkey` is reached with a NULL
  `pinnedpubkey` on every reachable call, so it returns `CURLE_OK`
  immediately. The remaining barrier to an interception proxy is the
  Windows cert store (the root must be in `LocalMachine\Root` for the
  LocalSystem service) plus proxy routing. **[byte]**
  (`research/TLS_PIN_HARNESS.md`; supersedes the earlier
  "pinning is architecturally sound" note from `SVC_LIBCURL_PIN_ANALYSIS.md`).
  `a.dll` (worker) not audited for a pin; its HTTP stack is not libcurl.

### Event schema **[byte]**

JSON payloads with byte-verified keys including:

- `entId` — entity/session identifier
- `"OSName"`, `"OSVer"`, `"BuildId"` — host identity
- 24 `AntiCheat.*` event names (count anchored in
  `FMIX64_PREIMAGES_RECOVERED.md`; `DETECTION_CATEGORY_TO_EVENT.md` maps
  detection categories to event names; trigger→event resolution in
  `SVC_EVENT_TRIGGER_FULL_MAP.md`)

The launcher-side telemetry adds `.Launcher&SessionId=` scoping
(`LAUNCHER_STRINGS.md`). **[byte]**

### Framing, nonces, batching — what's proven vs. inferred

| Property | Status |
|---|---|
| JSON event bodies to DataRouter | **[byte]** (schema keys + content type) |
| Two-route split (sdkevents vs eteventstream) | **[byte]** |
| Per-session correlation via `SessionId` + `entId` | **[byte]** (keys) |
| Exact framing/batching window, retry policy | **[inf]** — svc main-loop workers (`SVC_MAIN_LOOP_27_HELPERS.md`, periodic worker `0x4253C0`) drain queued results; precise batch sizes/timers not statically carved |
| Cryptographic nonces inside payloads | **[inf]** — svc carries ncrypt/TPM attestation machinery (`SVC_TPM_MANUAL_WALKTHROUGH.md`); binding of attestation output into telemetry fields is architecturally indicated, not field-carved |

### Crash/exit path

Service loader `0x407A00` reads 14 `ErrRpt_GameCrash*` values (ProductId, PID,
create/exit time, exit status, Info01, and Info07..14) plus 11 other
`ErrRpt_*` values from `HKLM\Software\EasyAntiCheat_EOS`. Their exact offsets,
types, validity gates, and composer handoff pass 100/100 checks in
`SVC_ERROR_REPORT_STATE.md`. The writer, write timing, and upload of each field
remain unverified; persistence is proven, but “written on game exit then
uploaded” is not.

### Driver → svc → cloud boundary

The driver exposes `\Device\EasyAntiCheat_EOS` with 15 IOCTL-class handlers,
and svc separately contains the DataRouter event path. A driver-result → svc
receive → event → POST causal join has **not** been recovered. `0x425570` is a
ServiceMain event processor, not a proven IOCTL receiver. Treat the end-to-end
chain as **[inf]**, not byte-proven; see `SVC_EVENT_ID_MAP_CURRENT.md` and
`SVC_ERROR_REPORT_STATE.md`.

## Launcher-side telemetry keys

The service's POST schema is one of three telemetry paths out of
the client. The launcher component writes to the same datarouter
endpoints with its own schema keys —
`AntiCheat.Info.BootstrapperResult`,
`AntiCheat.Info.BootstrapperInitPerf`,
`AntiCheat.Info.BootstrapperDownloadPerf`, and
`AntiCheat.Info.BootstrapperGameWindowVisibilityCheckDuration` —
carrying the 62 `launcher_error.error_*` keys as `LaunchResult`
values. Full enumeration lives in
[`./48_launcher_strings_and_errors.md`](./48_launcher_strings_and_errors.md).

Full 15-handler IOCTL semantics live in
[`./27_ioctl_handlers_full_walk.md`](./27_ioctl_handlers_full_walk.md).

## Issue #4 — how hardware IDs, detections and module hashes reach Epic

One channel carries all three. The 32-bit `EasyAntiCheat_EOS` service
(LocalSystem) builds the event body, the agent DLL's baked zstd dictionary
compresses it, and libcurl/Schannel POSTs it to DataRouter (§Endpoints).
Each class of data is a TLV tag inside the body (tag map: doc 30 Part 12):

| Asked | Carrier | Detail | Anchor |
|---|---|---|---|
| Hardware IDs | TLV `0x0080` environmental fingerprint | SMBIOS fields, disk hash, MAC hashes, GPU LUID, machine GUID, TPM EK hash, Windows product id | doc 30 Part 12; doc 42 |
| Module hashes | TLV `0x0020` module info | path + hash + base + size + Authenticode signer thumbprint | doc 30 Part 12 |
| Detections | 24 `AntiCheat.*` events, severity 0–3 | 13 Error, 4 Warning, 6 Info, 1 Generic. `GameTrust`, `IntegrityViolation`, `ValidateError` correlate to enforcement; `Theia` is self-health | §Event schema; doc 30 Part 11, Part 13 |
| Environment records | TLV `0x0021` VAD, `0x0022` thread, `0x0040` window, `0x0050` driver, `0x0060` screenshot, `0x0070` input, `0x0090` input-driver chain, `0x00A0` kernel callback dump | per-item records | doc 30 Part 12 |

- **Hardware is read kernel-side, not via usermode APIs.** Disk serial via
  `IOCTL_ATA_PASS_THROUGH` (ATA IDENTIFY); MAC via
  `IOCTL_NDIS_QUERY_GLOBAL_STATS` + `OID_802_3_PERMANENT_ADDRESS`; volume
  extents via `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` and
  `IOCTL_STORAGE_QUERY_PROPERTY`; `IoGetDeviceProperty`
  `DEVPKEY_Device_InstanceId`; a raw `HKLM\SYSTEM\CurrentControlSet\Enum\PCI`
  walk; TPM via `Tbsi_Context_Create` / `Tbsi_GetDeviceInfo` /
  `Tbsip_Submit_Command` (doc 42; doc 51).
- **Body format**: 12-byte header (`u16 version, u16 flags, u32 bodyLen,
  u8 msgType, u8 severity, u16 reserved`) then zstd-compressed TLV
  (`u16 tag, u16 len, value[len]`) with a shared ~8 KB dictionary baked
  into the agent DLL (zstd magic `28 B5 2F FD` at agent offset
  `0x233B87`). Doc 30 Part 7.6, Part 10; `original/fortnite_anticheat_reversed_internals.txt`.
- **JSON view**: `{"Events":[{EventName,Source,BuildTime,ProductId,
  SandboxId,DeploymentId,OSName,OSVer,BuildId}]}` — one event object per
  element of the `Events` array.
- **Third-party lead only**: a 184-byte packet with a trailing 64-byte
  ECDSA P-256 signature was reported for an older driver sample (doc 51,
  section 1). Not re-anchored on the Dec pin.

## Detection Vectors

The channel itself is a detection asset:

- **Absence signaling** — a client that stops emitting expected event
  cadence mid-session is itself a signal (heartbeat model; see
  [./40_backend_verdict_pipeline.md](./40_backend_verdict_pipeline.md)).
  **[ext]**
- **TLS trust floor** — the libcurl pin check is dead code in the service
  and Setup EXEs (§Transport), so the real floor is the Windows cert
  store: a proxy root must be trusted in `LocalMachine\Root` for the
  LocalSystem service. The corpus keeps a local `remove_mitm.ps1`
  artifact from lab interception testing. **[byte]** (dead pin) /
  **[lab artifact]**
- **Tamper-evidence** — payload fields carry the attested host state
  (OS/BuildId + TPM-backed identity), so replaying canned events desyncs
  from the live attestation. **[inf]**

## Known Bypass Surface (historical/public)

Conceptual only:

- **Firewall/hosts-file blocking of DataRouter** — blocks telemetry but the
  game session degrades: public reports describe kick-on-telemetry-loss
  behavior for EAC titles; at minimum the backend loses heartbeat, which
  is itself actionable. **[ext]**
- **MITM with a forced-trust root** — the classic lab approach (and the
  reason a `remove_mitm.ps1` exists in this corpus). No pin patch is
  needed: the libcurl pin is dead code in the service and Setup EXEs
  (`research/TLS_PIN_HARNESS.md`), so a root in `LocalMachine\Root` plus
  proxy routing is the whole requirement. **[byte]** (dead pin)
  **[ext]** (history)
- **Event replay/spoofing** — replaying prior "clean" traffic; answered by
  session-correlated fields and attestation binding. **[inf/ext]**
- **Selective suppression** — dropping only incriminating event types;
  schema drift vs. expected per-session event census is server-side
  detectable. **[ext]**

## References

- Local corpus (byte-verified): `SVC_TELEMETRY_ENDPOINTS.md`,
  `SVC_TELEMETRY_SENDER.md`, `SVC_STATICALLY_LINKED_LIBCURL.md`,
  `SVC_LIBCURL_PIN_ANALYSIS.md`, `SVC_WINSOCK_FNS_DISASM.md`,
  `DETECTION_CATEGORY_TO_EVENT.md`, `ARCHITECTURAL_FACTS.md` §4/§10,
  `LAUNCHER_STRINGS.md`
- Pin dead-code audit: [`../research/TLS_PIN_HARNESS.md`](../research/TLS_PIN_HARNESS.md)
  (service.exe + Setup.exe; supersedes the pinning note in `SVC_LIBCURL_PIN_ANALYSIS.md`)
- Body / tag map: [`./30_usermode_module_layout.md`](./30_usermode_module_layout.md) Part 7.6, Part 10–14;
  [`./51_eac_eos_binary_internals_fresh_reversal.md`](./51_eac_eos_binary_internals_fresh_reversal.md) (third-party 184-byte packet lead)
- Cross-links: [./36_launcher_and_easy_services.md](./36_launcher_and_easy_services.md),
  [./40_backend_verdict_pipeline.md](./40_backend_verdict_pipeline.md),
  [./21_ioctl_surface.md](./21_ioctl_surface.md),
  [./42_hwid_fingerprinting.md](./42_hwid_fingerprinting.md)
- Epic DataRouter (public, developer-facing telemetry API):
  <https://dev.epicgames.com/docs/> (telemetry/analytics sections)
