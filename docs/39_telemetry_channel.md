---
title: Telemetry Channel
layer: network
status: final
last_updated: 2026-12-05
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
- **Certificate pinning**: libcurl supports `CURLOPT_PINNEDPUBLICKEY`;
  `sha256//` pin strings are **not** present in plaintext — either
  string-obfuscated or computed at runtime. Pinning claim is
  architecturally sound, pin values not statically extractable.
  **[byte: negative]** (`ARCHITECTURAL_FACTS.md` §4,
  `SVC_LIBCURL_PIN_ANALYSIS.md`)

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

## Detection Vectors

The channel itself is a detection asset:

- **Absence signaling** — a client that stops emitting expected event
  cadence mid-session is itself a signal (heartbeat model; see
  [./40_backend_verdict_pipeline.md](./40_backend_verdict_pipeline.md)).
  **[ext]**
- **TLS interception resistance** — Schannel + pinning defeats casual
  MITM proxies; the corpus even contains a local `remove_mitm.ps1`
  artifact from lab interception testing. **[byte]** (pinning support) /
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
  reason a `remove_mitm.ps1` exists in this corpus); pinning forces the
  analyst to patch pin checks rather than just add a CA. **[byte]** (pin
  support) **[ext]** (history)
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
- Cross-links: [./36_launcher_and_easy_services.md](./36_launcher_and_easy_services.md),
  [./40_backend_verdict_pipeline.md](./40_backend_verdict_pipeline.md),
  [./21_ioctl_surface.md](./21_ioctl_surface.md),
  [./42_hwid_fingerprinting.md](./42_hwid_fingerprinting.md)
- Epic DataRouter (public, developer-facing telemetry API):
  <https://dev.epicgames.com/docs/> (telemetry/analytics sections)
