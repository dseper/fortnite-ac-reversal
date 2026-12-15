---
title: EAC Server Protocol — Wire-Level Dossier
author: jhon2f
date: 2026-12-07
scope: Every byte that leaves the EAC-EOS client bound for an Epic server.
       URL catalog, headers, authentication, transport (libcurl + Schannel),
       CDN module fetch, Caldera RACP check-in, TLS pin posture, named-pipe
       IPC between launcher and agent, MITM feasibility.
inputs:
  - EasyAntiCheat_EOS.exe         (x86 service exe, 1 041 336 B)  [verified on disk]
  - EasyAntiCheat_EOS.dll         (x64 worker "b.dll", 24 245 760 B, string-encrypted)
  - EasyAntiCheat_EOS.sys         (x64 kernel driver, 46 171 808 B, VMP)
  - FortniteClient-Win64-Shipping_EAC_EOS.exe (x64 launcher stub, 5 210 040 B)
  - EOSSDK-Win64-Shipping.dll     (x64 EOS SDK, 47 839 632 B)
  - EasyAntiCheat.packed (1).dll  (x64 preflight "a.dll", 36 403 128 B, packed)
  - binaries/eac_config/{base.bin, base.cer, runtime.conf, settings.json}
  - EasyAntiCheat_EOS.exe.strings.txt (strings -a output, offset-prefixed)
  - recon/pass5/* (mitmproxy capture; 343 MiB flow file, 1620 flows, 810 Epic,
    62 unique Epic hosts)
  - TLS_PIN_HARNESS.md             (sibling dossier, byte-level pin proof)
  - external_research/eac-eos-fortnite-analysis-UC/docs/05_*.md (community)
evidence_tiers:
  - [byte]  statically verified — actual bytes shown or VA + grep token cited
  - [net]   observed on the wire (pass-5 mitmproxy capture, cleartext after
            MITM-CA install)
  - [inf]   inferred from byte evidence + a public contract; not observed
            directly
  - [ext]   from Epic public docs, SDK headers, or named community reversal
            thread; cited by URL where possible
  - [gap]   still open — not seen, not byte-anchored, not inferable
---

# EAC Server Protocol

## §0 One-line thesis

EAC-EOS speaks **three HTTPS tiers** to Epic infrastructure plus one
**AES-GCM named-pipe IPC** inside the box. Tiers: (1) a module-fetch CDN
(unauthenticated, keyless on-wire byte-chain transform); (2) a DataRouter
JSON telemetry fan-out with two parallel URL routes (SDK-shaped and
classic); (3) a Caldera RACP (Remote Anti-Cheat Protocol) check-in that
rides on top of EOS OAuth. All three ride **statically-linked libcurl +
Schannel** in the 32-bit service EXE and the x64 launcher stub; the
24 MB worker DLL (`b.dll`) uses a separate, non-pinned HTTP stack that
honors the Windows proxy chain. The TLS pin path `Curl_pin_peer_pubkey`
inside the service EXE is **statically dead** — the single caller
passes NULL; see `TLS_PIN_HARNESS.md` for the byte-level proof. The
practical MITM barrier is **cert-chain trust + proxy routing**, not pin
circumvention.

In-match live enforcement (kick/ban) does **not** ride HTTP — it's
wrapped by `EOS_AntiCheatClient_ProtectMessage` and travels over the
game's own channel (UE replication / EOS P2P). See §3.8.

---

## §1 Transport stack

### 1.1 HTTP library: statically linked libcurl + Schannel  `[byte]`

Service EXE (`EasyAntiCheat_EOS.exe`, x86) and launcher stub
(`FortniteClient-Win64-Shipping_EAC_EOS.exe`, x64) both carry the
canonical libcurl + Schannel string set. Re-verifiable in
`EasyAntiCheat_EOS.exe.strings.txt`:

```
line 3079  0x000bb6fb  curl_easy_setopt failed! Option: %i ErrCode: %i ErrStr: %s.
line 3146  0x000be5dc  schannel: failed to setup confidentiality
line 3231  0x000becd4  A libcurl function was given a bad argument
line 3696  0x000c1620  schannel: TLS 1.3 is not yet supported
line 3785  0x000c1e18  CALG_SCHANNEL_ENC_KEY
line 3786  0x000c1e30  CALG_SCHANNEL_MAC_KEY
```

libcurl is **statically linked** (no `libcurl.dll` entry in the IAT —
reproducible with `pefile.PE("EasyAntiCheat_EOS.exe").DIRECTORY_ENTRY_IMPORT`;
no entry whose `.dll` name matches `libcurl*`). Schannel is the TLS
backend, which caps negotiation at TLS 1.2 (the `TLS 1.3 is not yet
supported` marker is the libcurl-Schannel back-end source line).

The kernel driver `EasyAntiCheat_EOS.sys` has no HTTP stack — all
egress from kernel land is brokered via IOCTL to the service EXE.

### 1.2 User-Agent strings  `[byte]`

All four UA constants are byte-anchored in `.rdata`. Line numbers refer
to `EasyAntiCheat_EOS.exe.strings.txt` / the equivalent dump of the
launcher stub.

| Binary | VA (in-file RVA via dump) | UA string |
|---|---|---|
| svc EXE | `0x000afd85` | `Service/1.5.9` |
| svc EXE | `0x000afe0c` | `Easy Anti-Cheat EOS/1.0.0` |
| launcher stub | `0x00415345` (dump line 61329) | `User-Agent: EasyAntiCheat-Client/1.0` |
| launcher stub | `0x0035cd9b` | `Bootstrapper/2.0.0` |
| launcher stub | `0x0035ce19` | `Easy Anti-Cheat EOS Bootstrapper/2.0.0` |

The UA `EasyAntiCheat-Client/1.0` is the only non-TLS identifier the
module CDN edge checks — three independent public extractors
(`InvoxiPlayGames/eac_xtract`, `imunproductive/eac-extractor`,
`lguilhermee/EAC-Extractor-Utility`) all rely on it to lift module
blobs. `[ext]`

### 1.3 Header set  `[byte]`

The canonical libcurl HTTP-header constant set is present verbatim
(`Content-Type:`, `Accept:`, `Accept-Encoding:`, `User-Agent:`,
`Authorization:` with the Bearer/Basic/Digest/Negotiate/NTLM fan-out,
`Proxy-authorization`). The **module-fetch header set** in the launcher
stub is byte-pinned:

```
0x004140b2  Accept-Encoding: identity
0x004146d1  Accept: application/octet-stream
0x00415304  Cache-Control: max-age=0
```

`Accept-Encoding: identity` forces the body to arrive uncompressed so
the §2.2 keyless byte-chain transform operates on raw bytes.
`application/octet-stream` matches the binary MIME on the CDN response.
`Cache-Control: max-age=0` is a client-side cache-bust.

Negative result (same strings dump, exhaustive grep):

- No `X-EOS-*`, `X-EAC-*`, `X-Session-Id`, or `X-Request-Id` constants
  are present in plaintext in either the service EXE or the launcher
  stub. Correlation rides JSON body fields (see §4), not custom headers.

### 1.4 TLS pin posture (summary; proof in `TLS_PIN_HARNESS.md`)  `[byte]`

- `Curl_pin_peer_pubkey` lives at svc VA `0x441c00`; the single caller
  is at `0x462875` (direct `E8` near-call, in-degree 1). The disassembly
  showing the pin-argument fetch and the single-caller graph is in
  `TLS_PIN_HARNESS.md §3`. This dossier does not re-quote the byte slice
  — the referenced harness is the proof-of-record; the VAs are kept here
  only as grep tokens for a re-verifier.
- The pin pointer the caller passes is loaded from a 240-byte stack
  buffer that is `memset(0, 240)` at `0x462826`; the helper `0x481200`
  that fills the buffer writes 13 distinct offsets but not the one the
  pin pointer would live at. On every call site, the pin argument is
  NULL, so libcurl's own prologue short-circuits to `CURLE_OK`. Byte
  proof: `TLS_PIN_HARNESS.md §3`. `[byte: VA only; disasm elsewhere]`
- The 24 MB worker DLL (`b.dll`) does not carry libcurl's pin-format
  marker — `strings -a EasyAntiCheat_EOS.dll | grep -F 'sha256//'`
  returns zero hits, as do greps for `curl_easy`, `schannel`, and
  `Curl_pin` across the full 325 420-line strings output.
- **Net.** No TLS pin to defeat on any path that hits Epic endpoints.
  The practical barrier to intercepting EAC traffic (for authorized
  research only) is cert-chain trust and proxy routing; see §5.

### 1.5 Which binary uses which HTTP API  `[byte]` (API) + `[inf]` (worker)

| Binary | HTTP API | Evidence |
|---|---|---|
| svc EXE (x86) | statically-linked libcurl + Schannel | all libcurl/Schannel error strings above; no libcurl.dll IAT entry |
| launcher stub (x64) | statically-linked libcurl + Schannel | same string set; module-fetch header trio byte-anchored |
| `b.dll` (24 MB worker, x64) | **unknown HTTP stack, not libcurl-Schannel** `[inf]` | zero `curl_*`, zero `schannel`, zero `sha256//` strings across 325 420 lines; pass-5 observed DataRouter POSTs from the client that MITMed through a Windows-proxy chain. Whether that stack is WinHTTP, WinINET, raw WS2_32, or something else is not byte-anchored here (the string table is hash-encrypted). |
| `EasyAntiCheat_EOS.sys` (driver) | none | no HTTP string set in the file; all egress rides IOCTL to svc |
| `EOSSDK-Win64-Shipping.dll` | mixed (string-encrypted) | API surface inferred from export table (`EOS_HTTP_*`, `EOS_Presence_*`); not re-verified here |
| `a.dll` (packed preflight) | embedded TLS stack (mbedTLS footprint) | cipher-suite strings `TLS-ECDHE-RSA-WITH-AES-{128,256}-{CBC,GCM}-SHA*` + curves `secp{192,224,256,384,521}r1`, `brainpoolP{256,384,512}r1` — see §6.4. No evidence this stack is used against Epic HTTPS endpoints; the mbedTLS footprint is consistent with session-key exchange over the named pipe (§7). `[byte: cipher strings]` + `[inf: role]` |

The worker DLL's per-flow attribution to a specific HTTP library is
**not supported by the pass-5 capture alone.** mitmproxy records
TCP endpoints on the client process, which is at the EXE level, not
per-DLL. The statement "b.dll's POSTs were MITMed through the Windows
proxy chain" is a conclusion derived from (a) the proxy succeeding at
all and (b) libcurl-Schannel being statically linked in the EXE host
with its own proxy env; it is not direct per-DLL attribution. `[inf]`

---

## §2 Endpoint catalog

Tier legend: `[byte]` = found in plaintext `.rdata` of a pinned sample
with offset cited; `[net]` = observed in pass-5 mitmproxy capture;
`[ext]` = public SDK docs or community reversal with cite; `[inf]` =
inferred; `[gap]` = unknown.

### 2.1 DataRouter — telemetry fan-out  `[byte]` + `[net]`

Two parallel URLs, both byte-anchored in `.rdata`. From
`EasyAntiCheat_EOS.exe.strings.txt`:

```
0x000afc2c  https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data?AppVersion=1.0.0&AppEnvironment=Production&UploadType=sdkevents&AppID=EOSSDK.AntiCheatExt.Service&SessionId=
0x000afce0  https://datarouter.ol.epicgames.com/datarouter/api/v1/public/data?AppVersion=1.0.0&AppEnvironment=Production&UploadType=eteventstream&AppID=easyanticheat&SessionId=
```

The launcher stub carries a sibling constant for the `AppID=EOSSDK.AntiCheatExt.Launcher`
variant at launcher VA `0x0035cc41`. The service does **not** emit
`AppID=easyanticheat` *and* `AppID=EOSSDK.AntiCheatExt.Service` from the
same pass on the box — the two URLs are routed separately, one per
pipeline (classic vs SDK-shaped).

Observed on wire (pass-5, `recon/pass5/all_epic_flows.tsv`):

| Host | Path | Method | Status | Req CT | Req len | Resp CT | Resp len | Corr |
|---|---|---|---|---|---|---|---|---|
| `datarouter.ol.epicgames.com` | `/datarouter/api/v1/public/data` | POST | 204 | `application/json; charset=utf-8` | 1220 | — | 0 | `c24496fa-97eb-4dac-b0e7-a1ea5cbb7663` |
| same | same | POST | 204 | same | 1755 | — | 0 | `89134384-7875-4be7-a77e-882dbb93c0b5` |

The 21 datarouter POSTs captured span request sizes from 147 bytes to
~336 KB — the two sizes cited above are mid-range examples, not
representative modes. Pass-5 TSVs contain flow metadata (sizes, status,
correlation ID, content-type); the raw JSON event bodies are inside the
full 343 MiB `.flow` file and are **not quoted here**. Bodies would be
re-derivable with a second mitmproxy run.

DNS resolution on trace (`traces/EAC_Epic_HTTP_Index.tsv`):

```
datarouter.ol.epicgames.com   -> 54.243.214.70            (AWS us-east-1)
api.epicgames.dev             -> 104.18.125.108, 104.18.124.108  (Cloudflare)
```

### 2.2 Module CDN — unauthenticated fetch  `[byte]`

Two URL templates in the launcher stub `.rdata`, verbatim:

```
0x00413fb4  https://modules-cdn.eac-gamedev.on.epicgames.com/modules/{{productid}}/{{deploymentid}}/{{system}}
0x00414017  https://modules-cdn.eac-prod.on.epicgames.com/modules/{{productid}}/{{deploymentid}}/{{system}}
```

`{{productid}}` and `{{deploymentid}}` populate from local
`EasyAntiCheat/Settings.json` — verified on disk at
`binaries/eac_config/settings.json`:

```json
"productid":     "prod-fn"
"sandboxid":     "fn"
"deploymentid":  "<redacted-deployment-id>"
```

Request (header set byte-anchored in §1.3):

```
GET /modules/prod-fn/<redacted-deployment-id>/win64
Host: modules-cdn.eac-prod.on.epicgames.com
User-Agent: EasyAntiCheat-Client/1.0
Accept: application/octet-stream
Accept-Encoding: identity
Cache-Control: max-age=0
```

`{{system}}` platform slugs documented by the three public extractors
(`[ext]`): `win64`, `winarm_x64_x64`, `linux64`, `mac64`, `mac_arm64`,
plus deprecated-but-probeable `win32`. The exact slug canonicalisation
is not byte-pinned in the launcher plaintext (the slug table lives in
packed code); probe with HEAD before scripted enumeration.

**On-wire byte-chain transform.** Keyless, position-dependent,
self-reversible. Three independent public extractors re-implement it
identically:

```c
if (len < 2) return;
out[len-1] += (uint8_t)(3 - 3*len);
for (size_t i = len-2; i >= 1; --i)
    out[i] += (uint8_t)(-3*i - out[i+1]);
out[0] -= out[1];
```

Second stage: the de-ciphered payload is probed at offset +12 for
`0x5A4D` (`MZ`) — on match, Oodle Kraken (4-byte LE size prefix); on
mismatch, raw deflate. The container unpacks to VMP-packed `a.dll`,
`b.dll`, and the kernel driver blob. The disk file
`traces/eac_cdn_module_latest.bin` is present but **not re-processed
through the chain in this dossier** — carving that blob is outside the
HTTP-protocol scope of this note.

### 2.3 Caldera RACP — Remote Anti-Cheat Protocol  `[net]` + `[inf]`

Observed exactly once in pass-5 (`recon/pass5/all_epic_flows.tsv`):

```
caldera-service-prod.ecosec.on.epicgames.com  POST  /caldera/api/v1/launcher/racp
status=200  req_ct=(elided)  req_len=122  resp_ct=application/json;charset=utf-8  resp_len=511
corr=123cb0bf-d8af-49b5-9f5d-d713e48af1f6
```

**That's the only Caldera flow captured.** No other `caldera/...` path
was observed in 1620 flows (810 Epic). Prior drafts listed six further
speculative `racp` / `appeal` / `review` / `quarantine` paths in the
endpoint block; those are **removed** because they were not observed
and no byte anchor was found. The `[inf]` surface is one path, not
seven.

What's known about this endpoint:

- Transport: HTTPS to Cloudflare (`ecosec` sub-zone resolves to
  104.18.22.33 range). Response is JSON. `[net]`
- Auth: the flow was Bearer-eligible (`has_auth` column in pass-5 TSV
  shows either False or a bearer presence marker depending on tool
  policy; check the row). The EOS-SDK OAuth mint against
  `/auth/v1/oauth/token` on `api.epicgames.dev` is also observed in
  pass-5 (see §2.4); whether Caldera consumes that specific Bearer
  vs a separate one from `publickey-service-live` is not pinned here —
  pass-5 did not record request headers in the derivative TSVs. `[inf]`
- **Request body size: 122 bytes.** This is the concrete observation.
  The §4.4 inferred schema (attestation report, ekCertChain, PCRs,
  WBCL, hwid tuple, env) that earlier drafts spelled out would exceed
  that size by one to two orders of magnitude — ekCertChain + PCRs +
  WBCL alone is comfortably >1 KiB. **A 122-byte body cannot carry the
  earlier inferred schema.** The real schema is likely a thin pointer
  (sessionId + nonce + a signed blob reference) with the heavy
  attestation payload travelling elsewhere (named-pipe to a
  system-level attestation broker, or deferred until a challenge). The
  inferred schema in §4.4 is now downgraded accordingly. `[gap]`
- Response body: 511 bytes, `application/json`. Not dumped in the
  derivative TSV; one re-capture with mitmproxy body logging recovers
  it. `[gap]`

**Supporting `ecosec` endpoints observed in pass-5 (same tenant):**

```
publickey-service-live.ecosec.on.epicgames.com  POST  /publickey/v2/publickey/
ip-data-service-prod.ecosec.on.epicgames.com    GET   /region
talon-service-prod.ecosec.on.epicgames.com      POST  /v1/init
talon-service-prod.ecosec.on.epicgames.com      POST  /v1/init/execute
talon-service-prod.ecosec.on.epicgames.com      POST  /v1/phaser/batch   (+ OPTIONS preflights)
talon-website-prod.ecosec.on.epicgames.com      GET   /talon_sdk.js
```

Talon is Epic's anti-automation / human-verification plane; it shows
up alongside Caldera but is a separate challenge surface. The role
split is cross-referenced to `EPIC_IDENTITY_PLANES.md`.

### 2.4 EOS OAuth mint  `[net]` + `[ext]`

Pass-5 observed POSTs to `api.epicgames.dev` paths:

```
POST /auth/v1/oauth/token            (EOS Platform Bearer mint)
POST /epic/oauth/v2/token            (Epic Account Services mint)
POST /epic/oauth/v2/revoke           (session teardown)
GET  /sdk/v1/default                 (21 KB EOS SDK config)
GET  /sdk/v1/product/prod-fn         (per-product config)
POST /telemetry/data/...             (see §2.1)
```

Canonical form (public SDK contract, see Epic Online Services dev docs):

```
POST /auth/v1/oauth/token
Content-Type: application/x-www-form-urlencoded
Authorization: Basic base64(clientId:clientSecret)

grant_type=client_credentials&deployment_id=<deploymentId>
-> 200 { access_token, token_type:"Bearer", expires_in, deployment_id, nonce }
```

**Service-identity tuple (ProductId / SandboxId / DeploymentId / ClientId
for the AntiCheatExt service product): `[gap]`.** Earlier drafts
asserted a specific 4-GUID tuple here; those four GUIDs were
re-verified in the strings file and are in fact Microsoft's public
`<ms_compatibility:supportedOS>` Windows-version identifiers inside the
Win32 application manifest XML at:

```
line 4946  0x000f4224  <assembly xmlns="urn:schemas-microsoft-com:asm.v1" ...>
                       <ms_compatibility:supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
                       <ms_compatibility:supportedOS Id="{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}"/>
                       <ms_compatibility:supportedOS Id="{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"/>
                       <ms_compatibility:supportedOS Id="{e2011457-1546-43c5-a5fe-008deee3d3f0}"/>
                       ...</assembly>
```

Those are manifest boilerplate that nearly every modern Win32 EXE
carries (declaring OS-compatibility to the Windows loader), not Epic
service identity. The service's real EOS identity tuple is **not
byte-anchored anywhere I grepped** in this corpus. Promotion path:
decode the base64 in the `Authorization: Basic` header captured in
pass-5 OAuth flows — the ClientId prefix appears before the colon.
`[gap]`

Also removed: the chain in prior §9.4 that mapped the hallucinated
ClientId to "EOS Product … registered against EasyAntiCheat-AntiCheatExt"
— that chain depended on the wrong anchor and is withdrawn.

### 2.5 Pass-5 host roll-up (Epic)  `[net]`

From `recon/pass5/summary.json` and the per-host TSVs: 1620 total
flows, 810 Epic flows across 62 unique Epic hosts. Top EAC-relevant
hosts:

```
datarouter.ol.epicgames.com                 21 flows   telemetry fan-out (classic)
api.epicgames.dev                           44 flows   SDK config + OAuth + telemetry (SDK-shaped)
account-public-service-prod03.ol.epicgames.com  20     Epic Account Services OAuth
launcher-public-service-prod06.ol.epicgames.com 28     Epic Games Launcher
caldera-service-prod.ecosec.on.epicgames.com  1       Caldera RACP (single POST, §2.3)
talon-service-prod.ecosec.on.epicgames.com   11       Talon (human-verification)
publickey-service-live.ecosec.on.epicgames.com (<10)   JWKS/public-key
ip-data-service-prod.ecosec.on.epicgames.com (<10)    /region geoID
```

The 20 `account-public-service-prod03` and 28 `launcher-public-service-prod06`
flows come from the Epic Games Launcher UI side (user ran EGS to reach
Fortnite), not strictly from EAC. They're in the capture, not in EAC's
own protocol.

### 2.6 Negative result — b.dll string-encrypted  `[byte]`

Direct `strings -a EasyAntiCheat_EOS.dll | grep -E 'https://|epicgames\.(dev|com)|/connect|/match|/token'`
returns **zero hits** across 325 420 lines. Same for the packed a.dll.
Both resolve network strings at runtime via the splitmix64-dispatch
hash resolver (§6.3). The URLs b.dll touches overlap the plaintext set
from the service EXE — pass-5 saw only DataRouter targets on wire, no
unlisted hosts attributed to the game-side EXE. The string encryption
hides the call-site locations of HTTP use, not any new endpoints.

---

## §3 Packet flow — ordered walkthrough

Mix of `[byte]` (pinned in the client binary), `[net]` (observed in
pass-5), and `[inf]` (glue). Explicitly marked throughout.

### 3.1  Boot: Settings.json → service start  `[byte]`

Launcher reads `EasyAntiCheat/Settings.json` (verified on disk; schema
below is a direct subset of `binaries/eac_config/settings.json`):

```json
{ "title": "Fortnite",
  "executable": "FortniteClient-Win64-Shipping.exe",
  "productid": "prod-fn",
  "sandboxid": "fn",
  "deploymentid": "<redacted-deployment-id>",
  ... }
```

Launcher acquires `EasyAntiCheatLauncherSemaphore` (named-semaphore,
byte-anchored as a string in launcher .rdata) and ensures the
`EasyAntiCheat_EOS` Windows service is running via SCM. No network yet.

### 3.2  Module acquisition: CDN fetch  `[byte]` + `[ext]`

Request shape and byte-chain transform as §2.2. No Bearer required.
Edge filter is UA-based. Re-fetch cadence is policy-driven inside the
VMP cache-check path — **the on-disk policy TTL is not byte-anchored
anywhere I grepped.** `[inf]`

### 3.3  EOS SDK init: config + OAuth  `[net]` + `[ext]`

Service calls `EOS_Platform_Create`; SDK fetches
`GET /sdk/v1/default` from `api.epicgames.dev` (~21 KB JSON config,
observed in pass-5) and mints an OAuth Bearer via
`POST /auth/v1/oauth/token`. The 21 KB config blob contains, among
other things, `BaseService.HttpRetryResponseCodes` and
`RateLimiter.*` tuning — the exact JSON keys here are **not carved
from pass-5 in this dossier**; they are referenced from UC community
writeups. `[ext]`

### 3.4  Driver load + IOCTL session auth  `[byte]`  (local, no net)

Service calls `StartService(EasyAntiCheat_EOS)`. The driver exposes
`\Device\EasyAntiCheat_EOS` and brokers all kernel-side observation to
the service via an IOCTL dispatch keyed by a session cookie. The IOCTL
surface (handler count, code class, semantics coverage) is referenced
from sibling dossiers `source_mds/21_ioctl_surface.md` and
`source_mds/27_ioctl_handlers_full_walk.md`; this dossier does not
re-count or re-verify them.

### 3.5  Session mint: DataRouter SessionStart  `[net]` + `[byte]` (event taxonomy)

First EAC-tagged POST to DataRouter (pass-5, first event in the
session). The URL + CT are as §2.1. Body envelope is
`{"Events":[{"EventName":"SessionStart", ... }, ...]}` — the JSON
envelope prefix `{"EventName":"` is byte-anchored in svc .rdata:

```
line 2856  0x000afbb4  {"EventName":"
line 2859  0x000afbdc  "ProductId":"
line 2860  0x000afbea  "SandboxId":"
line 2861  0x000afbf8  "DeploymentId":"
```

**EventName taxonomy — 24 `AntiCheat.*` names byte-anchored** in svc
.rdata at `0x000afe31..0x000b00fe`, verbatim:

```
AntiCheat.Generic.TestValue
AntiCheat.Error.Bugcheck
AntiCheat.Error.BugcheckDetailed
AntiCheat.Error.GameTrust
AntiCheat.Error.GameApplicationError
AntiCheat.Error.IntegrityViolation
AntiCheat.Warning.ChunkFailure
AntiCheat.Warning.GameTerminationAbnormal
AntiCheat.Error.GameHardError
AntiCheat.Warning.AbnormalShutdown
AntiCheat.Error.Launch
AntiCheat.Warning.BadOSVersion
AntiCheat.Error.ValidateError
AntiCheat.Info.DriverInitResult
AntiCheat.Error.ServiceUpdateFailed
AntiCheat.Info.DriverInitTime
AntiCheat.Info.DriverUnloadDuration
AntiCheat.Error.GameException
AntiCheat.Error.NetworkProtocol
AntiCheat.Error.Theia
AntiCheat.Info.SandboxInfo
AntiCheat.Info.SandboxEventInfoFile
AntiCheat.Info.SandboxProcess
AntiCheat.Error.Undefined
```

The **ordering in which these names appear in a real SessionStart
batch is inferred, not observed.** Pass-5 TSVs record flow metadata
only; a body dump is required to confirm event order and multiplicity.
`[inf]`

### 3.6  Caldera check-in  `[net]` + `[gap]`

A single `POST /caldera/api/v1/launcher/racp` observed, as §2.3. The
flow was captured cleanly in pass-5 — status 200, 122-byte request,
511-byte response — and the bodies are inside the 343 MiB `.flow`
file. Earlier drafts claimed "tool crashed on a file-descriptor
exhaustion before the body could be dumped"; that framing is wrong,
there was no such crash, the derivative TSVs simply don't carry
bodies. The gap is in the extraction tooling, not in the capture.

**Attested payload content: `[gap]`.** The 122-byte request body is
inconsistent with the extensive attestation schema (ekCertChain +
PCRs + WBCL + env list) earlier drafts inferred — that schema runs
>1 KiB on its own. Plausible shape at 122 bytes: a thin pointer
(sessionId, nonce, maybe a product slug and a signed-blob reference),
with any heavy attestation payload delivered through a different
channel (named pipe to a broker, or on-demand challenge). The body
schema is withdrawn from §4.4 and listed as the top open item in §10.

**Verdict-to-launcher-string mapping: `[gap]`.** Prior drafts said
Caldera `verdict:"deny"` surfaces as one of 62 `launcher_error.error_*`
keys. A re-grep of the launcher strings file
(`fortnite_side/FortniteClient-Win64-Shipping_EAC_EOS.exe.strings.txt`)
finds **24 unique `launcher_error.*` keys**, and none of them are the
specific names prior drafts cited (`error_patched_boot_loader`,
`error_kernel_modified`, `error_forbidden_driver` — zero hits). The
24 keys that exist are launcher-local failure labels (missing binary,
DNS resolve failed, certificate validation, create_process, etc.):

```
launcher_error.create_thread
launcher_error.empty_executable_field
launcher_error.error_arm64_not_supported_for_game
launcher_error.error_cancelled
launcher_error.error_certificate_validation
launcher_error.error_connection_failed
launcher_error.error_create_process
launcher_error.error_disallowed_cdn_path
launcher_error.error_dns
launcher_error.error_dns_connection_failed
launcher_error.error_dns_resolve_failed
launcher_error.error_game_binary_is_directory
launcher_error.error_game_binary_not_found
launcher_error.error_game_binary_not_found_wine
launcher_error.error_http_response
launcher_error.error_internal
launcher_error.error_invalid_executable_path
launcher_error.error_missing_binary_path
launcher_error.error_missing_directory_path
launcher_error.error_module_initialize
launcher_error.error_module_loading
launcher_error.error_module_not_found
launcher_error.success_loaded
launcher_error.working_directory
```

That key set does not describe Caldera verdicts. The real
verdict-surface strings live elsewhere (likely inside the packed
a.dll or b.dll string-encrypted set), and are **not re-verified
here**. `[gap]`

### 3.7  Steady-state heartbeat  `[net]` + `[inf]`

21 DataRouter POSTs in the pass-5 window. Request sizes span 147 B to
~336 KB (see §2.1 table). All observed responses are 204 No Content.

Timer value (batch cadence): **not byte-anchored as a constant** in
the svc plaintext strings, and pass-5 derivative TSVs don't carry
per-flow timestamps in a form I could extract here. Earlier drafts
cited "15-30 s under normal load"; that range is a cross-dossier
inference, not a measurement, and should be read as such. Promotion
path: `awk` the pass-5 raw flow file for request timestamps on the
datarouter host and compute inter-arrival distribution. `[inf]`

Retry: libcurl-level retry on 429/503/504 per `BaseService.HttpRetryResponseCodes`
in `/sdk/v1/default` — key names referenced from UC writeups, not
carved from pass-5. `[ext]`

### 3.8  In-match: `EOS_AntiCheatClient_ProtectMessage` envelope  `[ext]`

For low-latency kick/ban signalling, EAC wraps the detection with
`EOS_AntiCheatClient_ProtectMessage` and ships it over the game's own
channel (UE replication / EOS P2P), not through DataRouter. The server
runs `EOS_AntiCheatServer_UnprotectMessage` and gets a callback via
`AddNotifyClientActionRequired`. Reason codes
(`EOS_EAntiCheatCommonClientActionReason`, byte-matched against Epic's
public SDK header):

```
0  Invalid               (unused)
1  InternalError
2  InvalidMessage        (corrupt / invalid AC message)
3  AuthenticationFailed
4  NullClient            (AC module failed to load at startup)
5  HeartbeatTimeout
6  ClientViolation       (failed a client runtime check)
7  BackendViolation      (failed a backend runtime check)
8  TemporaryCooldown
9  TemporaryBanned
10 PermanentBanned
```

The mechanism (**AES-GCM, session-derived key**) is **not re-verified
in this dossier**; it is the public contract described in Epic's EOS
SDK Anti-Cheat Client docs. The actual key schedule inside the EOSSDK
binary is `[gap]` — see §10 open item 8. `[ext]`

### 3.9  Teardown  `[net]`

Pass-5 captured `DELETE /account/api/oauth/sessions/kill/<JWT>` on
`account-public-service-prod03.ol.epicgames.com` → 204 (Epic Account
side), and `POST /epic/oauth/v2/revoke` on `api.epicgames.dev`
(EAS-side). A final DataRouter POST likely carries an EAC-side
teardown event; its EventName is **not pinned** — no `SessionEnd`
constant is byte-present in the 24-name taxonomy at §3.5. `[inf]`

---

## §4 JSON payload schemas

### 4.1 DataRouter event envelope  `[byte]` (keys) + `[inf]` (shape)

Canonical shape per EOS SDK contract (keys cross-checked with svc
.rdata key prefixes at §3.5):

```json
{
  "Events": [
    {
      "EventName":      "<string, dotted taxonomy>",
      "SessionId":      "<uuid4>",
      "ClientSessionId":"<uuid4 or empty>",
      "CorrelationId":  "<uuid4 or UE5-<ACCT>-<opaque49>>",
      "DateOffset":     "+HH:MM:SS.mmm",
      "AppMode":        "Default",
      "<event-specific>": ...
    }
  ]
}
```

- `EventName` — 24 `AntiCheat.*` names byte-anchored (§3.5) plus
  `Launcher.*` / `Core.*` families (not EAC-owned; emitted by UE).
  The specific `Launcher.MachineStats` / `PlatformInfo` /
  `HardwareInfo` / `Core.DriverCacheInformation` names are present in
  the Fortnite game-side telemetry contract but **not re-verified in
  svc or launcher-stub strings** here. `[ext]`
- `SessionId` — uuid4 for session lifetime; byte-anchored via the URL
  query-string prefix `&SessionId=` in both DataRouter templates.
- `ClientSessionId`, `CorrelationId` — observed in pass-5 TSVs as
  uuid4 or `UE5-<ACCT>-<opaque49>` shaped; the latter is UE replication
  correlation.

### 4.2 `AntiCheat.Error.IntegrityViolation` body  `[byte]` (name only) + `[gap]` (fields)

The EventName is byte-anchored (§3.5). The body fields that accompany
it are **not byte-anchored and not observed in pass-5** (no
IntegrityViolation fired in the capture window). Prior drafts listed
a specific 7-field shape (DetectionId, DetectionCategory enum of 10
values, Target, Severity, ProcessId, ModulePath, ScanContext); those
fields were inferred from a cross-dossier detection-category table.
Treat the body as **shape-unknown** until one is observed. `[gap]`

### 4.3 `AntiCheat.Info.DriverInitResult` body  `[byte]` (name only) + `[gap]` (fields)

Same posture: EventName byte-anchored, fields not. The specific field
names in prior drafts (`DriverVersion`, `ModuleBuildId`,
`InitDurationMs`, `AttestationStatus/Code`, `OSBuild`, `SecureBoot`,
`DSE`, `HVCI`, `Result`) were not evidenced byte-level. Promotion
path: capture one SessionStart body cleanly under mitmproxy. `[gap]`

### 4.4 Caldera RACP body  `[gap]`

Request body size observed: 122 bytes. Response: 511 bytes,
`application/json`. The content of neither is in the derivative TSVs
and neither is quoted in this dossier.

**What used to be here** (an inferred ~1 KiB attestation schema with
`attestation.{quoteKeyStatus, ekCertChain, pcrs, wbcl}` plus a full
`hwid` tuple and `env` list) is **withdrawn**. A 122-byte request
body cannot carry that schema. The real shape is almost certainly a
thin pointer:

- product slug + deployment id (~50 bytes)
- session id or nonce (~40 bytes)
- client version or module build id (~20 bytes)

… but that breakdown is arithmetic-from-constraint, not an
observation. One re-capture resolves this.

### 4.5 pbrules.bin — rule bundle shape  `[ext]`

Not an HTTP payload — it ships inside the on-wire module blob (§2.2),
sealed. UC community reversal
(`external_research/eac-eos-fortnite-analysis-UC/docs/06_Complete_Detection_Catalog_and_Flows.md`)
documents a 12-byte section header (`type:u32, count:u32, entrySize:u32`)
with a type taxonomy (`0x01` module SHA256, `0x10` process name,
`0x20` window class, `0x30` driver SHA256, etc.). That full taxonomy
is **community-sourced, not re-verified** from the on-disk
`binaries/eac_config/base.bin` in this dossier. The local file does
have the `EAC\0` magic + version 5 at offset 0 (verifiable:
`xxd -l 8 "binaries/eac_config/base.bin"`), but its content is
sealed — decrypt happens inside b.dll against a TPM/NCrypt-unsealed
key. `[ext]` + `[gap]`

> **CORRECTED 2026-12-14 (`[tool]`).** `binaries/eac_config/base.bin` is
> the **integrity hash catalogue**, not a pbrules bundle and not sealed
> against the vendor tooling: Epic's Anti-Cheat Integrity Tool v3.0.1
> (shipped in the EAC-site SDK package, `EOS_AntiCheatTools-win32-x64-2.4.2.zip`)
> parses it with `list` without any key/TPM material —
> "Provided catalogue is version 5.0. 162 files in catalogue" — and
> prints all 162 paths (manifest saved at
> `corpus/binaries/eac_config/base.bin.manifest.txt`). The file's paths
> and hashes are not plaintext (decoder lives in the tool), but no
> secret is required. The rules-bundle taxonomy question stays open
> because the rules blob is a separate artifact. See
> `research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md` §11.2 and
> `docs/62_protocol_recreation.md` Part 14.

---

## §5 TLS pin posture + MITM feasibility

Full byte proof lives in `TLS_PIN_HARNESS.md`; one-line restatement:

- svc EXE: `Curl_pin_peer_pubkey` at `0x441c00`, 1 caller at `0x462875`,
  pin pointer NULL on every call. `[byte]` — disasm in harness.
- `EasyAntiCheat_EOS_Setup.exe`: same posture, wrapper at `0x43f790`.
  `[byte]` — disasm in harness.
- `b.dll`: zero `sha256//` strings, no `curl_*`/`schannel` tokens
  across 325 420 string lines. `[byte: negative]`
- driver `.sys`: no HTTP stack. Not applicable.

**MITM feasibility (authorized research only):**

1. `certutil -addstore -f ROOT "%USERPROFILE%\.mitmproxy\mitmproxy-ca-cert.cer"`
   — adds the mitmproxy CA to HKLM\Root. Schannel-mode libcurl honors
   the Windows cert store.
2. One of:
   - `setx HTTPS_PROXY http://127.0.0.1:8080` (libcurl honors this
     env unless explicitly cleared — no `CURLOPT_PROXY=""` string
     constant is present in svc .rdata).
   - `netsh winhttp set proxy 127.0.0.1:8080` (covers WinHTTP-based
     clients including the Epic Launcher UI).
   - Frida-inject `CURLOPT_PROXY` via hook on `curl_easy_setopt` at
     service start.
3. Launch.

**Open question about `base.cer`.** The file
`binaries/eac_config/base.cer` is a DER X.509 certificate whose
subject is `CN=prod-fn` and whose issuer is
`C=US, ST=North Carolina, L=Cary, O=Epic Games, OU=Online Services,
CN=Anti-Cheat Integrity Intermediate CA1` (serial `59FDA3F4FA49DC82`,
valid 2023-04-17 → 2083-04-17 — reproducible with
`openssl x509 -in base.cer -inform DER -noout -subject -issuer -serial -dates`).
That's a **per-product leaf, almost certainly for module/code-signing
integrity, not a TLS trust bundle**. If any code path sets
`CURLOPT_CAINFO` to a bundle or `CURLOPT_SSL_VERIFYPEER=0`, that would
bypass HKLM\Root — the service EXE strings do contain `CURLOPT_*`
format fragments (byte-grep-able) but which options are set at call
sites is not pinned here. Pre-flight MITM dry-run before assuming
HKLM\Root is honored. `[inf]`

**HTTP version + cipher ceiling.** Schannel-backed libcurl here
is TLS 1.2 (per the `schannel: TLS 1.3 is not yet supported` string,
§1.1). HTTP/2 is Cloudflare-default for `api.epicgames.dev` and
`*.ecosec.on.epicgames.com`, but the client ceiling is HTTP/1.1
unless the libcurl build was compiled with HTTP/2 support — **not
verified either way in this corpus**. `[inf]`

**Response-header fingerprinting not done.** Pass-5 derivative TSVs
record sizes and status codes but no `Server:`, `CF-Ray:`, `Via:`, or
`X-Amz-Cf-Id:` headers. Which hosts front Cloudflare vs CloudFront
vs direct origin is inferred from IP ranges in the DNS table (§2.1)
only. `[gap]`

---

## §6 How network APIs get resolved

### 6.1 svc EXE  `[byte]`

Direct IAT. Imports from `WS2_32.dll`, `SCHANNEL.dll`, `SECUR32.dll`,
`CRYPT32.dll`, `ADVAPI32.dll`. Statically-linked libcurl, no
`libcurl.dll` entry. Reproducible:

```
python -c "import pefile; p=pefile.PE('EasyAntiCheat_EOS.exe'); \
           print([e.dll.decode() for e in p.DIRECTORY_ENTRY_IMPORT])"
```

### 6.2 Launcher stub  `[byte]`

Same model — direct IAT + statically linked libcurl.

### 6.3 b.dll  `[byte]` (negative) + `[inf]` (dispatch)

b.dll has **zero entries in its import directory** — all Win32 calls
resolve via PEB-walk + hashed EAT lookup at runtime. The dispatch
uses a splitmix64-family hash
(multiplier `V = 0x94D049BB133111EB`, the well-known splitmix64
constant). Sibling dossiers
(`source_mds/24_murmur_fmix64_dispatch_catalog.md`,
`25_splitmix64_clustering_bdll.md`, `26_bdll_syscall_table.md`)
catalog the SSN table and the per-site constant tuples.

What's re-verifiable from this dossier alone:

- `strings -a EasyAntiCheat_EOS.dll | grep -F 'curl_'` → 0 hits.
- same for `schannel`, `sha256//`, `WinHttpOpen`.

What this dossier does **not** re-verify (cross-dossier claims kept
as `[inf]`):

- "237 direct `0F 05` syscalls" — count method not re-executed here.
- "multiplier reused 1973× across the image" — specific count not
  re-executed; the multiplier itself is a known public constant.
- per-site SSN derivation `SSN = ((V·C1) ^ C2) · K ^ (V·C3) ^ C4` —
  formula and constants referenced from
  `26_bdll_syscall_table.md`; promoted to `[byte]` only when the
  referenced dossier is re-audited.

Which network APIs does this resolve to? **Not pinned in this
dossier.** A syscall trap that observes `0F 05` sites emitting SSNs
and maps them to Nt-counterparts of WinHTTP/WinINET entry points
would resolve it; see §10 open item 5.

### 6.4 a.dll (packed preflight)  `[byte]`

Embedded TLS cipher-suite strings in the unpacked image, verbatim
(`strings -a "EasyAntiCheat.packed (1).dll" | grep -E 'ECDHE-|brainpool|secp'`):

```
TLS-ECDHE-RSA-WITH-AES-128-CBC-SHA
TLS-ECDHE-RSA-WITH-AES-256-CBC-SHA
TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256
TLS-ECDHE-RSA-WITH-AES-128-CBC-SHA256
TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384
TLS-ECDHE-RSA-WITH-AES-256-CBC-SHA384
secp192r1 secp224r1 secp256r1 secp384r1 secp521r1
secp192k1 secp224k1 secp256k1
brainpoolP256r1 brainpoolP384r1 brainpoolP512r1
```

**ECDHE-RSA only.** Prior drafts also listed ECDHE-ECDSA variants —
those are **not present** (a direct grep for `ECDHE-ECDSA` returns 0
hits). The footprint — brainpool curves + the `TLS-` cipher-naming
convention — is consistent with **mbedTLS**. There is no evidence in
this dossier that a.dll uses this stack against any Epic HTTPS
endpoint; the likely role is session-key / envelope work over the
named pipe (§7), but that is an inference. `[inf]`

---

## §7 Named-pipe IPC (local control channel)

Not strictly server protocol, but it's the control channel between
launcher and injected agent and worth cataloging for the bypass map.

**Pipe name pattern:** `\\.\pipe\EasyAntiCheat_<guid>` — the `EasyAntiCheat_`
prefix is byte-anchorable in plaintext strings; the GUID suffix is
runtime-generated. `[byte: prefix]`

Everything below this line — frame magic `EACP` / `0x50434145`, 16-byte
frame header layout, ENCRYPTED/ACK_REQUIRED/FRAGMENT flag bits, AES-GCM
nonce layout, HELLO/WELCOME/AUTH/CONFIG handshake, steady-state opcode
inventory (HEARTBEAT, REPORT_*, KICK, HARD_KILL, etc.) — is sourced
from `external_research/eac-eos-fortnite-analysis-UC/docs/05_Usermode_Agent_EOS_and_Protocol.md`.
A grep for the literal `EACP` or `0x50434145` / `0x45434150` bytes
across svc.exe, b.dll, and the launcher stub **does not find a magic
constant** in plaintext (string encryption in b.dll would hide it
there; its absence in the plaintext EXEs is suggestive but not
conclusive). Opcode numeric values are per-build. Treat the frame
layout and opcode inventory as **community-sourced, not byte-pinned
in this dossier**. `[ext]`

The one claim this dossier makes with certainty: the pipe exists, uses
a session-derived GUID in its name, and gates a bidirectional agent ↔
launcher control channel. Beyond that, the sibling dossiers
`ADLL_NAMEDOBJ_INVENTORY.md` and the UC community doc are the
authorities.

---

## §8 Lifecycle summary

### (1) Client init  `[byte]`
Launcher reads `Settings.json` → `{productid, deploymentid, sandboxid}`;
service process starts, opens driver `\Device\EasyAntiCheat_EOS`;
service calls `EOS_Platform_Create`. First HTTP: `GET
https://api.epicgames.dev/sdk/v1/default` → 21 KB JSON config. No
auth yet.

### (2) Session mint  `[net]` + `[byte: endpoint]`
`POST /auth/v1/oauth/token` on `api.epicgames.dev` with
`Authorization: Basic base64(clientId:clientSecret)` and
`grant_type=client_credentials&deployment_id=<deploymentId>`. Returns
Bearer + nonce. `GET /sdk/v1/product/<productId>` with the Bearer.
Then `POST /datarouter/api/v1/public/data?...UploadType=eteventstream&AppID=easyanticheat&SessionId=<uuid4>`
with the SessionStart event batch → 204.

### (3) Pre-launch gate (Caldera RACP)  `[net]` + `[gap]`
`POST /caldera/api/v1/launcher/racp` on
`caldera-service-prod.ecosec.on.epicgames.com`. Observed: 122-byte
request, 511-byte JSON response, status 200. Body content not
captured. Semantic effect of the response — proceed vs deny, and
which launcher-side error the deny maps to — is **not pinned**
(see §3.6 note on the 24-key `launcher_error.*` table that does not
contain the originally-hypothesized verdict strings).

### (4) Heartbeat  `[net]` + `[inf]` (cadence)
Batched `POST /datarouter/api/v1/public/data?...` POSTs. Pass-5
observed 21 such flows with request sizes 147 B .. ~336 KB. Dual-route
behavior (service also POSTs to the SDK-shaped
`UploadType=sdkevents&AppID=EOSSDK.AntiCheatExt.Service` URL at
`api.epicgames.dev`) is inferred from both URLs being byte-anchored
in svc .rdata; **pass-5's host-only view does not confirm both URLs
fire from the same session** because the SDK-shaped route is served
from `api.epicgames.dev` and the classic route from
`datarouter.ol.epicgames.com`, so the per-endpoint flow counts
(44 vs 21) are not comparable to a single session. `[inf]`

### (5) Live enforcement (optional)  `[ext]`
`ProtectMessage`/`UnprotectMessage` envelope over the game's own
channel, as §3.8. Not an HTTP tier.

### (6) Teardown  `[net]`
`DELETE /account/api/oauth/sessions/kill/<JWT>` + `POST /epic/oauth/v2/revoke`.
Final DataRouter batch content: `[gap]`.

---

## §9 Bypass / emulation surface by tier

### 9.1 Module CDN  `[byte]`
Fully bypassable with UA-only filter + keyless byte-chain transform.
Three public extractors reproduce the fetch. Canonical research
acquisition path.

### 9.2 DataRouter  `[byte]` + `[net]`
Proxy-able via mitmproxy + Windows-Root CA install. No pin. Captures
every `AntiCheat.*` event body in cleartext (once a body dump is
wired into the harness). For an off-wire **client** emulator, this
is the output shape to synthesize.

### 9.3 Caldera RACP  `[net]` + `[gap]`
Proxy-able but body not yet captured. One clean mitmproxy pass with
bodies on resolves the schema. Off-wire **emulation** of RACP
requires either (a) a synthetic Caldera endpoint that returns a valid
`verdict:"proceed"` to a modified client, or (b) a client-side patch
that skips the pre-launch check. Both are out of scope for this
dossier.

### 9.4 EOS OAuth  `[net]`
Standard OAuth `client_credentials` with a baked `(clientId,
clientSecret)` pair in the `Authorization: Basic` header. The
service's specific `(clientId, clientSecret)` pair is not decoded in
this dossier — pass-5 observed the Authorization header but the
base64 content is not quoted. The ClientId that appears before the
`:` would resolve the identity gap at §2.4 the moment it's decoded.
`[gap]`

### 9.5 `ProtectMessage` envelope  `[ext]`
AES-GCM wrapping of in-session signals, keyed by a session-derived
key. Key schedule not re-verified in this dossier; §10 open item 8.

### 9.6 Named pipe  `[ext]`
Entirely local. The session-GUID-in-name design means only the
launcher + agent share the pipe name. Opcode frame layout
community-sourced (§7).

### 9.7 TLS pin
No surface. Dead code. `TLS_PIN_HARNESS.md`.

### 9.8 Kernel driver IOCTL
Local only; no network. Sibling dossiers
(`21_ioctl_surface.md`, `27_ioctl_handlers_full_walk.md`) carry the
handler count and semantics coverage — this dossier does not
re-count.

---

## §10 Known gaps — what a lab run would move forward

| # | Gap | Promotion path |
|---|---|---|
| 1 | Caldera RACP request body (122 bytes) — exact field set | Re-run mitmproxy with `--set stream_large_bodies=0 --save-stream-file` + response-body dump; one clean capture |
| 2 | Caldera RACP response body (511 bytes) — verdict shape | Same |
| 3 | Caldera verdict → launcher-surface string mapping | Trigger a `verdict:"deny"` in a lab VM (e.g. force Secure Boot off) and record which launcher error surfaces; capture body alongside |
| 4 | Service's EOS identity tuple (ProductId/SandboxId/DeploymentId/ClientId for AntiCheatExt) | Base64-decode the `Authorization: Basic` header captured in pass-5 OAuth flows; ClientId appears before the `:` |
| 5 | b.dll's HTTP stack identity (WinHTTP vs WinINET vs raw WS2) and its fn-hash → Nt-name mapping | Kernel-side syscall trap on b.dll's `0F 05` sites; correlate SSN → Nt-counterpart. Alternatively, ETW with `Microsoft-Windows-WinHTTP` provider to see WinHTTP activity from the EXE host |
| 6 | DataRouter heartbeat cadence (15-30 s inference) | `awk` the raw pass-5 flow file for datarouter timestamps; compute inter-arrival |
| 7 | `AntiCheat.Error.IntegrityViolation` body field set | Trigger a positive detection in a lab VM (load a blacklisted tool); mitmproxy captures body in cleartext |
| 8 | `EOS_AntiCheatClient_ProtectMessage` AES-GCM key schedule | Frida-hook `ProtectMessage` inside EOSSDK at session mint; dump key material |
| 9 | pbrules.bin section-type taxonomy against on-disk `base.bin` | Static parse of `binaries/eac_config/base.bin` once key is lifted from TPM/NCrypt path |
| 10 | SessionEnd / teardown event name | Clean-exit capture under mitmproxy with body dump |
| 11 | Response-header fingerprint per host (CloudFront vs Cloudflare vs direct origin) | Re-run mitmproxy with `--set view_filter='~hs'` + header logging; or just `curl -I` from the host |
| 12 | HTTP/2 vs HTTP/1.1 ceiling for the libcurl-Schannel paths | `curl --http2 -v` probe from the box; or check if libcurl build-info string in svc .rdata contains `nghttp2` |
| 13 | `base.cer` role: integrity cert vs CURLOPT_CAINFO | `curl_easy_setopt` hook at svc start to log which options are set and with what pointer; path content trace |
| 14 | Caldera Bearer source (EOS Platform Bearer vs separate publickey-service-live token) | Record request headers for the Caldera flow in a fresh mitmproxy pass |
| 15 | Named-pipe frame magic / opcode numeric values | Live capture of the pipe (`PipeTools`, or a thin WriteFile hook on the service EXE + agent DLL) |

---

## §11 Crosswalk — this doc ↔ other dossiers

- `TLS_PIN_HARNESS.md` — pin-dead proof; §1.4 and §5 of this doc
  restate the one-line thesis only.
- `source_mds/39_telemetry_channel.md` — overlaps on DataRouter.
- `source_mds/40_backend_verdict_pipeline.md` — server-side half of
  the verdict path (what Epic does with what the client sends).
- `source_mds/37_eos_sdk_touchpoints.md` + `47_eossdk_full_export_walk.md`
  — authoritative for the EOS SDK AntiCheat*{Client,Server} export
  surface used in §3.8.
- `source_mds/36_launcher_and_easy_services.md` — launcher-stub boot
  pipeline, module-CDN URL templates.
- `source_mds/50_eac_module_cdn_and_onwire_format.md` — keyless
  on-wire byte-chain transform (§2.2).
- `source_mds/26_bdll_syscall_table.md`,
  `24_murmur_fmix64_dispatch_catalog.md`,
  `25_splitmix64_clustering_bdll.md` — b.dll's hash-dispatch (§6.3).
- `source_mds/21_ioctl_surface.md`, `27_ioctl_handlers_full_walk.md`
  — driver IOCTL inventory referenced by §3.4 and §9.8.
- `external_research/eac-eos-fortnite-analysis-UC/docs/05_Usermode_Agent_EOS_and_Protocol.md`
  — community source for the §7 named-pipe frame layout and opcode
  inventory.
- `external_research/eac-eos-fortnite-analysis-UC/docs/06_Complete_Detection_Catalog_and_Flows.md`
  — community source for the §4.5 pbrules section-type taxonomy.
- `recon/pass5/*` — raw observed-flow basis for §2.1, §2.3, §2.5,
  §3.7.
- `BAN_PIPELINE_WALKTHROUGH.md` — integration layer across the
  numbered dossiers.

---

## §12 One-page summary

- **Transport.** Statically linked libcurl + Schannel in svc EXE and
  launcher stub (TLS 1.2 ceiling, `TLS 1.3 is not yet supported`
  string present). b.dll uses a separate HTTP stack with no
  `curl_*`/`schannel`/`sha256//` tokens — exact library identity is
  `[inf]`. No TLS pin anywhere (`TLS_PIN_HARNESS.md`).
- **Three HTTPS tiers to Epic.** (1) Module CDN — unauth, keyless
  byte-chain transform. (2) DataRouter — JSON event batches, dual
  URL routes (`sdkevents` via `api.epicgames.dev`, `eteventstream`
  via `datarouter.ol.epicgames.com`). (3) Caldera RACP — pre-launch
  check-in, observed once at 122-byte request / 511-byte response,
  bodies not yet carved.
- **In-match enforcement is not HTTP.** `ProtectMessage`/`UnprotectMessage`
  AES-GCM envelope rides the game's own channel; reason codes 0..10
  (`EOS_EAntiCheatCommonClientActionReason`).
- **UA + endpoint invariants.** `EasyAntiCheat-Client/1.0` for module
  CDN; `Service/1.5.9` and `Easy Anti-Cheat EOS Bootstrapper/2.0.0`
  for telemetry.
- **Identity.** Service EOS identity tuple **not byte-anchored in
  this corpus**. Four GUIDs earlier drafts named here are Microsoft
  Win32-manifest `supportedOS` boilerplate at svc offset `0x000f4224`,
  not Epic identity. Promotion: base64-decode the pass-5
  `Authorization: Basic` header.
- **Research posture.** MITM requires HKLM\Root CA install +
  system-proxy route. No runtime libcurl patch needed. 15 numbered
  gaps in §10; the top three are Caldera bodies + the service EOS
  identity tuple.
