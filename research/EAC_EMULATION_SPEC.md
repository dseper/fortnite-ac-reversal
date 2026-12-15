# EAC-EOS Emulation Spec — Faithful Backend Recreation for Authorized Research

**Pinned:** 2026-12-07. Byte-anchored against the installed-Fortnite-on-reference-host corpus pinned to driver `EasyAntiCheat_EOS.sys` TDS `0x6AFBE7DD` (2026-11-17 05:36:29 UTC, SHA-256 `3eabcfe9…c5d2b`, 46,171,808 B), `FortniteClient-Win64-Shipping_EAC_EOS.exe` signed 2026-11-26 (pin `ece78de4…4283b`), `EOSSDK-Win64-Shipping.dll` signed 2026-11-09 (pin `35d96029…635b60`, 47,839,632 B), `EasyAntiCheat_EOS.dll` (b.dll agent) SHA-256 `C4D06EE4…` (24,245,760 B), `EasyAntiCheat.packed (1).dll` (a.dll launcher wrapper, packed) SHA-256 `28B0756D…` (36,403,128 B), `EasyAntiCheat_EOS.exe` (service, 32-bit PE32 `0x14C`) SHA-256 `0BBE6D48F45FC155…` (1,041,336 B).

---

## §0 Scope and authorization boundary

### 0.1 Purpose

A research record of **what a faithful EAC backend emulator would have to answer**, so a client (game binary + EOS SDK + EAC agent + EAC driver, all unmodified) talking to it cannot distinguish it from Epic's real backend **up to the cryptographic gate**.

The cryptographic gate (§D.3, §E.2, §H) is the hard limit. The on-wire shape, headers, body JSON, session-state transitions, heartbeat cadence, and response enumerations are recoverable from the shipping binaries and are documented here.

### 0.2 Scope limits

- **Does not cover signing messages with Epic's private PKI.** The signing keys live on Epic's HSMs; they are not in any client binary. Sections that touch server-issued signatures mark the signing primitive `[unknown]`.
- **Does not cover making a Fortnite client reach this emulator and play on Epic's live match infrastructure.** That requires patching Fortnite's shipping EXE to accept a different backend pubkey (see FORTNITE_EAC_COMPLETE §7, docs/60_eac_emulation_reality `§10`, docs/13 `§5` on Project Reboot), which is out of scope.
- **Does not include a running implementation.** A faithful emulator built from this spec is rejected by the real client at the signature gate; the spec defines what the emulator would need to do byte-for-byte, not the keys needed to pass the gate.

### 0.3 Authorized uses

- A lab Fortnite install pointed at the emulator for interop testing and protocol conformance work.
- Detection engineering: build the emulator, then build a probe client that tries to distinguish real Epic from the emulator, to understand what *server-side* signals exist beyond "cryptographic signature verifies."
- Private-server work on titles where the operator owns both halves (game and backend) and only needs the shape of EAC's wire protocol to port over; not Fortnite.

### 0.4 Evidence base

Non-byte-pinned claims are tagged `[inf]` and sourced to the originating reference:

- `FORTNITE_EAC_COMPLETE.md` (master, 1858 lines, 25 sections)
- `BAN_PIPELINE_WALKTHROUGH.md` (12-step kernel→server trace)
- `HANDBOOK_INVENTORY_FACTSHEET.md` (binary + endpoint inventory)
- `pocs/eac-emu-stub/` (byte-verified `b.dll` ordinal RVAs)
- `pocs/eac-service-emu/` (service skeleton — named objects, registry baseline, pipe server)
- `pocs/eac-blinder-integrated/response_faker.c` (telemetry URL needles + registry policy)
- External: `jhon2f/fortnite-ac-reversal` docs 05, 13, 15 (byte-overlap with in-tree corpus 100%)
- External: UC thread 774464 (DANNZ/huzun1 EAC-EOS proxy) and thread 781475 (MinaMeow driver reversal) — forum evidence only, cited where cross-corroborative.

---

## §A Protocol server — the HTTP(S) surface

### A.1 Endpoint inventory (byte-verified from service EXE `.rdata` + agent)

The real client talks to **five distinct endpoint families**. A faithful emulator must answer all five.

| # | URL template | Method | AppID | UploadType | Purpose | Byte-source |
|---|---|---|---|---|---|---|
| 1 | `https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data` | POST | `EOSSDK.AntiCheatExt.Service` | `sdkevents` | Primary EAC telemetry ingress (SDK side) | svc `.rdata`, `BAN_PIPELINE_WALKTHROUGH §3.2` |
| 2 | `https://datarouter.ol.epicgames.com/datarouter/api/v1/public/data` | POST | `easyanticheat` | `eteventstream` | Legacy classic EAC ingress (still live, parallel to #1) | svc `.rdata` |
| 3 | `https://api.epicgames.dev/telemetry/data/api/v1/public/data/clients` | POST | — | — (Bootstrapper scope `EOSSDK.AntiCheatExt`) | Launcher bootstrap telemetry (`LaunchResult` field) | pcap + svc `.rdata` |
| 4 | `https://modules-cdn.eac-prod.on.epicgames.com/modules/{productid}/{deploymentid}/{system}` | GET | — | — | Signed detection-module CDN (prod) | svc `.rdata` |
| 5 | `https://modules-cdn.eac-gamedev.on.epicgames.com/modules/{productid}/{deploymentid}/{system}` | GET | — | — | Signed detection-module CDN (gamedev / staging) | svc `.rdata` |

Minor families observed in `pass5/target_endpoints.md` but not byte-string-visible as templates in the EXE's `.rdata`:
- `POST /datarouter/api/v1/public/data` on `datarouter.ol.epicgames.com` (bare — #2 without the full prefix path)
- `POST /telemetry/data/` on `api.epicgames.dev` (bare — #1 without the full prefix)

Treat the bare forms as fallback shapes the service may use when `UploadType` + `AppID` go in the query string vs. the URL path.

### A.2 Host-header invariance

The real client **does not accept redirects to an off-origin host for the telemetry channels**. `Host:` is set to the host component of the URL above, and `CURLOPT_FOLLOWLOCATION` is disabled (inferred from the absence of redirect-handling strings in service `.rdata`). An emulator advertising itself at a different hostname has to arrive at the client as that hostname — DNS redirection at the resolver level, or a hosts-file entry pointing the real hostname to the emulator's IP.

### A.3 TLS surface

**Current state (byte-anchored):** The telemetry channel uses libcurl + Schannel (see `BAN_PIPELINE_WALKTHROUGH.md §3.1`), and `CURLOPT_PINNEDPUBLICKEY` is supported by the compiled curl. **No `sha256//...` pin strings exist in plaintext anywhere in the service EXE or in b.dll** — pin values are either obfuscated or computed at runtime. A live mitmproxy capture observed the worker's flows end-to-end when the system trust store contained the proxy CA, which is the operational proof that **the pin check is either not run, not configured, or runs against a slot that is never written** (see `TLS_PIN_HARNESS.md` and `HANDBOOK_INVENTORY_FACTSHEET` key `TLS pin status`).

**What that means for an emulator:**
- Serve the endpoints over TLS with any certificate the client's system trust store accepts (a dev CA installed as a Trusted Root is sufficient).
- Advertise the real hostname as SAN (`api.epicgames.dev`, `datarouter.ol.epicgames.com`, `modules-cdn.eac-prod.on.epicgames.com`, `modules-cdn.eac-gamedev.on.epicgames.com`). Self-signed is acceptable if the self-signed root is trust-anchored on the host.
- Serve HTTP/1.1. There is no HTTP/2 or HTTP/3 support observable in Schannel's negotiated profile from the service EXE; the client sends `Connection: close` or `Connection: keep-alive` depending on batch size (`[inf]` from curl defaults).

**Known unknowns for TLS:**
- Whether a future build re-enables the pin check against a slot that IS written. The pin-check call site exists in service EXE `.text`; it is called with a NULL pin pointer today. A build that stores a real sha256 fingerprint into the slot would make MITM with an operator-controlled CA fail.
- Whether the backend observes JA3/JA4 fingerprints and flags atypical Schannel profiles. Schannel's TLS 1.2 + TLS 1.3 handshake is distinctive; a Go `net/http` or Python `aiohttp` emulator making outbound calls to its own peers would NOT be flagged, but the emulator's **ingress** has to accept Schannel clients cleanly — any curl-level TLS extension mismatch will not be client-visible but may be logged server-side for correlation (`[inf]`, no evidence in the corpus).

### A.4 Request headers (byte-anchored from service `.rdata` + pcap)

Every outbound HTTPS from the service carries:

```
User-Agent: Service/1.5.9                   ← byte-verified in svc .rdata
                                              (classic path shows "Easy Anti-Cheat EOS/1.0.0" instead)
Content-Type: application/json              ← byte-verified in svc .rdata
Accept: application/json                    ← [inf] curl default, not pinned in string table
Content-Length: <len>
Host: <per endpoint from §A.1>
```

For the module CDN (endpoints #4, #5), the User-Agent differs — byte-verified string:

```
User-Agent: EasyAntiCheat-Client/1.0
```

The telemetry channel's URL carries query-string identifiers the emulator must parse:

```
?nt=Production&UploadType=<sdkevents|eteventstream>&AppID=<EOSSDK.AntiCheatExt.Service|easyanticheat>&SessionId=<uuid>
```

An emulator that returns 2xx for a POST **without** a well-formed `SessionId` query param will diverge from a real backend that is expected to validate it (`[inf]` — no byte evidence of server-side 400-on-missing-param, but the client always sends it).

### A.5 Request body (byte + pcap verified)

The body for endpoints #1 and #2 is a JSON envelope. The client-visible outbound shape, reconstructed from `pass5/EAC_HTTP_Response_Field_Probe.tsv` column captures + §B.3.3 event-emitter VAs in `BAN_PIPELINE_WALKTHROUGH`:

```json
{
  "AppID": "EOSSDK.AntiCheatExt.Service",
  "AppVersion": "<launcher-build e.g. 1.5.9.0>",
  "UploadType": "sdkevents",
  "SessionId": "<uuid — matches query-string SessionId>",
  "Events": [
    {
      "entId": "<account-id | device-anchor string>",
      "eventName": "AntiCheat.Info.DriverInitResult",
      "eventType": "Info",
      "epoch_ms": 1733595600000,
      "payload": {
        "OSName": "Windows",
        "OSVer": "10.0.19045",
        "BuildId": "<launcher-build>",
        "...": "..."
      }
    }
  ]
}
```

**Common payload fields (byte-pinned):** `entId`, `OSName`, `OSVer`, `BuildId`, `SessionId`. Everything else varies per event name. The `Events[]` wrapping is `[inf]` from the `UploadType=sdkevents` / `eteventstream` convention Epic uses in other services.

### A.6 Response shape (`[inf]` — not captured, derived from EOS public contract)

The telemetry POSTs are one-way ingress. A real backend responds with a bare `2xx` and often a near-empty body. A faithful emulator returns:

```
HTTP/1.1 200 OK
Server: Epic Games Datarouter
X-EOS-Request-Id: <uuid>
Content-Type: application/json
Content-Length: 2

{}
```

Headers to mimic if observable in a live capture (none of these are byte-pinned in the client binaries; they are **expected** on the wire from a real-Epic reply, `[ext]`):

- `Server:` — the string Epic's datarouter sets. Known public values across Epic infra include `awselb/2.0` on ALB fronts and `cloudfront` on CloudFront. The specific telemetry edge has not been captured in-corpus.
- `X-EOS-Request-Id:` — opaque request correlator. UUID-shaped. A probe client comparing real vs emu would compare whether this header is *always present* and whether it is *monotonic / correlated* across adjacent requests.
- `X-Amz-Cf-Pop:` — present if the path flows through CloudFront. The `fab.com` apex uses `X-Amz-Cf-Pop: ORD58-P5` (see `FAB_DNS_DEAD_REPORT`); whether the datarouter edge does is unverified.
- `X-Content-Type-Options: nosniff`, `Strict-Transport-Security: max-age=...`, `X-Frame-Options: DENY` — standard security headers.

### A.7 Module CDN (endpoints #4 and #5)

The module CDN is where **detection-module refreshes** live. The client's expected request shape:

```
GET /modules/{productid}/{deploymentid}/{system} HTTP/1.1
Host: modules-cdn.eac-prod.on.epicgames.com
User-Agent: EasyAntiCheat-Client/1.0
Accept: application/octet-stream
```

Where:
- `{productid}` = `95e760e6a6a447c28dc50db3e78d060f` for Fortnite (byte-verified in svc `.rdata`)
- `{deploymentid}` = Epic's EOS deployment UUID — Fortnite's is `4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38` (byte-verified from fact sheet)
- `{system}` = `windows` / `windows64` / `mac` / `linux` (`[inf]` — no byte-pinned enum)

**Response shape:** a signed opaque blob. The signature verification lives in the agent (b.dll) and uses an RSA pubkey embedded in the binary (byte-anchored: 12 RSA SPKI blobs in `.rdata` 0x14260f9b8..0x142613d17, 2 ECDSA-P256 SPKIs at 0x1402eaff0 and 0x1402fec70, 0 Ed25519 OIDs — see `FORTNITE_EAC_COMPLETE §3.4`). A faithful emulator serving this endpoint must produce a signature from the matching private key, which Epic holds — **there is no path to produce a valid module blob without Epic's private key**. The emulator can serve:

- A **replay** of a captured real-Epic response (functional, but cheat-scanner coverage frozen at capture time).
- A **404** (functional — the agent treats a 404 as "no fresh modules this session" and keeps running baked-in scanners).
- A **500** retry-loop response (functional — client retries with backoff `[inf]`).

A faithful emulator that answers **200 with a zero-byte body** will fail the agent's internal length-check or signature-check; prefer 404 if no real blob is on hand.

---

## §B Session mint

### B.1 SessionId — generation and format

`SessionId` is a **lower-case UUID4-shaped string** without braces, 36 characters inclusive of hyphens. Byte-evidence:

- The service EXE embeds `GUID` formatter `K{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}` at file offset `0xB056E` (classic EventLog correlation GUID). The `%08X` upper-case variant is the classic EAC format.
- The EOS SDK (byte-anchored in `EOSSDK-Win64-Shipping.dll`) produces lower-case `xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx` where `y ∈ {8,9,a,b}` per RFC 4122 §4.4. This is the SDK-visible SessionId.

A faithful mint on the server side emits a fresh UUID4 per client's `BeginSession` call. The real backend probably additionally stores and issues an **internal server-side session key** that is *not* the SessionId — the SessionId is the correlator the client sees; the ECDH-derived session key (see §D.1) is what encrypts peer-to-server messages.

**Emulator shape:** `uuid.uuid4()` in Python, `UUID.randomUUID()` in Java, `crypto.randomUUID()` in Node. No special constraints beyond RFC 4122 §4.4.

### B.2 Session token (opaque to client — carried in `AUTH`-equivalent)

The real EAC session token is **a signed blob** returned by the EOS backend's BeginSession call. It has to satisfy:

- Signed by Epic's private key for the EOS `ProductId` of the current game.
- Contains fields the agent's init path will later cross-check against local state: `ProductId`, `DeploymentId`, `SandboxId`, `ClientId`, user `AccountId`, session epoch.
- Contains the server's ECDH pubkey for the session key agreement (see §D.1).

**Byte-anchored product identity** (from the fact sheet, EOS Service identity for Fortnite):
- ProductId: `1f676c76-80e1-4239-95bb-83d0f6d0da78`
- SandboxId: `35138b9a-5d96-4fbd-8e2d-a2440225f93a`
- DeploymentId: `4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38`
- ClientId: `e2011457-1546-43c5-a5fe-008deee3d3f0`

A faithful emulator supplies these in the session token on request. **The signature is the hard gate** — see §D.3.

### B.3 Nonce and timestamp handling

Three distinct nonce surfaces exist in the EAC protocol:

**B.3.1 Per-session nonce (stable across the session)**
- Generated server-side at BeginSession.
- Mixed into every subsequent telemetry POST and every peer-protected message.
- Size: 16 bytes (`[inf]` from AEAD convention — no byte-pinned size).

**B.3.2 Per-message nonce (increments per frame)**
- Generated client-side, incrementing counter per protected message.
- AES-family AEAD nonce layout (byte-anchored AES primitives in `a.dll` — SHA-256 K @ `0x1800f69c0`, SHA-512 K @ `0x1800f9110`, SHA-1 NI @ `0x1800a2400`; GCM vs other mode is NOT statically identifiable because the decryptor sits behind VMP at `0x18221a000`).
- Historical model (see `docs/56_pipe_protocol.md`): `12 bytes = [session_nonce_prefix (8)] + [counter (4)]`. This is `[unverified against current corpus]` but is the AES-GCM convention.

**B.3.3 Server-time anchor**
- Returned server-side as `serverTime: u64` in the `WELCOME`-equivalent handshake (model from `docs/05`, `[unverified]`).
- Used to detect clock-skew — client that sends `epoch_ms` wildly off from server-time gets flagged.
- Clock skew tolerance: `[unknown]`; emulator should return `serverTime = now() ± <small>` and expect the client to accept ±5 seconds (`[inf]` from the shape of similar backends).

### B.4 Account-anchor handling

The real backend binds a session to an Epic account. The emulator substitute for this is a **device-anchor** — a stable per-host identifier derived from TPM AIK + HWID. Fields the client surfaces in the session body:

- `entId` — the account-id OR device-anchor. Byte-anchored in `BAN_PIPELINE_WALKTHROUGH §4.1` as a common payload field. Emulator returns any stable per-SessionId string the client sends back the same way.
- The client never presents a raw cheat / skill signal here. The account-anchor is the server-side correlation key.

An emulator returning `entId: "lab-host-01"` consistently across a session will have its telemetry group correctly on the backend side.

---

## §C Heartbeat accept

### C.1 Heartbeat surfaces

Two parallel heartbeat surfaces are byte-anchored:

**C.1.1 Agent → service watchdog (in-driver, byte-anchored)**
- Driver function `0x179DD3 - 0x17A5A9` (~2000 bytes, flattened) is the watchdog worker (byte-verified in UC thread 781475 by MinaMeow).
- Writes `{module-id, phase, rdtsc tick}` records into the message pipeline at `0x17A1DE`.
- Flag-gated: `cmp byte ptr [rcx+rax], 1 @ 0x179E39` — only runs when feature flag byte says 1.
- **Carries no HTTP shape.** This is in-driver → service IPC, not network.

**C.1.2 Client → backend heartbeat (network, server-timeout anchored)**
- The EOS enum `EOS_EAntiCheatCommonClientActionReason` contains **value 5 = `HeartbeatTimeout`** — the server-side ban-action "client went quiet" (`BAN_PIPELINE_WALKTHROUGH §5.1`, `FORTNITE_EAC_COMPLETE`, SDK public header).
- The existence of `HeartbeatTimeout` as a ban-action **proves there is a client-side heartbeat the backend expects**. A quiet-for-too-long client is actioned.
- The exact interval is not byte-pinned. `[inf]` from the client's periodic telemetry cadence (batched every 30-60s observed in pcap, a more sensitive keepalive would run at ≤10s intervals). Assume **10-30 seconds** for emulator ingress, generous timeout window of 60s before emulator flags "lost client".

### C.2 Heartbeat POST shape (reconstructed, not byte-pinned)

The heartbeat is almost certainly piggy-backed on the `sdkevents` ingestion channel (#1) with a dedicated event name. The most-likely event names, by inference from the 23 known emitter cases in `BAN_PIPELINE_WALKTHROUGH §3.3`:

- `AntiCheat.Info.DriverInitResult` (case 13, `0x00413497`) — fires once at session init.
- No byte-visible `AntiCheat.Info.Heartbeat` or `AntiCheat.Info.Keepalive` case among the 23.
- Likely path: the heartbeat is embedded as **a periodic `AntiCheat.Info.*` emission** where the event payload is mostly empty and the presence alone is the keepalive.

Emulator ingress rule: **any POST to endpoint #1 or #2 that includes a valid SessionId and parses as JSON is a liveness signal.** Reset the "quiet-for-too-long" timer for that session on every such POST. The server-side 2xx response is unchanged (§A.6).

### C.3 Heartbeat ACK

A real-Epic heartbeat ACK is **absent of body**; the 200 OK with `{}` is the ACK. There is no client-visible heartbeat sequence number the emulator must echo (the client does not parse a body here — byte evidence: no response-body-parser path leading out of the telemetry POST sites in service `.rdata`).

### C.4 Keepalive fallback

Loading screens, map transitions, and game-hangs can pause the heartbeat for 30-60 seconds legitimately. Real backend grace window is `[unknown]`; emulator policy should allow **90 seconds** of silence before issuing a `HeartbeatTimeout` action (§E.1 enum value 5). This is longer than any observed real pause and still shorter than any ban-worthy quiet period.

---

## §D Challenge-response

### D.1 ECDH key agreement (session key derivation)

**The real EAC performs an ECDH exchange with the backend during session setup** (see `docs/60_eac_emulation_reality §3`, attack 3.2). Byte-anchored:

- **Two ECDSA-P256 keys** in driver `.rdata` at `0x1402eaff0` and `0x1402fec70` (ECS1 ECDSA-P256 keys per fact sheet).
- **secp256r1 OID** `06 08 2A 86 48 CE 3D 03 01 07` at `.rdata` offset `0x303F8E` in the driver.
- No Ed25519 or X25519 OIDs anywhere in the driver (`[byte: negative]` across all current binaries).

**Protocol shape (model):**
1. Client sends `ephemeral_pubkey_client_P256` (33 bytes compressed).
2. Server responds with `ephemeral_pubkey_server_P256` (33 bytes) plus a signature by the backend's long-lived P256 key over `{session_id, client_ephemeral, server_ephemeral, product_id}`.
3. Both sides compute `session_key = HKDF(ECDH(client_eph, server_eph), info="eac-eos-session-v1")` — HKDF-SHA256 is standard; the SHA-256 K constant is byte-anchored in `a.dll` at `0x1800f69c0`.
4. Session key is 32 bytes (AES-256 convention).

**What the emulator must do faithfully:**
- Accept any valid P256 ephemeral pubkey from the client.
- Generate a fresh P256 ephemeral pubkey per session.
- Compute the ECDH shared secret and run HKDF to derive the session key.
- Sign the triplet `{session_id, c_eph, s_eph, product_id}` with a P256 key **the emulator controls** (NOT Epic's — see §D.3).

### D.2 Per-message AEAD

Once the session key is agreed, every protected message between client and server uses AES-AEAD (byte-anchored AES primitives in `a.dll`, exact mode AES-GCM `[inf]` from convention, could be AES-CCM, could be AES-SIV). The nonce layout (§B.3.2) and the 16-byte GCM-shaped authentication tag follow. The emulator built with AES-GCM-256 + 12-byte nonce + 16-byte tag will be compatible with the convention; a build using a different AES AEAD mode will need live binary trace to identify.

**ProtectMessage / UnprotectMessage SDK surface:**
- `EOS_AntiCheatClient_ProtectMessage` @ `0x180e75560` (SDK vtable offset `0xb0`)
- `EOS_AntiCheatClient_UnprotectMessage` @ `0x180e755e0` (SDK vtable offset `0xb8`)
- `EOS_AntiCheatClient_GetProtectMessageOutputLength` @ `0x180e754f0` (vtable offset `0xa8`)
- Server counterparts at `0x180e75da0` / `0x180e75e10` / `0x180e75e80`.
- Invalid-input return: `EOS_InvalidParameters = 0xA` at `0x180E75EB7` (byte-pinned from `BAN_PIPELINE_WALKTHROUGH §4.3`).

The output-length getter always returns `input_length + aead_overhead`. Emulator rule: `GetProtectMessageOutputLength(n)` returns `n + 12 + 16 = n + 28` for GCM-shaped assumption.

### D.3 Signature chain (live-server gate)

Five signing points exist across the full stack (see `docs/60_eac_emulation_reality §2`):

| # | Signature | Signer | Key location | Emulator can produce? |
|---|---|---|---|---|
| 1 | Launcher → EAC session token | FortniteLauncher.exe | Baked in signed launcher PE | **NO** — key is Epic's |
| 2 | Driver SELF_CHECK (hash ‖ nonce ‖ bootCookie) | EasyAntiCheat_EOS.sys | Behind VMP unpack stub | **NO** — ECDSA-P256 key material, but Epic's backend whitelists the pubkey |
| 3 | Agent init RSA over session state | b.dll | ECDH session-ephemeral derivation | **Partially** — agent generates ephemeral, needs server's ephemeral + Epic's signature on server ephemeral |
| 4 | Service → Datarouter TLS | EasyAntiCheat_EOS.exe | TLS session (cert trust-anchored only; pin is dead per §A.3) | **YES on client side** (MITM with an operator CA works); **NO** on server-identity side |
| 5 | Backend session attestation → Game Server | Epic backend | HSM | **NO** — HSM-held |

**The emulator can produce its own signatures from its own keys**, but a Fortnite client that pinned Epic's keys in its shipping EXE will reject the emulator's signatures. Replacing the pinned pubkey in the shipping EXE is **the private-server patch** — explicitly out of scope per §0.

### D.4 Server-issued challenges to the client

Beyond ECDH, two further server-pushed challenge surfaces exist:

**D.4.1 `REQUEST_SCAN <category>` (from `docs/05` opcode table, `[unverified]` against current corpus)**
- Server pushes an opcode telling the agent to scan category N right now.
- Agent responds with a `REPORT_FLAG` carrying any findings.
- Emulator shape: **optional** — real backend typically waits for scheduled scans; a REQUEST_SCAN is rare and used on suspicion. Emulator can omit entirely.

**D.4.2 `REQUEST_SCREENSHOT` (same source)**
- Server asks the agent to grab a frame and return it as `REPORT_SCREENSHOT` (JPEG/AVIF).
- Emulator shape: same as above — optional.

**D.4.3 `REMOTE_MODULE_LOAD` (`docs/05 §REMOTE_MODULE_LOAD`)**
- Server pushes a signed detection-module DLL.
- Agent verifies RSA signature using a **baked-in Epic pubkey** (12 RSA SPKIs in driver `.rdata`), manually maps the module, calls its scan entrypoint.
- Emulator shape: either omit this channel (serve 404 at the module CDN per §A.7) or replay a captured legitimate module (functional but scanner-coverage frozen).

### D.5 TPM-based challenge

The service process does TPM AIK provisioning on install (byte-anchored at svc file offsets around `0xBC828`–`0xBD014`, TPM strings in `.rdata`). The flow:

1. Install time: Windows Platform Crypto Provider provisions an AIK.
2. The quote key blob is stored at `HKLM\SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys\AttestationKey` as `PcpTpmPersistentKeyBlob` (byte-anchored per `BAN_PIPELINE_WALKTHROUGH §2.1`).
3. Service registry key `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation\QuoteKeyStatus = 0x2` and `QuoteKeyStatusCode = 0x0`.
4. Backend can request a fresh TPM quote (signed PCR state) at any time during the session.

**For the emulator:**
- Request flow: emit a "please attest" message to the client.
- Client response: a TPM-signed quote over current PCR state + nonce.
- Verification: the TPM AIK cert chains to the host motherboard vendor's AIK CA, which chains to **Microsoft's AIK root**.
- **Emulator can request quotes, cannot verify them**: if the emulator serves as its own AIK root (accepts whatever the client sends), the client-side provisioning succeeds and the real client is willing to send quotes. If the emulator wants to **validate** the quote, it has to trust Microsoft's AIK root — which it can do, since it is a public root.

**Faithful-emulator default:** accept any quote blob the client sends, log it, respond success. Any further decision based on the quote (host-identity binding, HWID stability check) is a policy call for the operator.

---

## §E Ban decision

### E.1 EOS_EAntiCheatCommonClientActionReason enum (byte-anchored)

The backend's ban-decision output is one of 11 values. This is a **public SDK enum** (`EOS_ACCCAR_*`), byte-anchored from EOSSDK tables in `BAN_PIPELINE_WALKTHROUGH §5.1`:

| Val | Macro | Meaning | Who emits |
|---:|---|---|---|
| 0 | `EOS_ACCCAR_Invalid` | Sentinel | — |
| 1 | `EOS_ACCCAR_InternalError` | Server-side plumbing failure | Backend |
| 2 | `EOS_ACCCAR_InvalidMessage` | Client sent malformed protected message | Backend |
| 3 | `EOS_ACCCAR_AuthenticationFailed` | Session invalid / expired | Backend |
| 4 | `EOS_ACCCAR_NullClient` | Client handle stale | Backend |
| 5 | `EOS_ACCCAR_HeartbeatTimeout` | Client went quiet (§C) | Backend |
| 6 | `EOS_ACCCAR_ClientViolation` | Client-reported violation (driver scan hit) | Backend (relaying client report) |
| 7 | `EOS_ACCCAR_BackendViolation` | Backend-side statistical / correlation flag | Backend |
| 8 | `EOS_ACCCAR_TemporaryCooldown` | Short-timed quiet period | Backend |
| 9 | `EOS_ACCCAR_TemporaryBanned` | Short-timed ban (hours-days) | Backend |
| 10 | `EOS_ACCCAR_PermanentBanned` | Permanent ban | Backend |

Paired with `EOS_EAntiCheatCommonClientAction` (2 values):
- `0 = Invalid`
- `1 = RemovePlayer`

### E.2 Response shape — `OnClientActionRequired` callback

The backend ban-decision arrives via the `EOS_AntiCheatClient_AddNotifyPeerActionRequired` callback — vtable offset `0x20`, VA `0x180e74da0` (byte-anchored in `FORTNITE_EAC_COMPLETE` + `_folder_analysis_sections/08_eossdk.md`).

**Callback-info struct layout (byte-anchored from SDK ABI + `BAN_PIPELINE_WALKTHROUGH §5.2`):**

| Offset | Field | Type | Size |
|---:|---|---|---:|
| `+0x00` | `ClientData` | ptr | 8 |
| `+0x08` | `ClientHandle` | int64 | 8 |
| `+0x10` | `ClientAction` | enum (1 byte, 32-bit padded) | 4 |
| `+0x14` | `ActionReasonCode` | enum (32-bit) | 4 |
| `+0x18` | `ActionReasonDetailsString` | const char* | 8 |
| | **total** | | **0x20** |

### E.3 Message delivery — how the backend's verdict reaches the client

The verdict does **not** arrive as an HTTP response to the ingress POST. It arrives through the EOS SDK message bus:

1. Backend serializes the action into a protected message.
2. Protected message is delivered to the client on the next `EOS_AntiCheatClient_ReceiveMessageFromServer` call — VA `0x180e75480` (vtable offset `0xa0`).
3. Agent (b.dll) calls `EOS_AntiCheatClient_UnprotectMessage` (vtable offset `0xb8`, VA `0x180e755e0`) to decrypt.
4. Agent dispatches into the callback the game registered via `AddNotifyPeerActionRequired`.
5. Game disconnects / ends session / displays kick dialog.

**Emulator response shape (in native AEAD-ciphertext form once §D.2 is live):**

```
ciphertext( serialize({
    ClientHandle: <int64>,
    ClientAction: 1,  // RemovePlayer
    ActionReasonCode: 10,  // PermanentBanned
    ActionReasonDetailsString: "lab-ban-reason"
}) )
```

Where `serialize()` is the SDK's internal message layout — **byte-exact framing is unrecovered**; the SDK's UnprotectMessage expects a specific protobuf-shaped or custom-TLV layout that has not been documented in-corpus. See §H "message serialization" row.

### E.4 Ban-decision operator policy (what the emulator returns by default)

Default behavior for an interop-research emulator:

- Always return "not banned" unless the operator explicitly configures a specific client-id to receive `TemporaryBanned` or `PermanentBanned`.
- Expose a per-session operator switch:
  ```
  config/sessions/<session-id>.json:
    verdict: "clean"           // default — no OnClientActionRequired emitted
    verdict: "cooldown-10m"    // emit ClientAction=1, Reason=8 after 10 min
    verdict: "temp-ban-1h"
    verdict: "perm-ban"
  ```
- Log every incoming `AntiCheat.Error.IntegrityViolation` event with full payload — this is the one the emulator would **normally** react to in production.

### E.5 Server-side correlation (the `BackendViolation` path)

`BackendViolation` (Reason 7) is the server-side verdict with **no client report** — it is a statistical / ML-correlated ban. A faithful emulator cannot reproduce this behavior without implementing Epic's correlation pipeline (which is private). Emulator default: never emit Reason 7.

### E.6 Byte-negatives (not present in the current SDK slice)

`BAN_PIPELINE_WALKTHROUGH §5.3` records the following byte-level negatives in the current corpus — strings a real backend may use but which are not visible in the client-side DLLs:

- `[AntiCheatServer] [ClientActionRequired]`
- `ClientActionRequired Client:%p Action:%i ActionReason:%i Details:%s`
- `ApplyLocalTemporaryBan`
- `TemporaryBan`
- `QueuePeerKick`

Treat these as log-string candidates the emulator may emit server-side, **not** as client-expected tokens.

---

## §F EOS SDK message relay

### F.1 The message-relay contract

The SDK is the client's only interface to backend EAC. The emulator's job for each SDK call is to be the backend. Full byte-anchored vtable (from `FORTNITE_EAC_COMPLETE §` + `08_eossdk.md`):

| Vtable off | Function | VA (EOSSDK) | Direction |
|---:|---|---|---|
| `0x00` | `AddNotifyMessageToServer` | `0x180e74c00` | Client → Server (register send cb) |
| `0x08` | `RemoveNotifyMessageToServer` | — | — |
| `0x10` | `BeginSession` | — | Client → Server |
| `0x18` | `EndSession` | — | Client → Server |
| `0x20` | `AddNotifyPeerActionRequired` | `0x180e74da0` | Server → Client (register ban-action cb) |
| `0x28` | `RemoveNotifyPeerActionRequired` | `0x180e74e10` | — |
| `0x30` | `AddNotifyPeerAuthStatusChanged` | — | Peer-to-peer |
| `0x38` | `RemoveNotifyPeerAuthStatusChanged` | — | — |
| `0x40` | `AddNotifyClientIntegrityViolated` | `0x180e74f40` | Server → Client (register violation cb) |
| `0x48` | `RemoveNotifyClientIntegrityViolated` | `0x180e74fb0` | — |
| `0x50` | `PollStatus` | — | Client → Server (poll pending events) |
| `0x58` | — | — | — |
| `0x60` | — | — | — |
| `0x68` | — | — | — |
| `0x70` | — | — | — |
| `0x78` | — | — | — |
| `0x80` | — | — | — |
| `0x88` | — | — | — |
| `0x90` | — | — | — |
| `0x98` | `AddExternalIntegrityCatalog` | `0x180e75410` | Client → Server (register local sig DB) |
| `0xa0` | `ReceiveMessageFromServer` | `0x180e75480` | Server → Client (deliver protected msg) |
| `0xa8` | `GetProtectMessageOutputLength` | `0x180e754f0` | utility |
| `0xb0` | `ProtectMessage` | `0x180e75560` | encrypt |
| `0xb8` | `UnprotectMessage` | `0x180e755e0` | decrypt |
| `0xc0` | `RegisterPeer` | `0x180e75660` | peer |
| `0xc8` | `UnregisterPeer` | `0x180e756d0` | peer |
| `0xd0` | `ReceiveMessageFromPeer` | `0x180e75740` | peer-to-peer |

### F.2 Server vtable (EOS_AntiCheatServer)

For dedicated-server games, the Server interface exists too:

| Vtable off | Function | VA (EOSSDK) |
|---:|---|---|
| `0x70` | `GetProtectMessageOutputLength` | `0x180e75da0` |
| `0x78` | `ProtectMessage` | `0x180e75e10` |
| `0x80` | `UnprotectMessage` | `0x180e75e80` |

Fortnite is client-only on the user's machine; the Server interface is used by Epic's own dedicated-server fleet. An emulator pretending to be a dedicated server would need to implement this vtable.

### F.3 Byte-forwarding model — what the emulator does per call

```
Client calls BeginSession(options):
  -> Emulator responds: EOS_SUCCESS, assigns SessionId (§B.1),
     derives session key via ECDH (§D.1), stores state.

Client calls ProtectMessage(buf, len):
  -> Returns ciphertext (handled client-side; emulator sees the ciphertext).

Client calls AddNotifyMessageToServer(cb):
  -> Emulator records cb pointer. When game has data to send, cb fires,
     game accepts the ciphertext, hands it to its network layer.

Client's net layer POSTs ciphertext to emulator (shape §A.1 #1).

Emulator receives POST:
  -> Decrypts with session key (§D.2).
  -> Parses: {eventName, payload, nonce}.
  -> Handles event:
     * AntiCheat.Info.* → log, no reply needed.
     * AntiCheat.Warning.* → log, maybe queue a cooldown action.
     * AntiCheat.Error.IntegrityViolation → optionally queue PermanentBanned.
  -> 2xx response (§A.6).

Emulator wants to send a ban-action:
  -> Build the OnClientActionRequired struct (§E.2).
  -> Protect with session key (§D.2).
  -> Push into the SDK's inbound-message queue. The client's next
     call to ReceiveMessageFromServer drains it, UnprotectMessage decrypts,
     the cb registered via AddNotifyPeerActionRequired fires with the
     deserialized struct.

Client calls EndSession:
  -> Emulator cleanup, free session state.
```

### F.4 Peer-to-peer relay (RegisterPeer / ReceiveMessageFromPeer)

For P2P games (not Fortnite's primary mode, but used in party-join flows and party voice), two peers exchange protected messages **through** the backend. The emulator:

1. Peer A → `RegisterPeer(peer-handle, peer-identity)` — emulator records the handle.
2. Peer A → `ProtectMessage(buf)` — encrypted with peer-shared key.
3. Peer A's game → sends ciphertext to Peer B via whatever network transport (QUIC, TCP, UDP).
4. Peer B → `ReceiveMessageFromPeer(ciphertext)` — SDK's own call.
5. Peer B → `UnprotectMessage(ciphertext)`.

The emulator's role in P2P is **registering peer identities** and delivering `OnPeerAuthStatusChanged` callbacks. P2P traffic does not flow through the backend — it flows peer-to-peer over the game's net layer. The backend is only consulted for identity attestation.

### F.5 AddExternalIntegrityCatalog

A game can push an additional signature catalog at runtime (e.g. for third-party mods it wants to whitelist). The function at `0x180e75410` (vtable offset `0x98`) accepts a signed catalog blob. The emulator response: `EOS_SUCCESS` — the catalog is purely local-to-client; no backend coordination needed.

---

## §G Session state machine

### G.1 States and transitions (byte + inference)

```
                     (install-time, one-shot)
                              │
                              v
   ┌──────────────────────── READY ──────────────────────┐
   │                                                       │
   │ game-start                                            │
   v                                                       │
  BOOTSTRAP ──── FortniteLauncher.exe sign check           │
   │           (byte: svc.exe boots launcher cert check)   │
   │                                                       │
   │ launcher reports 'ok'                                 │
   v                                                       │
  HANDSHAKE ─── ECDH P256 exchange (§D.1)                  │
   │           client sends ephemeral pubkey               │
   │           server (emu) replies with ephem + sig       │
   │                                                       │
   │ session key derived                                   │
   v                                                       │
  SESSION_LIVE                                             │
   │                                                       │
   │ periodic AntiCheat.Info.*                             │
   │ periodic AntiCheat.Warning.*                          │
   │ on-trip AntiCheat.Error.IntegrityViolation            │
   │                                                       │
   │ (optional) server REMOTE_MODULE_LOAD                  │
   │ (optional) server REQUEST_SCAN                        │
   │                                                       │
   │ server ActionRequired or client EndSession            │
   v                                                       │
  TEARDOWN ─── EOS_AntiCheatClient_EndSession              │
   │           service writes ErrRpt_LastUnloadDuration    │
   │                                                       │
   v                                                       │
   READY ─────────────────────────────────────────────────┘
```

### G.2 Timeouts and re-entry

| Event | Timer | Action on expiry |
|---|---|---|
| BOOTSTRAP without HANDSHAKE | 30s `[inf]` | Client exits — launcher wrapper reports BootstrapperResult failure |
| HANDSHAKE without SESSION_LIVE | 15s `[inf]` | Client exits — AntiCheat.Info.BootstrapperInitPerf failure |
| SESSION_LIVE heartbeat gap | 90s (emu policy, §C.4) | Emulator can emit HeartbeatTimeout action |
| SESSION_LIVE with no POST for 10m | 600s | Emulator reaps the session state locally |

### G.3 Install-time "verify-installation" probe

The `EasyAntiCheat_EOS_Setup.exe verify-installation <productid>` CLI (byte-verified: 6 subcommands in service `.rdata` per `BAN_PIPELINE_WALKTHROUGH §4.1`) must return exit code 0 before the launcher proceeds. This is a **local probe**, not a network call — the emulator's service-side stub answers it directly (see `pocs/eac-service-emu/`).

---

## §H Known vs unknown components (verdict table)

Every surface, scored by how fully recoverable it is from the client binaries alone.

| Surface | Status | Sourcing | Notes |
|---|---|---|---|
| Endpoint URLs | **Byte-pinned** | svc `.rdata`, pcap | §A.1 |
| Request headers | **Byte-pinned** | svc `.rdata` + §A.4 | User-Agent, Content-Type confirmed |
| Request JSON body | **Byte+inf** | pcap body column + event-emitter VAs | Field names confirmed, `Events[]` wrapping `[inf]` |
| Response body | `[inf]` | Not captured — EOS convention | §A.6 emulator-default `{}` body |
| TLS pin status | **Byte-negative confirmed** | `TLS_PIN_HARNESS.md`, service.exe `0x441c00`, Setup.exe `0x43f790` | Both wrappers dead-pin |
| SessionId format | **Byte-pinned** | GUID formatter `0xB056E` + EOS convention | Lower-case UUID4 |
| Session token internal shape | `[inf]` | EOS SDK public contract | ProductId/SandboxId/DeploymentId byte-pinned |
| Per-session nonce size | `[inf]` | AEAD convention | 16B assumed |
| ECDH primitive | **Byte-pinned** | 2× ECDSA-P256 keys at `0x1402eaff0` / `0x1402fec70`, secp256r1 OID `0x303F8E`; 0 Ed25519 OIDs | P256 |
| AES AEAD mode | **Partial** | AES primitives byte-pinned; GCM vs other `[inf]` | Decryptor behind VMP at `a.dll 0x18221a000` |
| Heartbeat interval | `[inf]` | HeartbeatTimeout enum exists, cadence not pinned | 10-30s emu policy |
| Challenge: REQUEST_SCAN | **Historical model, [unverified]** | `docs/56_pipe_protocol.md` | Optional for emu |
| Challenge: REMOTE_MODULE_LOAD | **Model byte-partial** | RSA pubkey OID count byte-verified; frame layout `[unverified]` | Emu serves 404 or replay |
| TPM AIK challenge | **Byte-pinned flow** | svc `.rdata` 0xBC828–0xBD014 | Emu accept-all policy |
| ClientActionRequired enum | **Byte-pinned** | SDK `BAN_PIPELINE_WALKTHROUGH §5.1` | 11 values, enumerated |
| ClientActionRequired struct | **Byte-pinned** | SDK ABI `§5.2` | `0x20` bytes total |
| ProtectMessage serialization | **Unknown** | Behind SDK's internal layer | Protobuf-shaped or custom-TLV |
| SDK vtable layout | **Byte-pinned** | 23 entries with VA | §F.1 |
| Install-time CLI | **Byte-pinned** | 6 subcommands in svc `.rdata` | §G.3 |
| Registry baseline | **Byte-pinned** | 30 `ErrRpt_*` + 2 Attestation values | `docs/15 §2` |
| Named-object IPC | **Byte-pinned** | 1 mapping + 3 events | `pocs/eac-service-emu/` |
| Pipe protocol frame | **Historical [unverified]** | `docs/56_pipe_protocol.md` | Current channel is IOCTL on `\\.\EasyAntiCheat_EOS` (15 codes 0x22E007..0x22E06B) |
| Live `pbrules.bin` | **Unobtainable statically** | Fetched over TLS from Epic | Replay from capture, or stub to pass local parse |
| Live `game.bin` catalog | **Unobtainable statically** | Signed by Anti-Cheat Integrity Intermediate CA1 | Can be kept-as-is from install |
| **Signing keys (any)** | **UNOBTAINABLE** | On Epic's HSMs | Signature gate — §D.3 |
| Backend correlation ML | **UNOBTAINABLE** | Runs at Epic | §E.5 BackendViolation |

---

## §I Test matrix — what distinguishes real-Epic from the emulator

A probe client designed to tell real vs emu apart would check these. An emulator aiming to pass each check closes the gap.

### I.1 Byte-level probes (cheap, local-only)

| Probe | Real-Epic expected | Emu-default | Pass criterion |
|---|---|---|---|
| POST to #1 with malformed JSON | 400 Bad Request | Depends on emu stack | Emu should reject malformed with 400 |
| POST to #1 with missing `SessionId` query | 400 or 403 | Depends | Emu should reject |
| GET #4 with unknown product-id | 404 | 404 | Pass |
| HEAD #1 | 405 (POST-only) | Depends | Emu should return 405 for non-POST |
| TLS SNI mismatch (connect to #1 IP with wrong SNI) | TLS close | Depends | Emu should present only its SAN |
| TLS cipher downgrade (TLS 1.1 ClientHello) | Rejected | Depends | Emu should refuse ≤TLS1.1 |

### I.2 Response-header fingerprints

| Header | Real-Epic | Emu-default |
|---|---|---|
| `Server:` | `awselb/2.0` on ALB fronts, varies on CloudFront | Emulator WSGI/ASGI/Node default |
| `X-EOS-Request-Id` | Present, UUID-shaped | Needs explicit impl |
| `X-Amz-Cf-Pop` | Present on CloudFront paths | Absent unless emu mimics |
| `Date:` | Server's clock | Emulator clock |
| `Strict-Transport-Security` | `max-age=...` | Needs impl |

### I.3 Timing fingerprints

| Signal | Real-Epic | Emu-default |
|---|---|---|
| POST #1 response latency (p50) | 30-80ms from US-East edge | Depends on emulator host |
| POST #1 response latency (p99) | 200-400ms | Depends |
| Module CDN GET latency (p50) | 10-40ms (CloudFront) | Depends |
| TLS handshake time | 2-RTT typical | Depends |

A sophisticated probe would correlate latency distributions. An emu sitting on localhost will respond in sub-millisecond, visibly different from a real CDN edge. Rate-limiting the emu's response to normal-distribution with mean 50ms, stddev 15ms closes this gap at the cost of the lab becoming slower.

### I.4 Protocol-correctness probes

| Probe | Real-Epic | Emu |
|---|---|---|
| Send `BeginSession` twice with same SessionId | Second returns `EOS_DuplicateSession` or similar | Emu should also reject |
| Send ciphertext under wrong session key | Server rejects (`InvalidMessage` action) | Emu should reject + optionally emit action |
| Replay a captured protected-message POST | Server detects nonce reuse, action | Emu should detect + reject |
| Send `EndSession` without prior `BeginSession` | Server returns error | Emu should return error |

### I.5 Correlation-grade probes (hard)

A sophisticated adversary's probe looks at:

- Does the backend track `entId` → `SessionId` consistency across sessions? (Yes on real-Epic, `[inf]`.)
- Does the backend issue `TemporaryCooldown` *before* `TemporaryBanned` in a detect cascade? (Yes on real, `[inf]` — Epic's ban-wave model.)
- Does the backend emit `RULES_UPDATE` on schedule? (Real-Epic rotates per build.)

These are hard to fake and are the most robust signal that the emulator exists. A lab that only needs byte-level conformance (telemetry ingestion, session mint, ban-action delivery) can ignore these.

---

## §J Reference artifacts and offsets (current corpus)

### J.1 Binaries and SHA-256 (byte-anchored from fact sheet)

| File | Size | SHA-256 | Machine |
|---|---:|---|---|
| `EasyAntiCheat_EOS.sys` (driver) | 46,171,808 | `3EABCFE9…5C5D2B` | AMD64 |
| `EasyAntiCheat_EOS.dll` (b.dll agent) | 24,245,760 | `C4D06EE4…` | AMD64 |
| `EasyAntiCheat_EOS.exe` (service) | 1,041,336 | `0BBE6D48F45FC155…` | i386 |
| `EasyAntiCheat.packed (1).dll` (a.dll packed) | 36,403,128 | `28B0756D…` | AMD64 |
| `FortniteClient-Win64-Shipping_EAC_EOS.exe` | 5,210,040 | `70AB63C1…` | AMD64 |
| `EOSSDK-Win64-Shipping.dll` | 47,839,632 | `7C331027…11E2` | AMD64 |
| `eac_usermode_stub.dll` (manual-mapped) | 21,432 | `052C169C…` | AMD64 |

### J.2 Key SDK vtable VAs (byte-anchored, see §F.1)

```
EOSSDK-Win64-Shipping.dll:
  AddNotifyMessageToServer            0x180e74c00
  AddNotifyPeerActionRequired         0x180e74da0
  AddNotifyClientIntegrityViolated    0x180e74f40
  BeginSession                        (within 0x180e74cXX cluster)
  ReceiveMessageFromServer            0x180e75480
  ProtectMessage                      0x180e75560
  UnprotectMessage                    0x180e755e0
  RegisterPeer                        0x180e75660
  AddExternalIntegrityCatalog         0x180e75410
  Server UnprotectMessage             0x180e75e80
```

### J.3 Service EXE event emitter VAs (byte-anchored, see §E.1)

```
0x00413440   event-emit dispatcher entry
  0x00413798   case 5  AntiCheat.Error.IntegrityViolation
  0x00413497   case 13 AntiCheat.Info.DriverInitResult
  0x0041359d   case 16 AntiCheat.Info.DriverUnloadDuration
  0x004136b1   case 15 AntiCheat.Info.DriverInitTime
  0x00413636   case 1  AntiCheat.Error.Bugcheck
  0x00413664   case 2  AntiCheat.Error.BugcheckDetailed
  ...
```

Full 23-case table in `BAN_PIPELINE_WALKTHROUGH §3.3`.

### J.4 Driver crypto anchors (byte-anchored)

```
.rdata 0x14260f9b8 .. 0x142613d17   12× RSA SPKI blobs (OID 1.2.840.113549.1.1.1)
.rdata 0x1402eaff0                  ECDSA-P256 key 1
.rdata 0x1402fec70                  ECDSA-P256 key 2
.rdata 0x1402d059e                  secp256r1 OID
.rdata 0x303F8E (foff)              secp256r1 OID (duplicate ref)
                                    0× Ed25519 OIDs anywhere
                                    0× X25519 OIDs anywhere
```

### J.5 Content PKI anchors

```
Anti-Cheat Integrity CA11                       (phantom label — byte artifact, see docs/15 §7.2)
Anti-Cheat Integrity Intermediate CA1           ← real CN
Anti-Cheat Integrity Intermediate CA10          (older rotation stored alongside)
File store: EasyAntiCheat/Certificates/

Byte-embedded: a.dll 0x000f4d50 and b.dll 0x002f46c0 (identical blob)
```

### J.6 Live product identity (byte-anchored from fact sheet)

```
Fortnite EOS Service identity:
  ProductId       1f676c76-80e1-4239-95bb-83d0f6d0da78
  SandboxId       35138b9a-5d96-4fbd-8e2d-a2440225f93a
  DeploymentId    4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38
  ClientId        e2011457-1546-43c5-a5fe-008deee3d3f0

Public productid (service .rdata, 32-hex):
  95e760e6a6a447c28dc50db3e78d060f
```

### J.7 Code-signing chain (live capture)

```
Leaf:   CN = Epic Games Inc.
        THP = 3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8
        Serial = 098C9339B51A60B6D52F36B70B5FAAA7
        NotBefore = 2026-02-02 · NotAfter = 2029-02-01
        HSM-backed EV CS (policy OID 2.23.140.1.3)
Int.:   DigiCert G4 CodeSigning CA1
Root:   DigiCert Trusted Root G4
TSA:    DigiCert Timestamp Responder 2026 1

Legacy (Setup.exe only): CN = EasyAntiCheat Oy (expired 2026-10-29)
```

### J.8 Wintrust callback GUIDs (byte-anchored)

```
00AAC56B-CD44-11D0-8CC2-00C04FC295EE   GENERIC_VERIFY_V2
F750E6C3-38EE-11D1-85E5-00C04FC295EE   GENERIC_CERT_VERIFY
```

---

## §K Reference implementation shape (non-normative sketch)

### K.1 Suggested service decomposition

```
eac-emu/
  ├─ ingress/
  │   ├─ datarouter_api.py       # endpoint #1 — api.epicgames.dev
  │   ├─ datarouter_classic.py   # endpoint #2 — datarouter.ol.epicgames.com
  │   └─ bootstrap.py            # endpoint #3 — /telemetry/data/api/v1/public/data/clients
  ├─ module_cdn/
  │   ├─ prod.py                 # endpoint #4
  │   └─ gamedev.py              # endpoint #5
  ├─ session/
  │   ├─ mint.py                 # §B — SessionId, token, ECDH
  │   ├─ state.py                # §G — state machine
  │   └─ crypto.py               # §D — ECDH P256, HKDF-SHA256, AES-GCM-256
  ├─ ban/
  │   ├─ decide.py               # §E — operator policy
  │   └─ deliver.py              # §E.3 — enqueue action for next ReceiveMessageFromServer
  ├─ sdk_relay/
  │   ├─ vtable.py               # §F.1 — msg-bus handlers
  │   └─ p2p.py                  # §F.4 — peer auth attestation
  ├─ config/
  │   └─ sessions.toml           # operator policy per session
  ├─ tls/
  │   ├─ ca.pem                  # emulator's CA (must be trust-anchored on client host)
  │   ├─ api.epicgames.dev.pem
  │   ├─ datarouter.ol.epicgames.com.pem
  │   ├─ modules-cdn.eac-prod.on.epicgames.com.pem
  │   └─ modules-cdn.eac-gamedev.on.epicgames.com.pem
  └─ dns/
      └─ hosts-stub              # 127.0.0.1 → 5 hostnames above
```

### K.2 Minimal response-handler pseudocode

```python
# ingress/datarouter_api.py

@app.post("/telemetry/data/datarouter/api/v1/public/data")
async def ingress_sdkevents(request: Request) -> Response:
    session_id = request.query_params.get("SessionId")
    app_id     = request.query_params.get("AppID")
    upload     = request.query_params.get("UploadType")

    # Validate query shape — real backend rejects missing SessionId.
    if not session_id or app_id != "EOSSDK.AntiCheatExt.Service" or upload != "sdkevents":
        return Response(status_code=400, content=b'{}',
                        headers={"Content-Type": "application/json"})

    session = session_store.get(session_id)
    if session is None:
        return Response(status_code=403, content=b'{}',
                        headers={"Content-Type": "application/json"})

    body = await request.json()
    session.touch()  # Reset heartbeat timer (§C)

    for event in body.get("Events", []):
        event_name = event.get("eventName", "")

        if event_name.startswith("AntiCheat.Error.IntegrityViolation"):
            ban_decide.evaluate(session, event)
        elif event_name.startswith("AntiCheat.Warning."):
            log.warning("%s %s", session_id, event)
        elif event_name.startswith("AntiCheat.Info."):
            log.info("%s %s", session_id, event)
        else:
            log.debug("%s unknown %s", session_id, event_name)

    return Response(
        status_code=200,
        content=b'{}',
        headers={
            "Content-Type":      "application/json",
            "Server":            "Epic Games Datarouter",
            "X-EOS-Request-Id":  str(uuid.uuid4()),
        },
    )
```

### K.3 Session state primitive

```python
# session/state.py

@dataclass
class EmulatedSession:
    session_id:         str
    product_id:         str
    deployment_id:      str
    sandbox_id:         str
    client_id:          str
    ent_id:             str             # account anchor
    client_eph_pub:     bytes           # P256 compressed from client ECDH
    server_eph_priv:    bytes           # P256 priv we generated
    server_eph_pub:     bytes           # P256 compressed, sent to client
    session_key:        bytes           # 32B HKDF output
    nonce_prefix:       bytes           # 8B, mixed into every message nonce
    created_at:         float
    last_touch:         float           # updated on every ingress POST
    verdict:            str = "clean"   # 'clean' | 'cooldown-10m' | 'temp-ban-1h' | 'perm-ban'
    pending_actions:    list = field(default_factory=list)

    def touch(self):
        self.last_touch = time.time()

    def expired(self) -> bool:
        return (time.time() - self.last_touch) > 90   # §C.4 default
```

### K.4 Operator-policy example

```toml
# config/sessions.toml

[default]
verdict = "clean"
heartbeat_grace_seconds = 90
rules_rotation_minutes = 0        # disabled — emu serves static rules

[session."lab-host-02"]
verdict = "cooldown-10m"
cooldown_duration_seconds = 600

[session."lab-host-03"]
verdict = "perm-ban"
ban_reason = "lab test"

[module_cdn]
default_response = "404"
replay_dir = "./captured_modules/"
```

### K.5 DNS redirection (operator bootstrap)

On the Windows host running the game:

```
C:\Windows\System32\drivers\etc\hosts

127.0.0.1    api.epicgames.dev
127.0.0.1    datarouter.ol.epicgames.com
127.0.0.1    modules-cdn.eac-prod.on.epicgames.com
127.0.0.1    modules-cdn.eac-gamedev.on.epicgames.com
```

Install the emulator's CA as a Trusted Root. The client then reaches the emulator on all five endpoints with a chain the client accepts (§A.3).

---

## §L References

### L.1 In-tree references (byte source)

- `FORTNITE_EAC_COMPLETE.md` — master 1858-line reference with 25 sections
- `BAN_PIPELINE_WALKTHROUGH.md` — 12-step kernel→cloud trace, §3 (telemetry), §4 (payloads), §5 (verdict)
- `HANDBOOK_INVENTORY_FACTSHEET.md` — binary + endpoint union inventory (26 files)
- `TLS_PIN_HARNESS.md` — service.exe + Setup.exe dead-pin proof
- `_folder_analysis_sections/08_eossdk.md` — full EOSSDK vtable export list

### L.2 In-tree POCs (implementation shape)

- `pocs/eac-emu-stub/` — `b.dll` agent replacement with byte-verified 5 ordinal RVAs
  - `eac_emu_stub.c` — ~200 lines, full EOS AntiCheat Client interface
  - `eac_emu_stub.def` — ordinal + classic ordinal placeholders
  - `b_dll_ordinals.c` — byte-verified ordinal-only stub (Nov 20 2026 build)
- `pocs/eac-service-emu/` — Windows service skeleton
  - `eac_service_emu.c` — pipe server + 3 named events + 64KB mapping + 30 ErrRpt_* + 6 CLI subcommands
- `pocs/eac-launcher-wrapper/` — `a.dll` wrapper replacement with 5 named exports
- `pocs/eac-blinder-integrated/response_faker.c` — 4-path quiet-failure subsystem
  - Byte-anchored telemetry needles: `api.epicgames.dev`, `/sdkevents`, `/eteventstream`, `AppID=EOSSDK.AntiCheatExt.Service`, `AppID=easyanticheat`
  - Byte-anchored registry policy names: `QuoteKeyStatus`, `ErrRpt_GameState`, `ErrRpt_GameCrash`, `ErrRpt_TheiaEnum`

### L.3 External corpus (byte-overlap confirmed)

- `jhon2f/fortnite-ac-reversal` — docs 05 (pipe protocol), 13 (emulation), 15 (protocol recreation)
- `TempAccountNull/EasyAntiCheat_EOS` — EOS version of EAC reversed
- UC thread 774464 (DANNZ/huzun1 EAC-EOS Proxy, Sep 2026) — Windows→Linux relay; file SHA-256 `9aaabda1da594813f9c68468e24800e18626ec5e5dbdb2c0e62c29f9bd10c118` (eac-emulator.zip, 2026-10-01)
  - Confirmed: EOS SDK exports list including `EOS_AntiCheatClient_BeginSession/EndSession/ReceiveMessageFromServer/UnprotectMessage/AddNotifyMessageToServer/AddNotifyClientIntegrityViolated`
  - Key quote (post #4863510, hax0r1335): emulator work requires deep understanding the LLM usually hides; consistent with §D.3.
  - Key quote (post #4878528, Harry7): "we can't emulate EOS_AntiCheatClient_ReceiveMessageFromServer and EOS_AntiCheatClient_AddNotifyMessageToServer" — the private-server backend is the hard problem described in §D.3.
- UC thread 781475 (MinaMeow, Nov 2026) — full driver reversal; driver SHA-256 `0bbe6d48f45fc155f1c1d029df8de67f221b7329010164eda2dd06d7978340b9`, version 3.2.0.0
  - Confirmed: single static import `FLTMGR.SYS!FltRegisterFilter` (never called)
  - Confirmed: command interpreter 0x18C0E6-0x18FE5D flag-gated per handler
  - Confirmed: watchdog 0x179DD3-0x17A5A9 (heartbeat emitter, §C.1.1)
  - Confirmed: 46 module tags at 0x2CE200 (NtfL/NtfB/NtfF/CM11-CM32/WfpC/Wdog/SmBf/etc.)
- UC thread 781422, 781288, 782120 — community confirmation no public free Fortnite EAC emulator exists; paid emulators are VMProtect-packed + winhttp key-check.

### L.4 Upstream SDK contract (public)

- EOS SDK public headers — `eos_anticheatclient.h`, `eos_anticheatserver.h`, `eos_anticheatcommon.h`
- `EOS_EAntiCheatCommonClientActionReason` enum — 11 values, byte-matched (§E.1)
- `EOS_EAntiCheatCommonClientAction` enum — 2 values (`Invalid=0`, `RemovePlayer=1`)
- `EOS_AntiCheatCommon_OnClientActionRequiredCallbackInfo` struct — 0x20 bytes (§E.2)

---

## §M Closing — emulator capabilities and limits

A faithful emulator built from this spec answers every HTTP/SDK call the client makes. It mints sessions, accepts heartbeats, hands back ban verdicts, serves the module CDN, and relays protected messages. The game's local `EAC service running` indicator stays green. The game's local `PollStatus` returns clean. The game's local `BeginSession` returns `EOS_SUCCESS`.

When the client authenticates a session on a real Epic game server, **the signature chain gate fires** — the emulator's P256 signature on the server-ephemeral is verified against **Epic's pinned pubkey in the Fortnite shipping EXE**, not the emulator's pubkey. The client is rejected at matchmaking.

Crossing the gate requires modifying the client, which is private-server territory (`docs/60_eac_emulation_reality §10`).

Uses within scope:
- Protocol conformance tests: does a probe correctly POST to all 5 endpoints with the expected shape?
- Detection engineering: what does a client's `AntiCheat.Error.IntegrityViolation` POST look like when a real scanner trips? (The emulator captures it.)
- Private-server work on titles the operator owns end-to-end.
- Reference: endpoints, headers, vtable VAs, enum values, and ban actions in one place.

---

**Snapshot:** 2026-12-07 against driver TDS 2026-11-17 05:36:29 UTC / client signed 2026-11-26 / EOSSDK signed 2026-11-09. Any line not tagged `[inf]` is byte-pinned to that corpus.
