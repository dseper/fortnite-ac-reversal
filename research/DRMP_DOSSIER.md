---
title: DRMP Public Service — passive characterization
date: 2026-12-08
host: drmp-public-service-prod.ol.epicgames.com
scope: passive HTTP GET only, benign UA, 1 req/s; static binary grep; public-knowledge mining
classification: UNKNOWN
evidence_tier: [ext]  (public DNS/TLS/HTTP + local binary strings)
---

# DRMP — Deep Characterization Dossier

## Overview

Hostname `drmp-public-service-prod.ol.epicgames.com` is **not** publicly resolvable — three independent recursive resolvers (local, 1.1.1.1, 8.8.8.8) each return `NXDOMAIN`, while five control Epic hosts resolve via the same path. The name's **Argo Schema-A `*-public-service-prod.ol.epicgames.com` shape** is a parse match, not a reachability claim. The passive surface — DNS (target + 5 controls + 10 DRM-adjacent siblings), TLS, 30-path HTTP probe, binary string grep across all four EAC/EOS binaries, recursive grep of the internal CT recon corpus, and public knowledge mining — collectively supports **classification `UNKNOWN`**.

## §1 DNS

- `resolves_anywhere`: **False**

| Resolver | Status | Final name | IPs | Aliases |
|---|---|---|---|---|
| system (`<system>`) | NXDOMAIN | — | — | — |
| cloudflare (`1.1.1.1`) | NXDOMAIN | — | — | — |
| google (`8.8.8.8`) | NXDOMAIN | — | — | — |

### §1.1 Control probes — known-live Epic hosts

Same resolver path as the target. If these resolve and the target does not, the target's NXDOMAIN is real, not a resolver artifact.

| Host | resolves_anywhere | Sample IPs |
|---|---|---|
| `account-public-service-prod.ol.epicgames.com` | True | 100.58.84.231, 100.61.218.198, 184.194.149.70, 23.20.184.254 |
| `entitlement-public-service-prod.ol.epicgames.com` | True | 3.208.238.85, 44.199.44.19, 54.227.219.182 |
| `catalog-public-service-prod.ol.epicgames.com` | True | 100.50.42.118, 3.210.193.89, 44.194.87.67 |
| `fulfillment-public-service-prod.ol.epicgames.com` | True | 100.30.31.177, 3.220.227.69, 44.195.50.220 |
| `lightswitch-public-service-prod06.ol.epicgames.com` | True | 104.18.12.27, 104.18.13.27 |

### §1.2 Sibling DRM-adjacent candidates

Candidate DRM-branded Epic service names. All NXDOMAIN.

| Host | resolves_anywhere |
|---|---|
| `drm-public-service-prod.ol.epicgames.com` | False |
| `drm-platform-public-service-prod.ol.epicgames.com` | False |
| `rights-public-service-prod.ol.epicgames.com` | False |
| `license-public-service-prod.ol.epicgames.com` | False |
| `licensing-public-service-prod.ol.epicgames.com` | False |
| `ownership-public-service-prod.ol.epicgames.com` | False |
| `drmp-public-service.ol.epicgames.com` | False |
| `drmp.ol.epicgames.com` | False |
| `drmp-public-service-prod06.ol.epicgames.com` | False |
| `drmp-public-service-prod08.ol.epicgames.com` | False |

- getaddrinfo: `[Errno 11001] getaddrinfo failed`

## §2 TLS

TLS handshake failed: `gaierror: [Errno 11001] getaddrinfo failed` — expected given §1 NXDOMAIN. No subject, issuer, SAN list, serial, dates, SPKI hash, or cipher is obtainable without the host existing.

## §3 HTTP sweep

All 30 probe paths failed at `getaddrinfo` (expected: §1 NXDOMAIN); no response bytes were returned. Status, headers, title, and body are therefore unavailable for every path.

Paths that were attempted (and failed at DNS):

- `/`
- `/health`
- `/actuator/health`
- `/actuator/info`
- `/ping`
- `/status`
- `/version`
- `/api/v1`
- `/api/v1/`
- `/api/v1/health`
- `/api/v1/info`
- `/api/v1/users/me`
- `/drmp/`
- `/drmp/api/v1/`
- `/drmp/health`
- `/rights`
- `/entitlement`
- `/entitlement/api/v1/`
- `/license`
- `/license/api/v1/`
- `/auth`
- `/oauth/token`
- `/.well-known/openid-configuration`
- `/robots.txt`
- `/favicon.ico`
- `/swagger.json`
- `/swagger-ui.html`
- `/api-docs`
- `/openapi.json`
- `/openapi.yaml`


## §4 Binary cross-reference

Raw-byte regex `drmp[a-zA-Z0-9/._-]{0,32}` (case-insensitive) and whole-word `DRM`:

| File | Size (bytes) | drmp hits | DRM hits |
|---|---:|---:|---:|
| `FortniteClient-Win64-Shipping_EAC_EOS.exe` | 5210040 | 0 | 1 |
| `EasyAntiCheat_EOS.exe` | 1041336 | 0 | 0 |
| `eac_usermode_485212454814.dll` | 21432 | 0 | 0 |
| `EOSSDK-Win64-Shipping.dll` | 47891344 | 0 | 0 |

No `drmp` substring found in any of the four EAC/EOS binaries. The service name does not appear as a literal string in the client-side EAC surface — so the client does not talk to DRMP directly (or the URL is built up from parts, or it lives in a different binary not covered here).

### §4.2 `DRM` whole-word samples (first 20 per file)

**FortniteClient-Win64-Shipping_EAC_EOS.exe** — 1 total:

```
@0x00438d21  ctx='T......VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_L'
```

_Interpretation: the single `DRM` hit in the Fortnite launcher is `VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_LAYOUT_EXT` — a Vulkan graphics API error enum, unrelated to Epic DRM._

## §5 Public knowledge

- WebSearch `"drmp-public-service-prod.ol.epicgames.com" OR "drmp.ol.epicgames"`: no direct public mention; the hostname fits Epic's `*-public-service-prod.ol.epicgames.com` schema but is undocumented.
- WebSearch `Epic Games "DRM Platform" service API entitlement ownership`: no product branded 'DRM Platform'. Epic's DRM-adjacent public surface is the **EOS Ecom Entitlement + Ownership APIs** at `api.epicgames.dev/epic/ecom/v{1,4}/...`, documented at dev.epicgames.com. 'Ownership verification token' is Epic's DRM primitive for third-party services.
- UnknownCheats index: 0 hits for `Epic DRMP`, 0 hits for `Epic DRM API`. The cheat scene has not catalogued this service — either because it's recent, private, or because clients don't hit it directly from user-mode game code.

## §6 Classification

**Classification: `UNKNOWN`**

Evidence:
- DNS NXDOMAIN on 3 public resolvers while 5/5 control Epic hosts resolve via the same path — the absence is real, not a local-resolver artifact.
- all 30 HTTP paths failed at DNS step; no body, headers, TLS cert, or SPKI is extractable.
- DRM-adjacency siblings (drm-/rights-/license-/licensing-/ownership--public-service-prod.ol.epicgames.com, plus bare drmp variants): 0/10 resolve — Epic does not host an obvious DRM-branded public service.
- EAC/EOS binary corpus (4 files, ~53 MiB): 0 'drmp' substring hits; whole-word 'DRM' hits = 1 (the single hit is Vulkan's 'VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_LAYOUT_EXT' — unrelated to Epic DRM).
- WebSearch: no public mention of 'drmp-public-service-prod' as an Epic service; UnknownCheats index: 0 hits for both 'Epic DRMP' and 'Epic DRM API'. Epic's actual DRM-adjacent public surface is the EOS Ecom Entitlement+Ownership API (`api.epicgames.dev/epic/ecom/v{1,4}/...`), which lives under the already-distinct `entitlement-public-service-prod.ol.epicgames.com` host.

### §6.1 Resolvability premise

The host is not currently a live Epic service: three independent recursive resolvers (local, 1.1.1.1, 8.8.8.8) return `NXDOMAIN` for the exact name, while five control Epic hosts resolve via the same path. The entry that surfaced the name as publicly resolvable is therefore either a generator artifact (parse hallucination) or a since-decommissioned host; the Argo Schema-A inventory should be updated accordingly.

## §7 Open gaps

- No authenticated probe. Even if the host were live, a service behind an Epic access-token wall would respond very differently to an unauthenticated caller.
- Only four binaries grep'd (Fortnite launcher, EAC service EXE, EAC usermode DLL, EOSSDK). The Epic Games Launcher main EXE, the Fortnite shipping game binary, and any client-side DRM/entitlement library may still contain the string.
- 'DRMP' could still expand to Digital Rights **Management** Platform, Digital Rights **Metadata** Platform, Data Rights **Management** Platform, or a codename unrelated to DRM entirely. Without a live host, this cannot be cross-checked against an Authorization-header error, actuator/info build tag, Swagger spec, or `/.well-known/openid-configuration` issuer field.
- Argo CT corpus (`B_ct_new_zones.json`, 2204 hosts on `*.internal.epicgames.net`) was grep'd recursively for `drmp` (case-insensitive) — **zero matches**. The entire `recon/` directory also yields zero matches. The internal Epic footprint harvested so far contains no trace of this codename.
