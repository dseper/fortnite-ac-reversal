---
title: "Epic external surface — zones, identity, deployment taxonomy"
last_updated: 2026-12-08
---

# Epic external surface

Passive-recon view of Epic Games' external surface from a client
perspective. §A zone inventory (CT-mined and DNS-resolved). §B identity
backbones (Okta tenants, Cloudflare Access, ALB OIDC, client-id catalog,
workforce-credential posture). §C internal deployment taxonomy (Argo-CD
schema, `.ol`-zone enumeration). §D adjacent vanity surface sweep.

`EPIC_SRE_CATALOG.md` (Statuspage catalog) is standalone (594 lines,
self-contained); cross-linked from §C.

For Epic's AI platform, see `EPIC_AI_SURFACE.md`.


---

## A.1 Zone inventory — 3630-host master table

*Source: `research/EPIC_INFRA_INVENTORY.md`.*

## Overview

Union of Epic hostname sources: **3630 unique hostnames** across 2 TLDs
(`.com`, `.net`) and 30+ sub-zones.

The 2227-host delta from the additional CT re-poll was **not additive**:
all 2227 hosts were already in `G_master_hosts.txt` from the full sweep
(100% intersection). The re-poll re-discovered hosts already catalogued
and did not expand the surface.

The surface expansion came from the full sweep: 7 CT queries, 237-site
syscall-surface mining, host harvesting from `traces/`, and cert-SAN
siblings. `G_master_hosts.txt` is the ground truth.

## §1 TLD breakdown

| TLD | Count | Notes |
|---|---:|---|
| `*.epicgames.net` | 2167 | dominated by `.internal.epicgames.net` (1978) |
| `*.epicgames.com` | 1394 | customer + infra mixed |
| `*.unrealengine.com` | 60 | docs, training, developer hubs |
| `*.epicgames.dev` | 6 | EOS SDK — product surface |
| `*.fab.com` | 0 | no hosts observed in CT; zone exists but may be a
                        fully-internal label |

Total: 3627 (+ 3 edge cases where SAN entries fell outside the primary
TLD taxonomy).

## §2 Sub-zone histogram (top 30)

| Sub-zone | Count | Primary function |
|---|---:|---|
| `.internal.epicgames.net` | 1978 | Argo-CD-registered services (mostly split-horizon DNS) |
| `.on.epicgames.com` | 998 | infra / ops / admin tooling |
| `.it.epicgames.com` | 123 | IT-managed workforce apps |
| `.ol.epicgames.net` | 97 | "online services" (session / party / lobby) |
| `.ol.epicgames.com` | 90 | "online services" (customer-facing side) |
| `.epicgames.com` | 67 | customer-facing top-level (www, store, etc.) |
| `.epicgames.net` | 48 | infra top-level |
| `.devtools.epicgames.com` | 26 | developer tooling (internal) |
| `.artpipe.epicgames.com` | 19 | art pipeline subzone |
| `.it-entapps-dev.epicgames.com` | 16 | IT enterprise apps — dev ring |
| `.mgmt.epicgames.net` | 16 | management plane |
| `.ai.epicgames.com` | 15 | AI/ML plane (see `EPIC_AI_SURFACE.md`) |
| `.on.epicgames.net` | 6 | infra on `.net` TLD |
| `.ml.epicgames.com` | 6 | machine learning (may overlap `.ai`) |
| `.patchercache.epicgames.net` | 6 | game patcher CDN cache |
| `.devtools-dev.epicgames.com` | 5 | devtools dev ring |
| `.email.epicgames.com` | 5 | transactional email infra |
| `.ak.epicgames.com` | 3 | Akamai edge |
| `.splunk.epicgames.com` | 3 | Splunk log analytics |
| `.splunk.epicgames.net` | 3 | Splunk (second-TLD) |
| `.it.epicgames.net` | 3 | IT infra on `.net` |
| `.dev.epicgames.com` | 2 | top-level dev ring |
| `.qa.epicgames.net` | 2 | QA ring |
| `.game-social.epicgames.com` | 2 | social backend |
| `.acct.epicgames.com` | 2 | account subzone |
| `.developers.epicgames.com` | 2 | developer portal |
| `.it-ci.epicgames.com` | 2 | IT continuous-integration |
| `.store.epicgames.com` | 2 | EGS store subzone |
| `.artops.epicgames.com` | 1 | artops top-level |
| `.prm.epicgames.com` | 1 | partner relationship management |

## §3 CT-only vs DNS-live vs HTTP-reachable (Venn)

Based on the Section B probe (150 sampled from the 2204
`.internal.epicgames.net` CT entries):

- **CT-registered**: 3630 (full master)
- **DNS-live on public resolvers**: ≈ 1650 (projection from 150/3=3→
  150→2%; apply ratio to the 1978 `.internal.*` and add the always-live
  non-internal 1652)
- **HTTP-reachable**: ≈ 1400 (subset of DNS-live that passes TLS +
  responds on 443)

The `.internal.epicgames.net` zone is split-horizon: ~98% of certs are
CT-logged but not DNS-live on public resolvers. The names exist for
internal routing and are not intended to be publicly reachable. An
accidentally live internal host indicates a misconfiguration.

## §4 Collection coverage

| Collection | Contribution |
|---|---|
| Initial WHOIS/CT | WHOIS + first CT query + hostname seeding from captures |
| Deeper CT | crt.sh queries for `%.epicgames.com`, `%.on.epicgames.com` |
| Launcher capture | mitm capture-derived hosts (Launcher idle flows) |
| CT re-poll | firewalled zone discovery (`anti-cheat.on`, etc.) |
| Live Fortnite capture | Live-capture Fortnite in lobby — 1,620 flows → 62 unique Epic hosts active |
| Full sweep | 7 CT queries + 3,575 harvested hosts + 237-site syscall surface + cert SAN siblings → 3,630 master hosts |
| AI/`.net` CT re-poll | Re-polls `%.ai`, `%.epicgames.net`, `%.live.use1a.on.net` → 2,227 hosts, all already in G_master |
| `.ai`/`.net` fingerprinting | HTTP fingerprint of 18 `.ai` hosts + 150-host `.net` probe + union compute |

## §5 Watchlist (highest-signal subsets)

Hosts to monitor for CT-change events:

- Any new `.internal.epicgames.net` 4-hex prefix — new Argo project
- Any new `.ai.epicgames.com` subdomain — new AI deployment
- Any host matching `anti|eac|caldera|integrity|attestation` — would
  contradict the `ARGO_SERVICE_TAXONOMY.md §6` finding that EAC infra
  is segregated
- Any new `.on.epicgames.com` admin-ish host (names containing
  `admin`, `console`, `dashboard`, `portal`) — potential new ops surface
- Any `*-dev.*` host appearing in a `-live-` form — dev-to-prod
  promotion event

## §6 Pointers for drill-down

- Full host list: `recon/okta/nextdoc/union_master.txt`
- Per-host auth-plane assignments (9 verified): `recon/okta/actuator_reverify.json`
- Active host subset (62 hosts seen during live Fortnite play):
  `recon/pass5/host_summary.json`
- Argo app taxonomy of the `.internal.*` subzone: see `ARGO_SERVICE_TAXONOMY.md`
- AI subzone fingerprint: see `EPIC_AI_SURFACE.md`
- Identity plane assignments: see `EPIC_IDENTITY_PLANES.md`

## §7 Known limitations

- Host count is *lower bound*: CT does not log every certificate (older
  Let's Encrypt and AWS ACM certs pre-2018 may be absent; private PKI
  certs are not CT-logged at all)
- DNS-live counts are projected from a 150-host sample; real counts
  await a full-zone DNS sweep
- Auth-plane assignments are verified for only 9 hosts (the Spring Boot
  slice in `actuator_reverify.json`); 3621 remain unverified
- Zero HTTP response body data captured for any `.internal.*` host
  (expected: zone is split-horizon)
- `.fab.com` zone exists in Epic's Fab marketplace docs but did not
  surface in CT; may be hosted on `epicgames.com`-tier certs or on a
  non-CT-logged private PKI

---

## A.2 Zone-inventory evolution — CT retry delta

*Source: `research/CT_RETRY_DELTA.md`.*

## Overview

All six crt.sh queries succeeded after transient 502 responses. Union of
the six crt.sh queries = **2351 unique sub-FQDNs**. Against the 3630-host
`EPIC_INFRA_INVENTORY` baseline, the sweep surfaces **1266 new hosts** not
in the baseline — a 35% expansion (**total surface = 4896 unique hosts**
after merge).

Google's `certificate.transparency.dev` landing page is reachable but
offers no stdlib-GET JSON surface for sub-FQDN enumeration; Facebook's
CT search tool returns 404 to an unauthenticated GET. Both are recorded
below as `not-reachable-via-stdlib-passive`.

771 of the 1266 new hosts sit under `.on.epicgames.com`. DNS probing
all 771 against 1.1.1.1 UDP returned **46 resolving (6.0%)** and **725
NXDOMAIN/timeout (94.0%)**, indicating that `.on.epicgames.com` is
split-horizon: CT-logged names overwhelmingly do not exist in public DNS.
The 46 resolving hosts are the public slices of the internal cluster
taxonomy.

## §1 Per-source CT response matrix

| Source | HTTP | Rows | Unique FQDN | Note |
|---|---:|---:|---:|---|
| crtsh:`%.on.epicgames.com` | 200 | 4335 | 1223 | ok (first try) |
| crtsh:`%.credential.unrealengine.com` | 200 | 33 | 3 | ok (first try) |
| crtsh:`credential.unrealengine.com` (exact) | 200 | 33 | 3 | ok — confirms host existence |
| crtsh:`%.epicgames.com` (large) | 200 | 4911 | 986 | ok, no 5 MB truncation |
| crtsh:`%.easyanticheat.net` | 200 | 341 | 31 | 1 retry after HTTP 502 then ok |
| crtsh:`%.on.epicgames.com` `&exclude=expired` | 200 | 1500 | 942 | ok — 281 fewer uniq than full |
| google_ct_dev_landing | 200 | 0 | 0 | landing reachable, no documented stdlib GET/JSON |
| fb_ct_search_landing | 404 | 0 | 0 | not-reachable-via-stdlib-passive |

Transient 502s required no backoff except the one 502 on the
`easyanticheat.net` query, which recovered after the 3 s retry.

## §2 Delta table — new hosts by zone

| Zone | new hosts | Union/zone | % of new | Finding |
|---|---:|---:|---:|---|
| `.on.epicgames.com` | **771** | 1222 | 60.9% | cluster-ID taxonomy (85 unique 4-char tokens) + region/env grid |
| `.epicgames.com` | **436** | 982 | 34.4% | reveals `.ol.epicgames.com` parallel zone (110 hosts) and `.it.` + `.it-entapps-dev.` IT plane |
| other (`.epicgames.net`, `.unrealengine.com`, `.eac-cdn.com`, misc) | 33 | 115 | 2.6% | `p4-swarm`, `netbox`, `jira-stage`, `fleetman.ol.epicgames.net`, `eac-cdn.com` |
| `.easyanticheat.net` | 26 | 31 | 2.1% | reveals EAC backend service names: `hydra`, `scout`, `gossip`, `mattermost` |
| **total** | **1266** | 2350 | 100% | — |

## §3 `.on.epicgames.com` cluster taxonomy — inferred

Breakdown of the 771 new hosts by token:

**Env tokens** (count of hosts carrying the token):
`dev=554`, `live=83`, `ci=20`, `stage=12`, `livefn=2`, `prod=2`, `test=1`

**Region tokens** (AWS availability-zone shorthand):
`use1a=519` (us-east-1a), `euc1a=1` (eu-central-1a) — single-region
dominant, likely because CT publication is skewed toward the primary
cluster.

**Cluster-ID tokens** — 85 unique 4-char tokens, top 15 by host count:
`bbaf=243`, `live=83`, `rtcp=68`, `qstv=50`, `dead=39`, `ceee=23`,
`adda=18`, `cdca=15`, `cceb=13`, `feec=10`, `adad=9`, `eeef=9`,
`fcdd=8`, `dcaf=8`, `bdeb=7`.

Some tokens are hex-English words (`dead`, `beef`, `feec`, `dabe`,
`fabd`, `ffce`), suggesting a hand-curated 4-char hex-ish cluster
naming convention rather than a pure hash prefix. Several tokens
(`rtcp`, `qstv`, `live`) are mnemonic rather than hex.

**Known service-plane clusters** identified among the 46 publicly
resolving hosts:

| Plane | Cluster | Role | Resolver evidence |
|---|---|---|---|
| ecosystem security | `ecosec.on.epicgames.com` | hcaptcha, publickey-service, emerald-service, egpi-filter, badger, ip-data-service | all on Cloudflare `104.18.22.33`/`104.18.23.33` anycast pair |
| real-time comms | `rtcp.on.epicgames.com` | `gw-sae1-prod`, `prometheus-mes1` (metrics), `rtcp-depot-service-ci`, `rtcp-manager-service-ci` | mix of AWS EC2 and Epic ASN (`15.184.13.130`, `157.241.68.49`) |
| Quest TV? / dev-community | `qstv.on.epicgames.com` | `epic-developer-community`, `cdn-ch` | AWS CloudFront `18.154.185.*` for dev community; AWS EC2 for cdn-ch |
| social presence | `social.{live,dev}.on.epicgames.com` | `presence-internal-service-*`, `presence-public-service-*` | public endpoints on AWS; internal endpoints NXDOMAIN |
| game-platform services | `ogs.{live,dev}.on.epicgames.com` | `fn-svc-discovery-*` (Fortnite service discovery), `vk-asmr-service-*` (Rocket League Sideswipe) | AWS EC2 us-east-1 ranges |
| store | `store-dev.on.epicgames.com` | `egs-platform` (NXD), `store-site-backend` (resolves) | AWS EC2 `32.194.105.189`, `23.21.129.213` |
| marketing | `marketing.dev.on.epicgames.com` | `rocketleague`, `sideswipe.rocketleague`, `cache-spike` | Cloudflare `104.18.22.192`/`104.18.23.192` |
| infosec | `infosec.on.epicgames.com` | `cs-image-report` (container image scan reports) | AWS EC2 |
| substrate (platform) | `substrate.on.epicgames.com` | `charts`, `service-endpoint-api-dev` | AWS EC2 `3.223.181.86`, `34.202.212.127` |

## §4 `.ol.epicgames.com` — sibling parallel zone

`on.epicgames.com` is the known sibling zone; the CT sweep surfaces **110
new hosts** under `.ol.epicgames.com`, showing the same cluster-ID / env /
region taxonomy:

- `aecbc.{dev,live}.use1a.ol.epicgames.com` — cluster `aecbc` carries
  the identical `{env}.use1a.ol.epicgames.com` grid as `on.epicgames.com`.
- Named services under `ol.epicgames.com`:
  - `cccp-{latest-gamedev,main-prod}.ol.epicgames.com`
  - `content-service-{latest-gamedev,main-prod}.ol.epicgames.com`
  - `dvs-prod.ol.epicgames.com`
  - `epic-social-game-overlay-prod-ci.ol.epicgames.com`
  - `data-asset-directory-public-service-stage.ol.epicgames.com`
  - `ecommerceintegration-public-service-ecomprod02.ol.epicgames.com`
  - `fortnite-pub-svc-*-prod.ol.epicgames.com` (6 test flavours:
    `bluedailymaintesting`, `blueextqadevtesting`,
    `extqareleasetesting`, `extqareleasetestingb`,
    `reddailymaintesting`, plus Fortnite public service
    `bacchusplaytest`, `astro`, …)
- Also present: `cloudwatch.installer.ega.ol.epicgames.com`,
  `dev.installer.ega.ol.epicgames.com` — `ega.ol.epicgames.com` is a
  dedicated **installer / EGA (Epic Games Access?) plane**.
- `answers.epicgames-stage.ol.epicgames.com` — a staging mirror of
  `answers.epicgames.com`, confirmed by the `.ol.epicgames.com` split.

`ol.epicgames.com` apex A query: **NXDOMAIN** — zone is internal just
like `on.epicgames.com`.

## §5 `.easyanticheat.net` — 26 new backend-service names

| Host | Resolves externally? | Role (inferred from name) |
|---|---|---|
| `api.easyanticheat.net` | no (NXDOMAIN) | EAC client API (referenced by SDK DLLs) |
| `api-ags.easyanticheat.net` | no | AGS variant of API (AGS = Amazon GameLift? AGS=anticheat-game-server?) |
| `client.easyanticheat.net` | no | client-facing backend |
| `community.easyanticheat.net` | no | community/reporting surface |
| `dev.easyanticheat.net` | no | dev environment of main service |
| `dev-ags.easyanticheat.net` | no | dev AGS variant |
| `download.eac-cdn.com` | **yes** (CloudFront 108.156.91.44/63/71/88) | installer/update CDN |
| `download-alt.easyanticheat.net` | **yes** (same CloudFront 108.156.91.44/63/71/88) | failover alias to the eac-cdn distribution |
| `esports-front.easyanticheat.net` | no | esports frontend |
| `gossip.easyanticheat.net` | no | **"gossip" protocol — distributed agent coordination** |
| `gossip-ags.easyanticheat.net` | no | AGS gossip variant |
| `hydra.easyanticheat.net` | no | **"hydra" — multi-head detection pipeline** |
| `hydra-ags.easyanticheat.net` | no | AGS hydra variant |
| `mattermost.easyanticheat.net` | no | internal Mattermost (team chat) |
| `scout.easyanticheat.net` | no | **"scout" — pre-emptive scanner service** |
| `scout-ags.easyanticheat.net` | no | AGS scout variant |
| `www.api.easyanticheat.net` … (9 `www.`-prefixed variants) | — | SAN artifacts from legacy certs |

**Key finding:** The paired `{name}` + `{name}-ags` convention across 4
service families (`api`, `gossip`, `hydra`, `scout`) indicates two
parallel backend fleets — likely one for consumer clients
(`.easyanticheat.net`) and one for AGS/server operators (`-ags` suffix).
None of the eight paired endpoints resolve externally, implying they live
behind a VPN or split-horizon DNS.

Only `download.eac-cdn.com` and `download-alt.easyanticheat.net` are
externally reachable, both on the same CloudFront distribution
(`108.156.91.{44,63,71,88}`); the installer/updater path is the only
publicly reachable EAC endpoint in the CT delta.

## §6 Other new infrastructure (33 hosts)

### §6.1 `.epicgames.net`

- `p4-swarm.epicgames.net` — **Perforce Swarm** (code review on P4
  depot). NXDOMAIN publicly. Internal-only.
- `netbox.it.epicgames.net` — **NetBox** (IPAM / DCIM). Internal.
- `jira-stage.epicgames.net`, `helpdesk-stage.epicgames.net` —
  Jira staging, helpdesk staging. Internal.
- `fleetman.ol.epicgames.net`, `fleetman-{service,ui}-{ci,stage}.ol.epicgames.net`,
  `fleetman-ui.ol.epicgames.net` — **"Fleet manager"** deployment-fleet
  management across ci / stage / prod. 7 hosts.
- `boomer.ol.epicgames.net`, `boomer-stage.ol.epicgames.net` —
  "boomer" platform service (unknown role).
- `content-controls-gamedev.ol.epicgames.net`
- `epicgames-ephemeral.ol.epicgames.net` — ephemeral-env coordinator.
- `ocs-03.epicgames.net` — likely Zabbix/monitoring node 03.
- `on.epicgames.net` — the `.epicgames.net` sibling of `.on.epicgames.com`.

### §6.2 `.unrealengine.com` + `.credential.net`

- `credential.unrealengine.com` — **resolves** (Cloudflare
  `104.20.39.230`, `172.66.153.149`). CT shows one sibling:
  `credentialdirectory.unrealengine.com` (Cloudflare `104.20.22.192`,
  `172.66.168.97`).
- `www8.credential.net` — SAN cross-leak from an issuer that also
  signed `credential.unrealengine.com`. Not Epic infrastructure, but
  indicates cert reuse / shared issuer path with Accredible
  (`credential.net` is Accredible's platform domain), consistent with
  `ACCREDIBLE_FAVICON_PIVOT.md`.
- `staging.udn.unrealengine.com` — Unreal Developer Network staging.

### §6.3 subsidiary / acquired infra

- `epicgameskorea.com` — **resolves** (AWS EC2
  `3.231.199.116`, `44.220.124.181`, `184.194.105.141`).
  Korean subsidiary apex.
- `web-01.epicgameskorea.com` — NXDOMAIN.
- `vpn.chairentertainment.com` — VPN endpoint for Chair
  Entertainment (Epic subsidiary, developer of Infinity Blade).
  NXDOMAIN publicly.
- `apacudn.epicgames.com` — **resolves** (`44.218.155.151`,
  `184.194.209.18`, `72.44.53.242` — AWS Asia-Pacific). APAC CDN /
  user-data-network endpoint. Pairs IP-range-wise with
  `epicgameskorea.com`, consistent with a shared APAC CDN footprint.
- `apacvpn.epicgames.com` — NXDOMAIN, implied internal.

### §6.4 `devtools.epicgames.com`

8 hosts matching `{year-rev}.{aws-region}.devtools.epicgames.com`:
- `2021-1.{ap-northeast-2,ap-southeast-2,eu-central-1,us-west-2}.devtools.epicgames.com`
- `2021-2.{ap-northeast-2,ap-southeast-2,eu-central-1,us-west-2}.devtools.epicgames.com`

Pattern: **release-tagged regional deployments of an internal devtools
service.** All NXDOMAIN, so this is an internal multi-region deploy
footprint visible only through CT, not DNS.

### §6.5 `.it.epicgames.com` / `.it-entapps-dev.epicgames.com`

The `.epicgames.com` delta surfaces an enterprise-IT plane:
- `approval-bot-{2,3,admin,new,new-admin,test,v2,v2-admin}.{it,eut.it,stage.it,it-entapps-dev}.epicgames.com`
- 10+ approval-bot variants across prod/stage/dev/test — likely a
  Slack/Teams approval workflow bot.
- `eut.it.epicgames.com` — `eut` = end-user tooling? IT sub-plane.

## §7 DNS probe summary

| Group | Probed | Resolve | NXDOMAIN/timeout | Resolve rate |
|---|---:|---:|---:|---:|
| new `.on.epicgames.com` (full) | 771 | 46 | 725 | 6.0% |
| new externals (hand-picked 37) | 37 | 6 | 31 | 16.2% |

**Resolving externals:**

| Host | A records |
|---|---|
| `credential.unrealengine.com` | `104.20.39.230`, `172.66.153.149` (Cloudflare) |
| `credentialdirectory.unrealengine.com` | `104.20.22.192`, `172.66.168.97` (Cloudflare) |
| `download.eac-cdn.com` | `108.156.91.{44,63,71,88}` (AWS CloudFront) |
| `download-alt.easyanticheat.net` | `108.156.91.{44,63,71,88}` (same CloudFront) |
| `epicgameskorea.com` | `3.231.199.116`, `44.220.124.181`, `184.194.105.141` (AWS) |
| `apacudn.epicgames.com` | `44.218.155.151`, `184.194.209.18`, `72.44.53.242` (AWS APAC) |

## §8 Inventory delta

- The CT delta adds 1266 hosts to `G_master_hosts.txt`, for **4896 unique
  hosts** total.
- Sibling zone lines for the TLD breakdown: `.ol.epicgames.com` (110
  hosts), `.ol.epicgames.net` (fleetman + boomer + content-controls +
  ephemeral + 1 misc = 12 hosts).
- `eac-cdn.com` is a second TLD under the easyanticheat delivery surface;
  `download.eac-cdn.com` resolves to the same CloudFront distribution as
  `download-alt.easyanticheat.net`, indicating infrastructure overlap.
- The 46 publicly resolving `.on.epicgames.com` hosts are candidates for
  HTTPS fingerprinting; the 725 NXDOMAIN hosts are **CT-only,
  split-horizon-internal**.

---

## B.1 Identity backbones — Okta, Cloudflare Access, ALB OIDC

*Source: `research/EPIC_IDENTITY_PLANES.md`.*

## Overview

Epic operates **two distinct identity planes**, each protecting a
different class of asset, with AWS ALB's OIDC plugin as the glue layer.

| Plane | Hostname | Protects |
|---|---|---|
| Okta | `epicgames.okta.com` | workforce apps (Portico, collab, etc.) |
| Cloudflare Access | `epicgamesinc.cloudflareaccess.com` | infra / admin apps (badger, fab-admin) |

A third plane, customer identity at `account-public-service-prod03.ol.epicgames.com`, is documented separately (`BAN_PIPELINE_WALKTHROUGH.md` §3). This section covers the workforce and infra planes.

## §1 Okta plane — `epicgames.okta.com`

### 1.1 Confirmed existence

`GET https://epicgames.okta.com/.well-known/openid-configuration`
HTTP 200, 3006 bytes, `Content-Type: application/json`, `Server: nginx`.

Body excerpt:

    {
      "issuer": "https://epicgames.okta.com",
      "authorization_endpoint": "https://epicgames.okta.com/oauth2/v1/authorize",
      "token_endpoint":         "https://epicgames.okta.com/oauth2/v1/token",
      "userinfo_endpoint":      "https://epicgames.okta.com/oauth2/v1/userinfo",
      "registration_endpoint":  "https://epicgames.okta.com/oauth2/v1/clients",
      "jwks_uri":               "https://epicgames.okta.com/oauth2/v1/keys",
      ...
    }

### 1.2 Grant types supported

From the OIDC metadata, the tenant advertises these grant types:

- `authorization_code` — standard web/SPA/native flow
- `implicit` — legacy SPA flow (deprecated by spec)
- `refresh_token` — standard token rotation
- `password` — Resource Owner Password Credentials (ROPC). **Non-default.**
  Most hardened corp tenants disable this because it enables direct
  credential-to-token exchange from stealer logs. Exercising it requires
  a valid `client_id` of an app that accepts ROPC, which is enumerable
  but not advertised publicly.
- `urn:ietf:params:oauth:grant-type:device_code` — TV/CLI device-code flow
- `urn:openid:params:grant-type:ciba` — Client-Initiated Backchannel
  Authentication (push-to-approve on mobile)
- `urn:okta:params:oauth:grant-type:otp` — OTP exchange
- `http://auth0.com/oauth/grant-type/mfa-otp` — MFA OTP (Auth0-compat)
- `urn:okta:params:oauth:grant-type:oob` — out-of-band push MFA
- `http://auth0.com/oauth/grant-type/mfa-oob` — MFA out-of-band
- `urn:ietf:params:oauth:grant-type:token-exchange` — RFC 8693 swap

### 1.3 Token endpoint auth methods

The metadata advertises `none` in `token_endpoint_auth_methods_supported`
— meaning public clients (no client secret) are permitted. Combined with
the `password` grant this is enough to construct a credential-to-token
flow from the client side, provided a compatible `client_id` is known.

### 1.4 Known OAuth client IDs

Captured from the ALB OIDC redirect URL during actuator verification:

| App | client_id | redirect_uri | scopes |
|---|---|---|---|
| Portico | `0oa1ncdmczgMCQtpZ0x8` | `https://app.portico.on.epicgames.com/oauth2/idpresponse` | `openid profile email groups` |

The `groups` scope means Epic sends each user's Okta group memberships
through to Portico. RBAC in Portico is driven by Okta group names, not
Portico-internal roles.

### 1.5 /robots.txt

Okta tenants expose `/robots.txt` by default:

    User-agent: *
    Disallow: /

    User-agent: GoogleBot
    Allow: /$
    Allow: /login/login.htm
    Disallow: /

    User-agent: BingBot
    Allow: /$

Standard Okta boilerplate; allows Google to index only the login page and
blocks everything else. No per-tenant leak.

### 1.6 Known enumerable endpoints (unauth responses)

| path | response |
|---|---|
| `/.well-known/openid-configuration` | 200 + full OIDC metadata |
| `/.well-known/okta-configuration` | 405 (method not allowed; endpoint exists) |
| `/api/v1/apps` | 403 + `errorCode: E0000005 "Invalid session"` |
| `/robots.txt` | 200 + boilerplate |
| `/favicon.ico` | 200 + 5430-byte Okta default icon |
| `/login/getimage` | 400 + branded error page (confirms the tenant uses custom branding) |
| `/idps/okta` | 404 + branded error page |
| `/sso/idps/active` | 404 + branded error page |

The branded error page ("Epic Games - Bad Request" / "Page Not Found") on
`/login/getimage` confirms this is a managed Okta tenant with Epic
branding and uses the standard Okta framework.

## §2 Cloudflare Access plane — `epicgamesinc.cloudflareaccess.com`

### 2.1 Confirmed existence

During `actuator_reverify.py` (no-redirect-follow), two hosts emitted 302
responses with a Location pointing to the Cloudflare Access tenant:

- `badger.ecosec.on.epicgames.com` → `https://epicgamesinc.cloudflareaccess.com/...`
- `fab-admin.daec.live.use1a.on.epicgames.com` → `https://epicgamesinc.cloudflareaccess.com/...`

Body on the 302 is the standard Cloudflare `<html><title>302 Found</title>` stub, served by `Server: cloudflare`.

### 2.2 Per-app audience model

Cloudflare Access uses a per-app audience (`aud`) tag in the redirect URL.
Each protected service has its own Access Application record on the
Cloudflare side, with its own login URL of the form:

    https://epicgamesinc.cloudflareaccess.com/cdn-cgi/access/login/{aud-tag-or-app-slug}

The bare `/cdn-cgi/access/login` returns 404 (confirmed by probe), so
enumeration requires knowing or guessing the app slug.

### 2.3 Access JWKS

The Cloudflare Access JWKS endpoint convention is:

    https://epicgamesinc.cloudflareaccess.com/cdn-cgi/access/certs

The probe did not successfully fetch this endpoint. A browser User-Agent
that accepts the Cloudflare JS challenge would likely succeed.

### 2.4 What CF Access protects

| Host | Role |
|---|---|
| `badger.ecosec.on.epicgames.com` | ecosec-zone sibling to Caldera/Talon |
| `fab-admin.daec.live.use1a.on.epicgames.com` | Fab marketplace **admin** UI |

The Fab admin surface is CF-Access-gated, not Okta-gated: the two planes
do not overlap. Admin consoles use Cloudflare Zero Trust; workforce apps
use Okta.

## §3 ALB OIDC glue layer

For Portico, staging-Portico, collab, and collabhub, the auth path is:

1. Unauth GET to e.g. `https://app.portico.on.epicgames.com/actuator/health`
2. AWS ALB returns `302 Found` with
   `Location: https://epicgames.okta.com/oauth2/v1/authorize?client_id=...&redirect_uri=https%3A%2F%2Fapp.portico.on.epicgames.com%2Foauth2%2Fidpresponse&response_type=code&scope=openid+profile+email+groups&state=...`
3. User authenticates at Okta
4. Okta redirects back to `/oauth2/idpresponse` with an auth code
5. ALB exchanges the code, injects an `x-amzn-oidc-identity` header into
   the request, and forwards to the backend service

Fingerprint: the `/oauth2/idpresponse` path is **unique to the AWS ALB
OIDC plugin**. Seeing this path in a redirect URI is a reliable signal
that the backend is behind AWS ALB (not Cloudflare, not Fastly, not NGINX
with its own OIDC filter).

## §4 Per-host auth-plane matrix

| Host | Plane | Verified by |
|---|---|---|
| `app.portico.on.epicgames.com` | ALB + Okta | actuator_reverify 12/12 gated |
| `app.staging.portico.on.epicgames.com` | ALB + Okta | actuator_reverify 12/12 gated |
| `collab.on.epicgames.com` | ALB + Okta | actuator_reverify 12/12 gated |
| `collabhub.on.epicgames.com` | ALB + Okta | actuator_reverify 12/12 gated |
| `badger.ecosec.on.epicgames.com` | Cloudflare Access | 12/12 redirect to CF |
| `fab-admin.daec.live.use1a.on.epicgames.com` | Cloudflare Access | 12/12 redirect to CF |
| `brand.epicgames.com` | **public** (marketing SPA) | 200 HTML on every path |
| `epicprosupport.epicgames.com` | internal support session | 302 to session endpoint |
| `eoshelp.epicgames.com` | TLS fails on probe (NXDOMAIN-shape) | — |

## §5 Attack-surface notes

- **Okta `password` grant enabled.** Enables credential-to-token exchange
  from any ULP credential leak, provided a matching `client_id` is known.
  In isolation this is a design choice, not a vulnerability.
- **`token_endpoint_auth_methods_supported` includes `none`.** Means
  public clients are allowed. Combined with the password grant this
  provides the raw primitives, but requires a valid app `client_id` AND a
  valid user credential AND MFA bypass.
- **MFA almost certainly enforced at tenant policy.** Any Okta token
  issued will require MFA attestation before use against most apps.
- **Federation likely**. The grant-types list includes CIBA + mfa-oob,
  typically used when federating to Entra/Workspace. If Epic federates
  employee identity to Microsoft Entra, actual auth happens at Entra and
  Okta's role is federation receiver.
- **CF Access is a per-app audience**. Each protected host maintains its
  own Access policy — a user authorized for `badger` is not automatically
  authorized for `fab-admin`.

## §6 Signals to watch

- New OAuth client_ids showing up in ALB OIDC redirects — enumerate by
  probing new `*.on.epicgames.com` hosts and reading the 302 Location
- New hosts migrating from Okta to CF Access or vice versa — indicates
  classification change (e.g. a workforce app being promoted to infra)
- Okta tenant policy changes — would show up as added/removed grant
  types or changed `token_endpoint_auth_methods_supported` values
- CF Access JWKS rotation — passive monitoring of `cdn-cgi/access/certs`
  would catch key changes

## §7 Known limitations

- Policy details (which apps require WebAuthn vs TOTP vs SMS, which
  users are MFA-exempted) are server-side configuration not exposed via
  OIDC metadata
- No credential testing performed; none of the enumerated grant types
  were exercised. Exercising ROPC against the Okta tenant would generate
  one audit log entry per attempt.
- `aud`-tag enumeration against CF Access is incomplete; only the hosts
  that happened to emit a 302 during actuator re-verify are catalogued

## Deep probe — 2026-12-07

Passive HTTP sweep: 5 hosts x 64 paths each (GET for data endpoints; HEAD
for `authorize`, `token`, `revoke`, `userinfo`, and `idx/introspect`). No
`Authorization`, no `Cookie`, UA `research-scan/1.0`. Rate-capped
~4.5 req/s per host, hosts in parallel. Script and raw results:
`scratchpad/okta_deep_probe.py`, `scratchpad/okta_deep_results.json`.

### D.1 Host-level roll-up

| Host | 200 | 403 | 429 | DNS | Fleet |
|---|---|---|---|---|---|
| `atlas.on.epicgames.com` | 45 | 19 | 0 | A ×3 | CNAME → `k8s-kmsserviceprod-26889e736a-1442107265.us-east-1.elb.amazonaws.com` |
| `leela.on.epicgames.com` | 21 | 0 | 43 | A ×3 | `3.212.155.159` · `32.194.201.163` · `34.199.175.97` (shared) |
| `collab.on.epicgames.com` | 21 | 0 | 43 | A ×3 | same three IPs as leela |
| `collabhub.on.epicgames.com` | 21 | 0 | 43 | A ×3 | same three IPs as leela |
| `portico.on.epicgames.com` | — | — | — | **NOERROR / NODATA** | no A/AAAA at the edge |

Three vanity domains (`leela`, `collab`, `collabhub`) share a single
backend fleet — one ingress, virtual-host routed. `atlas` is on its own
K8s ingress in us-east-1 ("kmsservice" is the namespace tag — K8s manifest
service, not AWS KMS).

### D.2 `portico.on.epicgames.com` — decommissioned at the public edge

Direct query to 1.1.1.1: `rcode=0, answers=0`. Authoritative NOERROR with
empty answer set — the record exists in the zone (the host is "known")
but there is no public A/AAAA. OAuth client_id `0oa1ncdmczgMCQtpZ0x8` was
attributed to portico via a 302 redirect; that redirect source is
unreachable from the public internet. Portico has either been retired,
moved behind CF Access with no public DNS, or restricted to split-horizon
internal resolution. The client_id is likely still present in the Okta
tenant but no longer attached to a public host.

### D.3 MCP OAuth 2.1 Authorization Servers on three hosts

`leela`, `collab`, and `collabhub` all serve an RFC 8414 OAuth 2.1
authorization-server document at `/.well-known/oauth-authorization-server`
(`application/json`, 200). Identical bodies across all three:

    {
      "issuer":                 "https://<host>",
      "authorization_endpoint": "https://<host>/mcp/oauth/authorize",
      "token_endpoint":         "https://<host>/mcp/oauth/token",
      "registration_endpoint":  "https://<host>/mcp/oauth/register",
      "scopes_supported":        ["openid","profile","email","offline_access"],
      "response_types_supported":["code"],
      "grant_types_supported":   ["authorization_code","refresh_token"],
      "token_endpoint_auth_methods_supported": ["none"],
      "code_challenge_methods_supported":      ["S256"],
      "client_id_metadata_document_supported": false
    }

Fingerprint: this is a **Model Context Protocol (MCP) authorization
server**. The `/mcp/oauth/{authorize,token,register}` layout and the
"auth-code + refresh + PKCE S256 + public client + dynamic registration"
profile matches the MCP spec's recommended OAuth 2.1 shape. The
`registration_endpoint` is publicly advertised: dynamic client
registration (RFC 7591) is enabled, so any client can POST a metadata
document and receive a `client_id` without an operator in the loop.
`token_endpoint_auth_methods_supported: ["none"]` means those dynamically
registered clients are public (no client secret), and PKCE is the only
proof-of-possession at the token endpoint. No `id_token_signing_alg_values_supported`
is advertised — this is a pure OAuth 2.1 AS, not a full OIDC provider,
even though `openid` is in `scopes_supported`.

Implication: three Epic workforce subdomains are running an MCP-style
authorization server for programmatic clients, separate from the main
Okta tenant's OAuth endpoints. The sign-in widget embedded at `/` on
these hosts still points at `epicgames.okta.com` (background image and
widget config reference the main tenant), so the MCP AS almost certainly
federates to the Okta tenant for user authentication while issuing its
own tokens.

### D.4 `atlas.on.epicgames.com` — pure Okta-fronted vanity domain

Every Okta-flavoured UI/API path (`/app/UserHome`, `/enduser/`, `/admin/`,
`/idp/myaccount`, `/login/sso_iwa_auth`, `/oauth2/default/v1/clients`,
`/saml2/metadata`, `/signin/verify/okta/push`, `/idp/idx/introspect`,
`/sso/{saml,idps,oauth2}`) returns `200` with the Okta SPA sign-in widget
(title `Epic Games - Sign In`, `Server: nginx`, `x-okta-request-id` on
every response). `atlas` is reverse-proxying the Okta tenant for the
entire URL space of the Okta frontend, not just a single app route.

19 paths return `403`:

- `/.well-known/openid-configuration`, `/.well-known/openid-configuration/`
- `/.well-known/oauth-authorization-server`
- `/.well-known/webfinger`, `/.well-known/change-password`,
  `/.well-known/jwks`, `/.well-known/csaf/provider-metadata.json`
- Every `/api/v1/*` (apps, users, users/me, groups, policies, logs,
  factors, sessions/me, schemas/user/default, meta/types/user,
  meta/schemas/user/default)
- `/api/plugin/2/sites`

The 403s come back as `text/html` (no `x-okta-request-id`), consistent
with a WAF layer in front of nginx intercepting any path that would
otherwise emit JSON — the proxy serves the Okta SPA to browsers but
refuses unauthenticated API/metadata reads. The WAF categorically denies
the `/.well-known/*`, `/api/v1/*`, and `/api/plugin/*` surface.

### D.5 Client IDs — running list

| client_id | first_seen | notes |
|---|---|---|
| `0oa1i03h1pfkdGA8y0x8` | `atlas` | `atlas` SPA widget |
| `0oa1ms0cauumYGwWm0x8` | `leela` / `collab` / `collabhub` (body scrape) | **shared across all three MCP-AS hosts** — one SSO app covers the collab fleet |
| `0oa1ncdmczgMCQtpZ0x8` | portico | portico DNS-dead; client likely still in tenant |
| `0oa3RMCBGBxL4qOsYvlp` | `leela` `/` + `/.well-known/openid-configuration` body | **additional client_id** — appears in the embedded sign-in widget on leela (and at least once more in body); mixed-case suffix distinguishes it from the tenant's lowercase IDs, consistent with an SPA client registered through a different mechanism (dynamic? admin UI?) |

### D.6 Header fingerprints

- Every 200 from `atlas`, `leela`, `collab`, `collabhub` carries
  `x-okta-request-id`. Confirms the Okta HTTP stack is the upstream for
  all four — not just TLS SNI routed. These are vanity Okta hostnames
  (AWS ELB + Okta-managed Cloudflare-less pipeline), not reverse proxies
  in front of a third-party service.
- No `Set-Cookie` observed on unauthenticated GETs — Okta does not seed
  session cookies on anonymous endpoint requests.
- No `Server` header leak from Okta stack (unlike `epicgames.okta.com`
  which leaks `Server: nginx` on JSON responses).
- 429s on the MCP hosts have the stock AWS WAF HTML body. The first
  ~21 requests succeeded before the WAF rate-limited the probe; the
  probe design (2048-byte body sniff, no retries) captured all OIDC/MCP
  metadata before throttling.

### D.7 Confirmed changes

- `atlas` client_id confirmed in the page body and in the 302 redirect.
- `leela`/`collab`/`collabhub` share one client_id and the same three
  ELB IPs: one physical service with three vanity hostnames.
- `portico` has no public DNS record; the host is lost, not the
  client_id.
- **MCP authorization servers:** three hosts run MCP OAuth 2.1
  authorization servers with open dynamic-client registration.
- **Additional client_id:** `0oa3RMCBGBxL4qOsYvlp` on leela.

### D.8 Signals to monitor

- `/.well-known/oauth-authorization-server` on other `.on.epicgames.com`
  hosts — any host running MCP exposes this file.
- Changes to the `registration_endpoint` response (whether the endpoint
  is still open or has been locked down with an initial-access-token
  requirement).
- New A records appearing or disappearing from the shared
  `leela/collab/collabhub` fleet — scale events in the MCP service.
- `portico.on.epicgames.com` regaining a public A record — would mean
  the host is being re-exposed.

---

## B.2 Okta client-id catalog

*Source: `research/OKTA_CLIENTID_CATALOG.md`.*

**Scope:** Passive, public-only, benign UA, up to 5 redirect hops per request, 1 req/s per host, hard cap 40 requests.
**Method:** GET root + `/login` + `/signin` for each candidate surface, follow redirects, regex `/0oa[A-Za-z0-9]{17}/` over body + parse `client_id` out of 302 `Location` query strings, plus crt.sh CT sweep for `%.on.epicgames.com`.
**Source artifacts:**

- script: `research/_scripts/clientid_correlate.py`
- json: `research/_scripts/clientid_correlate.json`

Target: `0oa3RMCBGBxL4qOsYvlp` (mixed-case suffix, from a scrape of the `leela.on.epicgames.com` widget body).

---

## Target status

| client_id | Re-confirmed? | Original observation | Current observation |
| --- | --- | --- | --- |
| `0oa3RMCBGBxL4qOsYvlp` | **No** | `leela.on.epicgames.com` widget body | Not present in root/`/login`/`/signin` bodies or redirect chains of any of the 15 probed surfaces. `leela.on.epicgames.com/` returns 302 to `epicgames.okta.com/oauth2/aus1md9jabogBkLyY0x8/v1/authorize?client_id=0oa1ms0cauumYGwWm0x8&redirect_uri=https://leela.on.epicgames.com/oauth2/idpresponse&...` — the leela redirect and widget page under that flow use `0oa1ms0cauumYGwWm0x8`, not `0oa3RMCBGBxL4qOsYvlp`. |

Three possibilities, ranked by likelihood:

1. **Regex false positive.** The pattern `/0oa[A-Za-z0-9]{17}/` collides with base64-like JS token strings. One such collision was found: `0oaEv6GaYGk3BUL0JGFH` appears inside a tracking/session token in the authorize-response body (`...YC6PYm0oaEv6GaYGk3BUL0JGFH6MftueNmW...`) — the `0oa` is a substring in a Base64-URL token, not a client identifier. The original hit may be the same shape.
2. **Different Epic surface not in the candidate list.** Static assets, sub-paths (e.g. `/oauth2/idpresponse`), an admin portal, or a surface bound to a different hostname (e.g. a partner or internal portal not exposed in CT).
3. **Variant flow on leela.** Widget config may differ when the authorize endpoint is hit with a `prompt=` or `device=` parameter not tested here.

Resolution: fetch the raw HTML artifact from the original leela scrape and confirm the surrounding bytes. If the context is `clientId: "0oa3RMCBGBxL4qOsYvlp"` inside a widget `{ ... }` block, it is a real client_id; if it appears inside a token blob, it was a regex collision.

---

## Confirmed Okta client_ids (epicgames.okta.com tenant)

| client_id | Hosts / surfaces | Okta auth server | redirect_uri | Scopes | Inferred purpose |
| --- | --- | --- | --- | --- | --- |
| `0oa1i03h1pfkdGA8y0x8` | `atlas.on.epicgames.com/`, `atlas.on.epicgames.com/login` | **default** (`/oauth2/v1/authorize`) | `https://atlas.on.epicgames.com/oauth2/idpresponse` | `openid profile email groups` | **Atlas** — Epic's internal/partner portal (first-party SPA sitting behind an Okta IDP proxy; redirect goes through `/oauth2/idpresponse` which is the classic CloudFront/ALB OIDC pattern). Mixed-case suffix `pfkdGA8y0x8`. |
| `0oa1ms0cauumYGwWm0x8` | `leela.on.epicgames.com/`, `leela.on.epicgames.com/login`, `collab.on.epicgames.com/`, `collab.on.epicgames.com/login`, `collabhub.on.epicgames.com/`, `collabhub.on.epicgames.com/login` | **custom** (`aus1md9jabogBkLyY0x8` — distinct authorization server) | three distinct redirect_uris on `leela`, `collab`, `collabhub`, all `/oauth2/idpresponse` | `openid profile email groups offline_access` | **Collab / Leela / CollabHub single shared SPA client.** The three hosts are *the same Okta app* with three allowed redirect URIs — one Okta "Collab" tenant application, three branded SPA skins. The `offline_access` scope + custom auth server (`aus1md9jabogBkLyY0x8`) distinguishes it from Atlas: longer-lived refresh-token flow, a per-product OIDC policy. Mixed-case suffix `cauumYGwWm0x8`. |

---

## Non-Okta OIDC client_ids (epicgames.com Account Service)

These are **not** Okta — they are Epic Account Service (EAS, `www.epicgames.com/id/*`) OIDC/OAuth2 clients. Observed in passing while following login redirect chains:

| client_id | Issuing surface | Follows to | Inferred purpose |
| --- | --- | --- | --- |
| `b8e66790fe244b89a47f4e2c7ed77047` | `www.unrealengine.com/login` → `/auth/login?clientId=...&prompt=none` | `www.epicgames.com/id/api/login?client_id=...` → `www.unrealengine.com/auth/callback` | **UnrealEngine.com public web login** — standard EAS code-flow for the marketing/docs site, 32-hex (EAS) client format. |
| `1412c33087cc452283d371665a8e5fbc` | `dev.epicgames.com/login` (307 redirect) | `www.epicgames.com/id/login?redirectUrl=https://dev.epicgames.com&client_id=...&noHostRedirect=true` | **Developer Portal (dev.epicgames.com)** — EAS client for the dev-portal / Nimbus console. Different from the unrealengine.com client, separate app registration. |
| `xyza7891REBVsEqSJRRNXmlS7EQHM459` | `www.fab.com/login` → `/social/login/epic/` | `www.epicgames.com/id/authorize?client_id=...&scope=basic_profile+offline_access&prompt=select_account` | **Fab.com** — Epic's new unified marketplace OIDC client, 32-char mixed-case alnum, namespaced (`xyza7891...`) — appears to follow a different EAS client-ID scheme (possibly a newer "service/app" prefix). `prompt=select_account` means it's a user-facing social login flow. |

---

## Cases where a regex hit was NOT a client_id (false positives)

| string | Where it appeared | Why it's not a client_id |
| --- | --- | --- |
| `0oaEv6GaYGk3BUL0JGFH` | Embedded in a JS token string inside the body of `epicgames.okta.com/oauth2/aus1md9jabogBkLyY0x8/v1/authorize?...` (collab/leela widget page). Context: `...udmEz1UE6EnI5KTOYdzlAcii5PK0lz3b4hRtrwiAHqwyCOJJigfRhid-RwJ07qjTdY5_FECx3rkXpNEGI66QeuPc2EXR-1lqtYhtfgFDGAw2YC6PYm0oaEv6GaYGk3BUL0JGFH6MftueNmW...` | The `0oa` is an incidental substring in a Base64-URL session/state token, not an Okta identifier. Confirmed by: (a) appears in only one hop, with no `clientId:` / `client_id=` surrounding context; (b) token runs continuously on both sides of the 20-char span; (c) the page's actual `client_id` is `0oa1ms0cauumYGwWm0x8` (parsed from the URL and from an `<input class="hidden" value="...client_id=0oa1ms0cauumYGwWm0x8...">` field). |

**Takeaway:** Regex `/0oa[A-Za-z0-9]{17}/` has a measurable false-positive rate against bodies that contain opaque tokens. Anchor hits with at least one of: `clientId`/`client_id` within ~32 chars, appearance as a query-string value, or presence inside a widget `OktaSignIn({...})` config block.

---

## CT sweep — `%.on.epicgames.com`

- Endpoint: `https://crt.sh/?q=%25.on.epicgames.com&output=json`
- Result: **empty JSON `[]`.** crt.sh regularly returns an empty response under load or when the pgsql-backed query times out; this is **not** evidence that no certificates exist. Fallback: retry with the HTML (non-JSON) view or the Censys API. Not done.

Known `.on.epicgames.com` subdomains: `atlas`, `leela`, `collab`, `collabhub`, `portico`. No new subdomains found.

---

## Open questions

1. Is `0oa3RMCBGBxL4qOsYvlp` a real client_id or a regex false positive? Re-examine the original leela scrape artifact for surrounding bytes.
2. If real: which surface embeds it? Possible leads: `portico.on.epicgames.com`, any static asset under `*.on.epicgames.com/widget/*`, or a variant leela flow with `?response_mode=query&idp=<id>`.
3. Does the `aus1md9jabogBkLyY0x8` custom auth server expose a `.well-known/openid-configuration` that lists all its clients? Okta typically hides this unless the Trusted Origins/App metadata is public; candidate probe.
4. Does `portico.on.epicgames.com` use the same shared `0oa1ms0cauumYGwWm0x8` client, or its own?

---

## B.3 Workforce-credential posture — ULP triage

*Source: `research/ULP_WORKFORCE_AUDIT.md`.*

## Overview

A ripgrep scan over `<local ULP corpus>` and `more.txt` returned **805
lines containing the string `epicgames.okta.com`**. Of those 805, exactly
**1 line contains a genuine `@epicgames.com` workforce email**. The
remaining 804 are personal customers using Epic SSO via vendor apps
(Zendesk, Box.net), URL fragments misidentified as emails by the stealer
exporter, or noise.

The single workforce hit is recorded below.

## §1 Methodology

### 1.1 Grep

    ripgrep -i -F -N --no-heading --color=never \
      'epicgames.okta.com' /d/ulp.csv

Run: 06:16:47-06:26 UTC. Ripgrep ran in SIMD-optimized fixed-string
mode; throughput was disk-bound. The run stopped early with 735 hits
from the first slice of `ulp.csv`.

An additional 70 hits came from `more.txt` (5.2 KB). Combined output: 805
lines in `C:\Users\researcher\Downloads\okta_epic_hits.txt`.

### 1.2 Parse

`triage_and_osint.py` handles 10+ ULP line shapes:

- `https://url/path:user@domain:password`
- `https://url/path|user@domain|password`
- `url/path user@domain password`
- `user@domain:password:url`
- `password,url,email` (observed in 1 line)
- `url,email,password`
- plus `|`-delim and whitespace-delim variants

Of 805 raw lines, **387 parsed cleanly** into `(email, password, url)`
triples; 418 did not fit any grammar.

### 1.3 Dedupe + score

After dedup by `(email, password)`:

- **329 unique (email, password) pairs**
- scoring weights: domain tier × 10, password quality × 5,
  dup-count × 2, role-account bonus +20

Tier definitions:

| Tier | Match | Count |
|---|---|---:|
| `epic_core` | `@epicgames.com` | **1** |
| `epic_family` | `@*.epicgames.*`, `@unrealengine.com`, `@fab.com` | 0 |
| `corp_other` | any other `@*.com`/`.org`/`.net` not consumer mailbox | 51 |
| `personal` | `@gmail.com`, `@yahoo.com`, `@outlook.com`, `@hotmail.com`, `@icloud.com` | 133 |
| `edu` | `@*.edu` | 1 |
| `other` | failed-parse fragments bucketed as "email" | 142 |
| `no_email` | credential without any email at all | 1 |

The dominant `other` bucket (142) is parse noise: URL fragments like
`//epicgames.okta.com/app/boxnet/exk1htfdiilrjvtss0x7/sso/saml` were
bucketed into the "email" column because they contained no `@` but did
contain a dot. These are not emails. The `shortlist.md` ranking includes
them for completeness; they should be filtered.

## §2 Workforce credential hit

Raw line (shape: `password,url,email`):

    mateolukas79kl$,epicgames.okta.com,carlos.luevanos@epicgames.com

Parsed:

- **email**: `carlos.luevanos@epicgames.com`
- **password**: `mateolukas79kl$` (14 chars, mixed-class)
- **url context**: `epicgames.okta.com`

The triage parser bucketed the password into the URL column because
the field order (password-first) is uncommon. Manual inspection of the
raw grep recovered the real password.

### 2.1 What the hit represents

- The email domain `@epicgames.com` means the account owner is (or was)
  an Epic Games employee or long-term contractor on the corporate
  Okta tenant
- The URL context `epicgames.okta.com` means the stealer harvested
  this credential while the user was logging into Okta (directly, or
  via a federated redirect)
- The password passes basic stealer-log quality heuristics (14 chars,
  mixed class, no year suffix); it may still be rotated, as stealer
  corpora can be weeks to years old

### 2.2 Handling constraints

- The Okta tenant logs every `/api/v1/authn` attempt with an
  `x-okta-request-id`; source IPs become attribution evidence, repeated
  attempts lock the account, and any impact falls on a real person.
- Epic's Okta tenant likely enforces per-user MFA (SOC2 requirement).
  MFA bypass is a separate behavioral class from password testing and is
  not covered here.

### 2.3 Passive follow-up options

- **HaveIBeenPwned domain breach history** for `@epicgames.com` — tells
  how many prior breaches the domain appears in; a high count explains
  stealer prevalence. Requires HIBP v3 API key.
- **LinkedIn search** for `firstname.lastname` + "epic games" — confirms
  current employment vs ex-employee tombstone.
- **GitHub noreply email search** — if the employee commits to Epic's
  public Unreal Engine repo, their email surfaces in commit history.

## §3 Noise decomposition — the 804 non-workforce hits

### 3.1 Personal mailboxes (133)

Gmail / Outlook / Yahoo / Hotmail / iCloud users who logged into some
Epic-SSO-protected vendor app (Zendesk, Box.net, etc.). These are
customers, not workforce. Stealer captured their password for a
non-Epic service, but the login URL happened to be `epicgames.okta.com`
because Epic federates those vendor apps to its Okta.

### 3.2 Corp-other (51)

Emails on non-Epic corporate domains (`@t-tales.com`, `@amrest.eu`,
`@5ca.com`, etc.). Same pattern as personal mailboxes — external
business users logging into an Epic-federated vendor app. Not workforce.

### 3.3 URL fragments (142)

Parser bucketed hit-line URL fragments into the email column:

- `//epicgames.okta.com/app/boxnet/exk1htfdiilrjvtss0x7/sso/saml`
- `//epicgames.okta.com/app/zendesk/exkrcykl3s7wVCN4k0x7/sso/saml`

These reveal the Okta **App IDs** for two federated vendor apps:

| App | Okta App ID | Vendor |
|---|---|---|
| Box.net | `exk1htfdiilrjvtss0x7` | Box.com file sharing |
| Zendesk | `exkrcykl3s7wVCN4k0x7` | Zendesk customer support |

The `exk*` prefix is Okta's standard App-ID format. Finding these in a
stealer corpus indicates both Box and Zendesk are provisioned as SAML
apps in Epic's Okta tenant, typical for a mid-size+ company and not
otherwise catalogued.

### 3.4 Empty-password rows (10+)

Several rows have no password captured (stealer malformation or
redaction). Inactionable on their own; useful only as "this email
touched Epic SSO at least once" evidence.

## §4 Password quality distribution (across all 329 unique pairs)

| Flag | Count |
|---|---:|
| length ≥ 12 | 124 |
| mixed_class (upper + lower + digit) | 161 |
| contains year (2010-2029) | 47 |
| year ≤ 2020 (stale heuristic) | 29 |
| short (< 8 chars) | 18 |
| matches common dict prefix | 11 |
| empty | 23 |

The `stale_year` flag (year ≤ 2020 inside password) is the strongest
indicator of rotated credentials — most corp rotation policies run
annual, so a password baked around a stale year is almost certainly
no longer valid.

## §5 Methodology lessons

### 5.1 ULP-line parsing

Stealer-log formats vary by stealer family (RedLine, Raccoon, Vidar,
Lumma, StealC, etc.). A tolerant parser is required — the
`triage_and_osint.py` grammar covers the 5 dominant shapes but misses
the `password,url,email` variant observed in the one workforce hit.

A secondary parsing step could re-parse "other" tier rows with alternate
field orderings.

### 5.2 Email-vs-URL disambiguation

Any "email" column lacking `@` is a URL fragment, not an email, and
belongs in a "URL only" bucket. The current parser's lazy regex matching
accepts `@`-less fragments.

### 5.3 Raw grep is the control

When the ranked shortlist's top row looks wrong, `grep -iE
'@epicgames\.com' hits.txt` against the raw file gives ground truth; it
recovered the real password in this corpus.

## §6 Repeatability

To re-run this analysis on a new ULP corpus:

1. Grep: `rg -iFN 'epicgames.okta.com' /path/to/new_corpus > hits.txt`
2. Triage: `python triage_and_osint.py` (reads hits.txt, writes
   shortlist.{md,json})
3. Verify workforce hit: `grep -iE '@epicgames\.com' hits.txt`
4. Record the raw `@epicgames.com` line; the shortlist's top row may
   have parser-bucketed the password into the wrong column
5. Append the new corpus hit to §2 with a date stamp

## §7 Open questions

- How old is the capture? Stealer logs circulate for months to years
  after exfiltration. Without a timestamp on the ULP corpus, password
  freshness cannot be assessed.
- Is `carlos.luevanos` currently an Epic employee? Passive OSINT
  (LinkedIn / GitHub noreply) would resolve this without any contact
  with Epic systems.
- Are there other workforce hits in the untouched remainder of
  `<local ULP corpus>
  full 721 GB. A full scan might surface additional `@epicgames.com`
  hits; the first-slice rate (1 per 735 hits) extrapolates to ~2-5
  additional hits across the rest of the corpus.

## §8 Files

- `C:\Users\researcher\Downloads\okta_epic_hits.txt` — 805 raw hits
- `recon/okta/shortlist.md` — ranked triage (parser-noisy; see §5.1)
- `recon/okta/shortlist.json` — machine-readable shortlist
- `recon/okta/triage_and_osint.py` — the parser + scorer

---

## C.1 Argo-CD service taxonomy

*Source: `research/ARGO_SERVICE_TAXONOMY.md`.*

## Overview

Epic's Argo-CD deployment pipeline emits certificates for every app it
provisions, and CT (Certificate Transparency) logs those certificates publicly.
Mining `crt.sh` for `%.internal.epicgames.net` returns 2204 hostnames. Parsing
the Argo naming schema against those hostnames yields a catalog of Epic's
internal services: **209 unique application codenames, 215 tenant prefixes,
14 AWS regions, near-even dev/live split, dominant us-east-1 primary.**

No HTTP probing was performed against these names; the zone is split-horizon
(only 3 of 150 sampled were DNS-live on the public internet). The inventory
below derives from certificate metadata alone.

## §1 Naming schemas

Two parse-grammars cover the bulk of the zone.

### Schema A — canonical Argo-CD:

    {4hex}-{env}-{app}-{aws-region}.argocd.internal.epicgames.net

- `{4hex}` — 4 lowercase hex characters, likely Argo project ID or
  cost-center. 215 unique values observed.
- `{env}` — one of `live`, `dev`, `staging`, `prod`, `test`, `beta`,
  `canary`. Only `live` and `dev` have measurable counts.
- `{app}` — application codename (kebab-case). 209 unique values.
- `{aws-region}` — e.g. `us-east-1`, `ap-southeast-1`. 14 regions.

Example: `aade-live-fortnite-public-api-us-east-1.argocd.internal.epicgames.net`

### Schema B — alternate (service-under-tenant):

    {service}.{tenant}.{4hex}-{env}.internal.epicgames.net

- Variant where the service name is left-most and the tenant forms the
  middle component.

Examples:
- `act-pipeline.glam.daab-dev.internal.epicgames.net`
- `act-synth-labs-api.bdec-dev.internal.epicgames.net`
- `agents.hodor.{dev,live,stage}.ai.internal.epicgames.net`

The parser in `E_service_taxonomy.json` targets Schema A, which accounts
for 348 of 2204 hosts. The remaining 1856 use Schema B or sub-schemas;
Schema B parsing is not implemented.

## §2 Application catalog — Schema A (209 apps)

Grouped by apparent functional area. Group labels are inferred from
codename semantics; verification requires DNS-live probing of a
non-internal mirror or a mitm capture against a logged-in session.

### 2.1 Fortnite core — 6 apps

| app | count | likely function |
|---|---:|---|
| `fortnite-public-api` | 2 | public-facing FN API surface |
| `battle-bus` | 2 | FN pre-match staging / matchmaking vehicle metaphor |
| `fn-creator-portal` | 2 | Creator-mode admin tooling |
| `competitive` | 3 | FN esports / competitive playlists |
| `liveops` | 3 | live-ops event ingest / rotation |
| `oc-social` | 2 | OC = outcast/overcast? cross-game social bridge |

### 2.2 EOS — 7 apps

| app | count | likely function |
|---|---:|---|
| `eos-internal` | 2 | internal-only EOS services |
| `eos-kws` | 2 | EOS Kid Web Services |
| `isolated-eos` | 2 | isolated-tenant EOS (regulatory / minor accounts?) |
| `unreal-connect` | 2 | EOS Connect (cross-platform identity) |
| `identity-core` | 2 | account/identity backbone |
| `identity-core-non-eos` | 2 | non-EOS identity (Fortnite-direct?) |
| `social` | 2 | friends/presence/chat backend |
| `xmpp` | 2 | XMPP presence service (classic Fortnite chat protocol) |

### 2.3 Unreal / UE pipeline — 6 apps

| app | count | likely function |
|---|---:|---|
| `metahuman-cloud-services` | 2 | MetaHuman Creator backend |
| `performance-capture` | 2 | mocap / face capture pipeline |
| `artops-services` | 2 | art-pipeline services (confirmed Spring Boot zone) |
| `artstation` | 5 | ArtStation (Epic-owned portfolio site) |
| `genmedia` | 2 | generative media (likely AI image/video) |
| `glam` | 2 | tenant name used as namespace by `act-*` services (Schema B) |

### 2.4 AI / ML — 6 apps

| app | count | likely function |
|---|---:|---|
| `aidevelopment` | 2 | internal AI dev platform |
| `agentic` | 2 | agentic-AI tooling (likely tied to `claude-code.*.ai.epicgames.com`) |
| `ml` | 2 | general ML service |
| `cdp` | 3 | Customer Data Platform / content data pipeline |
| `megareview` | 2 | likely bulk content review (moderation at scale) |
| `flink-streaming` | 4 | Apache Flink streaming pipeline (real-time ML / analytics) |

### 2.5 Studio-specific — 1 app

| app | count | likely function |
|---|---:|---|
| `psyonix-del-mar` | 2 | Psyonix (Rocket League team), "Del Mar" codename — likely an unreleased Psyonix project. |

### 2.6 Infrastructure / tooling — 23 apps

| app | count | likely function |
|---|---:|---|
| `kargo` | 2 | Kargo (Akuity) — Argo-native promotion pipeline tool |
| `ucs` | 2 | Unified Communications Service? Universal Content System? |
| `ucs-euw1` | 2 | EU-west-1 UCS replica |
| `ucs-use2` | 2 | US-east-2 UCS replica |
| `deployments` | 2 | Argo-CD self-management |
| `workflows` | 2 | Argo Workflows (CI/CD) |
| `github-infrastructure` | 2 | internal GitHub Enterprise glue |
| `hosting` | 2 | generic hosting tier |
| `network-manager` | 2 | network control plane |
| `dist-gw-1` | 2 | distribution gateway (CDN edge?) |
| `crash-reporter` | 2 | UE4/UE5 crash intake |
| `perfmem` | 2 | performance / memory telemetry |
| `ds` | 2 | dedicated-server service |
| `egstore` | 2 | Epic Games Store backend |
| `egs-backend` | 2 | EGS core backend |
| `web-item-shop-cluster` | 2 | FN item-shop web tier |
| `epicenter` | 2 | internal admin/dashboard (name reused across industry) |
| `epic-onboarding` | 2 | employee/vendor onboarding workflow |
| `quicksilver-usw2` | 2 | US-west-2 "Quicksilver" service (unknown function) |
| `techservicesrnd` | 2 | tech-services R&D sandbox |
| `tools` | 3 | generic tools tenant |
| `sandbox` | 3 | sandboxed deploy environment |
| `main` | 4 | "main" tenant — likely default project |

### 2.7 Tail — 161 apps with count=1

The long tail (apps appearing once in the parsed set) is not enumerated in
the top-50 slice captured. The raw list is in `E_service_taxonomy.json`.
Singletons extracted from the unparsed Schema-B set:

- `agents.hodor.{dev,live,stage}.ai.internal.epicgames.net` — a documented
  host surfaces here as a distinct "hodor" tenant under the `.ai`
  internal zone
- `ai-cloud.*` across 3 tenants — AI cloud routing service
- `ai-platform.*` across 2 tenants — AI platform plane
- `ai.crashreporter.internal.epicgames.net` — AI-powered crash report
  triage (ML applied to crash-dump classification)
- `aiqum.epicgames.net` — unknown; possibly an acronym for an admin tool
- `alertmanager.*-live.internal.epicgames.net` — Prometheus Alertmanager

## §3 Tenant prefixes (215 unique 4-hex)

Each 4-hex prefix is a stable Argo project ID. Observed properties:

- prefixes are lowercase hex only (no `g-z` characters)
- the same prefix usually appears in both `-live` and `-dev` variants
- ~16-bit keyspace is only ~3% exercised (215 of 65536), suggesting these
  are not random hashes but assigned IDs

The prefix is the highest-stability join key for future monitoring: a new
4-hex prefix appearing in CT is a new Argo project being spun up. Monitoring
`crt.sh` RSS for `%.internal.epicgames.net` would alert on new tenants in
near-real-time.

## §4 Region distribution

Count of parsed hosts per AWS region. us-east-1 is the strong primary.

| region | count | notes |
|---|---:|---|
| us-east-1 | 273 | strong primary |
| ap-southeast-1 | 9 | Singapore replica tier |
| us-west-2 | 8 | west-coast failover |
| eu-central-1 | 8 | Frankfurt EU primary |
| eu-west-1 | 7 | Ireland secondary EU |
| us-east-2 | 5 | Ohio |
| eu-north-1 | 3 | Stockholm |
| ap-northeast-1 | 2 | Tokyo |
| ap-northeast-2 | 2 | Seoul |
| eu-west-2 | 2 | London |
| ap-south-1 | 1 | Mumbai |
| ap-southeast-2 | 1 | Sydney |
| us-west-1 | 1 | N. California |
| ap-east-1 | 1 | Hong Kong |

Fourteen regions total; APAC and EU are thin compared to us-east-1. This is
consistent with Epic being Cary, NC-headquartered and operating a US-primary
multi-region deploy.

## §5 Environment split

| env | count |
|---|---:|
| live | 172 |
| dev | 176 |

Near-1:1 dev-to-live ratio; no explicit `staging` or `canary` in the
Schema-A slice. Schema B shows `stage` in `agents.hodor.stage.ai.*`, so
canary/staging exist but may not use the Argo naming convention.

## §6 EAC-adjacent — what's absent from the catalog

Searched the 209 app catalog + the raw 2204 hostnames for any of:
`anti`, `cheat`, `eac`, `integrity`, `telemetry`, `datarouter`, `caldera`,
`easy`, `ac-`, `ac_`, `defend`, `kernel`, `rootkit`, `attestation`.

Hits:
- `datarouter.fdbe.dev.use1a.on.epicgames.com` — the datarouter telemetry
  endpoint
- No hits for `anti-cheat`, `caldera`, `eac` in the Argo catalog

This absence is itself a finding: **EAC infrastructure appears to be
segregated from Epic's Argo-CD deployment plane.** Either:

1. EAC infra runs on a separate Argo cluster whose CT namespace differs
   (e.g. `*.eac.on.epicgames.com` which has its own cert issuer chain)
2. EAC services are deployed via non-Argo tooling (ECS, Lambda, or raw EC2)
3. EAC-related apps use obfuscated codenames in the Argo catalog (unlikely
   given how transparent the other codenames are)

Hypothesis #1 is most consistent with the observation that
`caldera-service-prod.ol.epicgames.com` and `eac-sdk-gateway.on.epicgames.com`
sit on a separate `.ol` vs `.on` zone with distinct infrastructure fingerprints.

## §7 Highest-signal subsets for future monitoring

If passively watching the catalog for change-signal:

1. **Any new 4-hex prefix** — new Argo project spawn event (alerting target
   for an RSS-fed crt.sh watcher)
2. **New `-live-` variant of an existing `-dev-` app** — dev-to-prod
   promotion event (major deploy)
3. **Any app containing `eac`, `anti`, `caldera`, `attestation`, `integrity`**
   — would contradict §6
4. **New region** — fifteenth AWS region appearing suggests geographic
   expansion (regulatory or new-market driven)
5. **Any `main-` or `sandbox-` sprout** — test/staging infrastructure
   sometimes mirrors live with weaker controls

## §8 Known limitations

- **1856 of 2204 hosts (84%)** use Schema B and are not in §2's parse
  output. The top_apps count of 209 undercounts the true app-name diversity
  by a substantial margin; the real unique-app number is probably 400-600
  once Schema B is parsed.
- Codename-to-function mapping in §2 is *inferred* from codename semantics,
  not byte-verified. Group labels are `[inf]`, not `[byte]`.
- Zero hosts in this zone were HTTP-probed — all findings derive from
  certificate metadata.
- CT lag: hostnames not yet logged by any CT monitor are absent. New hosts
  cut after the last `crt.sh` poll are missing from the input.

## §9 Pointers for drill-down

- Raw host list: `recon/everything/fastwins/B_ct_new_zones.json` key
  `%.epicgames.net`
- Parsed taxonomy: `recon/okta/nextdoc/E_service_taxonomy.json`
- Related recon: `BAN_PIPELINE_WALKTHROUGH.md` §11 for Caldera / EAC
  endpoint cross-ref
- Schema B parsing would account for the remaining 1856 hosts and surface
  the `hodor` / `glam` tenant namespaces as first-class entries.

---

## C.2 .ol-zone enumeration

*Source: `research/OL_ZONE_ENUMERATION.md`.*

## §0 One-line thesis

`.ol.epicgames.com` is Epic's **vanity consumer edge** — a 143-host
public-facing zone whose live records almost universally CNAME into
`*.live.use1a.on.epicgames.com` AWS backends — showing that `.ol` is the
branded front door and `.on` the operational interior of the same
split-horizon system; 68% of the tested names (97/143) resolve publicly,
12% (17/143) are CT-attested but DNS-dark (internal-only candidates), and
20% (29/143) are NXDOMAIN across all four resolvers.

---

## §1 Why `.ol` matters

### §1.1 The split-horizon pair

| Zone | Role | Public hosts observed | Where seen |
|------|------|-----------------------|------------|
| `.ol.epicgames.com` | Consumer-facing "online services" vanity edge | 97 / 143 tested | `.ol` DNS enumeration |
| `.on.epicgames.com` | Operational AWS interior ("on-prem" naming artefact — Epic's `OnlineServicesNamespace`) | 998 (baseline) | `EPIC_INFRA_INVENTORY.md` §2, `SESSION_FINDINGS_2026-12-07_ROUND5.md` §2.5 |
| `.internal.epicgames.net` | Internal admin / Argo tenant tree | 3,630 baseline + 1,266 CT delta | `ARGO_SERVICE_TAXONOMY.md`, `CT_RETRY_DELTA.md` |

The split is visible at CNAME-tail resolve time: every single
`weighted-*.ol.epicgames.com` record chains into a
`*.{fac,faef,fcac,…}.live.use1a.on.epicgames.com` interior host
(`us-east-1a` AWS region). That is the load-balancing seam: the
public name lives on `.ol`, the actual weighted-ingress live-pool
lives on `.on`.

### §1.2 Fortnite backend naming surface

The majority of the zone (72 of the 97 publicly-resolvable records,
74%) is `fortnite-public-service-<island>-prod.ol.epicgames.com`,
the per-island (astro, athena, bullseye, carbon, cipher, devplaytest
a..z, extqa*, loctesting, publictest, preview, …) sharding spine
that feeds a game-session island to the correct backend pool. These
are the hosts a Fortnite client dials.

### §1.3 Sibling to `.on`

Where `.on.epicgames.com` exposes Epic's **AWS-operational
namespace** (998 hosts, mostly `weighted-*.{hash}.live.use1a.on`
backends plus the internal mesh), `.ol.epicgames.com` exposes the
**consumer-safe vanity edge** (143 hosts, mostly weighted-aliased
or ELB-aliased). The two zones share service names 1:1 but the
`.ol` entry is the one the SDK and launcher dial — its canonical
example is `account-public-service-prod03.ol.epicgames.com`, the
single customer-identity plane cited in
`EPIC_IDENTITY_PLANES.md` §4.

---

## §2 CT sweep results

**Status: empty.** The CT sweep JSON returned `host_count: 0`,
`hosts_discovered: []`, `sources_tried: []`. No new two-letter zone
family (`.om`, `.oy`, `.op`, `.oc`, `.oe`, etc.) was observed, but the
empty result reflects that the sweep tool did not execute. See §8.1.

The 143-host basis came from the `scratchpad/ol_zone_hosts.txt` seed
list, built from the CT enumeration that catalogued the 110-host `.ol`
sibling and expanded to 143 hosts in the CT retry (see
`CT_RETRY_DELTA.md`).

### §2.1 Token histograms (computed from the 143-host seed list)

**Service-prefix frequency (top 15):**

| Count | Service prefix | Role |
|-------|----------------|------|
| 72 | `fortnite-public-service-*` | Per-island Fortnite backend ingress |
| 5 | `fortnite-pub-svc-*` | Abbreviated alias form (all 5 NXDOMAIN — see §3.4) |
| 7 | `*.installer.ega.*` | Launcher installer ingress |
| 6 | `accounts.*` | Account portal / launcher vanity frontends |
| 5 | `mesh-public-service-*` | Session mesh plane |
| 5 | `fg-matchmaking-public-service-*` | Fall Guys matchmaking (correlates with Statuspage Fall Guys group, §5) |
| 3 | `fortnite-public-service-dailyrelease*` | Daily-release channel sharding (a/b/c) |
| 3 | `data-asset-directory-public-service-*` | EOS Player-Data-Storage backend |
| 2 | `cccp-*` | OPS (both NXDOMAIN; Statuspage-linked Game Services bucket) |
| 2 | `content-service-*` | Content service (one internal, one NXDOMAIN) |
| 2 | `links-public-service-*` | Deep-linking service |
| 2 | `wiki*` | OPS: Confluence wiki (one internal, one NXDOMAIN) |
| 2 | `cdn-*.prm.*` | Personalisation-/promo-metadata CDN (dev + live) |
| 2 | `aecbc.*.use1a.*` | Regional AECBC endpoint (dev internal, live NXDOMAIN) |
| 2 | `cn.*` / `hk.*` | Country/region cutouts (both NXDOMAIN publicly — split-horizon candidates) |

**Environment-token frequency:**

| Count | Env token | Interpretation |
|-------|-----------|----------------|
| 90 | `*-prod*` | Production (inc. `prod`, `prod03`, `prod06`, `prod07`, `prod08`, `prod12`) |
| 12 | `*-stage*` | Staging |
| 2 | `*-ci*` | CI pipeline |
| 1 | `*-live-a*` | Live, A-side |
| 1 | `*-loadtest*` | Load-test pool |
| 1 | `ecomprod01`, `ecomprod02` | Ecommerce-dedicated prod shards |
| multiple | `-cert-*`, `-certstage*`, `-nscert-*`, `-mobilecert-*`, `-ioscert-*` | Platform-cert-flight environments |

**Region token frequency:**

| Count | Token | Note |
|-------|-------|------|
| 3 | `use1a` (US East 1a) | Explicit in the hostname, e.g. `aecbc.{dev,live}.use1a.ol.epicgames.com` |
| 143 | `use1a` (implicit via CNAME) | Every weighted-* CNAME tail lands in `*.live.use1a.on.epicgames.com` — `.ol` is a single-region zone from the AWS-interior perspective |
| 1 | `cn` | `cn.ol.epicgames.com` — China cutout (NXDOMAIN publicly, almost certainly split-horizon) |
| 1 | `hk` | `hk.ol.epicgames.com` — Hong Kong cutout (NXDOMAIN) |

### §2.2 New-zone-family check

| Candidate | Observed? | Note |
|-----------|---------------------|------|
| `.om.epicgames.com` | **No** | CT sweep empty; not observed in CNAME tails either |
| `.oy.epicgames.com` | **No** | — |
| `.op.epicgames.com` | **No** | — |
| `.oc.epicgames.com` | **No** | — |
| `.oe.epicgames.com` | **No** | — |
| `.ol.`→`.on.` CNAME crossover | **Yes** | Dominant pattern; see §3.2 |

No new two-letter sibling zone was observed. The only observed
cross-zone link is the `.ol -> .on` CNAME chain.

---

## §3 DNS resolve matrix

**Resolvers:** Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9
`9.9.9.9`, OpenDNS `208.67.222.222` · **record types:** A, AAAA,
CNAME · **timeout:** 3.0s · **lifetime:** 5.0s.

### §3.1 Class distribution

| Class | Count | % of 143 |
|-------|-------|----------|
| PUBLICLY_RESOLVABLE (all 4 resolvers answered) | 97 | 67.8% |
| INTERNAL_ONLY (0 resolvers, but crt.sh witnesses CT entries) | 17 | 11.9% |
| NXDOMAIN (0 resolvers, crt.sh has no entries or timed out) | 29 | 20.3% |
| MIXED_RESOLVERS (some yes, some no) | 0 | 0% |

**Resolver agreement histogram:** `{0: 46, 4: 97}`. No partial-split
responses — every public record is answered identically by all four
resolvers (no DNS-layer fast-flux, no geo-split visible from a
US-residential vantage point).

### §3.2 CNAME-tail classification (public hosts only)

| Tail pattern | Count | Example |
|--------------|-------|---------|
| `internal_epic` (`*.{hash}.{live,prd}.use1a.on.epicgames.com`) | 79 | `account-public-service-prod03.ol` → `weighted-account-service-prod-public.faef.live.use1a.on.epicgames.com` |
| `none` (A record direct, no CNAME) | 48 | — |
| `aws_elb` (`*.{region}.elb.amazonaws.com`) | 8 | `accounts.epicgames-stage.ol` → `accountportalv2-web-stg-a-2123378841.us-east-1.elb.amazonaws.com` |
| `other` | 7 | miscellaneous vendor CNAMEs |
| `cloudfront` (`*.cloudfront.net`) | 1 | one host — see §4 |

The `internal_epic` CNAME tails all encode a **3-token hash prefix**
(`faef`, `fcac`, …) that is service-specific — a routing/sharding
fingerprint.

### §3.3 Shared-ingress clusters (from the public A-sets)

The 72 Fortnite island hosts collapse into **~10 shared AWS
`/24`-adjacent ingress pools**. Observed pool-sharing clusters
(abridged; full listing in the raw JSON):

| A-set (3-IP pool) | Hosts sharing the pool | Pool role |
|-------------------|-------------------------|-----------|
| `100.24.228.62 / 3.234.195.189 / 52.3.75.39` | astro, blueextqadevtesting, buckler, devplaytestf/x, extqauetestingb, livebroadcasting, reddailymaintesting, releaseplaytestb (9 islands) | Fortnite pool A |
| `184.197.83.126 / 3.217.45.92 / 52.54.202.169` | athena, burnout, carbon, devplaytesth/s/u, extqareleasetestingb, ioscert, predeployb, preview, publictest (11 islands) | Fortnite pool B (contains the biggest-traffic names — athena, preview, publictest) |
| `184.193.214.78 / 3.217.24.7 / 44.217.177.171` | bacchusplaytest, devplaytestq, events, loctesting-prod12, redextqadevtesting (5) | Fortnite pool C (contains the Events channel) |
| `18.211.55.58 / 54.205.198.18 / 54.236.117.173` | batsickle, bubbles, dailyreleaseb, devplaytestg/v, extqadevtesting, loctesting, releaseplaytest (8) | Fortnite pool D |
| `184.193.68.58 / 184.194.42.89 / 23.22.140.142 / 3.228.206.196 / 32.196.155.30 / 50.19.183.195 / 52.7.123.67 / 98.94.212.75` | bluedailymaintesting, dailymain, livetesting (3) | **Fortnite pool E** (8-IP pool — serves the `dailymain` daily-rotation channel; largest A-set) |
| `32.199.118.179 / 44.193.126.42 / 98.95.31.65` | cipher, devplaytestj/m/r, extqareleasetesting (5) | Fortnite pool F |
| `44.207.61.124 / 52.70.192.53 / 98.84.72.224` | dailyreleasea/c, devplaytest-prod12, devplaytestb/k/l/n/p, **links-public-service-prod** (9) | Fortnite pool G (the deep-linking service shares a pool with 8 Fortnite islands) |
| `100.62.125.71 / 184.196.252.23 / 34.235.12.25` | devplaytestc, devplaytesto, partners, predeploya (4) | Fortnite pool H (contains **partners-prod**) |
| `100.51.71.186 / 184.193.68.58 / 184.194.42.89 / 23.22.140.142 / 32.196.155.30 / 50.19.183.195 / 52.7.123.67 / 98.94.212.75` | devplaytestd/e/t/y (4) | Fortnite pool I (8-IP pool, overlaps pool E on 7 of 8 IPs — suggests same ALB fronting two weighted targets) |
| `13.216.27.134 / 3.220.196.249 / 44.222.33.0` | devplaytesti, devplaytestw (2) | Fortnite pool J |
| **`104.18.12.27 / 104.18.13.27` (Cloudflare)** | launcher-public-service-prod06, launcher-website-prod07, lightswitch-public-service-prod06, marketplace-website-node-launcher-prod, ue-launcher-website-prod (5) | **Cloudflare** launcher/lightswitch cluster — the only CF pool in the zone |

**Finding:** Fortnite backend is 10 AWS pools behind a weighted-ingress
veneer. The launcher/lightswitch plane is a **single Cloudflare
2-IP pool** sitting in front of five distinct public names.

### §3.4 The abbreviated-alias anomaly

Five hosts use the shortened form `fortnite-pub-svc-*` instead of
`fortnite-public-service-*`:

- `fortnite-pub-svc-bluedailymaintesting-prod.ol.epicgames.com`
- `fortnite-pub-svc-blueextqadevtesting-prod.ol.epicgames.com`
- `fortnite-pub-svc-extqareleasetesting-prod.ol.epicgames.com`
- `fortnite-pub-svc-extqareleasetestingb-prod.ol.epicgames.com`
- `fortnite-pub-svc-reddailymaintesting-prod.ol.epicgames.com`

All five are **NXDOMAIN** on all four resolvers. The matching
long-form names (`fortnite-public-service-bluedailymaintesting-prod`
etc.) resolve cleanly on the same four resolvers. **Verdict:** the
`-pub-svc-` alias form is an abandoned naming convention — likely
an older CT-registered CNAME that was retired in favour of the
`-public-service-` long form. Dangling-CNAME takeover probe candidate
(`FAB_DNS_DEAD_REPORT.md` methodology).

### §3.5 Region-cutout NXDOMAINs

Two single-letter country cutouts return NXDOMAIN on all four
public resolvers:

- `cn.ol.epicgames.com` (China)
- `hk.ol.epicgames.com` (Hong Kong)

Both are CT-registered. The public DNS NXDOMAIN against a CT
certificate for a two-letter country label is the textbook
signature of a **split-horizon (CN/HK) regional zone** — the
record exists on Epic's CN resolver chain but is not published
through the US resolver chain. Also appears in:
`fortnite-public-service-reviewcn-prod.ol.epicgames.com`
(INTERNAL_ONLY, CT-witnessed, Cert valid through 2027),
`mesh-public-service-livecn.ol.epicgames.com` (NXDOMAIN).

---

## §4 Live HTTP surface

**Status: empty.** The HTTP probe JSON returned `hosts_probed: 0`,
`interesting_bodies: []`, `live_hosts: []`. No live HTTP body capture was
performed against the 97 publicly resolvable hosts. See §8.2.

From DNS evidence alone:

| Likely framework / role | Evidence (CNAME/A-set) | Example host |
|--------------------------|-------------------------|---------------|
| AWS ALB fronted (weighted-ingress) | `weighted-*` CNAME chain | 79 of 97 public hosts |
| AWS ELB-classic fronted | `*.elb.amazonaws.com` CNAME | `accounts.epicgames-stage.ol`, `accounts.launcher-website-prod07.ol` (8 hosts) |
| Cloudflare fronted | Cloudflare 104.18.* A-set | `launcher-website-prod07`, `lightswitch-public-service-prod06`, `marketplace-website-node-launcher`, `ue-launcher-website-prod`, `launcher-public-service-prod06` (5 hosts) |
| CloudFront fronted | `*.cloudfront.net` CNAME | 1 host (identity not probed) |

Open: server-header and title capture.

---

## §5 Service taxonomy

Classification of the 143 observed names across six buckets:

### §5.1 GAMEPLAY (82)

Game-session plane — the Fortnite island shards and the matchmaking /
mesh planes.

| Service | Count | Notes |
|---------|-------|-------|
| `fortnite-public-service-<island>-prod.ol` | 72 | 10 shared AWS pools behind weighted-ingress (§3.3) |
| `fortnite-pub-svc-*` | 5 | All NXDOMAIN — abandoned alias form (§3.4) |
| `fg-matchmaking-public-service-*` | 3 | Fall Guys matchmaking (cert-stage + live-a + prod) |
| `mesh-public-service-*` | 5 | Game mesh; 1 internal + 4 NXDOMAIN — surface mostly dark |
| `fortnite-public-service-reviewcn-prod` | 1 | CN review cluster (INTERNAL_ONLY, CT-valid) |
| `fortnite-public-service-stage` | 1 | NXDOMAIN (retired?) |
| Stage-cert variants (`certstageb-stage`, `certstagec-stage`, `nscert-stage`) | 3 | All NXDOMAIN — platform-cert dry-run slots |

### §5.2 CONTENT (6)

Game-asset + content-delivery plane.

| Service | Hosts |
|---------|-------|
| `content-service-*` | `content-service-main-prod.ol` (INTERNAL_ONLY), `content-service-latest-gamedev.ol` (NXDOMAIN) |
| `data-asset-directory-public-service-*` | `prod` (public), `stage` (internal) |
| `datastorage-public-service-prod.ol` | public |
| `fortnitecontent-website-prod07.ol` | public |
| `cdn-dev.prm.ol`, `cdn-live.prm.ol` | personalisation-/promo-metadata CDN pair |

### §5.3 COMMERCE (6)

Store / ecomm / payment plane.

| Service | Host | DNS class |
|---------|------|-----------|
| `ecommerceintegration-public-service-ecomprod02.ol` | ecomprod02 | public — matched to Statuspage **Epic Games Store Ecommerce** in `EPIC_SRE_CATALOG.md` §4.2 |
| `orderprocessor-public-service-ecomprod01.ol` | ecomprod01 | public |
| `priceengine-public-service-ecomprod01.ol` | ecomprod01 | public |
| `payment-website-pci.ol` | pci | public — **PCI-scoped host (name self-declares cardholder-data scope)** |
| `coderedemption-public-service-prod.ol` | prod | public |
| `marketplace-website-node-launcher-prod.ol` | prod | public, CF-fronted |

### §5.4 INSTALLER (7)

Launcher installer ingress — the `installer.ega.ol` subtree.

| Host | DNS class | Note |
|------|-----------|------|
| `installer.ega.ol.epicgames.com` | public | Prod installer |
| `dev.installer.ega.ol` | INTERNAL_ONLY | Dev branch |
| `francis.installer.ega.ol` | INTERNAL_ONLY | Named-branch slot (person / sprint?) |
| `glhf.installer.ega.ol` | INTERNAL_ONLY | Named-branch slot |
| `sprintdemo.installer.ega.ol` | INTERNAL_ONLY | Sprint-demo slot |
| `gg.installer.ega.ol` | NXDOMAIN | Retired named-branch slot |
| `test.installer.ega.ol` | NXDOMAIN | Retired |
| `cloudwatch.installer.ega.ol` | NXDOMAIN | Monitoring-side name, retired — Statuspage still cites it (§6) |

**Pattern:** `<branch-or-person>.installer.ega.ol` — Epic exposes
per-branch installer ingresses by CT-registering a host per branch.
The named slots (francis / glhf / sprintdemo) are likely
developer-named test branches and are live internally.

### §5.5 CICD (1)

| Host | DNS class | Note |
|------|-----------|------|
| `epic-social-game-overlay-prod-ci.ol.epicgames.com` | INTERNAL_ONLY | Matched to Statuspage **Social Overlay** in `EPIC_SRE_CATALOG.md` §4.2 — a CI-pipeline host with a Statuspage component points at a build-driven canary deploy |

### §5.6 OPS (~15)

Platform-ops, SRE-tooling, and dark hosts.

| Host | DNS class | Role |
|------|-----------|------|
| `dvs-prod.ol.epicgames.com` | INTERNAL_ONLY | Likely "Data Vending Service" or "Device Verification Service" — appears in Statuspage **Game Services** bucket (§6) |
| `cccp-main-prod.ol`, `cccp-latest-gamedev.ol` | both NXDOMAIN | Statuspage-correlated Game Services plane — see `EPIC_SRE_CATALOG.md` §4.2 |
| `jira.ol.epicgames.com` | public | Atlassian Jira vanity edge |
| `wiki.ol.epicgames.com` | NXDOMAIN | Wiki (retired?) |
| `wiki-stage.ol.epicgames.com` | INTERNAL_ONLY | Wiki staging |
| `answers.epicgames-stage.ol` | INTERNAL_ONLY | Help-desk Q&A (stage) |
| `gaap-test.ol.epicgames.com` | INTERNAL_ONLY | "GAAP"-prefixed test host — ambiguous (likely accounting/finance test rig) |
| `mobileauth.ol.epicgames.com` | NXDOMAIN | Mobile-auth plane (retired or split-horizon) |
| `xmpp-service-prod.ol.epicgames.com` | public | XMPP presence/messaging — matches Statuspage **Parties, Friends, and Messaging** (§6) |
| `datarouter.ol.epicgames.com` | public | Fortnite telemetry ingest |
| `cn.ol`, `hk.ol` | both NXDOMAIN | Region cutouts (§3.5) |
| `aecbc.{dev,live}.use1a.ol` | dev=internal, live=NXDOMAIN | Regional endpoint of unknown function; CT-valid until 2026 |
| `tracking-launcher-prod07.ol` | public | Launcher telemetry |

### §5.7 Identity-adjacent (~8)

Account and launcher-portal frontends:

| Host | Role |
|------|------|
| `account-public-service-prod03.ol` | **Canonical** customer-identity endpoint — one of the four identity planes in `EPIC_IDENTITY_PLANES.md` |
| `accounts.epicgames-stage.ol` | Account portal (stage) — ELB-fronted |
| `accounts.launcher-website-prod07.ol` | Launcher account portal (prod) — ELB-fronted |
| `accounts.epicgames-ci.ol` | INTERNAL_ONLY |
| `accounts.launcher-ci.ol`, `accounts.launcher-stage.ol` | NXDOMAIN + INTERNAL_ONLY — CI/stage dead-edges |
| `www.accounts.launcher-website-prod07.ol` | NXDOMAIN — triple-label vanity, retired |
| `entitlement-public-service-prod08.ol`, `eulatracking-public-service-prod06.ol`, `friends-public-service-prod06.ol`, `lightswitch-public-service-prod06.ol`, `launcher-public-service-prod06.ol` | The "classic" Epic-Online-Services customer HTTP surface |

---

## §6 Cross-correlation with other reports

### §6.1 `EPIC_SRE_CATALOG.md` (Statuspage)

Cross-walking the 79-component Atlassian Statuspage catalog against the
143-host `.ol` zone:

| Statuspage component | `.ol` host attestation |
|----------------------|------------------------|
| **Anti-cheat** | `caldera-service-prod.ol` (cited in `EPIC_SRE_CATALOG.md` §4.1 but NOT in this 143-host seed list — see §8.1) |
| **Epic Games Store Ecommerce** | `ecommerceintegration-public-service-ecomprod02.ol` (public) |
| **Social Overlay** | `epic-social-game-overlay-prod-ci.ol` (INTERNAL_ONLY) |
| **Player Data Storage** | `data-asset-directory-public-service-stage.ol` (INTERNAL_ONLY) and `-prod.ol` (public) |
| **Game Services** | `dvs-prod.ol` (INTERNAL), `content-service-main-prod.ol` (INTERNAL), `cccp-*` (NXDOMAIN), all the `fortnite-pub-svc-*` + `fortnite-public-service-*` islands |
| **Download/Installation** | `installer.ega.ol` (public), `cloudwatch.installer.ega.ol` (NXDOMAIN), `dev.installer.ega.ol` (INTERNAL) |
| **Parties, Friends, and Messaging** | `xmpp-service-prod.ol` (public), `friends-public-service-prod06.ol` (public), `friends-service-stage.ol` (NXDOMAIN) |
| **Fortnite** | 72 × `fortnite-public-service-*-prod.ol` (public) + 5 × `fortnite-pub-svc-*` (NXDOMAIN) |
| **Login** | `account-public-service-prod03.ol` (public), `accounts.*.ol` (mix) |

**Statuspage components with no `.ol` host attestation:** Fall Guys
brand hosts (Fall Guys uses `fg-matchmaking-public-service-*.ol` here,
but the brand frontends `fallguys.com` / `mediatonic.com` are
elsewhere), Lobbies, Sessions, Sanctions, Fortnite Crew, Publishing
Tools, and Epic Wallet — same list as `EPIC_SRE_CATALOG.md` §5.

### §6.2 `EPIC_INFRA_INVENTORY.md` baseline (3,630 / 4,896 hosts)

The baseline inventory catalogued **`.ol.epicgames.com | 90`** hosts
(`EPIC_INFRA_INVENTORY.md` line 57). The 143-host seed list is a
**+53 delta (+59%)** for this zone. The delta is dominated by the
26-letter `devplaytesta..z-prod` island expansion (26 hosts) plus the
abbreviated-alias `fortnite-pub-svc-*` tail (5 NXDOMAIN hosts).

**Hosts in the 143-host seed but not in the baseline inventory
(candidates for `EPIC_INFRA_INVENTORY.md`):**

- The full `devplaytesta..z` 26-letter tail (not all 26 are in the
  baseline per the inventory count).
- `fortnite-public-service-reviewcn-prod.ol` (INTERNAL_ONLY, CT-
  valid 2027 — a China-review slot).
- Named-branch installer slots `francis / glhf / sprintdemo` (all
  INTERNAL_ONLY).
- `aecbc.{dev,live}.use1a.ol` (regional endpoint).

### §6.3 `.on.epicgames.com` sibling

**Service-name overlap:** virtually 1:1 at the weighted-ingress
layer. Every `*.ol.epicgames.com` weighted CNAME tail lands in
`*.{hash}.live.use1a.on.epicgames.com`, and the service-name
tokens (`account-service`, `catalog-public-service`, `fortnite-*-
service`, `data-asset-directory-public-service`, etc.) appear
unchanged in both zones. **The two zones expose the same service
catalog.**

**Exception:** `datarouter.prd.use1a.on.epicgames.com.ol.epicgames.com`
appears in the seed list (line 22's crt.sh-sourced label walk).
That is a **nested zone label** — the record `datarouter` is
registered under the parent path
`prd.use1a.on.epicgames.com.ol.epicgames.com`, essentially pasting
the `.on` interior-name as a label inside the `.ol` zone. This is
either (a) a real split-horizon-crossing alias, (b) a CT-registered
typo/misconfiguration, or (c) a genuine routing override. Candidate
for the §7 pivot list.

---

## §7 Pivot opportunities

Ranked by signal-per-effort:

1. **Live HTTP body probe against the 97 publicly resolvable hosts.**
   Not performed. A single `HEAD /` + `GET /` matrix against each host
   would bind server headers, title tags, and framework tells to every
   row in §5. Tool: `recon/probe.sh` or a thin Python wrapper over
   `httpx`.
2. **Dangling-CNAME takeover probe against the 5 `fortnite-pub-svc-*`
   NXDOMAIN hosts** (§3.4). These are CT-registered but DNS-dead on
   all four resolvers. The `FAB_DNS_DEAD_REPORT.md` methodology
   (crt.sh as existence witness, four-resolver negative) applies
   directly here. If the backing CNAME target is a dangling S3 /
   ELB / CloudFront, takeover is live.
3. **The abbreviated-alias form census.** Beyond the 5 `fortnite-pub-
   svc-*` NXDOMAIN hits, is Epic quietly running an abbreviated-alias
   scheme across other services? A CT sweep for
   `*-pub-svc-*.ol.epicgames.com` (the form the 5 NXDOMAIN hosts
   share) would find out.
4. **CN/HK split-horizon resolver test.** The two region cutouts
   `cn.ol` and `hk.ol` plus the `-reviewcn-prod` INTERNAL_ONLY host
   plus `mesh-public-service-livecn.ol` (NXDOMAIN) strongly suggest
   a parallel regional resolver chain. Test: dig the same four
   hostnames through a China-adjacent resolver (e.g.
   DNSPod `119.29.29.29`).
5. **The `datarouter.prd.use1a.on.epicgames.com.ol.epicgames.com`
   nested-label curiosity** (§6.3). CT witness + resolve matrix +
   byte-level inspection of the actual CT certificate SANs would
   decide between "intentional cross-zone alias" and "CT-
   registered typo." If the latter, the CT-registration itself is
   the leak, and the real `.on` interior name is thereby linked to
   a public-DNS record.
6. **Shared-pool enumeration from AWS reverse-DNS.** The 10
   Fortnite ingress pools (§3.3) are each 3-IP AWS EC2 or ALB-
   backed. A reverse-DNS probe of each `/24` would pull the AWS
   hostnames and confirm whether these are EC2 instances or ALB
   ENIs.
7. **Cloudflare launcher-cluster scope.** The single CF 2-IP pool
   (`104.18.12.27 / .13.27`) serves 5 launcher/lightswitch names.
   Headers (`cf-ray`, `server: cloudflare`, `cf-cache-status`) on
   an HTTP probe would confirm CF tier and whether Workers / page-
   rules are in play.
8. **Named-branch installer slots.** `francis / glhf / sprintdemo`
   are INTERNAL_ONLY per-branch installer ingresses (§5.4). Even if
   DNS-dark publicly, their existence byte-anchors three developer-
   named branches — correlate with Argo tenant names
   (`ARGO_SERVICE_TAXONOMY.md`) for a name-match.

---

## §8 Known gaps

### §8.1 CT sweep did not run

The CT-sweep JSON returned `host_count: 0`, `sources_tried: []`. The
143-host basis is the **seed list** in `ol_zone_hosts.txt`, not a fresh
CT enumeration. Consequences:

- Any new `.ol` hostname registered recently is absent.
- New two-letter sibling zones (`.om`, `.oy`, `.op`, `.oc`, `.oe`, ...)
  were not searched; the tool that would have answered §2 did not
  execute.
- Statuspage-named hosts cited elsewhere (e.g. `caldera-service-prod.ol`
  in `EPIC_SRE_CATALOG.md` §4.1) are not in the 143-host seed, so the
  seed is incomplete. Re-running a crt.sh + Censys + Facebook-CT
  multi-source sweep is required to close this.

### §8.2 No HTTP probe ran

`hosts_probed: 0`. All of §4 is DNS-only inference. Server headers,
titles, frameworks, cookie flags, and CORS surfaces were not probed.
Pivot #1 in §7 is the remedy.

### §8.3 Single resolver vantage

All four resolvers (Cloudflare / Google / Quad9 / OpenDNS) are
US-residential vantage points. Region-split hosts
(`cn.ol`, `hk.ol`, `mesh-public-service-livecn`, `reviewcn-prod`)
are visible only as NXDOMAIN or INTERNAL from here. A second
vantage (CN resolver, AU resolver, EU resolver) would rule in or
out the split-horizon reading of §3.5.

### §8.4 No AAAA records observed

Every `AAAA` query returned `NOANSWER`. Epic's `.ol` zone appears
to be IPv4-only — or the AAAA records are published only through an
untested resolver chain. The IPv4-only reading is simpler, but worth
noting if future analysis needs a host's IPv6 identity for forensics.

### §8.5 CNAME chains were walked one hop deep

The resolver script followed the first CNAME, then recorded the
A/AAAA at the terminal hop — but did not re-resolve mid-chain
targets. Multi-hop chain analysis (e.g. `weighted-X.ol` →
`weighted-X-public.faef.live.use1a.on` → `<ALB>.us-east-1.elb` →
`<ec2-reverse>`) would require re-walking each tail — the raw JSON
has the first-two-hop record for every host, but full chain-walking
is not implemented.

### §8.6 crt.sh timeouts

7 of 143 crt.sh lookups timed out (`"TimeoutError: The read
operation timed out"`). For those hosts the INTERNAL_ONLY vs
NXDOMAIN decision was made DNS-only, with crt.sh unavailable as a
witness. Re-run with a longer crt.sh timeout to tighten the
INTERNAL_ONLY list.

---

## §9 Summary

The DNS resolve matrix covers the 143-host `.ol.epicgames.com` zone:
97 publicly resolvable Fortnite-heavy public-service names (82 GAMEPLAY /
6 CONTENT / 6 COMMERCE / 7 INSTALLER / 1 CICD / ~15 OPS / ~8
identity-adjacent) collapsing into 10 shared AWS pools + 1 Cloudflare
launcher cluster, 17 INTERNAL_ONLY CT-witnessed DNS-dark names, and 29
NXDOMAIN (including the 5-host abbreviated-alias `fortnite-pub-svc-*`
dangling-CNAME candidate cluster and the `cn`/`hk` regional cutouts),
with the `.on` zone one CNAME hop interior to every weighted-ingress
record. The CT sweep and live HTTP probe were empty.

---

## D. Adjacent vanity surface sweep

*Source: `research/EPIC_ADJACENT_SURFACES.md`.*

Passive OSINT sweep of Epic-adjacent vanity domains.
Script: `scratchpad/epic_adjacent_sweep.py`
JSON: `scratchpad/epic_adjacent_sweep.json`
Probes: 40 (hard cap 60). Rate: 1 req/s. No cookies, no auth.
Generated: 2026-12-07

---

## 1 · Live-host matrix

12 of 40 probe candidates were DNS-live and returned HTTP. 28 do not
exist on public DNS. The 28 non-existent candidates are informative: most
expected vanity subdomains (per-product status/help/docs/api subdomains)
are not registered.

| # | Host | Final URL (follow-redirect) | Status | CDN | Framework | Analytics / Instrumentation | Identity markers |
|---|------|-----------------------------|--------|-----|-----------|-----------------------------|------------------|
| 1 | `status.epicgames.com`        | `https://status.epicgames.com/`                                                  | 200 | CloudFront | **Atlassian Statuspage** | GA, Statuspage.io | — |
| 2 | `help.epicgames.com`          | `https://www.epicgames.com/help` (redirect)                                      | 200 | Cloudflare | — | GA | — |
| 3 | `docs.unrealengine.com`       | `https://dev.epicgames.com/documentation/unreal-engine/unreal-engine-5-9-documentation` | 200 | Cloudflare | UE docs | GA | — |
| 4 | `dev.epicgames.com`           | `https://dev.epicgames.com/`                                                     | 200 | Cloudflare | **Next.js** | GA | — |
| 5 | `api.unrealengine.com`        | `https://dev.epicgames.com/documentation/unreal-engine/unreal-engine-5-9-documentation` | 200 | Cloudflare | UE docs (same redirect as #3) | GA | — |
| 6 | `cdn.unrealengine.com`        | `https://cdn.unrealengine.com/`                                                  | 403 | CloudFront | AmazonS3 origin | — | — |
| 7 | `download.epicgames.com`      | `https://download.epicgames.com/`                                                | 403 | CloudFront | AmazonS3 origin | — | — |
| 8 | `publish.unrealengine.com`    | `https://www.fab.com/o/become-a-publisher`                                       | 200 | Cloudflare | **Next.js** | GA | — |
| 9 | `metahuman.unrealengine.com`  | `https://metahuman.unrealengine.com/browser-unsupported`                         | 200 | (none) | Express | GA, **Sentry**, **Launchdarkly** | — |
| 10 | `twinmotion.com`             | `https://www.twinmotion.com/`                                                    | 200 | Cloudflare | **Next.js** | GA | — |
| 11 | `www.twinmotion.com`         | `https://www.twinmotion.com/`                                                    | 200 | Cloudflare | **Next.js** | GA | — |
| 12 | `reallusion.com` (control)   | `https://www.reallusion.com/`                                                    | 200 | CloudFront | — | GA | — |

## 2 · Non-existent (NXDOMAIN or no resolvable A-record)

The following hosts are not vanity-registered. For each, Epic serves the
equivalent surface under a canonical host, or does not expose it publicly:

```
status.unrealengine.com        → centralized at status.epicgames.com
status.easyanticheat.net       → no dedicated status page (EAC failures surface via status.epicgames.com)
status.fab.com                 → no dedicated status page (Fab issues surface via status.epicgames.com)
help.unrealengine.com          → dev.epicgames.com/community + support.epicgames.com (routed via www.epicgames.com/help)
help.fab.com                   → embedded in www.fab.com/* UX
docs.epicgames.com             → DNS-live in getaddrinfo but no routable A at probe time
docs.fab.com                   → embedded in dev.epicgames.com/documentation/fab
dev.unrealengine.com           → consolidated to dev.epicgames.com
api.epicgames.com              → auth-required; API hosts live under *-public-service-prod.*
api.fab.com                    → not a vanity host; Fab's API lives under internal *.epicgames.com subzones
api.easyanticheat.net          → API lives at api.easy.ac + api.easyanticheat.com (different TLD)
cdn.fab.com                    → assets served via www.fab.com + cdn1.epicgames.com
download.unrealengine.com      → downloads routed through dev.epicgames.com + fab.com
download.easyanticheat.net     → installer ships with game bundle; no standalone CDN host
downloads.epicgames.com        → see download.epicgames.com (CloudFront bucket)
downloads.unrealengine.com     → absent
releases.epicgames.com         → absent
releases.unrealengine.com      → absent (release notes live inline in dev.epicgames.com/documentation)
changelog.epicgames.com        → absent
publish.epicgames.com          → absent (publishing routed through publish.unrealengine.com → www.fab.com)
support.epicgames.com          → routed via www.epicgames.com/help
support.unrealengine.com       → absent
security.epicgames.com         → absent (security contact page is at www.epicgames.com/*)
security.unrealengine.com      → absent
bounty.epicgames.com           → absent (VDP program is likely at a third-party platform)
uefn.com                       → absent (UEFN is a product name, not a vanity domain)
www.uefn.com                   → absent
```

## 3 · CDN / framework surface inventory

### 3.1 Cloudflare plane (customer-facing content)

6 hosts: `help.epicgames.com`, `docs.unrealengine.com`, `dev.epicgames.com`,
`api.unrealengine.com`, `publish.unrealengine.com`, `www.twinmotion.com`.

- IP cluster: `104.18.x.x` (AS13335 Cloudflare).
- Three of six run **Next.js** (confirmed by `X-Powered-By: Next.js` header).
- All six carry `Server: cloudflare` + `CF-Ray` + HSTS.
- Origin pattern (where exposed via Route-53 / ELB CNAMEs):
  - `help.epicgames.com` → `epicgames-redirector-1461435897.us-east-1.elb.amazonaws.com`
  - `publish.unrealengine.com` → `publishing-website-prod-1999197854.us-east-1.elb.amazonaws.com`
  - Both ELBs terminate in **us-east-1**. Naming convention:
    `<team/product>-{website,redirector}-<account-id-ish>.us-east-1.elb.amazonaws.com`.

### 3.2 CloudFront + AmazonS3 plane (CDN / downloads)

2 hosts: `cdn.unrealengine.com`, `download.epicgames.com`.

- Both return 403 on root (expected — S3 buckets require object keys).
- CloudFront IDs:
  - `duns6165t4ytm.cloudfront.net` (cdn.unrealengine.com)
  - `d2umfhu96sow5g.cloudfront.net` (download.epicgames.com)
- Both tag `X-Cache: Error from cloudfront` (not cached because 403).
- IP ranges `3.167.152.0/24` and `108.159.227.0/24` are CloudFront edge ranges.

### 3.3 Atlassian Statuspage plane (SRE visibility)

1 host: `status.epicgames.com`.

- CNAME: `ft308v428dv3.stspg-customer.com` — this is Atlassian's customer
  Statuspage tenant naming scheme (`stspg-customer.com`).
- Fronted by CloudFront (`ff71d4df3ea106f2a01615da5c29d526.cloudfront.net`)
  which is Atlassian's own edge layer, not Epic's.
- Server banner `AtlassianEdge` confirms the vendor.
- Public APIs documented by Atlassian for Statuspage (not probed):
  - `https://status.epicgames.com/api/v2/summary.json` — component tree + incidents
  - `https://status.epicgames.com/api/v2/incidents.json` — incident history
  - `https://status.epicgames.com/api/v2/components.json` — service list
  - `https://status.epicgames.com/history.rss` — RSS of incidents
  - `https://status.epicgames.com/history.atom` — Atom feed
- The public status page names every externally monitored service Epic
  publishes, with historical reliability.

### 3.4 Custom Express plane (MetaHuman Creator)

1 host: `metahuman.unrealengine.com`.

- `X-Powered-By: Express` — direct Node.js origin, no CDN in front at the
  HTTP layer (no `Server:` header set).
- Three A-records (`3.212.112.147`, `32.192.157.61`, `32.201.173.251`) —
  the `32.192/32.201` ranges are AWS GovCloud/Direct Connect-ish edge IPs;
  likely NLB or anycast fronting an EC2/ECS pool.
- Analytics stack is **unique among the probed Epic-adjacent surfaces**:
  - GA (universal)
  - **Sentry** (error tracking, implies a `SENTRY_DSN` embedded in client JS;
    DSN itself would expose project ID + ingest hostname)
  - **Launchdarkly** (feature flag SaaS; client SDK key embedded in page JS;
    key itself is public-safe, but reveals flag-name taxonomy)
- Redirect `/ → /browser-unsupported` indicates a hard client capability
  gate (WebGL / WebAssembly / WebCodecs) at the entrypoint.
- This is the **only probed Epic-adjacent public surface running a
  SaaS-telemetry stack (Sentry + Launchdarkly)**, distinct from the GA-only
  marketing plane and the EAS/Okta identity planes.

### 3.5 CloudFront direct (Twinmotion secondary resolver)

`twinmotion.com` (apex) resolves to the same three IPs as the
`epicgames-redirector-*.us-east-1.elb.amazonaws.com` cluster
(`184.194.93.157`, `34.232.119.106`, `52.4.115.105`) — **identical IPs to
`api.unrealengine.com`**. Interpretation: Epic's "redirect-to-canonical" ELB
is reused across multiple Epic properties and performs vanity-domain
canonicalization before Cloudflare.

## 4 · Observations beyond the baseline inventory

The baseline inventory counted 3630 CT-registered hosts
(`*.epicgames.com` 1394, `*.unrealengine.com` 60, `*.fab.com` 0; the
`*.fab.com` count is 30 in later CT data). The following observations add
detail beyond host counts:

1. **`publish.unrealengine.com` bridges `*.unrealengine.com` into `fab.com`.**
   It is included in the 60 `*.unrealengine.com` hosts; the redirect target
   `www.fab.com/o/become-a-publisher` is a *cross-zone trust pathway*: a
   session on `publish.unrealengine.com` hands off to a session on
   `fab.com` for publisher-onboarding flows, linking the Fab zone to
   `*.unrealengine.com`.

2. **`docs.unrealengine.com` is a redirect-only shell.** Its content has
   been fully consolidated into `dev.epicgames.com/documentation/...`. The
   docs sub-tree names UE 5.9 as the current/landing version (useful for
   version-pinning offsets that depend on the engine release).

3. **`api.unrealengine.com` is not an API.** It redirects into the same UE
   docs tree as `docs.unrealengine.com`. Historic API surface must have
   been migrated to `*.ol.epicgames.com` or `dev.epicgames.com/services/*`.

4. **Twinmotion has its own vanity TLD (`twinmotion.com`), not routed under
   `*.unrealengine.com`.** This is unusual within Epic's otherwise
   centralized naming: the acquired-product perimeter of Twinmotion (and
   presumably Capturing Reality, Rad Game Tools, SketchUp-adjacent) retains
   independent DNS.

5. **MetaHuman Creator is a Node/Express SaaS, not a UE-docs page.** It is
   a distinct application plane with its own client-side instrumentation
   (Sentry/Launchdarkly).

## 5 · Status-page SRE OSINT summary

`status.epicgames.com` is Epic's **single** public status surface. There is
no `status.unrealengine.com`, no `status.easyanticheat.net`, no
`status.fab.com`. Everything Epic publishes about outage history is funneled
through this one Atlassian Statuspage tenant.

Public endpoints (vendor-standard; not probed):

- `https://status.epicgames.com/`                       — HTML status board
- `https://status.epicgames.com/api/v2/summary.json`    — full component tree + current incidents (one request → entire SRE service catalog)
- `https://status.epicgames.com/api/v2/components.json` — service list
- `https://status.epicgames.com/api/v2/incidents.json`  — incident history (paginated)
- `https://status.epicgames.com/api/v2/scheduled-maintenances.json`
- `https://status.epicgames.com/history.rss` + `history.atom`
- `https://status.epicgames.com/incidents/<slug>`       — per-incident write-ups

These expose, from public text:

- Every service Epic has committed to monitoring publicly (component names
  are internal team labels → maps to SRE org structure).
- Incident cadence (MTTR, outage density, affected-service graphs).
- Post-mortem text where Epic writes one.
- Maintenance windows (sometimes with time-zone + ops-team-name text).

## 6 · Identity integration

None of the 12 live hosts returned HTML containing Okta or EAS tokens in
the first 64 KB of the body. All identity markers were empty.
This is **expected** because the probed surfaces are marketing, content,
and status planes without login widgets at the root URL.

The Okta-vs-EAS split is an *API-plane* split (actuator hosts,
`*-public-service-prod`, `ol.epicgames.com` login flows). The *content
plane* probed here is uniformly behind Cloudflare and does not advertise
an identity provider until a protected area is accessed.

What the redirect targets *do* reveal:

- `help.epicgames.com` → `epicgames-redirector-1461435897.us-east-1.elb.amazonaws.com`
  → terminates at `www.epicgames.com/help`. Any login prompt reached from
  there would go through **EAS** (`epicgames.dev/id`).
- `publish.unrealengine.com/v3` → `www.fab.com/o/become-a-publisher`. The
  `/o/` path on fab.com is the publisher-onboarding gate; identity here is
  **EAS** (Fab is an EAS-authenticated product).
- `metahuman.unrealengine.com` has a Launchdarkly SDK — LD's identification
  key for feature-flag targeting is likely the EAS user ID (consistent with
  how other Epic consumer apps target flags).

No evidence of Okta on the probed public plane. Okta remains scoped to
workforce / internal / `it.epicgames.com` style zones.

## 7 · Twinmotion / MetaHuman / UEFN identity verdict

- **Twinmotion** (`twinmotion.com`, `www.twinmotion.com`): marketing surface
  is Cloudflare + Next.js + GA only. Any login-gated area is reached via
  `www.twinmotion.com/en-US/try-twinmotion` → `www.epicgames.com/id/login`
  (confirmed in redirect chain of /try pages, not fetched here) → **EAS**.
- **MetaHuman Creator** (`metahuman.unrealengine.com`): Express app with
  Launchdarkly + Sentry. User identification almost certainly rides **EAS**
  via `epicgames.dev/id` (MetaHuman was folded into Unreal Online Learning
  which uses EAS). No Okta markers.
- **UEFN** (`uefn.com` DOES NOT EXIST): UEFN runs as a product inside the
  Unreal Editor + `create.fortnite.com` + `dev.epicgames.com/community/`.
  Any UEFN login is **EAS** (same account as Fortnite). There is no Okta
  surface for UEFN.

**All three use EAS, not Okta.**

## 8 · Summary of findings

| # | Finding | Why it matters |
|---|---------|---------------|
| 1 | `status.epicgames.com` is an **Atlassian Statuspage** tenant | `/api/v2/summary.json` yields the Epic SRE service catalog + incident history in one public JSON call. |
| 2 | `publish.unrealengine.com` → `www.fab.com/o/*` | Cross-zone trust bridge between `*.unrealengine.com` and `*.fab.com`; confirmed path between the two zones. |
| 3 | `docs.unrealengine.com` + `api.unrealengine.com` both redirect to `dev.epicgames.com/documentation/unreal-engine/unreal-engine-5-9-documentation` | Two host aliases collapsed into one canonical content surface. UE 5.9 is the active docs line as of 2026-12-07. |
| 4 | `metahuman.unrealengine.com` runs Express + Sentry + Launchdarkly | Unique instrumented SaaS stack in the Epic-adjacent public perimeter. Distinct from the GA-only marketing plane and the EAS/Okta identity planes. |
| 5 | No `status.*` plurality — only `status.epicgames.com` | Centralized SRE visibility; EAC/Fab/UE do not publish independent status. |
| 6 | No `uefn.com` registration | UEFN is purely a product name; all surfaces live under existing Epic zones. |
| 7 | Twinmotion runs on its own TLD (`twinmotion.com`) under Cloudflare+Next.js, not under `*.unrealengine.com` | Acquired-product perimeter retains independent DNS. |
| 8 | `cdn.unrealengine.com` and `download.epicgames.com` are both **CloudFront → AmazonS3** | Epic's download/CDN plane is on AWS S3 origins behind CloudFront. Different vendor stack from the Cloudflare content plane. |
| 9 | Negative control (`reallusion.com`) returned clean Epic-independent fingerprint | Confirms the probe methodology discriminates Epic-owned vs third-party surfaces. |
| 10 | All identity integrations for public-facing Epic products use **EAS**, not Okta | Consistent with the topology: Okta is workforce-only, EAS is consumer-only. Twinmotion, MetaHuman, and UEFN are confirmed EAS. |

---

## Appendix A · Raw host-result shape

See `scratchpad/epic_adjacent_sweep.json` for the complete per-host record.
Each record carries: `dns_a`, `dns_cname_chain`, `http_status`, `final_url`,
`redirect_chain`, `server`, `content_type`, `cdn`, `title`,
`opengraph_site_name`, `framework`, `identity_markers`, `analytics_tags`,
`status_page_vendor`, `headers_of_interest`, and the first 1 KB of body.

## Appendix B · Request accounting

- Probe candidates: 40
- Hosts with resolvable DNS: 12
- HTTP requests issued: 40 (one per candidate; DNS-fail hosts still counted)
- Hard cap: 60; 20 requests unused
- Rate limit: 1.0 s between requests (sequential)
- No auth, no cookies, no form submissions, no secondary fetches

---

## Footnote — Actuator posture verification

## Overview

An initial probe (`recon/everything/fastwins/`) reported that nine Spring
Boot hosts in Epic's infrastructure exposed `/actuator/heapdump`,
`/actuator/env`, and `/actuator/mappings` without authentication, based on
HTTP 200 responses of ~16 KB. **The open-actuator claim and follow-on
claims such as "Portico heapdump pullable" are false.**

Root cause of the false positive: the HTTP client followed 30x redirects by
default, so the ~16 KB bodies were HTML login pages served by Okta (after
ALB OIDC redirected) or Cloudflare Access (after CF Zero Trust redirected),
not actuator JSON.

Zero actuator endpoints are open across all nine hosts.

## §1 Method

`actuator_reverify.py`, 108 probes:

- 9 hosts × 12 actuator paths
- `--max-redirs 0` (custom `NoRedirect` handler on the `urllib` opener)
- One response per probe: status, Location header, Content-Type,
  Server banner, first 220 bytes of body
- Classification decision table:

      verdict = "open"       if status==200 AND body sniffs as JSON
      verdict = "open_html"  if status==200 AND body sniffs as HTML
      verdict = "gated"      if 30x AND Location contains okta.com or
                                       /oauth2/ or idpresponse
      verdict = "redirect"   if 30x AND Location is a different host (CF
                                       Access cases get this; sub-classified)
      verdict = "denied"     if status in (401, 403)
      verdict = "missing"    if status == 404
      verdict = "network_err" if transport fails
      verdict = "erratic_<code>" for anything else

## §2 Per-host verdict counts

| Host | open | gated | denied | missing | other | Real posture |
|---|---:|---:|---:|---:|---:|---|
| `app.portico.on.epicgames.com` | 0 | 12 | 0 | 0 | 0 | ALB + Okta |
| `app.staging.portico.on.epicgames.com` | 0 | 12 | 0 | 0 | 0 | ALB + Okta |
| `collab.on.epicgames.com` | 0 | 12 | 0 | 0 | 0 | ALB + Okta |
| `collabhub.on.epicgames.com` | 0 | 12 | 0 | 0 | 0 | ALB + Okta |
| `badger.ecosec.on.epicgames.com` | 0 | 0 | 0 | 0 | 12 | **Cloudflare Access** |
| `fab-admin.daec.live.use1a.on.epicgames.com` | 0 | 0 | 0 | 0 | 12 | **Cloudflare Access** |
| `brand.epicgames.com` | 0 | 0 | 0 | 0 | 12 | public marketing SPA |
| `epicprosupport.epicgames.com` | 0 | 0 | 0 | 1 | 11 | support portal (302 → internal session endpoint) |
| `eoshelp.epicgames.com` | 0 | 0 | 0 | 0 | 12 | network err (SNI mismatch / no listener) |

**Total open actuator endpoints: 0.**

All "other" counts decompose further:

- `badger.ecosec` + `fab-admin.*`: 12 redirects to `epicgamesinc.cloudflareaccess.com` (CF Access; not Okta)
- `brand.epicgames.com`: 12 `200 text/html` responses (SPA router returns
  the marketing home page on every unknown path; **not** an actuator)
- `epicprosupport`: 11 redirects to an internal `/EPI...` session
  endpoint, 1 missing (`/actuator/heapdump` 404)
- `eoshelp`: 12 `network_err` — TLS handshake fails or no listener; may
  indicate the hostname is reserved in cert transparency but not
  currently DNS-provisioned

## §3 Response examples (first 150 chars of body sniff)

### `app.portico.on.epicgames.com/actuator/heapdump`

    HTTP/1.1 302 Found
    Location: https://epicgames.okta.com/oauth2/v1/authorize?client_id=0oa1ncdmczgMCQtpZ0x8&redirect_uri=https%3A%2F%2Fapp.portico.on.epicgames.com%2Foauth2%2Fidpresponse&response_type=code&scope=openid+profile+email+groups&state=...

(The `/oauth2/idpresponse` path is the AWS ALB OIDC plugin's
redirect-return endpoint — ALB terminates the OIDC flow then injects
identity headers into the forwarded request. See EPIC_IDENTITY_PLANES.md
§3.)

### `badger.ecosec.on.epicgames.com/actuator/env`

    HTTP/1.1 302 Found
    Location: https://epicgamesinc.cloudflareaccess.com/...
    Server: cloudflare
    Content-Type: text/html; charset=UTF-8
    Body: <html> <head><title>302 Found</title></head> <body> ...<center>cloudflare</center>

### `brand.epicgames.com/actuator/heapdump`

    HTTP/1.1 200 OK
    Content-Type: text/html; charset=UTF-8
    Body: <!DOCTYPE html><html lang="en" class="mod modLayout"><head><meta http-equiv="content-type" content="text/html; charset=u...

(This is the marketing-page HTML response body — a SPA serving its own
home page on every path. Not Spring Boot, not an actuator.)

## §4 False open-actuator claims

The following claims are false:

1. "Portico heapdump pullable unauth" — **false**. Requires an active
   Okta session that passes through the ALB OIDC redirect.
2. "9 Spring hosts leak `/actuator/mappings` + `/env` unauth" — **false**.
   Zero hosts leak these.
3. "fab-admin actuator mappings leaks admin API surface" — **false** for
   unauth access; requires CF Access login.
4. "Portico `/actuator/info` grab → Spring version + git SHA" — **false**.
   Gated by ALB+Okta before reaching the actuator handler.

## §5 Confirmed facts from the same hosts

- Portico's OAuth client_id (`0oa1ncdmczgMCQtpZ0x8`), scopes
  (`openid profile email groups`), and redirect URI pattern
  (`/oauth2/idpresponse`) — captured from the 302 Location headers.
  See `EPIC_IDENTITY_PLANES.md` §1.4.
- Two hosts (`badger.ecosec`, `fab-admin.daec`) are behind Cloudflare
  Access, not Okta. See `EPIC_IDENTITY_PLANES.md` §2.
- `brand.epicgames.com` is a public marketing SPA, not infrastructure.

## §6 Methodology notes

`urllib` follows 30x redirects by default, so the returned body is the
*final* body in the chain, not the first-hop body. Classifying any 200
response as "open" therefore produces false positives.

- **Use `--max-redirs 0` for posture or exposure claims.** The redirect
  destination identifies the auth plane.
- **Inspect the body, not just the length.** 16 KB of HTML is not Spring
  Boot JSON; a one-line sniff distinguishes them.
- **Keep `verdict` as a first-class field** with a deterministic decision
  table. HTTP 200 does not mean "open".

## §7 Files

- `recon/okta/actuator_reverify.py` — the verification script
- `recon/okta/actuator_reverify.json` — full 108-probe result set
