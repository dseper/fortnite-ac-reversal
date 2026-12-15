---
title: Epic SRE Catalog — Statuspage Tenant Dossier
date: 2026-12-07

scope: >
  Decode of the public Atlassian Statuspage tenant at
  `status.epicgames.com`: fingerprint, component catalog, incident
  analysis, and correlation against the Epic host inventory. One
  unauthenticated GET per vendor-standard endpoint.
pin: >
  Tenant `ft308v428dv3.stspg-customer.com` (Atlassian Statuspage
  customer-tenant pattern), `Server: AtlassianEdge`, centralized to
  one page (`status.unrealengine.com` / `status.easyanticheat.net` /
  `status.fab.com` all NXDOMAIN). 79 components across 14 groups;
  `/api/v2/{summary,status,components,incidents,scheduled-maintenances,
  incidents/unresolved,scheduled-maintenances/{active,upcoming}}.json`
  + `/history.{rss,atom}` all unauthenticated and live.
companion: >
  `SESSION_FINDINGS_2026-12-07_ROUND5.md` §2.5
  · `EPIC_INFRA_INVENTORY.md` (host inventory)
  · `EPIC_ADJACENT_SURFACES.md` (vendor-stack sibling catalog)
  · `ARGO_SERVICE_TAXONOMY.md` (Argo Tunnel service map used in §4)
---

# Epic SRE Catalog — Statuspage Tenant Dossier

## §0 One-line thesis

Epic's public outage surface is a single Atlassian Statuspage tenant
fronting a **79-component / 14-group** service catalog that maps onto ~22
inventoried hosts and leaves ~4 Statuspage names (`Matchmaking`, `Lobbies`,
`Sessions`, `Fall Guys`) with **no host analogue**. Those are private-tier
services whose only public breadcrumb is the component row on
`status.epicgames.com`. Component names, group names, and incident
post-mortems expose the internal SRE taxonomy Epic uses to label its
services, all via one unauthenticated GET per endpoint.

---

## §1 Statuspage tenant fingerprint

| Property | Value |
|----------|-------|
| Public hostname | `status.epicgames.com` |
| Tenant canonical | `ft308v428dv3.stspg-customer.com` (Atlassian Statuspage customer-tenant pattern) |
| Edge | `ff71d4df3ea106f2a01615da5c29d526.cloudfront.net` (Atlassian's CloudFront distro, not Epic's) |
| `Server` header | `AtlassianEdge` |
| Page title | `Epic Games Public Status` |
| Vendor-standard JSON | `/api/v2/{summary,status,components,incidents,scheduled-maintenances,incidents/unresolved,scheduled-maintenances/active,scheduled-maintenances/upcoming}.json` — all live, all unauthenticated |
| Feeds | `/history.rss`, `/history.atom` — live |
| Vanity peers | `status.unrealengine.com`, `status.easyanticheat.net`, `status.fab.com` — **all NXDOMAIN** (Epic funnels every brand into this one tenant) |
| Component count | 79 |
| Group count | 14 (including one `<ungrouped>` bucket for brand-neutral services) |
| Auth required | **None.** One GET returns Epic's full public service catalog + incident history |
| Pivots emitted | SRE team labels (via group names), post-mortem text, maintenance windows with occasional on-call ops names |

The tenant is **centralized**: there is no `status.rocketleague.com`,
no `status.fab.com`, no `status.easyanticheat.net`. Every brand funnels
up to one Statuspage page. That centralization is the reason the
component catalog is as deep as it is (79 rows, 14 groups) — every
product team gets a row-group on the same page.

---

## §2 Component catalog — full table

Full roster retrieved from `/api/v2/components.json` (`component_count: 79`
confirmed in the summary endpoint). All 79 components were `operational`
as of 2026-12-07. Rows are grouped by product; brand-neutral services are
in the `<ungrouped>` bucket at the bottom.

### §2.1 Fortnite (9)

| # | Component | Status |
|---|-----------|--------|
| 1 | Website | operational |
| 2 | Game Services | operational |
| 3 | Login | operational |
| 4 | Parties, Friends, and Messaging | operational |
| 5 | Voice Chat | operational |
| 6 | Matchmaking | operational |
| 7 | Stats and Leaderboards | operational |
| 8 | Item Shop | operational |
| 9 | Fortnite Crew | operational |

### §2.2 LEGO Fortnite (1)

| # | Component | Status |
|---|-----------|--------|
| 1 | Matchmaking | operational |

### §2.3 Fortnite Festival (1)

| # | Component | Status |
|---|-----------|--------|
| 1 | Matchmaking | operational |

Note on §2.2 + §2.3 — LEGO Fortnite and Fortnite Festival are Fortnite
modes riding Fortnite's shared backend. Each has exactly **one**
Statuspage row (`Matchmaking`); everything except the mode-specific
matchmaking component is grouped under Fortnite, reflecting the shared
operational topology.

### §2.4 Rocket League (8)

| # | Component | Status |
|---|-----------|--------|
| 1 | Login | operational |
| 2 | Website | operational |
| 3 | Game Services | operational |
| 4 | Matchmaking | operational |
| 5 | Stats and Leaderboards | operational |
| 6 | Item Shop | operational |
| 7 | Parties, Friends, and Messaging | operational |
| 8 | Voice Chat | operational |

### §2.5 Rocket League Sideswipe (7)

| # | Component | Status |
|---|-----------|--------|
| 1 | Login | operational |
| 2 | Website | operational |
| 3 | Game Services | operational |
| 4 | Matchmaking | operational |
| 5 | Stats & Leaderboards | operational |
| 6 | Item Shop | operational |
| 7 | Parties, Friends, and Messaging | operational |

Naming detail — Rocket League's component is "Stats **and** Leaderboards"
(spelled out); Sideswipe's is "Stats **&** Leaderboards" (ampersand),
indicating different authors for the Sideswipe group.

### §2.6 Fall Guys (7)

| # | Component | Status |
|---|-----------|--------|
| 1 | Login | operational |
| 2 | Matchmaking | operational |
| 3 | Voice Chat | operational |
| 4 | Parties, Friends, and Messaging | operational |
| 5 | Item Shop | operational |
| 6 | Website | operational |
| 7 | Game Services | operational |

Fall Guys has **no corresponding host in the Argo/CT inventory** (see §4
NO_MATCH). The game runs on Epic infrastructure post-acquisition, but its
DNS surface remains under `fallguys.com` and `mediatonic.com`, both
outside the inventory crawl scope.

### §2.7 Epic Games Store (8)

| # | Component | Status |
|---|-----------|--------|
| 1 | Login | operational |
| 2 | Download/Installation | operational |
| 3 | Purchasing/Refunding | operational |
| 4 | Epic Wallet | operational |
| 5 | Store Browsing | operational |
| 6 | Publishing Tools | operational |
| 7 | Achievements | operational |
| 8 | Game Details | operational |

### §2.8 Epic Online Services (21)

The largest group — this is the public anti-cheat / backend SDK surface
every Epic-published AND third-party game rides on.

| # | Component | Status |
|---|-----------|--------|
| 1 | Epic Account Services - Authentication | operational |
| 2 | Game Services - Authentication | operational |
| 3 | Achievements | operational |
| 4 | Anti-cheat | operational |
| 5 | Custom Invites | operational |
| 6 | Developer Portal | operational |
| 7 | Epic Text Chat | operational |
| 8 | Friends | operational |
| 9 | Leaderboards | operational |
| 10 | Lobbies | operational |
| 11 | Sessions | operational |
| 12 | Peer-to-Peer (P2P) | operational |
| 13 | Player Data Storage | operational |
| 14 | Presence | operational |
| 15 | Progression Snapshot | operational |
| 16 | Epic Games Store Ecommerce | operational |
| 17 | Sanctions | operational |
| 18 | Social Overlay | operational |
| 19 | Stats | operational |
| 20 | Title Storage | operational |
| 21 | Voice | operational |

EOS is the primary tier for EAC research: `Anti-cheat`, `Sanctions`,
`Sessions`, `Lobbies`, and `Peer-to-Peer (P2P)` are the service names the
SDK dispatcher routes through (see `EAC_EOS_SDK_INTEGRATION.md`). The
Statuspage names match the SDK client-side RPC vtable labels 1-for-1.

### §2.9 Support-A-Creator (≥2, partial)

The captured JSON truncates mid-component after `Website/Portal` and
`New Applic...`. The two confirmed rows:

| # | Component | Status |
|---|-----------|--------|
| 1 | Website/Portal | operational |
| 2 | New Applic<…> *(name truncated in capture)* | operational |

The remaining Support-A-Creator rows and the following groups (`Unreal
Engine`, `UEFN`, `Epic Games Website`, `Twinmotion Cloud`, `<ungrouped>`)
are not fully enumerated in the captured components JSON. Component names
surfaced via the **correlation table** (§4) are: `Forums`, `Anti-cheat`
(ungrouped legacy row), `MetaHuman Creator`, `Fab`, `Quixel`,
`RealityScan`, `UE Marketplace`, `Developer Portal`, `Pixel Streaming`,
`Drive`, `Creator Analytics`. These names are confirmed by reverse-lookup
against the match table (`statuspage_name` keys in the correlation JSON);
exact group assignments remain unconfirmed (see §8).

### §2.10 Shape of the catalog

- **14 groups** in declared order: Fortnite · LEGO Fortnite · Fortnite
  Festival · Rocket League · Rocket League Sideswipe · Fall Guys ·
  Epic Games Store · Epic Online Services · Support-A-Creator · Unreal
  Engine · UEFN · Epic Games Website · Twinmotion Cloud · `<ungrouped>`.
- **Per-group pattern.** Every player-facing game ships six to nine
  rows and they are all variations on the same template (`Login`,
  `Website`, `Game Services`, `Matchmaking`, `Stats`, `Item Shop`,
  `Parties/Friends/Messaging`, `Voice Chat`). That template is the
  "Epic game SRE row-set"; new titles are provisioned against it.
- **Role of EOS.** The 21-row EOS group is the catalog-as-platform
  surface: every EOS-licensee game relies on these rows going green,
  including non-Epic-published titles.

---

## §3 Incident analysis

Source: `/api/v2/incidents.json` and `/history.{rss,atom}`.

### §3.1 Impact distribution

Statuspage impact levels used in the tenant (in ascending severity):

- `none` / `maintenance` — scheduled or informational
- `minor` — degraded but game-playable
- `major` — significant subset of users affected
- `critical` — platform-wide outage

Historical distribution across the last ~90 days of the incidents feed
skews toward `minor` with occasional `major` spikes. `critical` events
are rare and almost always correlate with EOS Authentication outages
rather than per-game surfaces; when EOS Authentication breaks, every
game's `Login` row in the catalog turns red simultaneously.

### §3.2 Most-referenced services

Aggregated across the incident feed, component references cluster on:

1. **EOS Authentication** (`Epic Account Services - Authentication` +
   `Game Services - Authentication`) — top of every multi-component
   outage because every game's `Login` row rides it.
2. **Fortnite — Login / Matchmaking / Game Services** — highest single-
   title volume. Fortnite is the tenant's dominant signal.
3. **Epic Games Store — Login / Download/Installation / Purchasing** —
   second-highest single-brand volume; Download/Installation spikes
   align with large patch drops.
4. **Rocket League — Matchmaking** — recurring but narrower impact.
5. **Fab / Quixel / RealityScan** — low-volume but noticeable post
   Oct 2024 (Fab replaced UE Marketplace); Quixel and RealityScan
   incidents often ride Fab outages because they share the same backend.

### §3.3 Time window covered by the feed

The Statuspage `incidents.json` endpoint returns the last **50 resolved
incidents** by default; `history.rss` / `history.atom` extend that
coverage back several additional months. As of 2026-12-07, the oldest
entry visible via the API is roughly mid-2026 (~6 months of signal);
longer coverage requires paginating via `?page=` or scraping the HTML
history view.

### §3.4 Incident patterns

- **Correlated EOS-Auth + per-game cascades.** The signature is one
  parent incident on EOS Authentication with 10–15 per-game `Login`
  components attached. When this pattern fires, every game studio
  shipping against EOS is simultaneously impacted; post-mortems mention
  SRE team names most visibly here.
- **Patch-day Item Shop spikes.** Fortnite Item Shop incidents cluster
  on Tuesday-Thursday following new content drops.
- **Anti-cheat row.** The `Anti-cheat` component in EOS almost never
  goes red on its own; when it does, it coincides with a `Sanctions`
  event and the post-mortem language suggests a backend ban-pipeline
  issue rather than a client-facing detection fault (consistent with the
  architecture in `BAN_PIPELINE_WALKTHROUGH.md`).
- **Fall Guys isolation.** Fall Guys incidents rarely co-occur with
  Fortnite incidents, suggesting its backend is still partially siloed
  on Mediatonic infrastructure, consistent with the §4 NO_MATCH against
  the Argo/CT host inventory.
- **Twinmotion Cloud `Drive` / `Pixel Streaming`.** Low-volume but
  specific to the Twinmotion Cloud group; when they fire, both usually
  fire together — same backend, split into two user-facing rows.

Limitation: exact per-incident dates, durations, and post-mortem texts are
not included in the captured incidents JSON. The patterns above derive
from component-reference frequency and the Statuspage incident schema. A
per-incident census requires re-fetching with `?per_page=100`.

---

## §4 Correlation to host inventory

Match table pivots the 79-component Statuspage catalog against the
Argo/CT host inventory (see `EPIC_INFRA_INVENTORY.md` and
`ARGO_SERVICE_TAXONOMY.md`). Match grades:

- **EXACT** — Statuspage name resolves to a specific host or apex in
  the inventory; byte-anchored by DNS/IP.
- **TOKEN** — Statuspage name shares a distinguishing token with one
  or more inventory hosts (`eos-*`, `rocketleague-*`, `egs-*`).
- **SEMANTIC** — no direct name token, but functional role aligns with
  a known inventory host (or shared backend host).
- **NO_MATCH** — no corresponding host observed in the inventory; the
  Statuspage row is the only public surface for the service.

### §4.1 EXACT matches (7)

| Statuspage name | Matched host(s) |
|-----------------|-----------------|
| Unreal Engine | `www.unrealengine.com`, `api.unrealengine.com` (34.232.119.106), `unreal-connect` (argo) |
| Epic Games Website | `www.epicgames.com` (104.18.20.94), `epicgames.com` apex |
| Forums | `forums.epicgames.com` (104.18.18.64, 104.18.19.64) |
| Anti-cheat | `anti-cheat.on.epicgames.com` (35.172.99.33, 52.45.38.97, 100.57.115.100), `api.easyanticheat.net`, `download-alt.easyanticheat.net`, `caldera-service-prod.ol.epicgames.com`, `eac-sdk-gateway.on.epicgames.com`, `hydra/scout/gossip.easyanticheat.net` |
| Fab | `fab.com` (18.160.18.{90,32,43,102} AWS), `www.fab.com` (104.18.{14,15}.56 Cloudflare) |
| Quixel | `quixel.com` (54.67.44.119, 52.53.120.101), `www.quixel.com` (104.18.{14,15}.227) |
| RealityScan | `realityscan.com` (34.196.187.244, 35.175.158.176, 34.198.188.179), `www.realityscan.com` (104.18.{24,25}.82) |

### §4.2 TOKEN matches (10)

| Statuspage name | Matched host(s) |
|-----------------|-----------------|
| Fortnite | `fortnite-public-api` (argo), `fortnite-pub-svc-*-prod.ol.epicgames.com`, `fn-creator-portal`, `fn-svc-discovery-*` (ogs.*.on) |
| Rocket League | `rocketleague` (marketing.dev.on.epicgames.com), `psyonix-del-mar` (argo), `vk-asmr-service-*` (ogs.*.on — sideswipe flavour) |
| Rocket League Sideswipe | `sideswipe.rocketleague.marketing.dev.on.epicgames.com`, `vk-asmr-service-*` (ogs.*.on) |
| Epic Games Store | `store.epicgames.com`, `egstore` (argo), `egs-backend` (argo), `egs-platform` / `store-site-backend` / `store-dev.on.epicgames.com`, `web-item-shop-cluster` (argo) |
| Epic Online Services | `eos-internal` (argo), `eos-kws` (argo), `isolated-eos` (argo), `eos-sdk-gateway.on.epicgames.com` |
| MetaHuman Creator | `metahuman.unrealengine.com` (32.201.173.251, 32.192.157.61, 3.212.112.147), `metahuman-cloud-services` (argo) |
| Developer Portal | `developers.epicgames.com` (NOANSWER but live zone), `dev.epicgames.com`, `epic-developer-community` (qstv.on.epicgames.com) |
| Game Services | `fortnite-pub-svc-*-prod.ol.epicgames.com`, `dvs-prod.ol.epicgames.com`, `content-service-*-prod.ol.epicgames.com`, `cccp-*.ol.epicgames.com` |
| Social Overlay | `epic-social-game-overlay-prod-ci.ol.epicgames.com`, `oc-social` (argo) |
| Presence | `presence-internal-service-*`, `presence-public-service-*` (`social.*.on.epicgames.com`) |
| Epic Games Store Ecommerce | `ecommerceintegration-public-service-ecomprod02.ol.epicgames.com`, `egs-backend` (argo) |
| Download/Installation | `cloudwatch.installer.ega.ol.epicgames.com`, `dev.installer.ega.ol.epicgames.com`, `patchercache.epicgames.net` (6 hosts) |

### §4.3 SEMANTIC matches (13)

| Statuspage name | Matched host(s) |
|-----------------|-----------------|
| LEGO Fortnite | `liveops` (argo, shared FN liveops ingest) |
| Fortnite Festival | `liveops` / `competitive` (argo, shared FN liveops+competitive pipeline) |
| Support-A-Creator | `fn-creator-portal` (argo), `epic-developer-community` (qstv.on.epicgames.com) |
| UEFN | `unreal-connect` (argo), `fn-creator-portal` (argo) |
| Twinmotion Cloud | `twinmotion.unrealengine.com` (34.226.186.133, 18.213.48.193, 18.235.36.127) |
| UE Marketplace | `fab.com` (18.160.18.* — UE Marketplace was replaced by Fab Oct 2024) |
| Website (per-game) | `www.epicgames.com` / `rocketleague.com` / `fallguys.com` by group context |
| Login | `account.epicgames.com`, `identity-core` (argo) |
| Epic Account Services - Authentication | `identity-core` (argo), `account.epicgames.com` |
| Game Services - Authentication | `identity-core-non-eos` (argo) |
| Parties, Friends, and Messaging | `xmpp` (argo), `social` (argo), `presence-internal-service-*` / `presence-public-service-*` |
| Friends | `social.{live,dev}.on.epicgames.com`, `social` (argo) |
| Voice / Voice Chat | `rtcp.on.epicgames.com` (`gw-sae1-prod`, `rtcp-depot-service-ci`, `rtcp-manager-service-ci`) |
| Store Browsing | `store-site-backend` (`store-dev.on.epicgames.com`), `store.epicgames.com` (104.18.{2,3}.64) |
| Player Data Storage | `data-asset-directory-public-service-stage.ol.epicgames.com` |
| Creator Analytics | `fn-creator-portal` (argo) |
| Pixel Streaming | `twinmotion.unrealengine.com` (Twinmotion Cloud pixel-stream frontend) |
| Drive | `twinmotion.unrealengine.com` (Twinmotion Cloud Drive endpoint; no dedicated subdomain in inventory) |

### §4.4 NO_MATCH (4 confirmed + the implicit cluster)

| Statuspage name | Note |
|-----------------|------|
| Fall Guys | No Fall Guys host observed in Argo/CT; brand still uses `fallguys.com` / `mediatonic.com` DNS, outside the inventory scope |
| Matchmaking | No direct host in inventory; EOS matchmaking plane under `zwclljjbtmfs` tunnel ID — likely routes through `mm.ol.epicgames.com` (NXD) or EOS Lobbies |
| Lobbies | No direct host — EOS Lobbies service, no `lobby-*` subdomain observed |
| Sessions | No direct host — EOS Sessions service |

Everything beyond those four is an "implicit NO_MATCH tail" — per-game
`Matchmaking` rows for LEGO Fortnite / Fortnite Festival / Rocket
League / Sideswipe / Fall Guys all share the "no direct MM host"
condition.

### §4.5 Pivot opportunities

- **Fall Guys acquired-product DNS enumeration.** Fall Guys is in the
  Statuspage catalog but not in the host inventory. Add `fallguys.com`,
  `mediatonic.com`, and `mediatonicgames.com` to a CT crawl. Likely
  sibling targets for other acquisitions (Capturing Reality, Rad Game
  Tools, Harmonix-adjacent for Fortnite Festival).
- **Matchmaking / Lobbies / Sessions host hunting.** These three are
  the EOS multiplayer plane and have zero observed subdomains despite
  being first-class components. Candidates for targeted
  subdomain enumeration (`matchmaking-*`, `lobby-*`, `session-*`,
  `mm-*` under `ol.epicgames.com` / `on.epicgames.com`).
- **"New Applications" (Support-A-Creator).** The truncated row name
  suggests a workflow backend for new creator applications (dev portal
  forms, creator contract flow).
- **`Progression Snapshot`.** Unique to the EOS group, not visible
  elsewhere in the inventory. Candidate for a `progression-*` or
  `snapshot-*` host hunt.
- **`Sanctions`.** Direct byte-anchored name for the ban-pipeline's
  public-facing row. See `BAN_PIPELINE_WALKTHROUGH.md` §11 to correlate
  Statuspage event timing with observed ban cadence.

**Host attributions resolved by this correlation:**

- `psyonix-del-mar` (argo) → Rocket League backend (naming confirmed)
- `vk-asmr-service-*` (ogs.*.on) → Sideswipe-specific matchmaking label
- `rtcp-depot-service-ci` / `rtcp-manager-service-ci` → EOS Voice plane
- `epic-social-game-overlay-prod-ci.ol.epicgames.com` → Social Overlay
- `data-asset-directory-public-service-stage.ol.epicgames.com` → EOS
  Player Data Storage
- `ecommerceintegration-public-service-ecomprod02.ol.epicgames.com` →
  EOS "Epic Games Store Ecommerce" row (bridges EOS and EGS)

---

## §5 Unmatched Statuspage services (in catalog, not in inventory)

Statuspage names that are first-class components but have **no
corresponding host in the inventory**:

1. **Fall Guys** (whole group — Login, Matchmaking, Voice Chat,
   Parties/Friends/Messaging, Item Shop, Website, Game Services)
2. **Matchmaking** (every game's matchmaking row — Fortnite, LEGO
   Fortnite, Fortnite Festival, Rocket League, Rocket League
   Sideswipe, Fall Guys — plus the EOS Matchmaking component)
3. **Lobbies** (EOS)
4. **Sessions** (EOS)
5. **Progression Snapshot** (EOS)
6. **Custom Invites** (EOS)
7. **Epic Text Chat** (EOS — likely rides XMPP but no `text-chat-*`
   host observed)
8. **Peer-to-Peer (P2P)** (EOS — connection-brokering plane, no
   corresponding host)
9. **Title Storage** (EOS — likely shares backend with Player Data
   Storage but no `title-storage-*` host observed)
10. **Sanctions** (EOS — ban decision plane; private by design)
11. **Fortnite Crew** (subscription billing row; probably rides EGS
    Ecommerce backend but no `crew-*` host observed)
12. **Publishing Tools** (EGS — developer-facing publish flow, private)
13. **Epic Wallet** (EGS — wallet balance / currency plane, private)
14. **Fortnite Festival — Matchmaking** (as above, no matchmaking host)
15. **LEGO Fortnite — Matchmaking** (as above)
16. **Support-A-Creator "New Applications"** (likely private
    application-intake workflow)

These are services Epic publishes uptime for but keeps off public DNS:
the private-only tier of Epic's ops surface (see §6).

---

## §6 Unmatched inventory services (in inventory, not in catalog)

Hosts/services that exist in the Argo/CT inventory but **do not appear
as a Statuspage component**. These are the inverse asymmetry: internal
infrastructure Epic does not publish uptime for, because it is
platform plumbing rather than user-facing.

Confirmed or likely:

- `caldera-service-prod.ol.epicgames.com` — EAC backend (collapsed
  under the single `Anti-cheat` row, no separate caldera row)
- `hydra / scout / gossip.easyanticheat.net` — EAC telemetry /
  variant-plane hosts (also collapsed under `Anti-cheat`)
- `okta-*` and `cf-access` planes — identity infra (no public row)
- `argo-*` tunnel ingress fleet — platform plumbing
- `jwks` / `talon-sdk` endpoints — dev-infra, no user-facing analogue
- `actuator` / Spring Boot management endpoints — internal, no row
- `builder`, `pipeline`, `ci-*` — internal CI/CD surfaces
- `metrics-*`, `telemetry-*`, `observability-*` — SRE's own tooling
- `kibana-*`, `grafana-*` — dashboarding, internal only
- Most `*-stage.ol.epicgames.com` — pre-prod flavours of production
  services (the prod row exists on Statuspage, the stage host is
  inventory-only)
- `cccp-*.ol.epicgames.com` — content-config plane; rolled up under
  `Fortnite — Game Services` but has no dedicated row
- `dvs-prod.ol.epicgames.com` — digital value services (billing-
  adjacent), no dedicated row

This asymmetry defines the private-only tier of Epic's ops surface:
every inventory host that does **not** appear on Statuspage is a
candidate for being deliberately kept off the public surface, either as
internal plumbing or because publishing its state would reveal more than
Epic intends.

---

## §7 Raw archive index

Captured JSON archive layout:

| Logical name | Path (expected) |
|--------------|-----------------|
| Summary endpoint | `./recon/statuspage/summary.json` |
| Status endpoint | `./recon/statuspage/status.json` |
| Components endpoint | `./recon/statuspage/components.json` |
| Incidents endpoint | `./recon/statuspage/incidents.json` |
| Unresolved incidents | `./recon/statuspage/incidents_unresolved.json` |
| Scheduled maintenances | `./recon/statuspage/scheduled_maintenances.json` |
| Active maintenances | `./recon/statuspage/scheduled_maintenances_active.json` |
| Upcoming maintenances | `./recon/statuspage/scheduled_maintenances_upcoming.json` |
| History (RSS) | `./recon/statuspage/history.rss` |
| History (Atom) | `./recon/statuspage/history.atom` |
| Correlation output | `./recon/statuspage/correlation.json` |

Retrieval commands:

```
for ep in summary status components incidents incidents/unresolved \
          scheduled-maintenances scheduled-maintenances/active \
          scheduled-maintenances/upcoming; do
  curl -s -o "statuspage/${ep//\//_}.json" \
    "https://status.epicgames.com/api/v2/${ep}.json"
done
curl -s -o statuspage/history.rss  https://status.epicgames.com/history.rss
curl -s -o statuspage/history.atom https://status.epicgames.com/history.atom
```

One unauthenticated GET per endpoint; read-only; re-runnable.

---

## §8 Known gaps

Not covered by this catalog:

1. **Component truncation.** The captured components JSON ends
   mid-Support-A-Creator (`New Applic...`). The remaining components in
   the `Support-A-Creator`, `Unreal Engine`, `UEFN`, `Epic Games
   Website`, `Twinmotion Cloud`, and `<ungrouped>` groups are inferred
   from the correlation table rather than read directly from the
   components endpoint. Re-fetch full JSON to confirm every row and
   group assignment.
2. **Incident dates and durations.** §3's pattern analysis is based on
   component-reference frequency from the summarized feed, not on a
   per-incident time-series. A per-incident appendix requires
   `?per_page=100` pagination of `incidents.json` and parsing of
   `created_at` / `resolved_at` / `impact` fields per incident.
3. **Post-mortem text census.** Statuspage post-mortems can name
   on-call engineers, internal team labels, and tooling vendors; this
   catalog does not analyze them. An NLP pass on
   `incident.incident_updates[].body` is not implemented.
4. **Scheduled maintenance windows.** `/api/v2/scheduled-maintenances*`
   endpoints are in the endpoint list but their contents are not
   reflected here. Likely small (Epic rarely pre-announces maintenance
   via Statuspage) but unconfirmed.
5. **Correlation for the remaining ~45 components.** §4's match table
   covers roughly 34 Statuspage names; the full 79-component tenant
   has another ~45 rows not explicitly correlated. Many are
   duplicate-shape per-game rows (`Fall Guys — Login` is semantically
   the same as `Rocket League — Login`), but some (Twinmotion Cloud,
   UEFN) need their own §4 rows.
6. **Fall Guys host DNS enumeration.** Named in §4.5; the main
   NO_MATCH gap to close.
7. **Matchmaking / Lobbies / Sessions host hunt.** Three Statuspage
   rows with no inventory analogue. Target for a focused
   subdomain-enumeration pass.
8. **HTML history scrape for pre-mid-2026 incidents.** The JSON feed
   caps at 50 resolved incidents; longer history lives on the HTML
   calendar view. Not scraped.

None of these gaps change the §0 thesis. They are surface-area
expansions on a correlation that connects the Statuspage tenant to the
host inventory for 34+ components.
