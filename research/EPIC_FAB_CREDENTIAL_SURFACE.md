---
title: "Epic FAB and credential-vendor external surface"
last_updated: 2026-12-08
---

# Epic FAB and credential-vendor external surface

§A covers the FAB plane (`fab.com`, `*.fab.com`, and related
`*.unrealengine.com` hosts). §B covers the Accredible-vendored credential
subdomains (Spotlight and Credential Viewer) with favicon pivot evidence.


---

## A.1 FAB DNS state — the dead list

*Source: `research/FAB_DNS_DEAD_REPORT.md`.*

Confirmed 17 DNS-dead `fab.com` hosts across four public resolvers, using
crt.sh certificate history as an existence witness.

**Generated:** 2026-12-07
**Data:** `recon/okta/nextdoc2/scratchpad/fab_dns_retry.json`
**Script:** `recon/okta/nextdoc2/scratchpad/fab_dns_retry.py` (+ `fab_crtsh_retry.py` for 502 retries)
**Resolvers queried:** 8.8.8.8 (Google), 1.1.1.1 (Cloudflare), 9.9.9.9 (Quad9), 208.67.222.222 (OpenDNS)
**Records tried per resolver:** A / AAAA / CNAME / TXT

## Summary

**All 17 hosts are STALE.** Zero `INTERNAL_ONLY` candidates; none resolve on
any resolver. No currently valid cert exists on crt.sh for any of them. The
NXDOMAIN results are confirmed across all four public resolvers. These hosts
are decommissioned, not hidden.

| Hypothesis | Count |
|---|---|
| INTERNAL_ONLY (cert still valid, no public DNS) | **0** |
| STALE (cert history present, all expired) | **17** |
| NEVER_LIVE (no cert history at all) | 0 |
| DNS_RESOLVED_ELSEWHERE | 0 |

## 17 hosts x 4 resolvers x cert status

All 17 returned `NXDOMAIN` on A / AAAA / CNAME / TXT on every resolver —
collapsed to a single column since the result is uniform.

| Host | G | CF | Q9 | OD | Certs | Earliest NB | Latest NA | Any valid | Last issuer |
|---|---|---|---|---|---|---|---|---|---|
| design.fab.com | NX | NX | NX | NX | 5 | 2015-04-02 | 2019-04-02 | no | GoDaddy G2 |
| eu.fab.com | NX | NX | NX | NX | 3 | 2012-09-13 | 2016-04-24 | no | VeriSign EV |
| giveaway.fab.com | NX | NX | NX | NX | 60 | 2016-10-17 | 2019-01-01 | no | Let's Encrypt X3 |
| learn.fab.com | NX | NX | NX | NX | 18 | 2019-04-22 | 2020-11-08 | no | Let's Encrypt X3 |
| live.fab.com | NX | NX | NX | NX | 10 | 2019-08-02 | 2023-05-02 | no | Cloudflare ECC CA-3 |
| search.eu.fab.com | NX | NX | NX | NX | 1 | 2013-04-24 | 2016-04-24 | no | GoDaddy (legacy) |
| search.fab.com | NX | NX | NX | NX | 1 | 2013-04-23 | 2016-04-23 | no | GoDaddy (legacy) |
| supplier.eu.fab.com | NX | NX | NX | NX | 2 | 2012-09-13 | 2014-09-10 | no | VeriSign EV |
| supplier.fab.com | NX | NX | NX | NX | 3 | 2011-05-27 | 2015-05-27 | no | VeriSign EV |
| t.fab.com | NX | NX | NX | NX | 2 | 2013-11-21 | 2014-11-21 | no | GoDaddy G2 |
| uk.fab.com | NX | NX | NX | NX | 1 | 2012-06-13 | 2014-06-13 | no | VeriSign EV |
| www.design.fab.com | NX | NX | NX | NX | 5 | 2015-04-02 | 2019-04-02 | no | GoDaddy G2 |
| www.giveaway.fab.com | NX | NX | NX | NX | 30 | 2016-10-17 | 2019-01-01 | no | Let's Encrypt X3 |
| www.search.eu.fab.com | NX | NX | NX | NX | 1 | 2013-04-24 | 2016-04-24 | no | GoDaddy (legacy) |
| www.search.fab.com | NX | NX | NX | NX | 1 | 2013-04-23 | 2016-04-23 | no | GoDaddy (legacy) |
| www.t.fab.com | NX | NX | NX | NX | 2 | 2013-11-21 | 2014-11-21 | no | GoDaddy G2 |
| yoga.fab.com | NX | NX | NX | NX | 2 | 2019-03-27 | 2019-06-25 | no | Let's Encrypt X3 |

`G` = Google, `CF` = Cloudflare, `Q9` = Quad9, `OD` = OpenDNS, `NX` = NXDOMAIN on all four record types.

## Issuer-vs-status pattern

Only one status bucket is populated (STALE); the issuer distribution gives a
chronological fingerprint of decommissioning generations:

| Issuer family | Hosts | Era |
|---|---|---|
| **GoDaddy** (G2 + legacy repository) | 8 | 2011-2015 — oldest Fab.com layer |
| **VeriSign EV** | 4 | 2011-2016 — international/B2B pages (`eu`, `uk`, `supplier*`) |
| **Let's Encrypt X3** | 4 | 2016-2020 — campaign microsites (`giveaway`, `learn`, `yoga`, `www.giveaway`) |
| **Cloudflare Inc ECC CA-3** | 1 | 2019-2023 — `live.fab.com`, the most recently alive |

Observations:
- **No Amazon / no DigiCert** on any dead host. The live Fab layer sits on
  CloudFront (DigiCert-ish ACM path) and the current Cloudflare edge; the
  absence here places the dead set before the current stack.
- `live.fab.com` is the only host that lived past 2020. Its last cert
  expires 2023-05-02, suggesting a hard cutover in that window.
- The VeriSign EV cluster (`eu`, `uk`, `supplier*`) is consistent with a
  retired international expansion. All four expired before 2017.
- The `www.*` doublets (`design`/`www.design`, `search`/`www.search`,
  `search.eu`/`www.search.eu`, `t`/`www.t`, `giveaway`/`www.giveaway`) share
  issuers and date ranges in near-perfect parity — same product, two names,
  decommissioned together.

## Implications

- The 17 hosts return NXDOMAIN authoritatively across all four public
  resolvers, not a stub resolver quirk.
- There is **no hidden internal surface** behind this list: no cert-still-valid-
  but-DNS-missing case. Any shadow Fab infrastructure is not under these
  hostnames.
- No further DNS retry is needed; these rows belong in a historical table.
- Certificate history gives a rough chronology of the Fab.com estate's
  shrinking.

## Rate-limit / methodology notes

- DNS: 17 hosts x 4 resolvers x 4 record types = 272 queries. Public
  resolvers, no backoff needed. `dns.resolver.Resolver(configure=False)` with
  `nameservers=[ip]` per probe, 3s timeout, 4s lifetime.
- crt.sh: 1 req/s baseline. 8 hosts hit `502 Bad Gateway` or socket timeout
  on the initial attempt; a retry script with 60s timeout and
  3s / 6s / 12s / 24s exponential backoff cleared all 8 on retry.
  `supplier.fab.com` needed one retry; the other seven succeeded on the first
  retry attempt.
- Validity check date: 2026-12-07.

---

## A.2 FAB live-12 auth surface

*Source: `research/FAB_LIVE12_AUTH_INVENTORY.md`.*

- Generated: 2026-12-07 13:10:16 UTC
- Source: `rB_fab_fingerprint.json` (12 live hosts)
- Paths probed per host: 21
- UA: `Mozilla/5.0 (recon-passive) research-scan/1.0`
- All probes: read-only GET, max 2 KiB body, redirects followed.

## Findings

- Epic Account Services OAuth client_id found on fab.com apex + www: **xyza7891REBVsEqSJRRNXmlS7EQHM459**
- Okta client_ids found: **none**
- Hosts using python-social-auth `/social/complete/epic/` callback: **fab.com, www.fab.com**
- Hosts with any derived auth integration: **3/12**

## Host overview

| Host | Provider | Server | Auth integrations | Client IDs |
|---|---|---|---|---|
| `ca.email.fab.com` | apache | Apache | - | - |
| `e.email.fab.com` | apache | Apache | - | - |
| `fab.com` | cloudflare | cloudflare | epic_account_services,epic_client_id | xyza7891REBVsEqSJRRNXmlS7EQHM459 |
| `images.email.fab.com` | aws_cloudfront,aws_s3 | AmazonS3 | - | - |
| `media.fab.com` | cloudflare | cloudflare | - | - |
| `private-media.fab.com` | cloudflare | cloudflare | - | - |
| `static.fab.com` | cloudflare | cloudflare | - | - |
| `support.fab.com` | unknown |  | - | - |
| `tracking.fab.com` | unknown |  | - | - |
| `upload.fab.com` | aws_cloudfront | CloudFront | - | - |
| `view.email.fab.com` | aws_cloudfront |  | zeta_global | - |
| `www.fab.com` | cloudflare | cloudflare | epic_account_services,epic_client_id | xyza7891REBVsEqSJRRNXmlS7EQHM459 |

## Infrastructure clusters

- **apache** (2): ca.email.fab.com, e.email.fab.com
- **aws_cloudfront** (3): images.email.fab.com, upload.fab.com, view.email.fab.com
- **aws_s3** (1): images.email.fab.com
- **cloudflare** (5): fab.com, media.fab.com, private-media.fab.com, static.fab.com, www.fab.com
- **unknown** (2): support.fab.com, tracking.fab.com

## Hosts with auth integrations

### `fab.com`
- **epic_client_id** via `/login` (status 403): `xyza7891REBVsEqSJRRNXmlS7EQHM459`
- **epic_account_services** via `/login` (status 403): `https://www.epicgames.com/id/authorize?client_id=xyza7891REBVsEqSJRRNXmlS7EQHM459&redirect_uri=https%3A%2F%2Fwww.fab.com%2Fsocial%2Fcomplete%2Fepic%2F%3Fredirect_state%3DiQIVoUjqTzkpRXTlcvUZzF9o1Xu5QA9o&state=iQIVoUjqTzkpRXTlcvUZzF9o1Xu5QA9o&response_type=code&scope=basic_profile+offline_access&prom`

### `view.email.fab.com`
- **zeta_global** via `/` (status 403): `https://app.zetaglobal.net:443/`
- **zeta_global** via `/signin` (status 403): `https://app.zetaglobal.net:443/signin`

### `www.fab.com`
- **epic_client_id** via `/login` (status 403): `xyza7891REBVsEqSJRRNXmlS7EQHM459`
- **epic_account_services** via `/login` (status 403): `https://www.epicgames.com/id/authorize?client_id=xyza7891REBVsEqSJRRNXmlS7EQHM459&redirect_uri=https%3A%2F%2Fwww.fab.com%2Fsocial%2Fcomplete%2Fepic%2F%3Fredirect_state%3D17JDmLFtUUg3vaAx5t5SQ50TnTNFJNrd&state=17JDmLFtUUg3vaAx5t5SQ50TnTNFJNrd&response_type=code&scope=basic_profile+offline_access&prom`

## Per-host responses

### `e.email.fab.com`
- `/` -> 200 (text/html) final=`https://e.email.fab.com/` title=``
- `/robots.txt` -> 200 (text/plain) final=`https://e.email.fab.com/robots.txt` title=``

### `fab.com`
- `/` -> 200 (text/html; charset=utf-8) final=`https://www.fab.com/` title=``
- `/robots.txt` -> 200 (text/plain; charset=utf-8) final=`https://www.fab.com/robots.txt` title=``
- `/sitemap.xml` -> 200 (application/xml) final=`https://www.fab.com/sitemap.xml` title=``
- `/login` -> 403 (text/html; charset=UTF-8) final=`https://www.epicgames.com/id/authorize?client_id=xyza7891REBVsEqSJRRNXmlS7EQHM459&redirect_uri=https%3A%2F%2Fwww.fab.com%2Fsocial%2Fcomplete%2Fepic%2F` title=``
- `/security.txt` -> 200 (text/plain; charset=utf-8) final=`https://www.fab.com/.well-known/security.txt` title=``

### `images.email.fab.com`
- `/` -> 200 (text/html) final=`https://images.email.fab.com/` title=`404 HTML Template by Colorlib`

### `media.fab.com`
- `/robots.txt` -> 200 (text/plain; charset=utf-8) final=`https://media.fab.com/robots.txt` title=``
- `/security.txt` -> 200 (text/plain; charset=utf-8) final=`https://www.fab.com/.well-known/security.txt` title=``

### `private-media.fab.com`
- `/robots.txt` -> 200 (text/plain; charset=utf-8) final=`https://private-media.fab.com/robots.txt` title=``
- `/security.txt` -> 200 (text/plain; charset=utf-8) final=`https://www.fab.com/.well-known/security.txt` title=``

### `static.fab.com`
- `/robots.txt` -> 200 (text/plain; charset=utf-8) final=`https://static.fab.com/robots.txt` title=``
- `/security.txt` -> 200 (text/plain; charset=utf-8) final=`https://www.fab.com/.well-known/security.txt` title=``

### `tracking.fab.com`
- `/favicon.ico` -> 204 () final=`https://tracking.fab.com/favicon.ico` title=``

### `www.fab.com`
- `/` -> 200 (text/html; charset=utf-8) final=`https://www.fab.com/` title=``
- `/robots.txt` -> 200 (text/plain; charset=utf-8) final=`https://www.fab.com/robots.txt` title=``
- `/sitemap.xml` -> 200 (application/xml) final=`https://www.fab.com/sitemap.xml` title=``
- `/login` -> 403 (text/html; charset=UTF-8) final=`https://www.epicgames.com/id/authorize?client_id=xyza7891REBVsEqSJRRNXmlS7EQHM459&redirect_uri=https%3A%2F%2Fwww.fab.com%2Fsocial%2Fcomplete%2Fepic%2F` title=``
- `/security.txt` -> 200 (text/plain; charset=utf-8) final=`https://www.fab.com/.well-known/security.txt` title=``

---

## A.3 FAB WebSocket + CORS probe

*Source: `research/FAB_WS_CORS_PROBE.md`.*

- requests_sent: **200** (budget 200)
- hosts: fab.com, www.fab.com, media.fab.com, private-media.fab.com, static.fab.com

## Findings

_No live WebSocket endpoints or CORS misconfigurations detected._

## Phase A — WS/streaming path discovery

| Host | Path | Method | Status | Content-Type | Length | CF-Cache | Title |
|------|------|--------|--------|--------------|--------|----------|-------|
| fab.com | `/ws` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/websocket` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/socket.io/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/socket.io/?EIO=4&transport=polling` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/api/ws` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/live` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/stream` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/streaming` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/events` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/sse` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/push` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/realtime` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/subscriptions` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/mqtt` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/hls/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/dash/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/manifest.m3u8` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/manifest.mpd` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/videos/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/media/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/assets/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/uploads/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/_next/data/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/graphql` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/api/graphql` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| fab.com | `/gql` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/ws` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/websocket` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/socket.io/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/socket.io/?EIO=4&transport=polling` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/api/ws` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/live` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/stream` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/streaming` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/events` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/sse` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/push` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/realtime` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/subscriptions` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/mqtt` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/hls/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/dash/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/manifest.m3u8` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/manifest.mpd` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/videos/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/media/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/assets/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/uploads/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/_next/data/` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/graphql` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/api/graphql` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| www.fab.com | `/gql` | GET | 404 | text/html; charset=utf-8 | 4096 | BYPASS | Page not found - Fab |
| media.fab.com | `/ws` | GET | 403 | application/xml | 243 | BYPASS |  |
| media.fab.com | `/websocket` | GET | 403 | application/xml | 243 | BYPASS |  |
| media.fab.com | `/socket.io/` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/socket.io/?EIO=4&transport=polling` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/api/ws` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/live` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/stream` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/streaming` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/events` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/sse` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/push` | GET | 403 | application/xml | 243 | BYPASS |  |
| media.fab.com | `/realtime` | GET | 403 | application/xml | 243 | BYPASS |  |
| media.fab.com | `/subscriptions` | GET | 403 | application/xml | 243 | BYPASS |  |
| media.fab.com | `/mqtt` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/hls/` | GET | 403 | application/xml | 243 | BYPASS |  |
| media.fab.com | `/dash/` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/manifest.m3u8` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/manifest.mpd` | GET | 403 | application/xml | 243 | BYPASS |  |
| media.fab.com | `/videos/` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/media/` | GET | 403 | application/xml | 243 | BYPASS |  |
| media.fab.com | `/assets/` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/uploads/` | GET | 403 | application/xml | 243 | BYPASS |  |
| media.fab.com | `/_next/data/` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/graphql` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/api/graphql` | GET | 403 | application/xml | 263 | BYPASS |  |
| media.fab.com | `/gql` | GET | 403 | application/xml | 263 | BYPASS |  |
| private-media.fab.com | `/ws` | GET | 403 | application/xml | 243 | DYNAMIC |  |
| private-media.fab.com | `/websocket` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/socket.io/` | GET | 403 | application/xml | 243 | DYNAMIC |  |
| private-media.fab.com | `/socket.io/?EIO=4&transport=polling` | GET | 403 | application/xml | 243 | DYNAMIC |  |
| private-media.fab.com | `/api/ws` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/live` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/stream` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/streaming` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/events` | GET | 403 | application/xml | 243 | DYNAMIC |  |
| private-media.fab.com | `/sse` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/push` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/realtime` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/subscriptions` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/mqtt` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/hls/` | GET | 403 | application/xml | 243 | DYNAMIC |  |
| private-media.fab.com | `/dash/` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/manifest.m3u8` | GET | 403 | application/xml | 243 | DYNAMIC |  |
| private-media.fab.com | `/manifest.mpd` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/videos/` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/media/` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/assets/` | GET | 403 | application/xml | 243 | DYNAMIC |  |
| private-media.fab.com | `/uploads/` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/_next/data/` | GET | 403 | application/xml | 263 | DYNAMIC |  |
| private-media.fab.com | `/graphql` | GET | 403 | application/xml | 243 | DYNAMIC |  |
| private-media.fab.com | `/api/graphql` | GET | 403 | application/xml | 243 | DYNAMIC |  |
| private-media.fab.com | `/gql` | GET | 403 | application/xml | 243 | DYNAMIC |  |
| static.fab.com | `/ws` | GET | 403 | application/xml | 243 | BYPASS |  |
| static.fab.com | `/websocket` | GET | 403 | application/xml | 243 | BYPASS |  |
| static.fab.com | `/socket.io/` | GET | 403 | application/xml | 243 | BYPASS |  |
| static.fab.com | `/socket.io/?EIO=4&transport=polling` | GET | 403 | application/xml | 263 | BYPASS |  |
| static.fab.com | `/api/ws` | GET | 403 | application/xml | 263 | BYPASS |  |
| static.fab.com | `/live` | GET | 403 | application/xml | 243 | BYPASS |  |
| static.fab.com | `/stream` | GET | 403 | application/xml | 263 | BYPASS |  |
| static.fab.com | `/streaming` | GET | 403 | application/xml | 263 | BYPASS |  |
| static.fab.com | `/events` | GET | 403 | application/xml | 243 | BYPASS |  |
| static.fab.com | `/sse` | GET | 403 | application/xml | 263 | BYPASS |  |
| static.fab.com | `/push` | GET | 403 | application/xml | 243 | BYPASS |  |
| static.fab.com | `/realtime` | GET | 403 | application/xml | 243 | BYPASS |  |
| static.fab.com | `/subscriptions` | GET | 403 | application/xml | 263 | BYPASS |  |
| static.fab.com | `/mqtt` | GET | 403 | application/xml | 263 | BYPASS |  |
| static.fab.com | `/hls/` | GET | 403 | application/xml | 243 | BYPASS |  |
| static.fab.com | `/dash/` | GET | 403 | application/xml | 243 | BYPASS |  |
| static.fab.com | `/manifest.m3u8` | GET | 403 | application/xml | 263 | BYPASS |  |
| static.fab.com | `/manifest.mpd` | GET | 403 | application/xml | 263 | BYPASS |  |
| static.fab.com | `/videos/` | GET | 403 | application/xml | 263 | BYPASS |  |
| static.fab.com | `/media/` | GET | 403 | application/xml | 263 | BYPASS |  |
| static.fab.com | `/assets/` | GET | 403 | application/xml | 243 | BYPASS |  |
| static.fab.com | `/uploads/` | GET | 403 | application/xml | 263 | BYPASS |  |
| static.fab.com | `/_next/data/` | GET | 403 | application/xml | 263 | BYPASS |  |
| static.fab.com | `/graphql` | GET | 403 | application/xml | 263 | BYPASS |  |

## Phase B — CORS reflection probe

| Host | Path | Origin sent | Status | ACAO | ACAC | Vary |
|------|------|-------------|--------|------|------|------|
| fab.com | `/` | `https://evil.example` | 200 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/` | `https://example.com` | 200 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/` | `https://www.epicgames.com` | 200 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/` | `https://localhost` | 200 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/` | `null` | 200 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/` | `https://evil.example` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/` | `https://example.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/` | `https://www.epicgames.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/` | `https://localhost` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/` | `null` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/v1/` | `https://evil.example` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/v1/` | `https://example.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/v1/` | `https://www.epicgames.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/v1/` | `https://localhost` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/v1/` | `null` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/catalog` | `https://evil.example` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/catalog` | `https://example.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/catalog` | `https://www.epicgames.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/catalog` | `https://localhost` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/catalog` | `null` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/products` | `https://evil.example` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/products` | `https://example.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/products` | `https://www.epicgames.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/products` | `https://localhost` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/products` | `null` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/user` | `https://evil.example` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/user` | `https://example.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/user` | `https://www.epicgames.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/user` | `https://localhost` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/user` | `null` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/search` | `https://evil.example` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/search` | `https://example.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/search` | `https://www.epicgames.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/search` | `https://localhost` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| fab.com | `/api/search` | `null` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/` | `https://evil.example` | 200 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/` | `https://example.com` | 200 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/` | `https://www.epicgames.com` | 200 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/` | `https://localhost` | 200 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/` | `null` | 200 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/` | `https://evil.example` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/` | `https://example.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/` | `https://www.epicgames.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/` | `https://localhost` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/` | `null` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/v1/` | `https://evil.example` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/v1/` | `https://example.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/v1/` | `https://www.epicgames.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/v1/` | `https://localhost` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/v1/` | `null` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/catalog` | `https://evil.example` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/catalog` | `https://example.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/catalog` | `https://www.epicgames.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/catalog` | `https://localhost` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/catalog` | `null` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/products` | `https://evil.example` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/products` | `https://example.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/products` | `https://www.epicgames.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/products` | `https://localhost` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/products` | `null` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/user` | `https://evil.example` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/user` | `https://example.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/user` | `https://www.epicgames.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/user` | `https://localhost` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/user` | `null` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/search` | `https://evil.example` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/search` | `https://example.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/search` | `https://www.epicgames.com` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/search` | `https://localhost` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |
| www.fab.com | `/api/search` | `null` | 404 | `` |  | Cookie, Accept-Language, accept-encoding |

## Phase C — Preflight OPTIONS probe

| Host | Path | Origin | Status | ACAO | ACAC | ACAM | ACAH |
|------|------|--------|--------|------|------|------|------|
| fab.com | `/api/` | `https://evil.example` | 301 | `` |  |  |  |
| www.fab.com | `/api/` | `https://evil.example` | 404 | `` |  |  |  |

---

## B.1 Accredible Spotlight tenant — credentialdirectory.unrealengine.com

*Source: `research/CREDENTIALDIRECTORY_FINGERPRINT.md`.*

**Verdict:** NOT an Epic identity provider. This is **Accredible Spotlight**,
a hosted SaaS "credential directory / public credential portfolio" product,
vanity-domained onto `unrealengine.com` and fronted by Cloudflare. Accredible
powers Epic's digital-credential issuance for the Unreal Authorized
Instructor / Unreal Engine certification programs; this host is the
public-directory frontend for those issued credentials.

Confidence: **net** (direct HTML signatures and headers). Date probed:
2026-12-07.

---

## Positive signals

Served HTML (every path, including 404-equivalents — SPA catch-all serves
`index.html`):

```
<title>Spotlight</title>
<meta name="description" content="Accredible Spotlight">
<meta name="author"      content="Accredible">
<html lang="en" data-critters-container>
```

- `data-critters-container` is the marker left by the Angular `critters`
  (now `beasties`) CSS-inliner — the Spotlight front end is an Angular SPA.
- Theme CSS uses Accredible's design-system variable names
  (`--color-primary-*`, `--color-natural-*`, `--theme-outline-color`,
  Source Sans Pro font).
- Product page: Accredible Spotlight = white-label credential-showcase
  product; "Branding Package" lets customers CNAME `credentials.*` or
  equivalent at Accredible's infra.

## Network / infra

| Field | Value |
|---|---|
| A records | `104.20.22.192`, `172.66.168.97` (Cloudflare) |
| Fronting | Cloudflare (`Server: cloudflare`, `CF-RAY: …-ORD`, `CF-Cache-Status: HIT`) |
| TLS issuer | Google Trust Services `WE1` (Cloudflare-origin cert) |
| TLS SAN | `credentialdirectory.unrealengine.com` only |
| HSTS | `max-age=31536000` |
| `x-content-type-options` | `nosniff` |
| CT log hits | 43 rows for the exact name; 0 distinct sub-FQDNs under it |

The vanity-domain pattern (single-SAN cert, Cloudflare CDN, Angular
Spotlight SPA at `/`) matches Accredible's standard "Branding Package"
white-label delivery.

## Identity-endpoint probes — all false positives

Every one of the following returned HTTP 200 with the same Spotlight
`index.html` (Angular SPA catch-all, not actual OIDC/SAML/ADFS/Okta):

```
/ /.well-known/openid-configuration /.well-known/oauth-authorization-server
/.well-known/webfinger /adfs/ls/ /adfs/services/trust/mex
/adfs/.well-known/openid-configuration
/FederationMetadata/2007-06/FederationMetadata.xml /saml/metadata /sso/saml
/metadata /webhcat/v1/status /oauth2/default/v1/keys /api/v1/users/me
/auth/me /_api/ping /Oikos/Health /ping /health /robots.txt /sitemap.xml
```

Interpretation: the SPA router is wildcard. The 200s mean nothing about
the paths; they only prove the catch-all. No ADFS, Okta, Azure AD,
PingFederate, OneLogin or Auth0 signatures are present.

## What the name means

"credentialdirectory" = **directory of (educational) credentials**
(certificates/badges issued by Epic to instructors / certified users).
It is **not** an identity-store "credential directory" (LDAP/SAML/etc.).

Related adjacent host surfaced by WebSearch:
`credential.unrealengine.com` — likely Accredible's per-credential verify
page (different Accredible product, same vendor). Worth probing as a
follow-up if `EPIC_IDENTITY_PLANES.md` needs the complete set.

## Implication for EPIC_IDENTITY_PLANES.md

Remove from the identity-planes candidate list. Classify as:

- **Plane:** Partner/marketing — public credential showcase
- **Vendor:** Accredible (third-party SaaS)
- **Fronting:** Cloudflare
- **Relevant to auth research:** no

## Artifacts

- Probe script: `scratchpad/probe_credentialdirectory.py`
- Raw JSON: `scratchpad/credentialdirectory_osint.json`

---

## B.2 Accredible Credential Viewer — credential.unrealengine.com

*Source: `research/CREDENTIAL_SIBLING_FINGERPRINT.md`.*

**Target.** `credential.unrealengine.com`
**Collected.** 2026-12-07
**Scope.** Passive (HTTP GET/HEAD, DNS, TLS peer cert, CT log sweep, WebSearch).
**UA.** `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0`

---

## Verdict

**Vendor:** Accredible (same vendor as the sibling `credentialdirectory.unrealengine.com`).
**Product:** Accredible **Credential Viewer** — the recipient-facing hosted certificate/badge pages whose canonical home is `credential.net`. **Different product** from `credentialdirectory.unrealengine.com`, which is Accredible **Spotlight** (portfolio / directory).
**Confidence:** high (`inf` on the vendor ID via CSP + CNAME; `byte` on favicon and cert hashes; `net` on probe responses).

The two hosts are **the same vendor, different products**:

| Host                                   | Accredible Product            | Role                                      |
|----------------------------------------|-------------------------------|-------------------------------------------|
| `credentialdirectory.unrealengine.com` | **Spotlight**                 | White-label portfolio / directory         |
| `credential.unrealengine.com`          | **Credential Viewer** (credential.net) | Per-credential verify pages, UUID-keyed |

Epic uses Accredible end-to-end for the **Unreal Authorized Instructor (UAI)** / **Unreal Authorized Partners** program. Instructors get a `credential.unrealengine.com/<uuid>` link they can share; the portfolio directory lives on the Spotlight host.

---

## Infrastructure Fingerprint

### DNS

```
credential.unrealengine.com   CNAME   www8.credential.net
www8.credential.net           CNAME   www.credential.net
www.credential.net            CNAME   www.credential.net.cdn.cloudflare.net
                              A       104.20.39.230
                              A       172.66.153.149
                              AAAA    2606:4700:10::6814:27e6
                              AAAA    2606:4700:10::ac42:9995
```

Cloudflare-fronted (104.20/16 and 172.66/15 are Cloudflare public ranges). The CNAME chain terminates in the `www.credential.net` → Cloudflare pool used by all Accredible viewer white-labels.

### TLS

```
Issuer     : C=US, O=Google Trust Services, CN=WE1
Subject    : CN=credential.unrealengine.com
SAN (DNS)  : credential.unrealengine.com         (single-SAN)
notBefore  : Nov  8 17:26:24 2026 GMT
notAfter   : Feb  6 18:26:19 2027 GMT
```

Single-SAN per-host leaf, Google Trust Services WE1 — the standard **Cloudflare SSL for SaaS** pattern that Accredible uses to terminate TLS on every white-label host. Same pattern as the Spotlight sibling.

### HTTP

- `GET /` → `HTTP/1.1 200 OK`, `Server: cloudflare`, `CF-Cache-Status: HIT`, `CF-RAY: a663c44cd95900f8-ORD`.
- `Content-Type: text/html`, Angular SPA shell.
- `Strict-Transport-Security: max-age=31536000`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, hardened `Permissions-Policy`.

### Vendor tells inside the response

HTML head:

```html
<html lang="en" data-critters-container>
<title>Accredible • Certificates, Badges and Blockchain</title>
<meta name="author" content="Accredible">
<meta name="description" content="Home of digital credentials">
```

Body root:

```html
<body class="mat-body" dir="ltr">
  <rp-root id="app-root" prerendercloud-preboot-app-root></rp-root>
  <script src="runtime.deed188518374eca.js" type="module"></script>
  <script src="polyfills.9c23ed3020d0fe58.js" type="module"></script>
  <script src="scripts.e8614ac818c6a7c3.js" defer></script>
  <script src="main.483cc12896a621ed.js" type="module"></script>
</body>
```

Framework: **Angular** (critters SSR CSS inlining, Angular Material `mat-body`), prerendered via **headless-render-api.com / prerendercloud-preboot**, custom root element `<rp-root>` (Accredible recipient portal component).

### CSP vendor references

The response's `content-security-policy` header enumerates the vendor's own API, asset, and frame surface:

- `connect-src` → `https://*.credential.net`, `https://credential.net`, `https://*.api.accredible.com`, `https://api.accredible.com`, `https://*.amazonaws.com`, `https://esp.aptrinsic.com`, `https://*.posthog.com`, `https://*.hubspot.com`, `https://sandbox.transcripts.collegeunbound.edu`
- `font-src` → `https://*.dashboard.accredible.com`, `https://dashboard.accredible.com`, `https://use.typekit.net`
- `frame-src` → `https://live.credential.net/`, `https://pay.google.com`, `https://accounts.google.com`, `https://www.youtube.com`, `https://players.brightcove.net`

The white-label host is pure presentation. The credential data is loaded client-side from `api.accredible.com`.

### Favicon

```
GET /favicon.ico   HTTP 200
Size               25,613 bytes
SHA-256            be238e50dc55cb63220c12f36bb0a0f414a0ec81bb3e29aa4830673cca4d662e
```

(`byte` confidence — stable artifact hash; compare against `www.credential.net/favicon.ico` for direct asset equality proof.)

### Probe paths

All of the following returned the same Angular SPA shell (title "Accredible • Certificates, Badges and Blockchain"); Angular's client-side router handles 404 and routing after hydrate — there is no server-side API on the white-label host:

- `/credentials/<random-uuid>` → SPA shell (client router renders "not found")
- `/<random-uuid>` → SPA shell (client router renders real credential if present)
- `/verify`, `/verify/<random>`, `/issuer`, `/issuers` → SPA shell
- `/api/v1/credentials`, `/api/credentials`, `/api/certificates` → SPA shell (no server API — real API is `api.accredible.com`)
- `/.well-known/openid-configuration` → SPA shell (not an identity endpoint)
- `/robots.txt`, `/sitemap.xml` → SPA shell (Angular catch-all)

The known live credential path `/b14c21f5-dffe-4c26-89b2-883179eee715` (Meghdad Asadi Lari, Silver UAI 2025, per WebSearch) also returns the SPA shell — the actual credential body is hydrated client-side.

### CT log sweep (crt.sh)

**Inconclusive.** `crt.sh` returned HTTP 502 Bad Gateway and HTTP 404 across both query shapes (`%.credential.unrealengine.com` and the exact host) during the probe window. **Sub-FQDN count via crt.sh: unavailable at probe time, not zero.** Retry when crt.sh is healthy before claiming absence of CT entries.

---

## Findings

1. **Vendor ID.** `credential.unrealengine.com` is served by **Accredible** (confidence high / `inf`). Evidence: DNS CNAME to `www8.credential.net`, response CSP enumerating `*.credential.net` and `*.api.accredible.com`, HTML `<meta name="author" content="Accredible">`, `<title>` equals Accredible's default viewer title, Angular `<rp-root>` component.
2. **Infrastructure fingerprint.** Cloudflare-fronted (A 104.20.39.230 / 172.66.153.149, AAAA 2606:4700:10::\*), Google Trust Services WE1 single-SAN leaf valid Nov 2026 → Feb 2027, Angular SPA (critters + Angular Material) prerendered via headless-render-api / prerendercloud-preboot, hashed build artifacts `main.483cc12896a621ed.js` and related bundles. Favicon SHA-256 `be238e50dc55cb63220c12f36bb0a0f414a0ec81bb3e29aa4830673cca4d662e` (25,613 bytes).
3. **CT sub-FQDN count.** **Unavailable** — `crt.sh` returned 404/502 during the probe window. Record as `unknown`, not `0`. Re-run when the service is healthy to confirm or rule out sibling certs.
4. **Classification vs sibling.** **Same vendor** as `credentialdirectory.unrealengine.com` (both Accredible). **Different Accredible product**: `credentialdirectory` is Accredible **Spotlight** (portfolio/directory); `credential` is the Accredible **Credential Viewer** (per-credential verify pages, UUID-keyed, parent domain `credential.net`). The two front different product lines within the same vendor, sharing the same Cloudflare+GTS termination pattern.

---

## Caveats

- The crt.sh outage means the sub-FQDN sweep should be re-run before concluding anything about additional `*.credential.unrealengine.com` names.
- All probe paths were handled by Angular's catch-all router. The server-side 404 behaviour (outside the Cloudflare edge cache) was not directly observable from the white-label host; status comes from upstream Accredible.
- Favicon hash is from the ~25.6 KB payload returned through the Cloudflare edge (`CF-Cache-Status: HIT`); compare against `www.credential.net/favicon.ico` for a byte-equality confirmation that the asset is shared across the Accredible viewer fleet.

---

## B.3 Favicon pivot — Accredible tenant fingerprinting

*Source: `research/ACCREDIBLE_FAVICON_PIVOT.md`.*

Passive OSINT on the Accredible Spotlight tenant surface.
Target: `credentialdirectory.unrealengine.com` (Accredible Spotlight white-label tenant).
Date: 2026-12-07.

## 1. Summary

The tenant's `/favicon.ico` is the Angular SPA catch-all (same 4 KiB
`index.html` with `<title>Spotlight</title>`), not an icon. Accredible
Spotlight populates the real favicon at **runtime** via

```html
<link id="themeFavicon" rel="icon" type="image/x-icon" href>
```

where `href` starts empty and the Angular theme loader writes the per-tenant
asset URL into it after bundle execution. Passive HTTP cannot retrieve
the per-tenant favicon from this element; it is not in the shipped HTML.

The pivot has two layers:

1. **Favicon fingerprint (vendor-side)** — the default Accredible favicons
   that any Spotlight tenant inherits before the tenant customizes them.
   Hashes below.
2. **Alternative fingerprints (stronger)** — the Angular shell ships three
   stronger signatures: the Cloudflare Web Analytics beacon token, the
   per-release Angular bundle hashes, and the `sl-root` Spotlight custom
   element.

## 2. Real Accredible favicons (vendor Webflow CDN)

Parsed from `https://www.accredible.com/` HTML — Accredible ships their
corporate site on Webflow, so the favicon lives on
`cdn.prod.website-files.com`, not on `accredible.com` itself.

| Asset                                                                                             | Size      | SHA-256                                                              | Shodan mmh3 |
| ------------------------------------------------------------------------------------------------- | --------- | -------------------------------------------------------------------- | ----------- |
| `https://cdn.prod.website-files.com/65f2558d9f3ac6c64f1b8bb1/661af3b98bda4a590a1a3b42_Favicon-32.png`  | 461 B PNG | `6d6bd619eab01b3ee4a63ab521e04e2669560e32320896f462473b685053bd98`   | `1241933901` |
| `https://cdn.prod.website-files.com/65f2558d9f3ac6c64f1b8bb1/661af3f6ce45512f8d8360b0_Favicon-256.png` | 2500 B PNG| `0f16e691751c56857142879c50dd20bc3fad6e9cad3656147a09b2829441b9c8`   | `1164447970` |

Shodan's mmh3 is `mmh3.hash(base64.encodebytes(raw))` (signed 32-bit).

## 3. Search dorks

### Shodan

```text
http.favicon.hash:1241933901
http.favicon.hash:1164447970
http.favicon.hash:1241933901,1164447970
```

Either hash matches a Spotlight tenant still serving the stock Accredible
favicon. The comma-separated OR dork is the broadest query. False-positive
rate is low because these PNGs are keyed by Webflow asset IDs `661af3b9...`
and `661af3f6...` and are Accredible-specific short of a copy-paste.

### Censys

```text
services.http.response.favicons.sha256=6d6bd619eab01b3ee4a63ab521e04e2669560e32320896f462473b685053bd98
services.http.response.favicons.sha256=0f16e691751c56857142879c50dd20bc3fad6e9cad3656147a09b2829441b9c8
```

Or the OR form:

```text
services.http.response.favicons.sha256:{"6d6bd619eab01b3ee4a63ab521e04e2669560e32320896f462473b685053bd98","0f16e691751c56857142879c50dd20bc3fad6e9cad3656147a09b2829441b9c8"}
```

## 4. Stronger pivots — Angular shell fingerprints

The Angular shell served for every Spotlight tenant on this release contains
these literal strings. The Cloudflare beacon token is shared across every
Spotlight tenant.

| Pivot                       | Value                                            | Why it is a strong pivot                                                     |
| --------------------------- | ------------------------------------------------ | ---------------------------------------------------------------------------------- |
| CF Web Analytics token      | `f49c8cdc05ad431bb14e6a3aed91be84`               | One Accredible-owned token across every Spotlight tenant; identifies tenants that customized their branding.          |
| Angular runtime bundle      | `runtime.c3e98bed735f3e74.js`                    | Per-release filename hash. Same version across tenants.                            |
| Angular main bundle         | `main.fc38d8231d76d7a3.js`                       | Same.                                                                              |
| Angular polyfills bundle    | `polyfills.6e0cd2ad4f327235.js`                  | Same.                                                                              |
| Angular styles bundle       | `styles.22a7219a0151e594.css`                    | Same.                                                                              |
| Spotlight shell custom tag  | `<sl-root id="app-root">`                        | Angular selector unique to Accredible Spotlight.                                   |
| Default meta description    | `<meta name="description" content="Accredible Spotlight">` | Catches tenants that never changed the shell description.                 |
| Theme-loader anchor         | `<link id="themeFavicon" rel="icon" type="image/x-icon" href>` | Empty-href link with `id="themeFavicon"` — Spotlight-specific pattern.    |

### Shodan equivalents

```text
http.html:"f49c8cdc05ad431bb14e6a3aed91be84"
http.html:"main.fc38d8231d76d7a3.js"
http.html:"runtime.c3e98bed735f3e74.js"
http.html:"sl-root"
http.html:"content=\"Accredible Spotlight\""
http.html:"id=\"themeFavicon\""
```

### Censys equivalents

```text
services.http.response.body="f49c8cdc05ad431bb14e6a3aed91be84"
services.http.response.body="main.fc38d8231d76d7a3.js"
services.http.response.body="<sl-root"
services.http.response.body="Accredible Spotlight"
services.http.response.body="themeFavicon"
```

**The CF beacon dork is the highest-signal query**: any tenant on any
custom domain still routes through the same Accredible beacon.

## 5. Cloudflare Accept-header behavior

The Spotlight edge serves two HTML variants:

- `Accept: */*` → 4424-byte stripped shell with the `themeFavicon` link
  but **no** `<script>` tags, **no** CF beacon.
- `Accept: text/html,...` (browser-style) → 4785-byte full shell with the
  four Angular bundle `<script>` tags and the CF beacon `<script>`.

Both forms still set `<title>Spotlight</title>` and the `themeFavicon`
anchor. A crawler whose pivot regexes return empty should check the Accept
header first.

## 6. Per-tenant favicon

A Spotlight tenant's actual rendered favicon is whatever the tenant
operator uploaded (for Epic Games' credential directory, almost certainly
Epic/Unreal branding). That favicon:

- is *not* served from `credentialdirectory.unrealengine.com/*` (every
  guessed path returned the SPA catch-all),
- is injected into the `themeFavicon` link by the Angular theme loader at
  runtime from a per-tenant config JSON,
- is recoverable only with JS execution (Playwright / headless Chrome).

To retrieve it: run the SPA under Playwright, wait for
`document.getElementById('themeFavicon').href` to become non-empty, fetch
that URL, and hash it. The script in §7 hashes arbitrary image URLs; pass it
the resolved href.

## 7. Artifacts

- Script: `research/_scripts/accredible_favicon.py`
- JSON: `research/_scripts/accredible_favicon.json`

## 8. Using the hits

Run each dork once, dump IPs and hostnames, and cross-reference with the
Shodan `ssl.cert.subject.cn` field to collapse by registered TLS SAN.
Expected results:

- A cluster of `*.accredible.com` and `spotlight.accredible.com` IPs
  (Accredible-owned edge, probably all Cloudflare).
- A long tail of white-labeled CNAME tenants on customer domains, e.g.
  `credentialdirectory.unrealengine.com`. Each names an Accredible
  enterprise customer by domain alone.
- Baseline customer hints already parsed from `www.accredible.com/`:
  heavy "Epic Games / Unreal / EA" mentions (Epic is a visible customer),
  plus Meta, Intel, Google, MIT, HubSpot, LinkedIn, Databricks.

Cross-referencing by registered TLS SAN collapses the hits into a customer
map.

## Byte-equality matrix

Passive HTTP GET, Chrome UA, no auth. Fetched 2026-12-07. Shodan mmh3 =
`mmh3.hash(base64.encodebytes(raw), signed=True)`.

### Per-host fetch

| URL | Status | Content-Type | Len | Magic | SHA-256 | mmh3 |
| --- | --- | --- | --- | --- | --- | --- |
| `https://credential.unrealengine.com/favicon.ico`           | 200 | `text/html` | 25613 | html_or_xml (`<`) | `be238e50dc55cb63220c12f36bb0a0f414a0ec81bb3e29aa4830673cca4d662e` | `-1131907682` |
| `https://www.credential.net/favicon.ico`                    | 200 | `text/html` | 25613 | html_or_xml (`<`) | `be238e50dc55cb63220c12f36bb0a0f414a0ec81bb3e29aa4830673cca4d662e` | `-1131907682` |
| `https://credential.net/favicon.ico`                        | 200 | `text/html` | 25613 | html_or_xml (`<`) | `be238e50dc55cb63220c12f36bb0a0f414a0ec81bb3e29aa4830673cca4d662e` | `-1131907682` |
| `https://credentialdirectory.unrealengine.com/favicon.ico`  | 200 | `text/html` |  4424 | html_or_xml (`<`) | `76afeedb197c5a29815d8e2ae5384148c1c3cb07793f2f5766dd45c730e2e6ff` | `-2093164110` |
| `https://spotlight.accredible.com/favicon.ico`              | —   | —           |   —   | NXDOMAIN         | —                                                                 | —            |
| `https://www.accredible.com/favicon.ico`                    | 404 | —           |   —   | —                | —                                                                 | —            |
| Webflow `_Favicon-32.png`                                   | 200 | `image/png` |   461 | real_png         | `6d6bd619eab01b3ee4a63ab521e04e2669560e32320896f462473b685053bd98` | `1241933901` |
| Webflow `_Favicon-256.png`                                  | 200 | `image/png` |  2500 | real_png         | `0f16e691751c56857142879c50dd20bc3fad6e9cad3656147a09b2829441b9c8` | `1164447970` |

### Favicon response classification

`credential.unrealengine.com/favicon.ico` is **not** a real icon: it returns
`Content-Type: text/html` with a first byte of `<`, meaning the origin
serves an Angular SPA catch-all from `/favicon.ico`, just like
`credentialdirectory.unrealengine.com`. Its 25613-byte length and
`be238e50…` SHA-256 are confirmed. Both Unreal credential hosts bytewise
alias their favicon path to their SPA index. The real per-tenant favicon is
injected at runtime by the Angular theme loader and is unreachable by
passive HTTP.

### Equivalence classes (4 total)

1. **Credential Viewer SPA shell** — 25613 B `text/html`
   `be238e50dc55cb63220c12f36bb0a0f414a0ec81bb3e29aa4830673cca4d662e`
   mmh3 `-1131907682`
   - `credential.unrealengine.com` (Epic white-label)
   - `www.credential.net` (Accredible canonical)
   - `credential.net` (Accredible canonical, apex)

   All three hosts serve the *same byte-identical* Angular index.html
   as their `/favicon.ico` response. This is byte-level confirmation
   that `credential.unrealengine.com` is served by the same Accredible
   Credential Viewer build as `www.credential.net`. Not a reskin on
   different code — same bytes, same build.

2. **Spotlight SPA shell** — 4424 B `text/html`
   `76afeedb197c5a29815d8e2ae5384148c1c3cb07793f2f5766dd45c730e2e6ff`
   mmh3 `-2093164110`
   - `credentialdirectory.unrealengine.com` (Epic white-label
     Spotlight)

   Distinct from class 1. Spotlight and Credential Viewer are
   different Accredible products with different Angular shells.
   Different byte-length (4424 vs 25613) rules out them being the
   same build artefact.

3. **Webflow Favicon-32.png** — 461 B `image/png`
   `6d6bd619eab01b3ee4a63ab521e04e2669560e32320896f462473b685053bd98`
   mmh3 `1241933901` — real image, vendor site's favicon.

4. **Webflow Favicon-256.png** — 2500 B `image/png`
   `0f16e691751c56857142879c50dd20bc3fad6e9cad3656147a09b2829441b9c8`
   mmh3 `1164447970` — real image, vendor site's favicon.

### Pair equality verdicts

| Pair | Equal |
| --- | --- |
| `credential.unrealengine.com` == `www.credential.net`            | **true**  |
| `credential.unrealengine.com` == `credential.net`                | **true**  |
| `www.credential.net` == `credential.net`                         | **true**  |
| `credential.unrealengine.com` == `credentialdirectory.unrealengine.com` | **false** |
| `credential.unrealengine.com` == Webflow fav32                   | false |
| `credential.unrealengine.com` == Webflow fav256                  | false |
| `credentialdirectory.unrealengine.com` == Webflow fav32          | false |
| `credentialdirectory.unrealengine.com` == Webflow fav256         | false |
| `credential.unrealengine.com` == `spotlight.accredible.com`      | n/a — Accredible Spotlight product host **does not resolve** (NXDOMAIN); product is only exposed through per-tenant subdomains |
| `*.credential.*` or `*.unrealengine.*` == `www.accredible.com`   | n/a — `www.accredible.com/favicon.ico` returns 404 (the vendor's real favicon is hosted on `cdn.prod.website-files.com`, not on the apex) |

### Conclusions

- **Confirmed (byte-level):** `credential.unrealengine.com` is served
  by the *same build artifact* as `www.credential.net` /
  `credential.net`. The three origins are either the same deployment,
  or lock-step-synchronized mirrors — a per-tenant fork would almost
  certainly drift one byte somewhere in 25 KiB of HTML.
- **Confirmed (byte-level):** `credentialdirectory.unrealengine.com`
  is a *different* Accredible product (Spotlight), not the same
  Credential Viewer shell. The 4424-byte Spotlight index is a stable
  fingerprint for Spotlight tenants.
- **Negative result:** Accredible Credential Viewer does **not** use
  the Webflow vendor favicon as a per-tenant default — the shipped
  HTML has no favicon bytes at all; it is the SPA shell. The mmh3
  `1241933901` / `1164447970` dorks only hit `accredible.com` itself
  and any customer site that references the Webflow asset, not
  Credential Viewer tenants.
- **Negative result:** `spotlight.accredible.com` has no public DNS
  record; the product is only reachable via per-tenant subdomains
  (e.g. `credentialdirectory.unrealengine.com`), so the Spotlight
  product cannot be fingerprinted from a canonical vendor host.

### Reproduce

```powershell
python ./scratchpad/favicon_equality.py
```

Reads/writes:

- `./scratchpad/favicon_equality.py`
- `./scratchpad/favicon_equality.json`
