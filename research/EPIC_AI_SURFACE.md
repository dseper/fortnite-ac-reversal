---
title: Epic AI Surface — `.ai.epicgames.com` and the LLM infrastructure
date: 2026-12-07
scope: fingerprint the 18 CT-registered hosts on `*.ai.epicgames.com`, map
       Epic's internal AI platform (Claude Code deployment, Portkey LLM
       gateway, art-ops AI tier, canary/live/staging split)
sources:
  - recon/everything/fastwins/B_ct_new_zones.json (zone key: %.ai.epicgames.com)
  - recon/okta/nextdoc/A_ai_fingerprint.json
evidence_tier: [ext]  (public CT + HTTP HEAD; all hosts returned 403 so no
                       response body content was observed)
confidence: high for host existence + auth posture; moderate for functional
            mapping
---

# Epic AI Surface

## Overview

Epic operates a dedicated `*.ai.epicgames.com` zone with **18 public
hostnames**, all terminated on AWS ELB, and all returning HTTP 403 for
anonymous GET on root. The auth posture does not use Okta or Cloudflare
Access — the 403 is from ELB directly, with no redirect. This is a
**third identity plane**, distinct from the two documented in
`EPIC_IDENTITY_PLANES.md`, and it gates Epic's internal LLM / ML
platform.

Key findings:

1. **Epic runs Claude Code** on `claude-code.live.ai.epicgames.com` and
   `claude-code.staging.ai.epicgames.com`.
2. **Epic uses Portkey** (an open-source LLM gateway/router) on three
   tenants: live, gamedev-dev, and staging.
3. **ArtOps has a dedicated AI tier** separate from the non-AI
   `api.artops.epicgames.com` surface.
4. **gRPC endpoints exist** on the same zone (`grpc.staging.ai`,
   `grpc.usw2.public.staging.ai`), returning HTTP 464, the AWS ELB
   "no routing rule matched" code.

## §1 Host inventory (18 FQDNs)

| # | FQDN | status | server |
|---:|---|---:|---|
| 1 | `artops.dev.ai.epicgames.com` | 403 | awselb/2.0 |
| 2 | `artops.live.ai.epicgames.com` | 403 | awselb/2.0 |
| 3 | `artops.staging.ai.epicgames.com` | 403 | awselb/2.0 |
| 4 | `canary.live.ai.epicgames.com` | 403 | awselb/2.0 |
| 5 | `claude-code.live.ai.epicgames.com` | 403 | awselb/2.0 |
| 6 | `claude-code.staging.ai.epicgames.com` | 403 | awselb/2.0 |
| 7 | `dev.ai.epicgames.com` | 403 | awselb/2.0 |
| 8 | `eca.live.ai.epicgames.com` | 403 | awselb/2.0 |
| 9 | `eca.staging.ai.epicgames.com` | 403 | awselb/2.0 |
| 10 | `grpc.staging.ai.epicgames.com` | **464** | awselb/2.0 |
| 11 | `grpc.usw2.public.staging.ai.epicgames.com` | **464** | awselb/2.0 |
| 12 | `live.ai.epicgames.com` | 403 | awselb/2.0 |
| 13 | `portkey-gamedev.eeff.dev.use1a.on.epicgames.com` | 403 | awselb/2.0 |
| 14 | `portkey-live.dfaf.live.use1a.on.epicgames.com` | 403 | awselb/2.0 |
| 15 | `portkey-staging.eeff.dev.use1a.on.epicgames.com` | 403 | awselb/2.0 |
| 16 | `staging.ai.epicgames.com` | 403 | awselb/2.0 |
| 17 | `usw2.public.live.ai.epicgames.com` | 403 | awselb/2.0 |
| 18 | `usw2.public.staging.ai.epicgames.com` | 403 | awselb/2.0 |

Note: three of the 18 technically sit on `.on.epicgames.com` rather than
`.ai.epicgames.com` (the `portkey-*` hosts). They were included in the
`%.ai.epicgames.com` CT result because the certificate SAN list bridges
them. They are included here because functionally they are AI
infrastructure.

## §2 `claude-code.*.ai.epicgames.com`

Two hosts register Claude Code as a deployed service inside Epic's
infrastructure:

- `claude-code.live.ai.epicgames.com`
- `claude-code.staging.ai.epicgames.com`

Both return HTTP 403 on anonymous root GET from AWS ELB. This indicates
that **Epic operates an internal Claude Code deployment**, likely a hosted
version of Anthropic's agentic coding CLI available to Epic employees via
an internal front-end. The live/staging split indicates a production-tier
deployment rather than a one-off experiment.

What the hostnames show and do not show:

- Show: Epic uses Claude Code; has both a live and staging ring; deployed
  it on the `.ai` identity plane (not workforce Okta)
- Do not show: who at Epic has access, what internal tools it connects
  to, which Claude model version backs it, or whether the deployment
  exposes a browser UI, a CLI gateway, or both

The service likely coexists with the `agentic` app documented in
`ARGO_SERVICE_TAXONOMY.md` §2.4 — the Argo catalog's `agentic` tenant
is a plausible host for the backing worker.

## §3 Portkey LLM gateway

Portkey (<https://github.com/Portkey-AI>) is an open-source LLM router
providing unified APIs, cost tracking, caching, and fallback across
multiple LLM providers. Three Portkey instances exist in Epic's infra:

- `portkey-live.dfaf.live.use1a.on.epicgames.com` — production
- `portkey-gamedev.eeff.dev.use1a.on.epicgames.com` — gamedev-dev tenant
- `portkey-staging.eeff.dev.use1a.on.epicgames.com` — staging

Portkey proxies call to OpenAI, Anthropic, Google, Azure, AWS Bedrock,
etc. Its presence indicates Epic routes multiple-provider LLM traffic
through a single gateway rather than calling providers directly from
application code. Standard operational pattern for a large organization;
relevant because:

1. Any internal Epic LLM-powered feature (crash-report triage, moderation,
   creator-portal AI, UEFN AI tools, MetaHuman content) likely transits
   Portkey
2. Portkey's own admin UI is a potential pivot if accessed via a valid
   Epic session
3. The `-gamedev` tenant designation implies Portkey is sliced by
   organizational boundary — gamedev teams get their own tenant

## §4 ArtOps AI tier

Three hosts form the ArtOps AI tier:

- `artops.dev.ai.epicgames.com`
- `artops.live.ai.epicgames.com`
- `artops.staging.ai.epicgames.com`

Distinct from the non-AI ArtOps surface (`api.artops.epicgames.com`,
`api.artpipe.epicgames.com`). The AI-tier split suggests Epic has a
dedicated AI-augmented art pipeline (e.g. generative texture tooling,
upscalers, content moderation on uploaded assets) running separately from
the plain asset-management ArtOps API.

Likely tied to the `genmedia` and `metahuman-cloud-services` Argo apps
in `ARGO_SERVICE_TAXONOMY.md`.

## §5 gRPC endpoints

Two hosts return HTTP **464**, which is AWS ELB's code for "no listener
matched the request" (sometimes documented as "no routing rule
matched"):

- `grpc.staging.ai.epicgames.com`
- `grpc.usw2.public.staging.ai.epicgames.com`

A 464 from an ELB on an HTTP/1.1 request to a gRPC listener is expected:
gRPC runs over HTTP/2 with specific content-type (`application/grpc`),
and the ELB listener rule only matches that shape. HTTP/1.1 GET of `/`
hits no rule, so ELB returns 464.

This fingerprints the host as an HTTP/2-only gRPC service. The
`usw2.public` subdomain naming suggests a public gRPC endpoint tier in
us-west-2 — meant to be internet-reachable by client SDKs that speak
gRPC.

## §6 `eca.*` hosts

- `eca.live.ai.epicgames.com`
- `eca.staging.ai.epicgames.com`

`eca` is unresolved from the fingerprint. Candidate expansions based on
Epic's known naming patterns:

- Epic Creator Accelerator / Epic Content Accelerator — plausible given
  the creator-portal theme in Epic's product stack
- Epic Compute Accelerator — generic internal compute tier
- Edge Content Agent — content-delivery agent

All three are speculative `[inf]`. Further resolution requires either a
mitm capture of a logged-in Epic internal tool, or a leaked UI mention.

## §7 Auth posture

All 18 hosts return 403 from AWS ELB on anonymous root GET, with:

- `Server: awselb/2.0`
- No `Location` header
- No `x-okta-request-id` header
- No redirect to `cloudflareaccess.com`

The absence of a redirect to a documented SSO provider is significant.
The three remaining options for auth are:

1. **ELB-level auth action**: The listener rule may require a valid
   OIDC token (ALB OIDC plugin) OR a signed Cognito session. 403 (not
   302) suggests the token is checked earlier in the listener chain and
   rejected before OIDC redirect would fire.
2. **mTLS at the ELB layer**: Client-certificate-required listener;
   anonymous requests fail at TLS before any HTTP handler runs. But the
   presence of a 403 response means TLS completed, so this is unlikely.
3. **Host-header / path-pattern gating**: ELB routing rules require a
   specific path or Host header; anonymous root GET matches no rule and
   hits the default-deny.

Given the 464 behavior on gRPC hosts (also default-deny) and the uniform
403 across all 18 hosts, hypothesis #3 is most consistent: **the listener
rules are deliberately narrow, and anonymous probes fail for lack of a
matching rule.** Authorized requests from Epic-internal clients would
carry specific Host, path, or header patterns that the listener matches.

## §8 Signals to watch

- New hostnames on the `.ai.epicgames.com` zone (CT monitor)
- `claude-code` subdomain additions beyond live/staging (canary, dev,
  per-tenant variants)
- Any host on this zone emitting a 302 redirect to an identity provider
  — would signal a policy shift from ELB-gating to SSO-gating
- `portkey-*` tenant additions — new team getting LLM access
- gRPC endpoint changes (region sprawl, new `grpc.*` subdomains)

## §9 Why this matters for EAC-adjacent work

Epic's AI surface is relevant to EAC/anti-cheat research in two ways:

1. **Content moderation.** The `megareview` Argo app + `genmedia` Argo
   app + ArtOps AI tier together suggest Epic uses ML for large-scale
   content review on Creator uploads (UEFN, Fab marketplace, Fortnite
   islands). Any ban or content-removal decision touched by this layer
   is an AI decision, not a manual one.
2. **Agentic internal tooling.** `claude-code.*.ai` + `agents.hodor.*` +
   the `agentic` Argo tenant together suggest Epic is building
   AI-automated internal workflows. If any of these touch the ban
   adjudication pipeline (appeal review, false-positive triage), the
   ban decision chain documented in `BAN_PIPELINE_WALKTHROUGH.md` has an
   ML/LLM hop not yet mapped.

Neither hypothesis is confirmed. Both are worth watching.

## §10 Known limitations

- Zero response bodies observed; all data derives from status codes,
  header values, and server banners
- Host-to-function mapping is inferred from codename semantics only
- Three `portkey-*` hosts sit on `.on.epicgames.com`, not strictly on
  the `.ai` zone — included for functional coherence
- Auth hypothesis in §7 is `[inf]`; distinguishing between ELB-OIDC and
  path-gating would require probing with Host headers or valid tokens
