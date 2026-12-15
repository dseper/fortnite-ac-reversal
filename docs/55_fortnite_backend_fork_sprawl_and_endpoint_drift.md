---
title: Fortnite Backend Fork Sprawl and Endpoint Drift
layer: backend / client / private-server
last_updated: 2026-12-07
extends: 37_eos_sdk_touchpoints, 54_fortnite_backend_client_surface
---

# Fortnite Backend Fork Sprawl and Endpoint Drift

**Scope:** The living fork tree of Fortnite/EOS client libraries past the
archived Terbau/fortnitepy baseline, the community endpoint catalog that
tracks Epic's current service mesh, and the launcher / lobbybot / modding
reimplementations that pin to specific build CLs.

**Extends:** `37_eos_sdk_touchpoints`, `54_fortnite_backend_client_surface`.

**Context:** Doc 54 covers Terbau/fortnitepy, archived since roughly 2021;
Epic's service mesh has drifted substantially — new hostnames
(`fngw-mcp-gc-livefn`, `fn-service-habanero-live-public`,
`connect.epicgames.dev`), new transports (STOMP alongside XMPP), new auth
ladders (EAS/EOS token swap, Switch DeviceCodeAuth), new services
(Habanero ranked, Caldera RACP, EOS magpie locker v4), and an expanded
clientId roster including Switch2 and XSX. This doc catalogs the
maintained forks, the community endpoint reference, and the
reimplementations that document the current Epic surface.

## Repos covered

### Maintained forks

#### `rebootpy/rebootpy` — https://github.com/rebootpy/rebootpy

- **What it is.** Maintained Terbau/fortnitepy fork retargeted at
  Epic's post-2021 service mesh — 382 commits on main, userland-only
  async Python.
- **Unique contribution.** Dual-stack party layer: MCP parties
  (`/party/api/v1/Fortnite/parties/{party_id}/members/{user_id}/...`)
  alongside EOS v2 Lobbies
  (`/epic/party/internal/v2/parties/{epic_party_id}/members/{account_id}/{join,keep-alive,connect}`).
  Wires Habanero ranked via
  `fn-service-habanero-live-public.ogs.live.on.epicgames.com/api/v1/games/fortnite/trackprogress/{user_id}`,
  implements ed25519 publickey, models Switch DeviceCodeAuth with the
  UUID-shaped `switch_token` secret that slips past Epic's own
  client-schema validator. The EAS/EOS ladder mints
  `api.epicgames.dev/epic/oauth/v2/token` against deployment
  `<redacted-deployment-id>` with scope
  `basic_profile friends_list presence openid` and `token_type=eg1`.
  XMPP resource `V2:Fortnite:{plat}::{UUID4}`, join-info key
  `party.joininfodata.286331153`, refresh 300s pre-expiry, five
  retries, 1s→1.5x backoff capped at 20s. `invalid_refresh_token` is
  the retry-ladder error key.
- **Cross-ref:** direct successor to doc 54's fortnitepy baseline.

#### `fortnitepy_edit` — async Python Terbau fork at v1.1.5

- **What it is.** A Terbau fork (33 commits, v1.1.5) that keeps the
  old XMPP/REST base but bolts on Switch DeviceCodeAuth and EOS
  chat/presence routes.
- **Unique contribution.** Documents the Switch DeviceCodeAuth
  polling loop (10s `grant_type=device_code`, exchange through iOS
  basic creds) and introduces the EOS surface for whisper
  (`/epic/chat/v1/public/{deployment_id}/whisper/{client_id}/{user_id}`),
  party chat (`.../conversations/p-{party_id}/messages`), and presence
  (`/epic/presence/v1/{deployment_id}/{user_id}/presence/{connection_id}`),
  consolidating friends onto `/friends/api/v1/`. `auth.py` hard-codes
  iOS/Fortnite/Switch basic creds. XMPP resource regenerates its
  trailing 32 chars on stream resume; Cloudflare HTML errors scraped
  with `r'<title>((\d+).*)</title>'`; UA `Fortnite/{build} {os}`;
  `X-Epic-Device-ID` header added. Fingerprint bugs mark the lineage:
  `RefreshTokenAuth.ios_authenticate` uses an unset
  `self.refresh_token`; `DeviceCodeAuth.identifier` reads an unset
  `self.account_id`.
- **Cross-ref:** extends 54 with the EOS chat/presence migration.

### Endpoint catalog

#### `LeleDerGrasshalmi/FortniteEndpointsDocumentation` — https://github.com/LeleDerGrasshalmi/FortniteEndpointsDocumentation

- **What it is.** The community-maintained canonical reference: 1380
  commits, `Clients.md` with ~80 EpicGames and ~70 EOS clientIds, the
  Hotconfig v2 schema, and the full FN-Service subtree.
- **Unique contribution.** The only public source that pairs the full
  Fortnite/EOS clientId+secret table with the Hotconfig v2
  MCP-override schema. `HotConfigData.Modules[].Endpoints` buckets by
  `Default, DedicatedServer, Windows, PS4, PS5, Switch, XB1, XSX, IOS,
  Android, Mac, Linux, XboxOneGDK` give private-server operators a
  verbatim recipe for rerouting the game. Names the `livefn.json` keys
  (`AppId=livefn, EpicApp=FortniteLivefn, ModuleName=GameServiceMcp`),
  the resolved MCP hostnames `mcp-gc.live.fngw.ol.epicgames.com`
  (Default) and `mcp-ds.live.fngw.ol.epicgames.com` (DedicatedServer),
  and the OAuth response shape (`expires_in=14400`,
  `refresh_expires=28800`, `product_id=prod-fn`,
  `application_id=fghi4567FNFBKFz3E4TROb0bmPS8h1GW`). Introduces
  `token_type=eg1` as the JWT opt-in, promotes FN-Habanero-Service
  (package `com.epicgames.dbs.rankingservice`) to first-class, and
  carries the Xbox / split PS4US / PS5US clientIds older lists lacked.
  The service-index spine covers ~34 subtrees (Account, Caldera,
  FN-Service, FN-Content, FN-Discovery-Service, FN-Habanero-Service,
  FN-Hotconfig, Friends, Fulfillment, Launcher, Lightswitch, Links,
  Party, Persona, Presence, PRMDialog, PublicKey, StatsProxy,
  UserSearch, Wasp, Wex...) — private-server stub-outs walk this spine.
  FN-Service/Game subtree: Catalog, Cloudstorage, Creative, Profile,
  SaveTheWorld + BR-Inventory, Calendar, ClientFeatureKeys,
  EnabledFeatures, VersionCheck. The `Web/` subtree is cookie-auth
  off `epicgames.com` login cookies, not bearer.
- **Cross-ref:** supplementary table to 54; 54's clientId list is
  archival, this is the current state.

#### `esco1x/EpicGamesStuff` — https://github.com/esco1x/EpicGamesStuff

- **What it is.** A plaintext personal catalog (last commit
  2026-07-04) of reverse-engineered Epic/Fortnite/UEFN backend
  endpoints, OAuth pairs, and launcher GraphQL op bodies. No EAC, no
  kernel.
- **Unique contribution.** Ships verbatim OAuth clientId:secret pairs
  for PC, Android, iOS, iOS-new (`af43dc71dd91452396fcdffbd7a8e8a9`),
  launcherAppClient2, Switch2 (`5fe0f6abc5a94c079a7807892abb1d05`),
  XSX (`db84fa58b60e468ba64e3b17209b56e9`), PS4US, and EGP. Documents
  the prod11 MCP split (`fortnite-public-service-prod11` vs
  `fngw-mcp-gc-livefn`), hotconfig files (`ci / gamedev / livefn /
  prod / stage.json`; shipping is `livefn.json`), catalogItemIds
  (Fortnite, UEFN `1e8bda5cfbb641b9a9aea8bd62285f73`), matchmaker
  bucketId grammar `<buildId>:<ratingType>:<region>:<playlist>`,
  weapon-type byte map `00..0B`, UEFN matchmaking config
  (`maxPlayers=16`), Android device-fingerprint schema, and platform
  vocab incl. `SWT2, GFN, GFNMOBILE, LUNA, LUNAMOBILE, HELIOS,
  SALMON`. Names the Caldera RACP handshake, the UEFN content-service
  AES-key batch
  (`content-service.bfda.live.use1a/api/content/v4/module/key/batch`),
  the relic executecommand
  (`/extractablerelics/70329e8f-f377-4a73-90cf-76b7ace87a07/8/`), and
  publickey signing (`publickey-service-prod.ecbc.live.use1a`). Ed25519
  signing alg; island codes match `/^\d{4}-\d{4}-\d{4}$/`.
- **Cross-ref:** extends LeleDerGrasshalmi with Switch2/XSX clientIds,
  the magpie relic catalog, and launcher GraphQL ops.

### Lobbybots and JS wrappers

#### `klldtest/rustfn` — https://github.com/klldtest/rustfn

- **What it is.** Async Rust client library (rustc 1.88+), v0.1.4
  (2026-11-22), twelve submodules: auth, chat, client, commands,
  events, friends, http, party, protocol, stomp, users, xmpp.
- **Unique contribution.** `src/xmpp/xmpp.rs` carries the full XMPP
  recipe: SASL PLAIN as `\0{account_id}\0{token}`, resource template
  `V2:Fortnite:{PLATFORM}::{32HEX_UPPER}`, IQ ids `bind_1/sess_1/ping`,
  10s keepalive, 45s ping-timeout, 20 retries. `src/protocol/meta.rs`
  holds the party-meta suffix codec (`_j/_b/_U/_i/_d/_s`) and presence
  prefix map (`btrue/bfalse/i/m/s`) with default keys
  `AthenaCosmeticLoadout_j`, `MpLoadout1_j`, `LobbyState_j`,
  `PartyBuildId_s`. The matchmaker build-id probe is
  `{criteria:[],openPlayersRequired:1,buildUniqueId:"",maxResults:1}`
  and yields `PartyBuildId_s="1:3:<CL>"`, CL parsed via `-CL-`. Lobby
  id grammar `<eos_party_id>-<net_cl>-default`;
  `killType=OTHERS_ACCOUNT_CLIENT_SERVICE`; token types `eg1`/`epic_id`
  with header `bearer {}` plus `Bearer {continuation}`.
  `src/http/fortnite.rs` uses `x-epic-correlation-id`, party invite
  qs `platform=0&auto=false`, user-search platform enum
  `epic/psn/xbl`. Grant surface covers everything up to `external_auth`
  with `external_auth_type=epicgames_access_token`. publickey split:
  primary `ecbc.live.use1a`, fallback `ecosec`. EOS realtime at
  `wss://connect.epicgames.dev/v2`.
- **Cross-ref:** Rust-language peer of fortnitepy_edit, current build.

#### `fortnite_lobbybot` — C# Terbau-family lobby bot

- **What it is.** A from-scratch C#/.NET reimplementation pinned to
  NetCL `38324112` / Fortnite Release-33.00 with a client/server split
  (48 commits).
- **Unique contribution.** Moves party chat and whisper off XMPP/MUC
  onto EOS REST `api.epicgames.dev/epic/chat/v1`, with STOMP presence
  at `wss://connect.epicgames.dev/` (`CONNECT heart-beat:30000,0`,
  `SUBSCRIBE destination:{deploymentId}/account/{accountId}`). Splits
  private-party join into `parties/{pid}/invites/{aid}?sendPing=true`
  vs the public reverse-ping `user/{aid}/pings/{self}`. Party meta
  `urn:epic:cfg:build-id_s="1:3:"`, `urn:epic:conn:type_s="game"`;
  member meta `Default:AthenaCosmeticLoadout_j`,
  `Default:FrontendEmote_j`. Vocab: role `CAPTAIN|MEMBER`, Joinability
  `OPEN|INVITE_AND_FORMER`, PartyType `Public|FriendsOnly|Private`,
  InviteRestriction `AnyMember|LeaderOnly`. Full Terbau notification
  family persists (`PING, MEMBER_JOINED, MEMBER_STATE_UPDATED,
  MEMBER_NEW_CAPTAIN, MEMBER_REQUIRE_CONFIRMATION, PARTY_UPDATED,
  INITIAL_INTENTION, INITIAL_INVITE`). publickey from `ecosec` with
  ed25519 16-byte. EOS platform constants: `EOS_Platform=WIN`,
  `EOS_IntegratedPlatform=EGS`, `EOS_OnlinePlatformType=100`,
  `EOS_ProductName=Fortnite`. Chat whisper body carries
  `cty="Whisper", PlfNm="WIN", seq=1`, 2048-char limit; timestamp
  `yyyy-MM-ddTHH:mm:ss.fffZ`.
- **Cross-ref:** current-build C# complement to rebootpy.

#### `fnapi_js` — zero-dependency TypeScript Fortnite stack

- **What it is.** FortniteAPI + EpicGamesClient (OAuth / MCP / party /
  XMPP / EOS) + LiveClient lobby bot in one TypeScript tree, last
  commit 2026-10-10.
- **Unique contribution.** A 26-entry `ALL_AUTH_CLIENTS` table
  spanning PC, iOS, Android, Switch, Xbox, XSX, Valkyrie, CN, Kairos,
  launcherAppClient2, utClient, plus EOS product IDs for Among Us,
  Fall Guys, Fortnite (`xyza7891343Fr4ZSPkQZ3kaL3I2sX8B5`), Slime
  Rancher. Ships the locker v4 path grammar at
  `fngw-svc-gc-livefn/api/locker/v4/{dep}/account/{aid}/{items|cosmetic-data|active-loadout-group|loadout-group-preset/id/{id}|companion-name|lock-in-immutable-item/{id}}`
  and the Habanero trackguids (`ranked-br/-zb/-combined`, `ranked-feral`,
  `ranked-figment-*`, `ranked-bling`, `ranked-pimlico`,
  `ranked-squareclub`) incl. Ballistic / OG / Getaway / Fall Guys /
  Arenas. MCP profileIds enum: `athena, creative, campaign,
  common_public, common_core, collections, metadata,
  collection_book_people0, collection_book_schematics0, outpost0,
  theater0..2, recycle_bin`. The MCP-operation whitelist bootstraps
  from LeleDerGrasshalmi at runtime. Adds
  `content-service.bfda.live.use1a` and the PRM dialogue MOTD host
  `prm-dialogue-public-api-prod.edea.live.use1a`. Ban key
  `errors.com.epicgames.fortnite.player_banned_from_sub_game`.
  Offline-persist delay stanza stamp `9999-12-31T23:59:59.999Z`.
- **Cross-ref:** JS peer of rustfn.

### Launcher reimplementations

#### `penny_launcher` — Electron/TS Aerial Launcher reimplementation

- **What it is.** Electron/TypeScript STW account manager that
  launches retail Fortnite via `-AUTH_TYPE=exchangecode` and drives
  MCP / EOS / STOMP presence as a stealth client (last commit
  2026-12-05).
- **Unique contribution.** First current-era, full STOMP-over-WSS
  presence replacement for XMPP at `wss://connect.epicgames.dev/` with
  `Epic-Connect-Protocol:stomp`, the single-space
  `Epic-Connect-Device-Id` header (load-bearing), and
  `statusCode:4019=stale` on ERROR frames. Wires the EOS magpie
  sprite/relic catalog (module `70329e8f-f377-4a73-90cf-76b7ace87a07`
  v13), trailing-slash URL load-bearing, capitalised `Bearer`
  required — MCP accepts lowercase, EOS does not. Launch command
  `FortniteLauncher.exe -AUTH_LOGIN=unused -AUTH_PASSWORD=<redacted>
  -AUTH_TYPE=exchangecode -EpicPortal` with optional `-IslandOverride`.
  Caldera RACP EAC provisioning fires pre-launch via
  `caldera-service-prod.ecosec/caldera/api/v1/launcher/racp`.
  `invalid_grant numericErrorCode 18031` triggers Authorization swap
  to the iOS client. Device-auth AES-wrapped via Electron
  `safeStorage` at `%APPDATA%\penny-launcher-data\accounts.json`.
  Third-party enrichment points at `pennydb.net/api/...`.
- **Cross-ref:** launcher-side complement to the lobbybot stacks.

### Misc reversal notes

#### `FortniteModdingHub/FNGameProj` — https://github.com/FortniteModdingHub/FNGameProj

- **What it is.** UE4 project skeleton for Fortnite 14.30
  (`++Fortnite+Release-14.30`) with UHT-dumped C++ class
  re-declarations. Entry points `FortniteGame.uproject`,
  `FortniteGame.sln`. 69 commits, 87 stars.
- **Unique contribution.** Ships a compilable modding base with the
  full 14.30 shipping-client module layout: `FortniteGame`,
  `FortniteEditor`, `FortniteUI`, `FortniteVersion`,
  `FortniteEngineLoadingScreen`, `FortniteConversationRuntime/UI`,
  `CommonDialogueRuntime`, the Arsenic quadruplet (`ArsenicRuntime,
  ArsenicUI, ArsenicCoreRuntime, ArsenicCoreUI` — Chapter 2 S4
  loadout split, absent in S13, present S14+, a reliable era
  fingerprint), `LauncherSocialDefaults`, `LocalNotifications`, and
  `EasyAntiCheatCommon` as a first-class module matching the legacy
  `EasyAntiCheat.Client.dll + EasyAntiCheatLauncher.exe` pre-EOS
  integration. `FortniteVersion` carries the compiled-in
  `FEngineVersion/FBuildVersion` CL pin against external shipping CL
  `~14786787`. UHT dump sourced from UE4SS-RE — signatures
  RTTI-reconstructed, not Epic source. Contains no
  backend/MCP/XMPP/matchmaker code; must be paired with LawinServer /
  Project Reboot / Neonite to play.
- **Cross-ref:** orthogonal to every other repo here — client-side
  symbol scaffold for IDA/Ghidra, not a backend reimpl.

## Synthesis — what emerges across these repos

Five drift patterns emerge against the Terbau/fortnitepy 2021 baseline.
**The auth plane split.** The legacy
`account-public-service-prod.ol.epicgames.com/account/api/oauth/token`
mint still works, but an EAS/EOS second layer at
`api.epicgames.dev/epic/oauth/v2/token` and the `auth/v1/oauth/token`
`external_auth` path sit above it, consumed with `token_type=eg1`
to opt into JWTs. EOS deployment `<redacted-deployment-id>` is
baked into every maintained repo — rebootpy, fortnitepy_edit, rustfn,
fortnite_lobbybot, fnapi_js, penny_launcher, and esco1x's catalog all
agree.

**MCP stabilised on new hosts.**
`fngw-mcp-gc-livefn.ol.epicgames.com` (Default) and
`fngw-svc-gc-livefn.ol.epicgames.com` (locker v4 / magpie) are the
modern pair, with `fortnite-public-service-prod11.ol.epicgames.com`
retained for matchmaker. publickey is split into a primary
`ecbc.live.use1a` edge and an `ecosec` fallback. The old Terbau-era
`prod03/prod06/prod07/prod-m` constellation survives only for
Lightswitch, eulatracking, party-service, user-search, and friends;
everything else migrated to `*.live.use1a.on.epicgames.com` edges or
to `api.epicgames.dev`.

**Realtime went dual-stack.** XMPP at
`wss://xmpp-service-prod.ol.epicgames.com` with resource
`V2:Fortnite:{platform}::{32HEX_UPPER}` still works and every repo
keeps it, but STOMP over WSS at `wss://connect.epicgames.dev/v2`
(penny_launcher, rustfn, fortnite_lobbybot) carries presence and
some chat, with subscription on `{deploymentId}/account/{accountId}`.
Party chat and whisper mostly moved from XMPP MUC
(`Party-{party_id}@muc.prod.ol.epicgames.com`) to EOS REST
`/epic/chat/v1/public/{deployment_id}/{whisper|conversations/p-{party_id}/messages}`.
Party itself has gone dual-stack: Terbau's
`party-service-prod.ol.epicgames.com/party/api/v1/Fortnite/...` tree
is still served, but EOS v2 lobbies at
`api.epicgames.dev/epic/party/internal/v2/parties/{epic_party_id}/members/{account_id}/...`
(rebootpy, rustfn) are the modern path. Joinability vocab
`OPEN|INVITE_AND_FORMER`, role `CAPTAIN|MEMBER`, and the
`com.epicgames.social.party.notification.v0.*` family persist across
both.

**ClientId roster expanded.** Modern core: PC, iOS, Android, legacy
Switch, the new switch_token with UUID-shaped secret, CN, and
launcherAppClient2. esco1x extends with Xbox-Series, Switch2, PS4US,
and the EOS Fortnite product id. Switch DeviceCodeAuth polls at 10s
via `/account/api/oauth/deviceAuthorization` and exchanges through iOS
basic creds. The full identifier table lives in the esco1x and
LeleDerGrasshalmi repo sections above.

**Private-server architecture converges on hotconfig rerouting.** No
full LawinServer / Reboot / Neonite is present in the extracts — those
are the referenced play-pair for FNGameProj — but LeleDerGrasshalmi's
Hotconfig v2 is the reference recipe. A replacement MCP at any hostname,
pointed to by rewriting `livefn.json`
(`AppId=livefn, EpicApp=FortniteLivefn, ModuleName=GameServiceMcp,
Endpoints.Default`), intercepts all MCP operations. Operators stub the
FN-Service subtree, the matchmaker contract (POST
`matchMakingRequest` plus the ticket endpoint), Lightswitch bulk status,
and publickey signing. Habanero can be no-op'd.
`fortnitecentral.genxgames.gg/api/v1/hotfixes` mirrors the live
hotconfig for reference. Python/Rust/JS client paths differ in stance:
Python (rebootpy, fortnitepy_edit) keeps Terbau inheritance and bolts
on EOS secondary; Rust (rustfn) models both planes side-by-side;
TypeScript (fnapi_js, penny_launcher) treats EOS as primary and XMPP as
legacy scaffolding. The matchmaker build-id probe
(`{buildUniqueId:"",maxResults:1}` yielding `PartyBuildId_s="1:3:<CL>"`)
is universal and is the most reliable way to resolve the current netCL
without parsing the shipping EXE.

## Cross-reference to existing corpus

- Doc 37 (`eos_sdk_touchpoints`) — the EOS platform constants
  (`EOS_Platform=WIN`, `EOS_IntegratedPlatform=EGS`,
  `EOS_OnlinePlatformType=100`) surfaced by `fortnite_lobbybot`
  belong next to EOS SDK init.
- Docs 39 (`telemetry_channel`) and 40 (`backend_verdict_pipeline`)
  — Caldera RACP and Habanero progress tracks are adjacent to the
  verdict pipeline; `fn-service-habanero-live-public` records ranked
  progress.
- Doc 41 (`ban_taxonomy`) — the
  `errors.com.epicgames.fortnite.player_banned_from_sub_game` key
  from fnapi_js cross-walks with 41's ban-string table.
- Doc 47 (`eossdk_full_export_walk`) — pair with `FNGameProj`'s
  `EasyAntiCheatCommon` module when decoding the legacy pre-EOS EAC
  integration shipped in 14.30.
- Doc 54 (`fortnite_backend_client_surface`) — 54's clientId list and
  endpoint set are archival; LeleDerGrasshalmi + esco1x + the forks
  here are the current state.

## Extraction notes

- `rebootpy`: `/epic/party/internal/v2/*` handlers; EAS refresh ladder;
  switch_token DeviceCodeAuth flow.
- `fortnitepy_edit`: `auth.py` Switch DeviceCodeAuth, unset-attribute
  fingerprint bugs.
- `LeleDerGrasshalmi`: `Clients.md`, `FN-Hotconfig/`,
  `FN-Service/Game/*`, `FN-Habanero-Service/`.
- `klldtest/rustfn`: `src/xmpp/xmpp.rs`, `src/protocol/meta.rs`,
  `src/protocol/endpoints.rs`, `src/stomp/`.
- `fortnite_lobbybot`: `FortniteUtils/AuthClient.cs`, STOMP connect
  frame, invite/ping bifurcation.
- `fnapi_js`: `ALL_AUTH_CLIENTS`, MCP profileIds enum, Habanero
  trackguid table.
- `penny_launcher`: Caldera RACP; magpie/sprite calls; Electron
  `safeStorage`; `-AUTH_TYPE=exchangecode` recipe.
- `esco1x/EpicGamesStuff`: hotconfig list, Switch2/XSX clientIds,
  weapon-type byte map, UEFN content-service AES-key batch.
- `FortniteModdingHub/FNGameProj`: `Source/FortniteGame/`,
  `Source/EasyAntiCheatCommon/`, Arsenic quadruplet.

## References

- https://github.com/rebootpy/rebootpy
- `fortnitepy_edit` (Terbau v1.1.5-era async Python fork)
- https://github.com/LeleDerGrasshalmi/FortniteEndpointsDocumentation
- https://github.com/esco1x/EpicGamesStuff
- https://github.com/klldtest/rustfn
- `fortnite_lobbybot` (CL 38324112 C# Terbau-family lobby bot)
- `fnapi_js` (zero-dep TypeScript Fortnite/EOS stack)
- `penny_launcher` (Electron/TS Aerial Launcher reimplementation)
- https://github.com/FortniteModdingHub/FNGameProj
- https://github.com/Terbau/fortnitepy (archived baseline)
- `fortnitecentral.genxgames.gg/api/v1/hotfixes` (hotfix mirror)
- Private-server play-pair (not extracted): LawinServer, Project
  Reboot, Neonite

