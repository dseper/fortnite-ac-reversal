---
title: EAC Module CDN, On-Wire Format, and Cross-AC Update Pipelines
layer: user / acquisition
last_updated: 2026-12-07
---

# EAC Module CDN, On-Wire Format, and Cross-AC Update Pipelines

**Scope:** The acquisition axis for EAC loader modules — public CDN surface,
keyless on-wire byte-transform, in-proc launcher carve recipes — and how
BattlEye / EA-AC / Vanguard / EQU8 compare on the same axis.
**Extends:** `36_launcher_and_easy_services`.
**Context:** the 00-49 corpus is runtime-focused (loaded driver, callbacks,
IOCTLs, HWID, backend) and does not cover how fresh EAC samples are
fetched from Epic's CDN, how the blob is obfuscated on the wire, or how
the other majors solve the same problem. This doc covers those and the
fetch-and-unpack primitive.

## Repos covered

### `InvoxiPlayGames/eac_xtract` — https://github.com/InvoxiPlayGames/eac_xtract
- C# CLI that pulls EAC loader modules from Epic's public module CDN by
  `(productId, deploymentId)` and reverses the keyless on-wire byte-transform
  to raw PE / ELF / Mach-O.
- Unique contribution: it names the *production* host (`modules-cdn.eac-prod.on.epicgames.com`),
  the exact path shape (`/modules/{productId}/{deploymentId}/{platform}`),
  the required headers (`User-Agent: EasyAntiCheat-Client/1.0`,
  `Accept: application/octet-stream`, `Cache-Control: max-age=0`), and the
  full `EACSettingsJSON` schema that ships inside every integrated title —
  the values that pin the URL (`title`, `executable`, `productid`,
  `sandboxid`, `deploymentid`, `requested_splash`, `wait_for_game_process_exit`,
  `hide_bootstrapper`, `hide_gui`, `allow_null_client`; booleans serialized
  as strings). It enumerates the active platform slugs
  (`win64`, `winarm_x64_x64` for Windows-ARM64, `linux64`, `mac64`,
  `mac_arm64`) plus the deprecated-but-still-probeable set
  (`win32`, `wow64`, `wow64_win64`), and the ext map
  (`win*/wow*`→`.dll`, `mac*/osx*`→`.dylib`, `linux*`→`.so`, else `.mod`),
  output as `{product_id}_{module}.{ext}`. Most importantly, it dumps the
  **keyless tail-to-head byte-arithmetic transform** used to pack blobs
  on-wire: for a buffer of length `len`, set
  `out[len-1] += (byte)(3 - 3*len)`, then for `i = len-2 .. 1`,
  `out[i] += (byte)(-3*i - out[i+1])`, finally `out[0] -= out[1]`;
  short-circuit if `len < 2`. No key material, no handshake — just
  position-and-neighbor arithmetic.
- Cross-ref: direct extension of `36_launcher_and_easy_services`; the
  corpus has the launcher's module-acquisition URL templates
  (`modules-cdn.eac-gamedev.on.epicgames.com` and `...eac-prod...`) but
  nothing about the blob format itself.

### `not-matthias/not-matthias.github.io` — https://github.com/not-matthias/not-matthias.github.io
- Personal blog (static site, Zola/Hugo-style, `config.toml` + templates);
  the relevant post is `anticheat-update-tracking`, documenting module
  update pipelines across EAC / BE / EA-AC / Vanguard / EQU8.
- Unique contribution: the *comparative* acquisition map absent from the corpus.
  For **BattlEye** it names the timestamp-keyed URL scheme —
  hit the version endpoint, take the returned Unix timestamp, use it as
  the key in the module download URL template; the blob has leading
  non-PE bytes prepended to the raw PE header which must be stripped
  before parsing. For **EAC** it documents the CDN migration from the
  original EAC host to Epic Games CDN post-acquisition, the on-wire
  decrypt yielding a VMProtect-packed PE whose `.data` section carries
  the embedded driver + usermode components; i.e. the fetched artifact is
  one stage, the VMP container is a second stage. For **EA-AC** it notes
  the driver is no longer bundled in the installer (`.exe` is 7z-unpackable
  but ships without the kernel component), so the driver must be captured
  from the live download pipeline or dumped at runtime. For **Vanguard**
  it names the Riot `client-config` API returning current Vanguard
  version plus a parameterized download URL template; installer ships
  driver and usermode directly, no post-processing. For **EQU8** it names
  the (CDN-dead) `updates.json` manifest format listing component paths
  including the main exe.
- Cross-ref: adjacent to `36_launcher_and_easy_services` on EAC,
  `43_battleye_coexistence` on BE, and `49_vmp_themida_coverage_map` on
  the VMP container stage — orthogonal to all three because the axis is
  acquisition, not loaded-process runtime.

### `imunproductive/eac-extractor` — https://github.com/imunproductive/eac-extractor
<!-- Three commits on `main` at time of fetch. -->
- C++17/20 CLI (MSVC, CMake + `build.ps1`) — single-shot extractor: libcurl GET → `eac::decrypt` → `LoadLibraryA` → PE flatten (`PointerToRawData = VirtualAddress`, `SizeOfRawData = Misc.VirtualSize`) → parser sig-scans, emitting `output/{hash:x}/driver.sys`, `output/{hash:x}/usermode.dll`, `loader.dll`, and `loader.dmp`. CLI shape: `eac-extractor.exe <product id> <deployment id> [system=win64]`, exits `1..6` for usage / curl / status / save / `LoadLibrary` / dump. Returns an `eac_vec_s` from the driver-extract fn; the single-letter export `a` is the usermode entry.
- Unique contribution: independent C++ re-implementation of the same keyless transform (`src/eac.cpp` `eac::decrypt`) — reverse walk, `out[v2] = in[v2] + (-3*v2) + 3 - 3*size` chained for all `v2`, then `out[0] = in[0] - v3`. Same constants (`+3`, `-3*index`, `-3*size`) and same index-and-length-only dependency as `InvoxiPlayGames/eac_xtract`'s tail-to-head three-term recurrence — imun folds the chain into one index-expression rather than writing three statements, but the algebra reduces to the same keyless position-dependent cipher. The tooling delta is substantial: drops the Terbau / `fortnitepy` Epic-account + XMPP path entirely and hits `http://modules-cdn.eac-prod.on.epicgames.com/modules/{productId}/{deploymentId}/{system}` (plain HTTP, UA-only — `User-Agent: EasyAntiCheat-Client/1.0`, `Accept: application/octet-stream`, `Accept-Encoding: identity`, `Cache-Control: max-age=0` verbatim). On top of the transform it ships artifacts the Python flow never produced — driver call-target sig `E8 ? ? ? ? 84 C0 0F 85 ? ? ? ? 0F 57 C0 48 8D 15` (dref+1, under `__try/__except`) and the `a`-export usermode chain: body `E8 ? ? ? ? B0 01` (dref+1) → size marker `8B 05 ? ? ? ? 48 8D BD ? ? ? ? 8B 15` (dref+15, `uint32_t`) → buffer `48 8D 05` (dref+3, +7 adjust, span `0xFF / 32`). ProductId / deploymentId table ships Fortnite `prod-fn` / `<redacted-deployment-id>` (non-hex literal — standout: Epic accepts human-readable product slugs alongside hex UUIDs on the same endpoint), Apex `5dcd88f4e2094a698ebffa43438edc33` / `47a5a1b2e0f64748a96777920ad97fbd`, Rust `429c2212ad284866aee071454c2125b5` / `76796531e86443548754600511f42e9e`, Rage MP `93b9122497cd407f8d4c3af4af944377` / `fc74efc248be418d91c558bf63fa6235`, Squad `55c7dc1d520f4cba8ff261b85059f963` / `5dee4062a90b42cd98fcad618b6636c2`; default `system = win64`.
- Cross-ref: secondary source for the transform documented in `InvoxiPlayGames/eac_xtract` above. The sig-scans and the driver / usermode carve are the hook into `36_launcher_and_easy_services` steps 3-4 and `22_kernel_module_integrity`.

### `lguilhermee/EAC-Extractor-Utility` — https://github.com/lguilhermee/EAC-Extractor-Utility
<!-- 21 commits total at time of fetch. -->
- C++17/20 Windows util (MSVC) — `EACExtractor.*`, `CryptoUtils.*`, `GameConfig.*`, `Log.*`, plus vendored `miniz/` and a Kraken decompressor. CLI: `-d/--download`, `-e/--extract`, `-l/--list`, driven by `games.json` v1.1 (top-level `config.baseUrl` + `config.defaultPlatform`). Pipeline: HTTPS GET against `https://modules-cdn.eac-prod.on.epicgames.com/modules/{productId}/{deploymentId}/{platform}` → chain-cipher inverse → MZ-probe branch (Oodle Kraken vs. raw deflate) → `LoadLibraryA` → `MemoryDumper::DumpModuleFromMemory` → AOB-scan for embedded driver + usermode blobs. Output tree `C:\EAC_Dumps\<Game>_<ts>\`: `original_eac.bin`, `EAC_Launcher_decrypted.dll`, `EAC_Launcher_memory_dump.dll`, `EAC_UserMode.dll`, `EAC_Driver.sys`.
- Unique contribution: third independent re-implementation of the same keyless transform (`CryptoUtils`) — `endBuffer[-1] += 3 - 3*moduleSize`, then `p[i] += -3*i - p[i+1]` walked tail-to-head, then `p[0] -= p[1]` — term-for-term identical to `eac_xtract`'s C# (same `(3 - 3*len)` seed, same `(-3*i - out[i+1])` chain, same `out[0] -= out[1]` head pin, same `len < 2` gate). Cross-verified against two independent C++ sources plus the original C#. The deltas are *stage-2.5* and the identifier table. Stage-2.5: after the chain-cipher inverse, util probes `buf+12 == 0x5A4D` — if the MZ magic is present it treats the payload as Oodle Kraken (with a 4-byte LE `decompressedSize` prefix), otherwise raw deflate via `tinfl_decompress_mem_to_heap(…, -MZ_DEFAULT_WINDOW_BITS)`; sanity-gated at `>0 && <100 MiB` (`<10 MiB` for x86 driver). That decompression branch exists in neither `eac_xtract` (deflate-only era) nor `imunproductive/eac-extractor` (no post-decrypt decompression at all). Platform tokens widen to `win64`, `win64_wow64`, `linux64`, `linux32`, `mac64`, `mac_arm64` — note `win64_wow64` vs. `eac_xtract`'s `wow64_win64` (slug-order inversion worth probing against the live CDN) and absence of `winarm_x64_x64`. Current x64 launcher AOBs ship inline: usermode ptr `48 8D 05 ? ? ? ? 89 54 24` with `ResolveRelative(hit, 3, 7)` for the ptr and `(hit, 2, 6)` for the size; driver-size variants `44 8B 35 ? ? ? ? 41 8B CE` | `… 33 D2` | `44 8B 3D ? ? ? ? 49 3B 40`; x86 usermode `8B 93 ? 00 00 00 8B 0D`. PE-section-walking driver-ptr fallback: resolve `.data` VA, scan `.text` (`BaseOfCode .. +SizeOfCode`) for `48 8D (0D|15) ?? ?? ?? ??` whose RIP target equals the `.data` ptr, then back-scan `8B 15 ?? ?? ?? ??` for size. Identifier table ships hex productIds for Fortnite `b2504259773b40e3a818f820e31979ca` / `47b56979fab54704970a6b1331d1e291`, Gray Zone Warfare `320d5d3f30f5495ebae73a8c74bc349d` / `5844bb109c5343f78b8f76f604ae3569`, Arc Raiders `9e8b37541e614575b4de303d2c2e44cf` / `35e06571d8ab4de4b98519b624125459`, and a Throne & Liberty README sample (`21bf5373a3f1ebc9d1cbe14de40871b0` / `278b7d6708d198db6305102c77abdf50`, `sandboxid = 9e11c91c1a3047c8e03369eb271f6f50`). The Fortnite pair **differs** from imun's (`prod-fn` / `62a9...` vs. util's `b250...` / `47b5...`), which is the single biggest reconciliation item flagged below. Settings.json keys tracked: `deploymentid`, `executable`, `hide_bootstrapper`, `hide_gui`, `productid`, `requested_splash`, `sandboxid`, `title`, `wait_for_game_process_exit` — same superset extracted from `eac_xtract`.
- Cross-ref: secondary source for the transform documented in `InvoxiPlayGames/eac_xtract` above. Stage-2.5 (Oodle Kraken vs. deflate) is the on-ramp into `49_vmp_themida_coverage_map` from the acquisition side; the AOB table is the live-launcher hook into `36_launcher_and_easy_services` step 3.

**Cross-validation note.** Three independent public implementations of the keyless byte transform exist: `InvoxiPlayGames/eac_xtract` (C#), `imunproductive/eac-extractor` (C++17/20 MSVC, CMake), and `lguilhermee/EAC-Extractor-Utility` (C++17/20 MSVC, with vendored `miniz/` + Kraken). The math agrees on all three terms — tail seed `out[len-1] += (3 - 3*len)`, chain `out[i] += (-3*i - out[i+1])` walked tail-to-head, head pin `out[0] -= out[1]`, and the `len < 2` short-circuit — with constants `+3`, `-3` and the length-and-index-only dependency identical across all three sources. Form differs: `eac_xtract` and `lguilhermee/EAC-Extractor-Utility` write three explicit statements, `imunproductive/eac-extractor` folds the chain into a single index-expression (`out[i] = in[i] + (-3*i) + 3 - 3*size`), the algebra reduces to the same keyless position-dependent cipher — no key material, no handshake, self-reversible given only the length. Coverage is complementary: `imunproductive/eac-extractor` ships a productId / deploymentId table for Fortnite (non-hex `prod-fn`), Apex, Rust, Rage MP, and Squad with driver `__try/__except` and `a`-export usermode sig-scans the Python flow never produced; `lguilhermee/EAC-Extractor-Utility` ships hex productIds for Fortnite, Gray Zone Warfare, Arc Raiders, and Throne & Liberty plus an MZ-probe-at-offset-12 Oodle-Kraken-vs-deflate branch and current x64 launcher AOBs with a PE-section-walking `.data`-ptr fallback. The Fortnite productId differs between imun (`prod-fn` / `<redacted-deployment-id>`) and util (`b2504259773b40e3a818f820e31979ca` / `47b56979fab54704970a6b1331d1e291`) — probe both against the live CDN with a `HEAD` and the required header triple before trusting either as canonical; one is likely a legacy or alternate deployment. Platform slug sets also disagree slightly — util carries `win64_wow64` where `eac_xtract` has `wow64_win64`, and neither of the two C++ sources lists `winarm_x64_x64` (confirmed live only in `eac_xtract`). The transform spec is cross-verified with three reference points — one C#, two C++, with stage-2 posture of none / sig-scan / Oodle-or-deflate — to diff against when probing live-serve builds.

## Synthesis — what emerges across these repos

A two-stage model. **Stage one** is the fetch: an unauthenticated
HTTPS GET against a vendor CDN keyed on identifiers that are already
shipped inside every integrated title's config. For EAC the identifiers
are `productId` and `deploymentId` lifted straight out of `Settings.json`
(the same file the launcher parses at step 2 of the boot pipeline in
`36_launcher_and_easy_services`); for BattlEye the identifier is a Unix
timestamp returned by a version endpoint; for Vanguard the identifier
comes back from Riot's `client-config`. In all three cases the fetch is
scraper-friendly — no OAuth, no attested client, no HWID binding, just a
UA string and a product tuple. EAC specifically requires
`User-Agent: EasyAntiCheat-Client/1.0`, which is a weak filter.

**Stage two** is the de-armor. EAC uses a *keyless* position-dependent
byte-chain cipher: the last byte is seeded from `(3 - 3*len)`, each
earlier byte is corrected by `(-3*i - out[i+1])`, and the head is
finally pinned via `out[0] -= out[1]`. Because the transform is keyless
and position-dependent, every blob is self-reversible given only its
length — there is no session, no rotation, no derived key, which matches
the reality that this layer is anti-casual-scrape rather than
anti-adversary. The payload under the transform is a Kraken-style
multi-module container that disgorges `{product_id}_{module}.{ext}` files
sorted by platform slug. The presence of `winarm_x64_x64` in the active
slug set confirms a live Windows-on-ARM64 EAC build has been shipped —
useful if one is enumerating the ARM64 attack surface for the first time.

BattlEye's stage two is lighter: a fixed-length non-PE prelude prepended
before the real PE header; strip to the `MZ` and parse normally. EAC's
is heavier: unwrap the on-wire transform *first*, then recognize the
resulting payload as a VMProtect-packed PE, then carve `.data` for the
embedded driver and usermode blobs (this is the hook into
`49_vmp_themida_coverage_map`). EA-AC moves the problem entirely:
nothing to decrypt because the kernel component is no longer at rest —
capture at network-pipeline time or dump from a live installation.
Vanguard and EQU8 ship plain files, so stage two is just archive
extraction.

**Primitives:** (1) a complete, byte-reproducible
specification of the EAC on-wire blob format (tail-to-head three-term
recurrence, constants `3` and `-3`, validity gate `len > 2`); (2) the
production host and path (`modules-cdn.eac-prod.on.epicgames.com/modules/{productId}/{deploymentId}/{platform}`)
plus the required header triple; (3) confirmation of `winarm_x64_x64` as
a live platform slug; (4) a one-page comparative map of acquisition
pipelines across the five majors keyed on the same two-stage model —
this is the axis that plugs into any cross-AC telemetry collector or
offline sample-corpus pipeline.

## Cross-reference to existing corpus

- EAC launcher boot pipeline consuming a freshly-pulled module:
  `36_launcher_and_easy_services` (steps 2-3, `Settings.json` parse + CDN
  acquisition URL templates).
- VMP container appearing after the on-wire transform is undone:
  `49_vmp_themida_coverage_map`.
- Module signature verification on the unpacked PE:
  `36_launcher_and_easy_services` step 4 and `22_kernel_module_integrity`.
- EOS SDK plumbing tying `deploymentId` to backend verdicts:
  `37_eos_sdk_touchpoints` and `47_eossdk_full_export_walk`.
- BattlEye runtime coexistence (informed by the BE module-fetch scheme):
  `43_battleye_coexistence`.
- Launcher strings/errors surfaced when a module fetch fails:
  `48_launcher_strings_and_errors`.
- Where a captured EAC module is hashed into the verdict stream:
  `39_telemetry_channel` and `40_backend_verdict_pipeline`.

## Extraction notes

- `InvoxiPlayGames/eac_xtract`: `Program.cs` (HTTP client + output loop),
  the `EACSettingsJSON` DTO, the `Deobfuscate` method (keyless
  byte-chain), and the platform-to-extension switch. Only two commits
  exist — full history is cheap. Mirror the entire repo.
- `not-matthias/not-matthias.github.io`: `content/blog/anticheat-update-tracking/`
  (post markdown + any linked gists / scripts) and its companion
  snippets if referenced out-of-tree. `config.toml` names the static
  generator — rebuild to reproduce the rendered form. 227 commits total;
  the commit that lands `anticheat-update-tracking` is the one to bisect.
- Grep the installation tree of any shipped integrated title for
  `Settings.json` with keys `productid` and `deploymentid` — those two
  values plus a platform slug are a complete fetch tuple against
  `modules-cdn.eac-prod.on.epicgames.com`.
- Confirm the `winarm_x64_x64` slug is live by issuing a `HEAD` against
  the path with the required headers (200 vs 404); do not GET at scale.

## References

- https://github.com/InvoxiPlayGames/eac_xtract
- https://github.com/not-matthias/not-matthias.github.io
  (post: `anticheat-update-tracking`)
- Epic module CDN production host: `modules-cdn.eac-prod.on.epicgames.com`
- Epic module CDN gamedev host: `modules-cdn.eac-gamedev.on.epicgames.com`
  (seen in launcher strings, `36_launcher_and_easy_services`)
- Riot `client-config` API (Vanguard version + download URL template)
- BattlEye version endpoint (returns Unix timestamp used as URL key)
- EQU8 `updates.json` manifest (CDN dead; format only)
