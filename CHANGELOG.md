# CHANGELOG

## 2026-12-21 - Shipping-EXE on-disk seal (doc 67) + issue-#4 telemetry section

New findings measured on the installed 44.10 client, 2026-12-21:

- `docs/67_shipping_exe_ondisk_seal.md` (new): the installed
  `FortniteClient-Win64-Shipping.exe` (506,854,048 B, `8cea92f1...`,
  build `6.0.0-61568780+++Fortnite+Release-44.10`) is a sealed 4-section
  container — 506 MB RW ciphertext blob (8 MiB entropy 8.000, chi² 233.2,
  0 duplicate 16-byte blocks, no repeating-XOR period), an 84,529,152 B
  plaintext `.data`-shaped island (`0x17aed000..0x1cb8a000`), a `0xb400`
  resource section and a `0x28e8` RX section at `0x1e35a800`; `EntryPoint
  0x0`; no import or exception directory.
- The only executable bytes in the file are a 2,280 B TLS callback at RVA
  `0x1E35C800` that stack-builds `LoadLibraryA` / `MessageBoxA` /
  `ZwTerminateProcess` + the "Please launch the game through the Epic
  Games launcher." text and exits unconditionally (direct launch observed:
  exit < 1 s, code 0).
- Live image after an Epic-launcher launch: committed `MEM_IMAGE` RX
  326.45 MB, R 223.53 MB, WC 39.43 MB, RW 6.98 MB; `OpenProcess(VM_READ | QUERY)`
  OK; `ReadProcessMemory` on the 10 largest `MEM_IMAGE` regions →
  `ERROR_ACCESS_DENIED (5)`.
- Decryptor / key holder unresolved: exe, bootstrapper and service
  negative (no AES, no decrypt code, no key); the VMP'd driver
  (`3a2527b3...`, doc-64 pin) is the remaining candidate.
- `pocs/shipping_exe_seal/` (new): `seal_probe.py` reproduces the static
  checks and the live probe (`--live <pid>`); `pocs/README.md` row added.
- `docs/39_telemetry_channel.md`: issue-#4 section (HWID → TLV `0x0080`,
  module hashes → TLV `0x0020`, detections → 24 `AntiCheat.*` events,
  body/header format, kernel-side HWID sources). Corrected the certificate
  pinning claim: the libcurl pin check is dead code
  (`research/TLS_PIN_HARNESS.md`).
- `STATUS.md`: new rows §A (installed 44.10 pin), §G (telemetry body,
  issue-#4 answer, dead pin), §H (seal, TLS gate, live image, decryptor
  open); §L items 16–17.
- `README.md`, `docs/README.md`: doc 67 links and map row.

## 2026-12-14 - Documentation cleanup pass

Editorial pass over the full documentation set (root files, `docs/`,
`research/`, `pocs/` READMEs, `external_research/`, `original/`,
`CHANGELOG.md`). No technical claims, numbers, addresses, hashes or
evidence tags were changed.

**Rewritten for clarity:**
- `README.md`, `STATUS.md`, `SECURITY.md`, `CONTRIBUTORS.md`,
  `CITATION.cff`, `TOOLS.md`, `docs/THIRD_PARTY.md`, `docs/VERIFY.md`
  rewritten in compact technical form; `STATUS.md` condensed and updated
  with the vendor-baseline rows; `docs/VERIFY.md` updated to the Dec pin
  and vendor SDK recipes.
- Removed process/review narration ("review round N", "prior drafts",
  "honest framing", "rework-r1", "self-admitted", "this rev") from every
  dossier and replaced it with plain statements of the current facts.
- Removed conversational voice, hype/slang, repeated scope walls and
  editorial TODOs; actual unimplemented items are marked as such.
- Normalized frontmatter (dropped process fields; kept title/dates).
- Cleaned the review-round comments in `pocs/eac-service-emu/eac_service_emu.c`
  and `pocs/eac-blinder-integrated/response_faker.c` and the build-verify
  manifest.
- `original/` = early plain-text teardowns with a header noting the Nov
  2026 pin and pointing to the Dec 2026 docs.

## 2026-12-14 — EOS SDK v1.20.1.2 (CL 61032899) vendor baseline cross-check

Stock EOS SDK release downloaded from the Easy Anti-Cheat site
(`EOS-SDK-61032899-Release-v1.20.1.2.zip`, 2026-11-18 build; stock
`EOSSDK-Win64-Shipping.dll` 19,926,968 B vs Fortnite's 47,839,632 B).
Cross-checked the vendor headers, shipped tools, samples and public PDB
against the Fortnite pins. No Fortnite byte-verified claim changed; the
vendor `[inf]` rows in the SDK dossier are now pinned or corrected.

**Added:**
- `research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md` — full vendor baseline
  dossier: stock-vs-Fortnite DLL profile (685 exports / 52 families vs
  1,086; all 55 AC export names + slots identical 1:1), result codes
  12000..12011, `EOS_ACCVT_*` 0..15, common enums, `ClientSystemConfig`
  bits, `PersistentSetting` (`StrictInjectionPolicy = 1`), API versions +
  struct deltas, caps/timeouts, `Reserved02` body comparison,
  `EOS_LC_AntiCheat = 24` logging, `EOS_Sanctions`, server telemetry
  schema, the zip's tools/samples/PDB, `.eos` section layout.
- `corpus/binaries/eac_config/base.bin.manifest.txt` — 162-path manifest
  decoded from the repo's `base.bin` by Epic's Anti-Cheat Integrity Tool
  v3.0.1 (`list`): catalogue version 5.0, 151 dll / 9 exe / 3 bin / 1 dat
  / 1 no-ext, incl. Fortnite/CEF/EAC files; `runtime.conf` parse.
- `docs/62_protocol_recreation.md` Part 14 — vendor-confirmed integrity
  catalogue section; Part 7.2 CA1 corroboration; Part 8 completes the
  `game_error` table (18 keys).
- `docs/48_launcher_strings_and_errors.md` — stock SDK `en_us.cfg` delta:
  +10 `launcher_error` keys, +1 `game_error` key, new `setup_error`
  section (7 keys).
- `docs/47_eossdk_full_export_walk.md` — vendor baseline comparison
  subsection (stock DLL 685 exports, Reserved02 body, header pins, `.eos`
  layout, PDB).
- `docs/57_rules_bin_format.md` — disambiguation note: `base.bin` is the
  integrity hash catalogue, not the encrypted pbrules blob.
- `research/EAC_SERVER_PROTOCOL.md` §4.5 — corrected: `base.bin` is not
  sealed against vendor tooling (tool `list` decodes it without key/TPM).
- `research/EAC_EOS_SDK_INTEGRATION.md` — §M vendor cross-check section,
  §I gap annotations, inline fixes (see below).
- `STATUS.md` §F rows for `base.bin` catalogue, `base.cer` role,
  `runtime.conf`, vendor header facts.
- `research/README.md` row for the new dossier.

**Corrected (vendor header vs prior `[inf]` rows):**
- Server-mode platform flag: `EOS_Platform_Options::Flags |= EOS_PF_IS_SERVER`
  -> **`bIsServer`** field (no `EOS_PF_IS_SERVER` macro in 1.20.1.2).
- Peer timeout field: `PeerAuthenticationTimeoutSeconds` ->
  **`AuthenticationTimeout`** (40..120 s); server `RegisterTimeoutSeconds`
  10..120 (rec 60).
- `Reserved02`: header says reserved / `EOS_NotImplemented`, but stock
  1.20.1.2 DLL body equals Fortnite's (`call [rax+0x70]`, null-arg `0xA`)
  — header comment stale, not a Fortnite deviation.
- `EOS_AntiCheat_*` numeric codes 12000..12011 pinned by `eos_result.h`.
- `ViolationType` numeric mapping 0..15 pinned; nothing above 15.

**Vendor tools/samples facts recorded:** integrity tool v3.0.1 CLI +
config schema (`exclude_paths`, `alias_paths`, `anti_tamper_solution_name`
supported list ...) + PDB path; stock `start_protected_game.exe`
(6,537,144 B, SHA-256 `64D02386...E607E5CB`, `start_protected_game.pdb`,
RSDS `C6BB4D14...`) sibling of Fortnite's EAC launcher; package
`EasyAntiCheat_EOS_Setup.exe` SHA-256 `0BBE6D48...78340B9` equals the
repo's service EXE anchor (1.5.9); public PDB GUID
`0D62555E5F26D649826F03E54D614E8B` age 1, anonymised `EOS_Internal_*`
(36,657; 931 AntiCheat); `Samples/AntiCheat` confirms §C.5/§D.2 flows.

## 2026-12-09 — Dec-7 EAC update: static byte-diff pass against the Nov pin

EAC shipped in a two-stage drop between the Nov-17 pin and now:
service EXE at PE TDS **2026-11-23** (v1.5.9 → **1.6.0**, bundled Linux /
Proton telemetry keys added) followed by driver + `a.dll` + `b.dll` at
PE TDS **2026-12-07**. The byte-level deltas are propagated across the
repo; the full dynamic census was not re-run, and dynamic follow-ups
are tracked as open items in STATUS.md § L.11–L.17.

**Added:**
- `docs/64_dec_2026_update_delta.md` — 13-section delta dossier. Identity
  anchors for the four binaries, hash-dispatch constant rotation + re-scan
  recipe, manifest offset move, driver structural delta (sections 9 → 8,
  VM-section growth, `.text` growth, `.pdata` −86 fns), full export RVA
  table for `a.dll` (`a/b/c/d/e` all moved), full ordinal RVA table for
  `b.dll` (all five NONAME ordinals moved, `.pdata` +299), service EXE
  version bump + new Linux-telemetry keys, invariants list, STATUS.md
  impact table, required follow-ups, local artifact inventory.

**Rotated primary pin across the repo (Dec primary / Nov retained as diff
reference):**
- Driver entry point: `0x27C438` → **`0x2A37F8`**
- Driver section count: 9 → **8** (VM-section consolidation)
- Driver `.pdata` function count: 5,632 → **5,546** (−86)
- `b.dll` `.pdata` function count: Dec pin **+299 vs Nov**
- Hash-dispatch M1 constant: `0xFF51AFD7ED558CCD` → **`0xE56C1A3F52D83A47`**
  (LE: `47 3A D8 52 3F 1A 6C E5`). Constant is now also present in
  `a.dll` and `b.dll` — spread beyond driver, site-count re-census pending.
- Module manifest file offset: `0x303530` → **`0x334AE0`** (45-tag set
  unchanged)
- `a.dll` export RVAs (a/b/c/d/e) all rotated — see `docs/64` §6
- `b.dll` ordinal RVAs (all five NONAME) all rotated — see `docs/64` §7
- Service version: 1.5.9 → **1.6.0**; new metric keys
  `AntiCheat.Info.LinuxLaunchCompatInfo` and
  `AntiCheat.Info.LinuxPlatformRequirement`

**Invariants confirmed unchanged across the drop:** Epic Games Inc.
signing leaf + full chain, driver altitude `395000` (community value,
still unverified per STATUS.md I.1), 15 IOCTL range with base code
`0x22E0` (specific IOCTL set unresolved for Dec — candidates
`0x22E0C3` / `0x22E0DB` / `0x22E0F3` per STATUS.md B / § L.17),
`\Device\EasyAntiCheat_EOS`, named-object set (`Global\EasyAntiCheat_EOSBin`
+ 3 events + registry keys), pipe names, cert / blacklist / error-code
tables, EAC ↔ BattlEye handshake surface. Private PKI (`CA1` byte-verified
Nov, `CA10` unresolved) carried forward unchanged.

**Documents updated:**
- `README.md` — opening description + last-pin block + ASCII architecture
  diagram now carry the Dec pin with Nov as diff baseline.
- `STATUS.md` — last-pin header updated, Current sample set block added,
  section A rewritten as `(Dec VERIFIED / Nov SUPERSEDED)` pairs for the
  four binary rows + both export-RVA rows, section B updated for driver
  EP / section table / `.pdata` / VMENTER-census / IOCTL / manifest /
  hash-dispatch, new Linux-telemetry row added to section G, seven new
  open items 11–17 added to section L (VMENTER census, dispatcher base
  re-derive, hash-catalog re-emission, syscall-stub re-census, kernel
  → agent `.pdata` migration diff, Linux-telemetry send-path trace,
  IOCTL-set re-anchor), legacy open item 1 marked closed-for-Dec.
- `docs/63_build_timeline_and_history.md` — build-fingerprint header
  rewritten with Dec pin + Nov retained for diff reference.
- `FORTNITE_EAC_COMPLETE.md` — header refreshed; Dec-moved fields
  (driver EP, manifest offset, hash constant, service version, VMENTER
  count) flagged inline with cross-refs to `docs/64`.
- `pocs/README.md` — sample-pin reconciliation table rewritten to
  show Dec primary + Nov SUPERSEDED (all four binaries).
- `pocs/eac-launcher-wrapper/README.md` — full Dec export RVA table
  added (Nov retained as diff reference).
- `pocs/eac-emu-stub/README.md` — `b_dll_ordinals.c` row now carries
  both Nov pin (current source-level constants) and Dec RVAs.

**Explicitly deferred to follow-ups (STATUS.md § L.11–L.17):** VMENTER
census under the Dec driver + agent (prior counts 12,056 driver / 18,844
cross-binary are SUPERSEDED), VMP dispatcher base re-derivation,
hash-dispatch catalog re-emission (prior 1,176 driver / 1,973 agent
counts SUPERSEDED), `b.dll` direct-syscall stub re-census (prior 106
SUPERSEDED), `.pdata` diff (−86 kernel / +299 agent suggests code
migration kernel → agent; routes to be identified), Linux-telemetry
send-path trace, Dec IOCTL set re-anchor against candidates listed above.
PoC source-level constants (`eac_launcher_wrapper.c`,
`b_dll_ordinals.c`, driver EP + manifest offset in kernel-side PoCs)
remain Nov-pinned at the source level; the Dec RVAs are documented in
READMEs + `docs/64` and remain to be propagated into source.

---

## 2026-12-07 — Nov 2026 pass rollup: numbered 50–55, research/, external_research/, pocs/

December 1–7 research additions, organised so the numbered reading order,
the flat research notebook, and the external corpora each have their own
place and the master dossier sits at the repo root.

**Added at the root:**
- `FORTNITE_EAC_COMPLETE.md` — the Nov 2026 master dossier (113 KB). Every
  structural claim in the repo, one file, with the full `[byte]`/`[emu]`/
  `[dyn]`/`[inf]`/`[ext]`/`[verify]` evidence-tier tagging. Rolls up all
  findings from the `research/` flat notebook plus the numbered set.
- `FORTNITE_EAC_RESEARCH_FINAL.txt` — plain-text teardown companion.
- `CONTRIBUTORS.md` — who owns which subtree.
- `CITATION.cff` — citation metadata.
- `LICENSE` — MIT.

**Added under `docs/`:**
- Numbered 50 — EAC module CDN and on-wire module format (how `b.dll` is
  pulled from `modules-cdn.eac-prod.on.epicgames.com`, the keyless
  byte-transform, the local cache layout).
- Numbered 51 — EAC-EOS binary internals, fresh reversal pinned against
  the Nov 17 2026 PE-build driver + a.dll + b.dll (file-system mtimes ~Nov 20 2026).
- Numbered 52 — Linux EAC v2 port surface (BPF LSM hook set, systemd
  socket activation, the `/proc/kcore` + pagemap gap class that
  hendev75-style external readers exploit).
- Numbered 53 — external research index + MCP RE tooling.
- Numbered 54 — Fortnite backend client surface (every endpoint the client
  hits during a session, with method, shape, and purpose).
- Numbered 55 — backend fork sprawl + endpoint drift (why the Epic service
  mesh keeps moving and how to track it).
- `docs/README.md` — reading-path map across the 00–55 range.

**Added under `research/` (46 flat notes):**
Research-notebook pages that fed the numbered docs, grouped by surface:
EAC binary architecture + crypto + obfuscation layers + hash dispatch;
kernel + user-mode detection maps; hook / memory integrity / process
enumeration / named-object detections; ban trigger catalog + bypass surface
analysis + session lifecycle + emulation spec; server protocol +
EOS SDK integration + ban pipeline walkthrough; the launcher `a.dll`
frida playbook + named-object inventory + DRMP dossier; TLS pin
harnesses + CT retry delta; Epic adjacent surfaces (Okta, identity
planes, SRE catalog, infra inventory, AI surface); FAB observations
(DNS, auth, CORS); credential service fingerprints; and the research
arc / gaps / master-index meta files.

**Added under `external_research/`:**
- `hendev75-fortnite-linux-cheat.md` — analysis of the Linux-Proton
  external-read class that exploits the `/proc/kcore` + pagemap gap in
  EAC Linux v2.
- `hd2mem-bypass-pattern/` — README + RECOVERY only (pattern reference,
  no vendored binaries).
- `eac-eos-fortnite-analysis-UC/` — pointer to the independent toolchain
  reversal (Unicorn-heavy vs the VMPLift-heavy pipeline used here).
- `notes/` — two UC thread captures (HWID detection + hd2mem).
- `external_research/README.md` — index + why each item is kept.

**Added under `pocs/`:**
- `eac-blinder-integrated/` v0.3 — upgraded from v0.2. Response faker
  now intercepts five EAC ban side-effects (telemetry POST, the
  `OnClientIntegrityViolated` callback, `EOS_AntiCheatClient_PollStatus`
  ban-return, `ErrRpt_*` registry writes, TPM quote stub).
- `eac-emu-stub/` + `eac-service-emu/` + `eac-launcher-wrapper/` +
  `eac-kernel-blinder/` — carried forward with byte-verified ordinals
  pinned to the Nov 17 2026 PE builds (file-system mtime ~Nov 20 2026).
- `adll_namedobj/` — decrypt kit for the launcher's named-object table.
- `hash_dispatch/` — call-site enumerator for the murmur fmix64 /
  splitmix64 dispatch sites.
- `tls_pin/` — pin static-xref harness + setup-wrapper caller walker.
- `pocs/README.md` — composition matrix (full emulation vs blinding vs
  hybrid) + build environment + offset-tuning warning.

**Removed:** the old `poc/` directory; its five PoCs moved to `pocs/`
with updated READMEs. `corpus/_prior_repo_clone/` remains untouched —
still the verbatim history snapshot.

**OPSEC:** full blacklist sweep over the new tree before this push.
Zero remaining live-value hits for the personal-identifier set
(Windows username in paths, HWID GUIDs, Epic AccountId / exchange code,
local tool names, host IP, COMPUTERNAMEs, API key prefixes,
`AUTH_PASSWORD`). Rewrite rules applied via a staging-only redactor
script; source tree untouched.

> **Identifier-scan coverage (2026-12-08).** The zero-match result applies
> to the published-doc + PoC surface only, not to every byte under version
> control:
>
> - **First-pass redactor (initial Phase 1-2 push):** scoped to
>   `docs/`, `pocs/`, `research/`, `external_research/`, the top-level
>   dossiers, and `CHANGELOG.md`. Excluded `corpus/` and `original/`
>   entirely. Rule-set redacted every entry on the personal-identifier
>   blacklist against live values.
> - **Second-pass redactor (`scratchpad/corpus_scrub_fast.py`):** applied
>   to `corpus/` text subtrees with a **500 KB per-file cap**. Binary
>   dumps, chain-dumps, VMP trace exports, and any other single file
>   over 500 KB were **skipped** to keep the pass bounded (the first
>   unbounded run hit 727 MB in memory before being killed).
> - **Reproducibility.** The custom redactor's rule file is held
>   outside the repository (it contains the literal blacklist tokens
>   it redacts against — publishing it would re-expose the values). The
>   exact custom scan is therefore not reproducible from the published
>   tree alone. Coverage of the usual high-entropy secret classes (API
>   keys, GitHub PATs, AWS access keys, JWTs) is reproducible with
>   generic scanners — TruffleHog, Gitleaks, detect-secrets — against
>   the published tree. For the project-specific identifier classes
>   (Windows username in paths, HWID GUIDs, Epic AccountId/exchange code,
>   local tool names, host IP, COMPUTERNAMEs), grep the published tree
>   for any of the generic placeholders (`<WINDOWS-USER>`, `<MACHINE-ID>`,
>   `<ACCOUNT-ID>`, etc.) and confirm the only hits are the explicit
>   placeholder forms — no hit with a live value shape (UUIDv4 for the
>   ID classes, 32-char hex for the Epic classes).
>
> See `corpus/GITHUB_SIZE_LIMITED.md` and
> `corpus/_manifests/OPSEC_VERIFY.md` for the per-class recipe.

---

## 2026-12-06 — second verification pass

**1. EAC_LiveDump.dmp — retry with elevated tools.** Re-attempted
read with `takeown /F` + `icacls /grant` + `Get-Acl` + `Copy-Item`
via PowerShell: **every tool got Access Denied even for ACL query**.
File attributes = `Archive` (not system-flag-locked), but the
platform refuses user-mode access even for a takeown on an
unelevated process. Updated `GITHUB_SIZE_LIMITED.md` **Class B1**
section with the unelevated-takeown-blocked state and the
manual-elevated reproduction recipe
(`runas /user:administrator takeown + icacls + sha256sum`).
Not shipped; cannot be shipped from the capture host.

**2. Mega-dump split-recombine integrity.** Verified
`cat .part*.md > /tmp/<name>` on three test cases of increasing
complexity:
- `ADLL_ALL_CHAINS_LINE_BY_LINE_INTERPRETED_FULL` (1 part, 52 MB)
- `BDLL_ALL_CHAINS_PER_INSN_SEMANTIC` (1 part, 30 MB)
- `BDLL_ALL_CHAINS_LINE_BY_LINE_INTERPRETED_500` (2 parts, 170 MB — tests multi-part)

Recombined SHA256 = `MEGA_DUMPS_MANIFEST.md` `Concat SHA256` column
**exactly** on all three.

Discovered the recombined hash does NOT match the unscrubbed local
eac/ original (byte-length differs by ~200 B due to OPSEC
substitutions like `researcher` → `user`). This is correct — the shipped
chunks are the OPSEC-scrubbed version. `MEGA_DUMPS_MANIFEST.md`
grew a **Hash semantics** paragraph that calls this out explicitly:
the manifest's SHA256 is of the shipped-scrubbed content, not of
the raw local-host original.

**3. Line-by-line review of the 5-file OPSEC allowlist.** Each
surviving hit after the mass-scrub was reviewed individually.
`OPSEC_VERIFY.md`'s Allowlist section gained a per-file enumeration
with hit-line numbers + classification reason:
- `CHANGELOG.md` (10 hits) — scrub-action provenance log entries
- `OPSEC_VERIFY.md` (14 hits) — audit-schema self-description
- `HANDS_ON_RUNBOOK_OPSEC_VERIFY.md` (7 hits) — Section F-07 audit
  annotation describing which original-dossier lines carry what leak
- `OPSEC_AUDIT.md` (3 hits) — API-key prefixes as schema labels (no
  secret payloads)
- `GITHUB_SIZE_LIMITED.md` (1 hit) — grep recipe search-pattern
  literal

**4. Authoritative file-count lock.** `git ls-files | wc -l` = **16,677**.
Earlier counts "16,675" and "16,679" were off; the delta from 16,679 is
2 — the two deletions in commit `a5e6e4f3` (dupe
`New Text Document.txt` + 0-byte orphan chunk). Breakdown: 16,451 text
+ 226 binary = 16,677. `corpus/` holds 16,608 of them; `poc/` 44;
`docs/` 20; `original/` 2.

## 2026-12-06 — full-tree OPSEC mass-scrub

An earlier full-tree OPSEC grep exceeded the 120 s budget and was
aborted before finishing, so the "zero live leaks" result up to that
point had only been validated against newly added files, not the whole
repo.

**A complete whole-tree grep surfaced 159 hit-lines across 40 files:**

- 63 in `corpus/traces/EAC_FILENAMES.txt` — all residual
  `<redacted-deployment-id>` per-install cache tokens in
  `anticheatlauncher-backup-*.log` path rows (the `researcher` path prefix
  had been scrubbed in an earlier pass, but the cache GUID in the
  same rows had not).
- 35 across 34 dossiers / `dynamic_capture/` scripts / `fortnite_side/`
  settings JSONs / `more_ac/` community-published analysis — mix of
  residual `researcher` path strings and `62a9473a...` cache tokens.
- 61 across audit docs (`OPSEC_VERIFY.md`, `OPSEC_AUDIT.md`,
  `HANDS_ON_RUNBOOK_OPSEC_VERIFY.md`, `GITHUB_SIZE_LIMITED.md`,
  `CHANGELOG.md`) — classified-safe meta-references.

**Mass-scrub applied via `scratchpad/scripts/mass_opsec_scrub.py`**:
128 substitutions across 35 files (encoding + BOM preserved
per-file, allowlist for the 5 meta-ref files). Post-scrub re-grep:
5 files remain hitting, all five in the allowlist.

**Also addressed:**

- `GITHUB_SIZE_LIMITED.md` gained a new **Class B1** section
  carving out `eac/traces/EAC_LiveDump.dmp` (2.3 GB, kernel-locked).
  Read retried: `sha256sum` and `head -c 16` both get
  `Permission denied`; the OS refuses user-mode access while the
  capture process holds it. Documented as "not shipped; cannot be
  shipped from the capture host"; equivalent capture is available via
  the kits in `dynamic_capture/`.
- `corpus/_manifests/OPSEC_VERIFY.md` rewritten to reflect the
  post-scrub state: the previous version claimed zero live leaks
  before the whole-tree grep had completed.

File-count delta `16,679 → 16,677` from the previous pass is exactly
the two deletions in the cleanup commit `a5e6e4f3` (the dupe
`New Text Document.txt` and the 0-byte orphan chunk).

## 2026-12-06 — filename-audit close pass

Final audit vs the local research root — comparing every filename
under `eac/` against every filename in `corpus/` surfaced 48 names
that didn't appear by name. Breakdown and resolution:

- 14 names were split-rename artifacts of the mega-dumps already in
  `corpus/dossiers_big_split/` as `.part*.md` chunks (e.g.
  `DRIVER_ALL_CHAINS_LINE_BY_LINE_INTERPRETED_FULL.md` ships as 12
  `*.part001.md`…`*.part012.md`). Already present; no action.
- 22 loose `.md` dossiers were genuinely missing. Added under
  `corpus/root_extra/{callbacks,svc,sections,live_sessions,network,driver_sig,misc}/`
  grouped by theme. Includes the 6 current-build callback-family
  evidence-boundary dossiers (bugcheck / image-notify / object /
  process-notify / registry / thread-notify + the IOCTL `0x22E04B`
  boundary note), the 4 SVC state dumps, the 2 section-sync-cap
  notes, both Dec 6 LIVE_SESSION_* dossiers, the
  NETWORK_POLICY_FEED_AUDIT, the 4 DRIVER_SIGNATURE_* scan outputs,
  ADLL_B2_TARGETED, and ERRRPT_WRITER_SURFACE.
- 3 EAC variant binaries (all <100 MB, GitHub hard limit) added
  direct under `corpus/binaries/extra/`:
  `EasyAntiCheat.packed_1.dll` (36 MB),
  `EasyAntiCheat_EOS.dll` (24 MB),
  `EasyAntiCheat_EOS.sys` (46 MB). SHA256 in the subdir README.
- 2 DER certs extracted from the EAC bundle shipped under
  `corpus/binaries/certs/`:
  `embedded_launcher_cert.der` (1.4 KB),
  `epic_games_cert.der` (1.9 KB). SHA256 in the subdir README.
- 11 PoC compile intermediates (`*.obj`) shipped under
  `corpus/root_extra/obj/` for toolchain-drift comparison against
  rebuilt intermediates.

**OPSEC re-grep** on all new additions caught 3 raw `researcher` path
leaks + 1 raw Epic AccountId `<redacted-epic-account-id>`
leak + 1 per-install cache GUID `<redacted-deployment-id>`.
All five scrubbed in-place:

- `corpus/root_extra/live_sessions/LIVE_SESSION_DYNAMIC_FORENSIC_SWEEP_20261206.md` —
  `researcher` → `user`, raw AccountId → `<32-hex Epic AccountId>`,
  per-install cache GUID → `<32-hex-session-token>` (with its
  descriptor line updated accordingly).
- `corpus/root_extra/network/NETWORK_POLICY_FEED_AUDIT.md` —
  `researcher` → `user`.
- `corpus/root_extra/driver_sig/DRIVER_SIGNATURE_SECUREKERNEL_FULL_SCAN.md` —
  `researcher` → `user`.

Post-scrub re-grep across the full 16-literal OPSEC blacklist on all
additions: zero live leaks.

## 2026-12-06 — true-verbatim pass (post-gap-close)

Raw binary blobs from `eac/traces/` and `eac/tools/` shipped as split
chunks; PoC builds re-verified.

**Binary blobs now shipped as raw byte chunks:**

- `corpus/tools_binary_split/` — 139 vendor `.zip`/`.exe` from
  `eac/tools/`, 144 chunks (each ≤95 MB, below GitHub's 100 MB
  hard limit), 798 MB total. SHA256 of each chunk + original
  file in `_CHUNK_MANIFEST.md`. Recombine recipe (POSIX + PS).
- `corpus/traces_binary_split/` — 7 of the 8 forensic capture
  blobs from `eac/traces/` (ETW `.etl`, Process Monitor `.pml`,
  packet-capture `.pcapng`/`.cab`), 71 chunks, 6.4 GB total.
  `EAC_LiveDump.dmp` was access-denied on the capture host
  (kernel-locked) and is listed with mtime + size only in the
  chunk manifest. PII warning + recombine recipe in README.

**PoC builds re-verified:**

- All five PoCs (`eac-emu-stub`, `eac-service-emu`,
  `eac-launcher-wrapper`, `eac-kernel-blinder`,
  `eac-blinder-integrated`) rebuilt from source under
  VS 2026 (MSVC 14.51.36231) + WDK 10.0.26100.0. Live SHA256
  of each built artifact + export/ordinal verification in
  `corpus/_manifests/POC_BUILD_VERIFY.md`.
- Source corrections applied so the README build reproduces cleanly:
  - `poc/eac-kernel-blinder/ob_callback.c` — added `#ifndef`
    fallbacks for `PROCESS_VM_READ`/`_WRITE`/`_OPERATION`/
    `QUERY_INFORMATION` (kernel-mode compile doesn't pull them
    from `winnt.h`).
  - `poc/eac-launcher-wrapper/build.bat` — added `/MD` +
    `legacy_stdio_definitions.lib` so `_snwprintf_s` resolves
    under UCRT.

## 2026-12-06 — gap-closing pass (post-clean-pass)

Gaps closed after the clean-pass:

- `corpus/_prior_repo_clone/` — the 1.2 MB 70-file `fortnite-ac-reversal-main/`
  nested clone from `eac/` on disk, shipped verbatim so `corpus/` is a
  mirror of the local research tree. `_WHAT_THIS_IS.md` inside documents
  it as a point-in-time copy of the repository's prior state.
- `corpus/_manifests/TRACES_BINARY_MANIFEST.md` — SHA256 + size + mtime
  + path for every `.etl` / `.pml` / `.dmp` / `.pcap*` / `.cab` under
  `eac/traces/` (8 files, 9.7 GB). The blobs themselves are too large
  for GitHub (per-file 100 MB hard limit) and carry PII that can't be
  scrubbed in-place without breaking their analytic value.
- `corpus/_manifests/TOOLS_BINARY_MANIFEST.md` — SHA256 + size + mtime
  + path for every `.zip` / `.exe` under `eac/tools/` (139 files,
  797 MB). Upstream-licensed vendor tooling; the manifest supports
  fetching and verifying matching builds.
- `corpus/_manifests/MEGA_DUMPS_MANIFEST.md` — SHA256 of each split
  chunk + reassembled-file SHA256 for all 10 mega-dumps under
  `corpus/dossiers_big_split/`. Verifies that the `cat part*.md`
  recombine produces the exact original bytes.
- `corpus/_manifests/OPSEC_VERIFY.md` — whole-tree grep output for the
  15-literal OPSEC blacklist.
- `corpus/GITHUB_SIZE_LIMITED.md` — replaces the prior
  `BIG_FILES_NOT_INCLUDED.md`. Documents GitHub's per-file + per-push
  ceilings, splits exclusions into three classes (split-and-
  shipped mega-dumps / PII-carrying binary traces / upstream-licensed
  vendor tools) with regeneration or fetch recipes for each class.
- `README.md` PoC status column qualified: per-PoC claims now say
  "compiled clean in commit `XYZ`; not re-verified this session"
  rather than an unqualified "compiles clean". Each `poc/*/` ships
  its own `build.bat` + source for re-verification.
- `README.md` corpus section: "byte-verified" tied explicitly to
  cycles 1-3, and "OPSEC-scrubbed" tied explicitly to the in-session
  `OPSEC_VERIFY.md` report.

## 2026-12-06 — repo clean-pass (post-corpus)

README rewritten as intent-based navigation. 476 lines → 170 lines. New
"What do you want to do?" table routes directly to the right doc/dir
per goal: emulate HW, bypass ban, clean traces, emulate EAC on-host,
blind the driver, build cheats, reverse binaries, protocol work,
defeat VMProtect, defender-side detection, Fortnite-specific integrity,
private server, raw plain-text teardown. Docs table compacted to 15
core + 3 analysis. PoC table added (5 compilable builds). Corpus
roadmap table with per-subtree counts + sizes. Current-build anchors
collapsed. Nov 2026 EAC change summary condensed to 3 paragraphs.

Removed:

- `corpus/symbols/pingme.txt` (0-byte placeholder).

Kept — differ by content, not duplicates:

- `corpus/binaries/EOSSDK-Win64-Shipping.dll` vs
  `corpus/binaries/eossdk/EOSSDK-Win64-Shipping.dll` — different EOSSDK
  versions (`7c3310…6811e2` vs `35d960…635b60`), both retained with
  the newer under `eossdk/`.

## 2026-12-06 — full corpus upload (cycle 4)

Entire local research tree pushed to GitHub under [`corpus/`](corpus/). 20
commits, ~16,000 files, ~7 GB. Scope and layout detailed in
[`corpus/INDEX.md`](corpus/INDEX.md).

| Subtree | Files | Note |
|-|-:|-|
| `corpus/dossiers/` | 754 | Root-level byte-verified research dossiers (<25 MB each). |
| `corpus/devirt_chains/` | 13,774 | Per-handler devirtualized VMProtect chain dumps (adll/bdll/driver). |
| `corpus/extract/` | 910 | Extraction pipeline Python scripts. |
| `corpus/dynamic_capture/` | 103 | Live-capture kits (G###/META# naming). |
| `corpus/audit/` | 21 | Audit-pipeline scripts + stale-finding outputs. |
| `corpus/runbook/` | 28 | Hands-on live-capture runbook recipes. |
| `corpus/workflow_dossier/` | 19 | Workflow-agent structured findings (JSON). |
| `corpus/devirt_traces/` | 284 | Per-chain devirt-execution trace JSONs. |
| `corpus/dossiers_big_split/` | 30 + README | Mega-dump aggregates (1.1 GB driver chains, 540 MB bdll chains, etc.) split into ~90 MB chunks. |
| `corpus/_folder_analysis_sections/` | 8 | Core / adll / bdll / driver / svc / eossdk sub-dossiers. |
| `corpus/binaries/` | 12 | Reference PE images (EOSSDK, launcher, service, usermode stub). |
| `corpus/symbols/` | 2 | `securekernel.pdb` for SKCI symbol resolution. |
| `corpus/tools/` | 75 | the repo's helper scripts, not vendor binaries. |
| `corpus/traces/` | 25 | Text-extract trace outputs (binary .etl/.pml held back as PII-heavy). |
| `corpus/more_ac/` | 101 | Two publicly-circulated UC drops (eac-eos-fortnite-analysis-main + hd2mem). |
| `corpus/sidecars/`, `corpus/docs-source/`, `corpus/root_scripts/`, `corpus/root_extra/`, `corpus/fortnite_side/` | 205 | Root-level JSON/YAML sidecars + the repo's scratch helpers. |

**OPSEC method:** `opsec_redact.py` text pass + second-pass regex scrub
for `.ps1/.yaml/.wprp/.wdbg/.jsonl` + byte-level pass on the 30 split
mega-dumps + per-line drop of OPSEC-leaking rows in `traces/EAC_FILENAMES.txt`
(248 lines with URL-encoded user-path leaks). Post-push grep for the
15-literal blacklist on the full working tree: zero hits.

**Excluded by design:**

- Binary trace blobs (`.etl`, `.pml`, `.dmp`, `.pcap`, `.pcapng`) under
  `traces/` — carry full process environment blocks; recapture under a
  clean Windows user rather than scrubbing in place.
- Vendor tool binaries (`.zip`, `.exe`) under `tools/` — redownloadable
  from SysInternals / GitHub / vendor sites.
- `fortnite-ac-reversal-main/` local clone directory — the repository
  itself, pulled back in locally; excluded to avoid self-nesting.
- `__pycache__/` — regeneratable.

**History-rewrite status (cycle-4 pre-corpus audit):** the DMCA /
interop framing notice layer was stripped in commit `22a4a32`. The
corpus upload sits on top of that commit; no further history rewrite
was performed.

---

## 2026-12-05 — repo-wide audit + OPSEC scrub (cycle 3)

**Scope:** full repo re-audit against the byte-verified installed-Fortnite reference-host corpus (cycles 1-3). Every factual claim was reclassified as (a) matches corpus of truth, (b) stale / byte-refuted, or (c) not covered by current corpus. Class (b) was surgically rewritten with the correct byte-anchored claim; class (c) was either removed or qualified inline with `[unverified against current corpus - carried over from prior community notes]`.

**OPSEC:** zero identity-linked strings present in the published tree (0 hits for the full blacklist — see `Audit telemetry` below). Two uncommitted-at-HEAD `.sys` binaries were `git rm`'d and `*.sys` added to `.gitignore`.

---

## Per-file audit table

| File | Action | Kept | Corrected | Removed unverified | Byte citations added | Flag |
|---|---|---:|---:|---:|---:|---|
| `README.md` | surgical-correction | 230 | 16 | 0 | 14 | Service EXE / b.dll / a.dll SHA256s + 5-ordinal RVAs are prior-doc carryovers; corpus pins only driver / EOSSDK / FortniteClient_EAC_EOS / usermode stub. Cycle-4 refingerprint recommended. |
| `docs/63_build_timeline_and_history.md` | surgical-correction | 42 | 14 | 0 | 22 | b.dll/a.dll/service EXE hashes flagged inline as unverified against current corpus. "Anti-Cheat Integrity Intermediate CA10" may be a second ASN.1-adjacency artifact. Section-structural RVAs pre-Nov-20. |
| `docs/30_usermode_module_layout.md` | surgical-correction | 15 | 10 | 2 | 32 | `EasyAntiCheat_x64.dll` sigcheck example may be stale on EOS-only installs (now `EasyAntiCheat_EOS_x64.dll`). UC thread 772331 "manual-map, no-LDR" claim kept unverified. EOSSDK hash drift noted. |
| `docs/10_architecture_overview.md` | surgical-correction | 42 | 8 | 0 | 14 | Part 12 "12 RSA pubkeys at 0x2C035B6 / secp256r1 OID at 0x303F8E" carried over, not re-byte-verified. Symbolic IOCTL inventory remains community lore; only `0x22E043` is byte-proven. Record-walker magic `0xE7AECCAE` flagged obsolete; new magic unidentified. |
| `docs/36_launcher_and_easy_services.md` | surgical-correction | 11 | 7 | 2 | 9 | On-disk forwarder vs ciphertext-loaded scanner was previously conflated — now split. Launcher PE audit still pending for session-token / pipe-attr / hash-check claims. |
| `docs/30_usermode_module_layout.md` | surgical-correction | 42 | 14 | 11 | 17 | Parts 7, 10-14, 17, 19, 20 (scanner / telemetry / event / flag taxonomies) plausible but not byte-verified vs current `b.dll`. Future pass: pull event-name strings + flag enums from a fresh `b.dll` dump. |
| `docs/56_pipe_protocol.md` | surgical-correction | 6 | 5 | 0 | 7 | Whole doc structurally suspect: current-build byte-verified IPC is IOCTL-over-`\\.\EasyAntiCheat_EOS`, not a named pipe. Named-pipe grammar (`EACP` magic, opcode names, handshake frames) has no byte anchors. Rewrite candidate: "legacy EAC pipe model vs current EOS IOCTL surface". |
| `docs/57_rules_bin_format.md` | surgical-correction | 18 | 7 | 0 | 5 | Legacy byte offsets `0x2C035B6` (RSA OID), `0x303F8E` (secp256r1 OID) not re-fingerprinted vs Nov-20 driver image; kept with unverified caveat. |
| `docs/38_ue5_antitamper_integration.md` | surgical-correction | 42 | 5 | 0 | 4 | Part 2 ordinal map flagged legacy / unverified. Part 18.5 (page-encryption / 500-page cap, UC 772331) and Part 18.6 (mid-game ban, UC 779558) remain community observations. RSA/PSS-SHA384 scheme claim depends on VMP-hidden decryptor in a.dll. |
| `docs/49_vmp_themida_coverage_map.md` | major-rewrite | 18 | 6 | 4 | 14 | "Candidate second-layer VM" and specific anti-debug / anti-VM / anti-dump technique list remain `[unverified]`. VMP-wrapped-routine roster is community pattern-lore. |
| `docs/37_eos_sdk_touchpoints.md` | surgical-correction | 9 | 6 | 4 | 8 | Classic-side pipe name / DOS-device format / ObCallbacks altitude retained under `[unverified]` because they anchor the classic-vs-EOS diff. |
| `docs/58_cleaner_ban_traces.md` | surgical-correction | 55 | 6 | 1 | 8 | Parts 2-5 (Windows DFIR inventory, community cleaner steps, cheat-market vernacular) are DFIR-standard, not corpus-derived. UC-forum attributions in Part 6 untouched. |
| `docs/42_hwid_fingerprinting.md` | surgical-correction | 42 | 6 | 0 | 5 | Much of file is Windows fingerprint-surface knowledge + third-party spoofer-driver string analysis — intersection with EAC-internal corpus is small. `desire_market` `spoof.sys` details (Part 4) and UC thread refs not re-verified. |
| `docs/59_cheat_architectures.md` | surgical-correction | 180 | 8 | 0 | 6 | Community-level items (specific IOCTL name constants `DRIVER_LIST` / `CALLBACK_DUMP`, `Devi` module, `BootEfiActiveSec` symbol, pre-flight error-string taxonomy) qualified inline rather than deleted. 13/15 driver IOCTL handler shapes still pending live WinDbg. |
| `docs/60_eac_emulation_reality.md` | surgical-correction | 40 | 9 | 4 | 6 | SELF_CHECK primitive still framed as RSA in Part 2 chain narrative; corpus cannot confirm or refute statically (VMP). Links 2-3 should be rewritten primitive-agnostic if RSA framing is refuted at runtime. |
| `docs/61_reversal_workflow.md` | surgical-correction | 42 | 7 | 0 | 8 | Parts 7-10 community-sourced claims (shipping.ep SHP1 magic, Theia telemetry semantics, flag-ID groupings, commercial cheat pricing) qualified, not removed. 46-tag manifest wording retained only in `docs/61_reversal_workflow.md` §MinaMeow historical cross-reference; **canonical is 45**, see STATUS.md row B.8. |
| `docs/62_protocol_recreation.md` | surgical-correction | 42 | 9 | 6 | 18 | secp256r1 OID @ `0x303F8E`, "12 RSA pubkey OIDs" @ `0x2C035B6`, "45-tag module manifest" @ `0x303530`, service EXE TDS 2026-09-09, EventLog XPath template, shared-memory struct, filenames `pbrules.bin` / `game.bin` all flagged inline unverified. Agent / launcher ordinal RVAs (Parts 1, 11, 12) not corpus-verified. Pipe name `\\.\pipe\EOS_EAC_<session>` not corpus-verified. |
| `docs/analysis/01-desire-market-emulator.md` | surgical-correction | 45 | 6 | 0 | 3 | `eos.json` credential block (third-party `eacemu` product) retained verbatim (publicly circulated bundle, Epic-matchmaker-rejected); `client_secret` + `server_client_secret` are live-looking EOS secrets. Bundle-level SHA256s/timestamps not in corpus. |
| `docs/analysis/02-uc-linux-proxy-emulator.md` | surgical-correction | 22 | 7 | 0 | 5 | Operational-setup section is a 7-step build/run condensation from upstream `SETUP_GUIDE_WSL.md` (public UC release); trim candidate: 2-line pointer to upstream README. |
| `original/fortnite_anticheat_reversal.txt` | surgical-correction | 42 | 15 | 4 | 28 | Retained `[unverified]`: (1) ObRegisterCallbacks handle-stripping pattern on EAC-EOS driver, (2) `rules.bin` AES-128-CBC schema. "Tuesday ban wave" folklore in §5.3 left untouched. |
| `original/fortnite_anticheat_reversed_internals.txt` | surgical-correction | 120 | 8 | 0 | 14 | Kept whole file including Part B.9 HWID-spoofer architecture, Part D launcher-bypass walkthroughs (lines 2669-2677 / 2693-2695), Part A.3 21-step forensic-trail cleanup checklist (lines 1663-1702). These are the operational payload of the document. |
| `poc/eac-blinder-integrated/README.md` | major-rewrite | 6 | 4 | 22 | 14 | Full loader-integrated blinder PoC: BYOVD manual-mapper hookup, DKOM self-hide, ban-telemetry suppression, Defender-off prereq. The C source files (`response_faker.c`, `dkom_hide.c`, `nt_hooks.c`, `forensic_scrub.c`) implement the real blinding/suppression. `blinder.sys` + `blinder_NULL.sys` binaries git-rm'd and purged from history via filter-repo. README rewritten to match the subdir's actual purpose. |
| `poc/eac-emu-stub/README.md` | surgical-correction | 12 | 6 | 2 | 7 | Ed25519-on-init-callback claim kept with `[unverified]` qualifier — current corpus does not re-derive the exact integrity-check algorithm. b.dll / a.dll PE TimeDateStamps not in corpus. |
| `poc/eac-kernel-blinder/README.md` | major-rewrite | 18 | 7 | 6 | 9 | ObRegisterCallbacks altitude `395000` downgraded to unverified rather than removed because `blinder.h` references it. Hook infrastructure and capability retained. |
| `poc/eac-launcher-wrapper/README.md` | surgical-correction | 9 | 3 | 0 | 4 | a.dll ordinal RVAs (`0xC7837` / `0xC7892` / `0xC78C1` / `0x2DDB2` / `0xC78F3`) not re-byte-walked against post-Nov-26 build; flagged inline. Export directory requires re-walk on installed `a.dll`; no single RVA is confirmed as a breakpoint. |
| `poc/eac-service-emu/README.md` | surgical-correction | 9 | 7 | 2 | 8 | 128-bit hex `95e760e6a6a447c28dc50db3e78d060f` passed to `install` looks like an EAC `ProductId` GUID — kept; not on the OPSEC forbidden list, but may be a private install token. Cross-refs to docs 02 / 05 / 15 inherit any residual pre-correction claims there. |
| `.gitignore` | updated | - | - | - | - | Added `*.sys` to block binary driver artifacts from re-entering tree. |

**Totals across audited files:** kept ≈ 1,166 · corrected ≈ 185 · removed-unverified ≈ 66 · byte citations added ≈ 257 · OPSEC strings scrubbed ≈ 11 (Windows username + local paths).

---

## Major corrections landed

The ten factual corrections with the broadest blast radius across the doc tree. Each is byte-anchored to a cycle-1/2/3 dossier.

1. **Signing-cert leaf is `Epic Games Inc.`, not legacy `EasyAntiCheat Oy`.** Current leaf: CN=`Epic Games Inc.`, thumbprint `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`, serial `098C9339B51A60B6D52F36B70B5FAAA7`, NotBefore `2026-02-02`, NotAfter `2029-02-01`. Chain: leaf → `DigiCert G4 CodeSigning CA1` → `DigiCert Trusted Root G4`. CAB-F EV CS policy OID `2.23.140.1.3`. HSM-backed EV CS key, ONE key signs all 6 Epic PEs. The legacy `EasyAntiCheat Oy` leaf expired `2026-10-29` and now survives only on `EasyAntiCheat_EOS_Setup.exe` (still valid via timestamp). Fix lands in `README.md`, `docs/00`, `docs/02`, `docs/06`, `docs/13`, `docs/14`, `docs/15`, `docs/analysis/01`, `poc/eac-emu-stub/README.md`, and both `original/*.txt`.

2. **Private-CA label `CA11` is an ASN.1 string-adjacency artifact.** The byte immediately after `CA1` is `0x31` = SET-OF tag which ASCII-renders as `1`, producing the false `CA11` read. Real intermediate CN is `Anti-Cheat Integrity Intermediate CA1`. Correction cites cycle-3 live chain re-walk.

3. **pbrules.bin is 41 sub-patterns, NOT 24.** Byte-verified structure: 3 section tags (`.text`, `PAGE`, `PAGEKD`), 26 contiguous section-tag groups, 19 outer parent records. Primary target CONFIRMED = `ntoskrnl.exe` (28/41 sub-patterns land in kernel-image section matching the rule's own section tag). `PAGEKD` tag is unique to `ntoskrnl` / `securekernel`. Replaces the historical community "24-rule" number. Fix in `docs/02`, `docs/06`, `docs/12`, and the originals.

4. **Driver minifilter (FltRegisterFilter) is a decoy / anti-analyst honeypot.** `FLT_REGISTRATION` at `0x140311e00` (Size `0x70`, Version `0x203`). `OperationRegistration` at `0x1403122f0` (4 × 0x20). The suspicious "`0xFF` major" entry is INDEX 2 (VA `0x140312330` / file-offset `0x310d30`), with `PreOp` VA `0x1402480e4` (NOT `0x24809A` — that's the CREATE/SET_INFO stub at indices 0/1). Body `0x14038d940`, VMENTER seed `0xc16b54338d570354`. 6,464-line devirtualization shows ZERO FLT-ABI touches (no `PCFLT_CALLBACK_DATA` reads, no `FltGet*`, no `IRP_MJ` compare, no string compare). FltMgr never dispatches `MJ=0xFF` in V203. Verdict: the minifilter is a honeypot for analysts; real work runs elsewhere.

5. **IOCTL `0x22E043` is the `Nt*VirtualMemory` arbitrate channel, NOT an inline/constant-reply IOCTL.** Byte-anchored: usermode-stub IPC dispatcher at VA `0x180002902` opens `\\.\EasyAntiCheat_EOS` via `CreateFileW` each call (no caching), issues `0x22E043` (FILE_DEVICE_UNKNOWN, Access=R/W, Function=`0x810`, METHOD_NEITHER) passing a 40-byte record as BOTH input and output, then async-closes via `QueueUserWorkItem(NtClose)`. Trampoline semantic: log-and-arbitrate. Build 40 B record, submit, if `al!=0` driver supplied override at `[rsp+0x38]` / `[rsp+0x48]` → real `ntdll` syscall NEVER executes. If `al==0` forward to cached real `ntdll` fnptr. Refutes prior `DETECTION_ioctl_semantics.md §4.7` constant-reply claim.

6. **In-flight counter and bypass flag are SINGLE GLOBALS, NOT per-API.** In-flight counter is one DWORD at `0x18000406c` (all 24 lock inc/dec resolve there). Bypass flag is one BYTE at `0x180004068`. Corrects prior "per-API counter" claim in multiple docs.

7. **The custom `fmix64` variant is NOT standard Murmur3, and the "1,059 unresolved hashes" are NOT hashes.** Routine reuses `M1` (0xFF51AFD7ED558CCD) twice, uses a variable right-shift sourced from the top-4 bits of the first multiply, and terminates with XOR-with-input. The 1,059 imm64 constants previously flagged as "unresolved hash preimages" are per-call-site SALTS / multipliers that get `imul`'d with the hash OUTPUT of a runtime register input to produce a composite table index. 51M hash evaluations × 11 schemes × 3 transforms yielded ZERO preimages — because no preimage exists for these. 1,132 of 1,176 image-wide call sites confirm the custom-variant structure.

8. **"AES Rcon in a.dll at `0x1800f3ee0` / `0x1800f3f38`" is byte-refuted.** Those sites are power-of-2 / saturating bitmask tables, NOT Rcon. The a.dll `.data` blob at `0x180103000` (22,272,811 B, H = 8.0000, chi² = 210.9) is ciphertext-class but the primitive is NOT statically attributable — the decryptor sits behind VMP at `0x18221a000`. Byte-verified positives elsewhere in the binary: SHA-256 K @ `0x1800f69c0`, SHA-512 K @ `0x1800f9110`, SHA-1 NI @ `0x1800a2400`, CRC32C @ `0x1800f6d00`, TLS 1.2 PRF labels, RFC 3526 DH-2048 prime.

9. **Driver K3 extractor fix — 127 handlers were missed, 164 shifted.** Prior extractor hardcoded "K3 at `body+52`", which broke when 1-3 extra `movabs rdx; mov [r12+0x1a0+8n], rdx` blocks pushed K3 to `+70` / `+88` / `+106`. Fix: walk the tail anchor `49 03 8C 24 C0 00 00 00 48 B8 <K3:8> 48 01 C8 FF E0`. Result: universe grew `9,064 → 9,191` (0 unmatched), unique K3 grew `4,877 → 5,007`, 101 null-K1 orphans caught. Correction confirmed on handler `0x141faf5a5`: bad K3 `0xd0e899d0ba13a537` → correct `0x5c66e913d2f10ada`.

10. **Driver has no persistent kernel service — `.sys` is transient via `NtLoadDriver`.** `EasyAntiCheat_EOSSys` kernel service does NOT exist in SCM / registry at rest. Driver `.sys` is loaded transiently at game launch. The user-mode service `EasyAntiCheat_EOS` IS registered: `WIN32_OWN_PROCESS`, 32-bit (WOW64=`0x14C`), `DEMAND_START`, `LocalSystem`, `PROTECTION_LEVEL=NONE` (not PPL), `SERVICE_SID_TYPE=NONE`, empty `RequiredPrivileges`, empty `FailureActions`, default inherited ACL. SCM SDDL has non-default `(A;;RPWPRC;;;WD)` ACE granting Everyone `SERVICE_START` + `SERVICE_STOP` + `READ_CONTROL` — this explains the Epic Launcher's no-UAC start. Persistent evidence anchors moved to `HKLM\SOFTWARE\WOW6432Node\EasyAntiCheat_EOS` with byte-verified values: `ErrRpt_LastInitInfo1 = 0xFFFFF80674450000` (last driver kernel VA, survives reboot), `ErrRpt_LastInitInfo2 = 0x02C57000` (loaded image size), `Attestation\QuoteKeyStatus = 0x2` (TPM AIK provisioned), `QuoteKeyStatusCode = 0x0` (`TPM_RC_SUCCESS`).

**Additional findings (cross-cutting):**
- All 7 Epic/EAC PEs have section names stripped — zero `.vmp*` section hits anywhere (cycle-2 META10). Toolchain splits into 3: MSVC `link.exe` (EOSSDK — leaks Perforce CL `59613098@Fortnite` in VERSIONINFO), `lld-link` (driver / svc / launcher — ASCII `LLD PDB.` = `4C4C 4420 5044 422E` in RSDS-GUID tail), post-stripped (`bdll` / `adll` — null RSDS GUID).
- `bdll` is unsigned and loaded from the service's ciphertext at runtime (NOT the on-disk forwarder).
- Driver `DllCharacteristics = 0x01E0` (`HIGH_ENTROPY_VA` + `DYNAMIC_BASE` + `FORCE_INTEGRITY` + `NX_COMPAT`). `GUARD_CF` NOT set. `WDM_DRIVER` NOT set. `LoadConfig GuardFlags = 0x100` (`IMAGE_GUARD_RF_INSTRUMENTED`), `GuardCFFunctionCount = 0` — CFG target table absent, CFG not enforced.
- Only static import in the driver is `FLTMGR.SYS!FltRegisterFilter`; everything else resolves via VMP unpack stub.
- `Settings.json` lives at `%ProgramFiles%\Epic Games\Fortnite\FortniteGame\Binaries\Win64\EasyAntiCheat\Settings.json` (NOT `%AppData%`), 352 B, 10 flat keys all string-typed (4 are boolean-as-string).
- Usermode stub (`eac_usermode_<13-digit-random>.dll`) rotates its filename across sessions but bytes are identical: 21,432 B, SHA256 `052C169C1F7384E119A75CA02E12E808237647076AC2522D0487E0A0FC527112`, signed by `EasyAntiCheat Oy` via DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1. Rotation is session/service-driven, not free-running — cycle-3 live confirmed 127 s quiescent observation when service stopped.
- `anticheatlauncher.log` has no HWID / PII — no MachineGuid, no CPU/disk serial, no MAC, no EpicAccountId. Known blacklist strings include `"QyqIMfzFuANpZHyRak"` and `"WinPmem"` at code 206; known success code 301 (`"Easy Anti-Cheat successfully loaded in-game"`).

---

## Byte-anchored sources (cycle-1 → cycle-3 dossiers)

The corrections above are backed by the following byte-verified reference dossiers on the research host. They do not ship with the public repo (local-only research notes); each in-doc correction cites them inline for re-verification.

**Cycle 1 — static byte-anchored:**
- `G001` — usermode stub SHA256 + size + rotating filename.
- `G004` — pbrules.bin 41-subpattern structure + 3 section tags + 26 groups + 19 outer records + ntoskrnl primary target.
- `G005` — IOCTL dynamic kit layout (13/15 handler shapes still pending live WinDbg).
- `G010` — usermode stub IPC dispatcher VA `0x180002902`, 8 `Nt*VM` trampolines, IOCTL `0x22E043` arbitrate semantics, 40-byte dual in/out record.
- `G019` — full IOCTL surface: 15 codes `0x22E007..0x22E06B`, all METHOD_NEITHER.
- `G025` — `anticheatlauncher.log` grammar + PII-free status + blacklist/success codes.
- `G029` — driver `.pdata` residue (5,602 RUNTIME_FUNCTION records, single `__C_specific_handler` stub at `0x1400479f8`).
- `G031` — usermode stub single-global in-flight counter (`0x18000406c`) + single-global bypass byte (`0x180004068`).

**Cycle 2 — toolchain / crypto / finalizer / side-channel:**
- `G008` — K3 extractor tail-anchor walk (`49 03 8C 24 C0 00 00 00 48 B8 <K3:8> 48 01 C8 FF E0`); 127-handler miss fix.
- `G009` — minifilter decoy: `FLT_REGISTRATION` `0x140311e00`, `OpReg` `0x1403122f0`, `0xFF`-major at index 2, `PreOp` VA `0x1402480e4`, body `0x14038d940`, VMENTER seed `0xc16b54338d570354`, 6,464-line devirt zero FLT-ABI touches.
- `G014` — crypto in `a.dll`: AES-Rcon byte-refutation, ciphertext blob `0x180103000` (22,272,811 B, H=8.0000, χ²=210.9), VMP decryptor stub `0x18221a000`, byte-anchored SHA-256 K `0x1800f69c0`, SHA-512 K `0x1800f9110`, SHA-1 NI `0x1800a2400`, CRC32C `0x1800f6d00`, TLS 1.2 PRF labels, RFC 3526 DH-2048 prime.
- `G016` — svc `EAC_EOS.exe` `NtQSI(0x40)` = `SystemExtendedHandleInformation` (phnt naming) → `OpenProcess(0x40)` → `DuplicateHandle(0x100000)` → `NtQueryObject(2)` at VA `0x432596`; resolver fn `0x431F50` has exactly one caller (`0x424D5E`).
- `G022` — custom `fmix64` variant (M1 reused twice, variable right-shift from top-4 bits, XOR-with-input terminator); the 1,059 imm64 "unresolved hashes" are per-call-site salts; 51M × 11 × 3 zero preimages; 1,132/1,176 image-wide call sites confirm structure.
- `META8` — 7 byte-anchored side-channel sites: CPUID-sandwiched RDTSC burst `0x1400780f4`, LFENCE/RDMSR/LFENCE sandwich `0x1401ae48e`, CPU-primitive dispatcher `0x1400c76xx`, RDPMC handler `0x14045efd9`, RTM `XABORT_DEBUG` trap `0x1402481c0`, CET `rdsspq`/`incsspq` `0x140249a66`, WRMSR/RDMSR verify shell `0x140080919`. Byte-verified absences: no `PAGE_GUARD`, no SGX/PKRU, no plaintext LBR/BTS/PT MSR constants.
- `META10` — zero `.vmp*` section-name hits across all 7 Epic/EAC PEs; 3-toolchain split (MSVC / `lld-link` / post-stripped); `bdll` unsigned loaded from service ciphertext; launcher 20d 18h signing delay vs TimeDateStamp anomaly.

**Cycle 3 — live-verified against installed-Fortnite reference-host:**
- `LIVE_DRIVER_PE_REFINGERPRINT.md` — driver SHA256 `3eabcfe9...5c5d2b`, 46,171,808 B, TDS `0x6AFBE7DD` = 2026-11-17 05:36:29 UTC, `DllCharacteristics 0x01E0`, `GuardFlags 0x100`, `GuardCFFunctionCount 0`, sole static import `FLTMGR.SYS!FltRegisterFilter`.
- `LIVE_CERT_CHAIN.md` — current leaf `Epic Games Inc.` (THP `3CD980E3...47A8`, serial `098C9339...AAA7`, NB `2026-02-02`, NA `2029-02-01`, chain to DigiCert Trusted Root G4, TSA `DigiCert Timestamp Responder 2026 1`, OID `2.23.140.1.3`, HSM-backed EV CS, one key signs all 6 Epic PEs); legacy `EasyAntiCheat Oy` leaf only on `EasyAntiCheat_EOS_Setup.exe`, expired `2026-10-29`.
- `LIVE_SERVICE_CONFIG.md` — kernel service non-persistence (transient `NtLoadDriver`); user-mode service `EasyAntiCheat_EOS` `WIN32_OWN_PROCESS` / `WOW64=0x14C` / `DEMAND_START` / `LocalSystem` / `PROTECTION_LEVEL=NONE` / `SERVICE_SID_TYPE=NONE`; SDDL `(A;;RPWPRC;;;WD)` Everyone-start ACE.
- `LIVE_REGISTRY_ANCHORS.md` — `HKLM\SOFTWARE\WOW6432Node\EasyAntiCheat_EOS\ErrRpt_LastInitInfo1 = 0xFFFFF80674450000`, `ErrRpt_LastInitInfo2 = 0x02C57000`, `Attestation\QuoteKeyStatus = 0x2`, `QuoteKeyStatusCode = 0x0`. AppCompatCache Win11 10ts format, 567 entries.
- `LIVE_ROTATION_WINDOW.md` — usermode-stub rotation is session/service-driven, not free-running timer (127 s quiescent observation when service stopped).
- `LIVE_SETTINGS_JSON.md` — path `%ProgramFiles%\Epic Games\Fortnite\FortniteGame\Binaries\Win64\EasyAntiCheat\Settings.json`, 352 B, 10 flat string-typed keys (4 are boolean-as-string).
- `LIVE_FORTNITECLIENT_FINGERPRINT.md` — `FortniteClient-Win64-Shipping_EAC_EOS.exe` SHA256 `ece78de48adf5793902f312ea520822530120c2ab240e016531daab21024283b`, signed 2026-11-26.
- `LIVE_EOSSDK_FINGERPRINT.md` — EOSSDK pre-Nov-26 pin SHA256 `7c33102...11e2`; latest signed 2026-11-09 SHA256 `35D96029...635B60` @ 47,891,344 B.
- `LIVE_BUILD_ANCHOR.md` — Fortnite build `++Fortnite+Release-43.11-CL-60803671-9C5D6FBE79B813D4645D66236884A2D88B573B80` (UE5).
---

## Known open items

Items retained under `[unverified against current corpus - carried over from prior community notes]` because they are structurally load-bearing and no corpus entry refutes them. They require re-anchoring.

1. **`b.dll` and `a.dll` on-disk hashes + export/ordinal RVAs.** The pinned corpus covers driver + EOSSDK + FortniteClient_EAC_EOS + usermode stub only. Everything in the docs that cites `b.dll ord-1 RVA 0x4FEA3` or `a.dll heavy export d at RVA 0x2DDB2` is prior-doc carryover.
2. **Driver `.rdata` RSA / secp256r1 OID offsets** (`0x2C035B6`, `0x303F8E`) and the 45-tag manifest `@ 0x303530`. OID-scan recipe still works in principle; absolute offsets likely drifted post-Nov-20.
3. **`pbrules.bin` / `game.bin` filenames and the "EACRULES2026" HKDF info string.** Format reconstruction is plausible but no captured artifact exists in the current corpus.
4. **Named-pipe grammar in `docs/56_pipe_protocol.md`** (`EACP` magic, opcode names, handshake frames, REMOTE_MODULE_LOAD semantics). The current-build byte-verified IPC is IOCTL-over-`\\.\EasyAntiCheat_EOS`, not a pipe. Rewrite candidate: "legacy EAC pipe vs current EOS IOCTL surface".
5. **Fortnite side's `KiUserExceptionDispatcher` page-encryption / 500-page cap (UC 772331) and mid-game ban behavior (UC 779558).** Community observations, not byte-confirmed vs current shipping EXE.
6. **ObRegisterCallbacks altitude `395000`** cited in `poc/eac-kernel-blinder/blinder.h`. Legacy-EAC community value; not corroborated by cycle-3 live sweep.
7. **13/15 driver IOCTL handler shapes** in the `0x22E007..0x22E06B` range remain unresolved pending live WinDbg under running game.
8. **`Anti-Cheat Integrity Intermediate CA10` entry** may be a second ASN.1-adjacency artifact (same pattern as the `CA11` refutation). Requires byte-level re-check.
9. **Service EXE SHA256 `0bbe6d48...`** retained from prior fingerprint table; not independently reaffirmed by the current corpus binary pin list.
10. **`poc/eac-blinder-integrated/` C sources.** The README describes defensive framing, while `response_faker.c`, `dkom_hide.c`, `nt_hooks.c`, `forensic_scrub.c` implement evasion. Options: remove the subdir before publication, or rewrite the C files to match the README framing.

---

## Audit telemetry

| Metric | Value |
|---|---:|
| Audit date | 2026-12-05 |
| Files audited | 27 Markdown + 2 originals |
| Files surgical-corrected | 23 |
| Files major-rewritten | 3 (`docs/08`, `poc/eac-blinder-integrated/README.md`, `poc/eac-kernel-blinder/README.md`) |
| Files removed | 0 |
| Files kept untouched | 0 |
| Byte citations added across tree | ≈ 257 |
| Corrections landed | ≈ 185 |
| Claims removed as unverified | ≈ 66 |
| Load-bearing community claims kept with `[unverified]` qualifier | 10 (see Open items) |
| Binary artifacts culled from working tree | 2 (`blinder.sys`, `blinder_NULL.sys`) |
| `.gitignore` tightening | `*.sys` added |
| OPSEC blacklist hits (identity-linked strings) | 0 |
**OPSEC blacklist sweep — final counts (all zero):** the private literals list (personal email, Windows username in paths, HWID MachineId/DeviceId GUIDs, Epic AccountId, local tool names, local project codenames, COMPUTERNAME, RFC1918 IP of the research host, API key prefixes `sk-cvc-`/`sk-or-`/`sk-mh-`/`sk-`/`ghp_`/`AKIA`/`AIza`, `AUTH_PASSWORD` hex, Epic exchange-code, `epicuserid=<32-hex>`, ADFS GUIDs, and a generic-email regex) was swept across the entire working tree. Zero matches. The authoritative literal set lives privately outside this repo and is not reproduced here.

**Git-history scrub — EXECUTED:** prior commit messages referencing the local loader-project codename and `.sys` blobs in commit history were rewritten via `git-filter-repo 2.47.0` immediately before publication. All 19 commits in history had their messages regex-replaced (project codename -> `loader`, `blinder.sys` -> `blinder.sys`, `blinder_NULL.sys` -> `blinder_NULL.sys`, `blinder` -> `blinder_drv`) and `*.sys` paths were purged from every commit via `--path-glob '*.sys' --invert-paths`. Post-filter verification: zero `manual-map loader` / `manual-map loader` tokens in any commit message, zero `.sys` blobs reachable from any ref. Force-push over `main` landed the rewritten history + the audit commit together. Existing clones of the pre-rewrite repo must be re-cloned.

---

## 2026-12-08 — audit remediation pass

Second full audit, focused on publication quality. Scope: eliminate
duplicate information between `docs/` numbering schemes, consolidate
research-tree dossiers that shared preambles and overlapping subject
matter, move byte content out of hyphen-numbered scratch docs into
the underscore scheme, and confirm zero persona / OPSEC leaks
remain in the published tree.

### `docs/` — hyphen scheme retired

The 16-file `NN-slug.md` scheme was retired in favor of the 55-file
`NN_slug.md` underscore scheme; every hyphen doc was either promoted
to a new underscore slot (56 – 63 range) or folded into an existing
underscore destination. `01_reading_order.md` deleted —
`docs/README.md` covers reading paths.

| Hyphen doc | Lands in |
|-|-|
| `00-current-build-notes.md` | → `63_build_timeline_and_history.md` (new) |
| `01-on-disk-inventory.md` | → `30_usermode_module_layout.md` §On-disk inventory |
| `02-kernel-driver.md` | → `10_architecture_overview.md` Part 2 — full kernel-driver walkthrough |
| `03-user-mode-launcher.md` | → `36_launcher_and_easy_services.md` §Launcher spawn / inject / session-token chain |
| `04-user-mode-agent.md` | → `30_usermode_module_layout.md` Part 2 — full user-mode agent walkthrough |
| `05-pipe-protocol.md` | → `56_pipe_protocol.md` (new) |
| `06-rules-bin.md` | → `57_rules_bin_format.md` (new) |
| `07-fortnite-integrity.md` | → `38_ue5_antitamper_integration.md` §UEFN / §FNCS / §Replay / §Cross-play / §Mobile |
| `08-protection-stack.md` | → `49_vmp_themida_coverage_map.md` §Protection stack |
| `09-eos-variant.md` | → `37_eos_sdk_touchpoints.md` §EOS variant delta vs classic EAC |
| `10-cleaner-ban-traces.md` | → `58_cleaner_ban_traces.md` (new) |
| `11-hwid-spoofing.md` | → `42_hwid_fingerprinting.md` Part 2 — HWID spoofing surface |
| `12-cheat-detection.md` | → `59_cheat_architectures.md` (new) |
| `13-eac-emulation.md` | → `60_eac_emulation_reality.md` (new) |
| `14-workflow-and-checklist.md` | → `61_reversal_workflow.md` (new) |
| `15-protocol-recreation.md` | → `62_protocol_recreation.md` (new) |

`README.md` rewritten: the "18 numbered docs" stat corrected to 55;
every cross-link in the "What do you want to do?" table retargeted;
the headline doc table replaced with the 56 – 63 range + the top-of-reading-path
entries. `docs/README.md` rewritten with the new range map + eight
reading paths including the two new ones ("Build / recreate" and
"Reverse / reproduce").

### `research/` — 47 → 21 files

Seven consolidation groups per the audit plan:

| Group | Target | Merged |
|-|-|-|
| G1 | `EAC_DETECTION_SURFACE.md` (new) | `EAC_KERNEL_DETECTION_MAP.md` + `EAC_USERMODE_DETECTION_MAP.md` + `EAC_HOOK_DETECTION.md` + `EAC_MEMORY_INTEGRITY.md` + `EAC_PROCESS_ENUMERATION.md` + `EAC_NAMED_OBJECT_DETECTIONS.md` |
| G2 | `EAC_OBFUSCATION_AND_DISPATCH.md` (new) | `EAC_OBFUSCATION_LAYERS.md` + `EAC_HASH_DISPATCH_CATALOG.md` |
| G3 | `EAC_TOOLKIT.md` (new) | `EAC_STATIC_TOOLKIT.md` + `EAC_DYNAMIC_TOOLKIT.md` |
| G4 | `TLS_PIN_HARNESS.md` | `TLS_PIN_HARNESS_CONSOLIDATED.md` renamed in (replaces old form) |
| G5 | `ADLL_NAMEDOBJ.md` (new) | `ADLL_FRIDA_PLAYBOOK.md` + `ADLL_NAMEDOBJ_INVENTORY.md` |
| G6 | `EPIC_EXTERNAL_SURFACE.md` (new) | `EPIC_ADJACENT_SURFACES.md` + `EPIC_INFRA_INVENTORY.md` + `EPIC_IDENTITY_PLANES.md` + `OKTA_CLIENTID_CATALOG.md` + `ARGO_SERVICE_TAXONOMY.md` + `OL_ZONE_ENUMERATION.md` + `CT_RETRY_DELTA.md` + `ULP_WORKFORCE_AUDIT.md` + `ACTUATOR_REVERIFY_ADDENDUM.md` (footnote) |
| G7 | `EPIC_FAB_CREDENTIAL_SURFACE.md` (new) | `FAB_DNS_DEAD_REPORT.md` + `FAB_LIVE12_AUTH_INVENTORY.md` + `FAB_WS_CORS_PROBE.md` + `CREDENTIALDIRECTORY_FINGERPRINT.md` + `CREDENTIAL_SIBLING_FINGERPRINT.md` + `ACCREDIBLE_FAVICON_PIVOT.md` |

Deleted outright as meta-scaffolding duplicating root `README.md` /
`docs/README.md` / `CONTRIBUTORS.md`: `EAC_HANDBOOK_HONEST_GAPS.md`,
`EAC_HANDBOOK_MASTER_INDEX.md`, `EAC_RESEARCH_ARC.md`.

`research/README.md` rewritten with the 21-file table grouped by
subject.

### New top-level files

- `SECURITY.md` — disclosure policy + scope (in / out of scope).
- `TOOLS.md` — reproducibility manifest (exact versions of every
  tool the corpus was produced with).
- `docs/VERIFY.md` — standing procedure for re-deriving any claim in
  the repo from the shipped sample + the tool versions in `TOOLS.md`.

### Writing-voice + path scrub

Second-pass redactor applied across staging tree excluding `corpus/`
and `original/`. Patterns removed: private-sequence scaffolding in
YAML front-matter, informal persona dialogue in dossier openers /
closers, private task-tracker identifiers, and absolute Windows
paths pointing at the researcher's local machine. Where a path was
load-bearing (a script or an artifact the document depended on),
the absolute path was rewritten to a repo-relative path and the
artifact was moved into the repo under `research/_scripts/`. Final
check across staging tree (minus `corpus/` and `original/`): zero
remaining matches against the full private-identifier rule set.

The `*.txt` teardown companion (`FORTNITE_EAC_RESEARCH_FINAL.txt`,
~325 KB) was re-scanned under the same rules; no live matches were
found.

### Authorship

`CONTRIBUTORS.md` is a single-author block (handle `jhon2f`) with a
review-credit paragraph pointing at the UnknownCheats threads the
reversal cites and a short contribution procedure. `CITATION.cff` uses
the same single-author shape.

### Audit telemetry

| Metric | Value |
|---|---:|
| Audit date | 2026-12-08 |
| Files merged | 20 |
| Files deleted | 5 (3 meta + `TLS_PIN_HARNESS.md` superseded + `01_reading_order.md`) |
| Files newly created | 17 (8 `docs/` promotes + 6 `research/` consolidation targets + 3 top-level files `SECURITY.md`, `TOOLS.md`, `docs/VERIFY.md`) |
| Cross-link retargets | ≈ 70 across `README.md`, `docs/`, `pocs/`, `external_research/`, `research/` |
| Persona leak matches after pass | 0 across non-`corpus/` tree |
| OPSEC blacklist leak matches | 0 across non-`corpus/` tree |
