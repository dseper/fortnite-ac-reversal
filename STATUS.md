# Claim status matrix

**Purpose.** One central table showing where every substantive technical
claim in this repo sits on the evidence spectrum. The statuses are:

| Status | Meaning |
|-|-|
| `VERIFIED` | Directly observed in the pinned binary (PE walk, byte-level string scan, section-table confirmation, hash match). Reproducible from the shipped sample via the recipe in `docs/VERIFY.md`. |
| `PARTIAL` | Some aspect (export, offset, string, hash) is verified; semantic claim beyond that is reconstructed. |
| `RECONSTRUCTED` | Not directly observed; inferred from disassembly + prior public RE + behavioural shape. |
| `INFERRED` | Inferred from behaviour, surrounding code, or structural analogy. No direct byte anchor. |
| `COMMUNITY` | Carried over from prior community notes / UC threads / external dossiers. Not independently re-verified. |
| `UNRESOLVED` | Evidence-insufficient as of this audit. Flagged for a future pass. |
| `SUPERSEDED` | Claim appears in older text; a newer document corrects or retracts it. |
| `WAITING` | Verification is blocked on an artifact that isn't in the repo's corpus (missing `pbrules.bin`, no live capture, etc.). |

**Scope.** This is not a list of every line of text in the repo; it is a
list of the load-bearing claims that reviewers have flagged, or that
the author knows should not be propagated as fact without seeing this
table. If you find a claim elsewhere that is not here but reads as more
certain than the evidence supports, flag it — the omission is a bug.

**Last pin.** **2026-12-09** (Dec-7 EAC update — static byte-diff pass against
the new sample; see `docs/64_dec_2026_update_delta.md`). Prior pin
2026-12-08 (documentation consolidation + review rounds 1-5). Last
fresh technical audit against the Nov-17 PE sample: 2026-12-05 (every
`docs/` top-of-file "Last audit" date pins that).

**Current sample set (Dec 7 2026 build; service EXE separately pinned
Nov 23 2026 — two-stage release).** Driver TDS `0x6B16DF11` =
2026-12-07 07:05:53 UTC; a.dll TDS `0x6B16EC65` = 2026-12-07
08:05:57 UTC; b.dll TDS `0x6B16EC05` = 2026-12-07 08:04:21 UTC;
service EXE TDS `0x6B03D856` = 2026-11-23 06:08:22 UTC (version 1.6.0).
SHA-256 prefixes: driver `3a2527b3…`, a.dll `6f8514ad…`, b.dll
`f4a01cb1…`, service `8f4a4434…`. Full per-binary deltas in
`docs/64_dec_2026_update_delta.md`.

---

## A. Binaries and pins

| Claim | Status | Anchor / why |
|-|-|-|
| `EasyAntiCheat_EOS.sys` PE `TimeDateStamp = 0x6B16DF11` = **2026-12-07 07:05:53 UTC** (Dec pin) | VERIFIED | PE header; SHA-256 prefix `3a2527b3…`; size 46,965,920 B. Dec-7 EAC update per `docs/64`. |
| `EasyAntiCheat_EOS.sys` PE TDS `0x6AFBE7DD` = 2026-11-17 05:36:29 UTC (legacy Nov pin) | SUPERSEDED | Prior sample; SHA-256 prefix `3eabcfe9…`; size 46,171,808 B. Retained for Nov → Dec delta cross-reference only. |
| `a.dll` PE TDS `0x6B16EC65` = 2026-12-07 08:05:57 UTC (Dec pin) | VERIFIED | PE header; size 37,152,184 B; SHA prefix `6f8514ad…`. |
| `a.dll` PE TDS 2026-11-17 13:34:50 UTC (legacy Nov pin) | SUPERSEDED | Prior sample; SHA prefix `28b0756d…`. |
| `b.dll` PE TDS `0x6B16EC05` = 2026-12-07 08:04:21 UTC (Dec pin) | VERIFIED | PE header; size 24,872,960 B; SHA prefix `f4a01cb1…`. |
| `b.dll` PE TDS 2026-11-17 13:40:14 UTC (legacy Nov pin) | SUPERSEDED | Prior sample; SHA prefix `c4d06ee4…`. |
| Service EXE PE TDS `0x6B03D856` = 2026-11-23 06:08:22 UTC (Dec pin, two-stage release) | VERIFIED | PE header; size 1,043,896 B; SHA prefix `8f4a4434…`; **version 1.6.0**; embedded build string `Nov 23 2026 06:08:10`. Shipped ~2 weeks before the driver/a.dll/b.dll Dec-7 drop. |
| Service EXE SHA-256 prefix `0bbe6d48...` (legacy Sep pin) | SUPERSEDED | Prior Sep-9 build; version 1.5.9. Was previously `UNRESOLVED` for re-anchor against the Nov-17 sample; the Nov sample never got a re-anchor because the Dec drop superseded it. |
| `a.dll` export RVAs (Dec pin: `a=0xCCCAA`, `b=0xCCD15`, `c=0xCCD49`, `d=0x4D9AA`, `e=0xCCD86`) | PARTIAL | Export *table* shape + ordinals byte-verified from PE walk on the Dec sample; individual function *roles* inferred from RVA clustering + prior public RE. See `pocs/eac-launcher-wrapper/README.md`. |
| `a.dll` export RVAs (legacy Nov pin: `a=0xC7837`, `b=0xC7892`, `c=0xC78C1`, `d=0x2DDB2`, `e=0xC78F3`) | SUPERSEDED | Rotated in Dec drop. |
| `b.dll` 5 NONAME ordinals at `@1..5` (Dec pin: ord1 `0x13AB2E`, ord2 `0x2483C0`, ord3 `0x325060`, ord4 `0x13A97C`, ord5 `0x308510`) | PARTIAL | Export table + ordinals byte-verified from PE walk on the Dec sample; ordinal shape structurally stable since Feb 2026. Function semantics not byte-verified. |
| `b.dll` 5 NONAME ordinals (legacy Nov pin: ord1 `0x4FEA3`, ord2 `0x22DE30`, ord3 `0x30A0E0`, ord4 `0x4FCE2`, ord5 `0x2F2760`) | SUPERSEDED | Rotated in Dec drop. |
| Fortnite Release 44.00 current / 43.11 legacy | VERIFIED (current) / COMMUNITY (legacy) | `README.md` "Current-build anchors" pins 44.00; 43.11 appears in `HKCU GPUAnalytics` captures from the prior reversal cycle, retained for cross-reference only. |

## B. Driver internals

| Claim | Status | Anchor / why |
|-|-|-|
| Driver entry-point RVA (Dec pin: `0x2A37F8`) | VERIFIED | PE header optional-header `AddressOfEntryPoint`. |
| Driver entry-point RVA (legacy Nov pin: `0x27C438`) | SUPERSEDED | Rotated in Dec drop. |
| Driver section table **8** (Dec pin) | VERIFIED | One small unnamed section (31,744 B raw) removed from the Nov pin's 9. |
| Driver section table **9** (legacy Nov pin) | SUPERSEDED | — |
| Driver `.pdata` 5,546 RUNTIME_FUNCTIONs (Dec pin) | VERIFIED | −86 vs Nov pin despite `.text` growth. See `docs/64` §5. |
| 12,056 driver VMENTER sites (Nov pin) | SUPERSEDED (new count pending) | Not re-run against the Dec driver in this static pass; follow-up listed in `docs/64` §12. |
| 18,844 total VMENTER sites (Nov pin, cross-binary) | SUPERSEDED (new count pending) | Not re-run. |
| 15 IOCTL codes `0x22E007..0x22E06B` | VERIFIED (Nov pin) / UNRESOLVED (Dec pin) | Byte-walked on Nov sample. Dec static scan had zero aligned-dword hits (codes computed inside VM); 3 unaligned candidates `0x22E0C3`, `0x22E0DB`, `0x22E0F3` above the Nov max — not statically confirmable. Dynamic re-anchor needed. |
| **Handler shapes** for all 15 IOCTLs | PARTIAL (2 of 15 resolved) | Only 2 handler bodies are resolved on either sample. Pending live kernel debugging. See `docs/27_ioctl_handlers_full_walk.md`. |
| RSA SPKI OID anchor at driver file offset `0x2C035B6` (Nov pin) | PARTIAL / UNRESOLVED (Nov) / UNRESOLVED (Dec, rotated) | Nov-pin unresolved per `FORTNITE_EAC_COMPLETE.md` §24.4 note (Authenticode-directory overlap). Dec-pin offset almost certainly different; not re-anchored in this pass. |
| secp256r1 OID at `0x303F8E` (Nov pin) | COMMUNITY / SUPERSEDED (Dec) | Dec-pin offset not re-derived. |
| 45-tag module manifest offset (Dec pin: `0x334AE0`) | VERIFIED | Tag list byte-identical to Nov; file offset moved. See `docs/64` §4. |
| 45-tag module manifest offset (legacy Nov pin: `0x303530`) | SUPERSEDED | Moved in Dec drop. |
| **Hash-dispatch finalizer constant (Dec pin: `0xE56C1A3F52D83A47`)** — custom, non-canonical | VERIFIED | 1,200 driver `.text` sites; **new user-mode surface: 561 sites in a.dll, 2,002 in b.dll**. See `docs/64` §3. |
| MurmurHash3 fmix64 M1 constant `0xFF51AFD7ED558CCD` (legacy Nov pin) | SUPERSEDED | Zero residual occurrences in the Dec driver — clean rotation, not coexistence. |
| splitmix64 32-bit golden `0x9E3779B1` in b.dll | VERIFIED (both pins) | ×160 occurrences in b.dll, invariant across Nov → Dec. |
| splitmix64 64-bit golden `0x9E3779B97F4A7C15` in driver | PARTIAL | 1→2 occurrences Nov → Dec; not the primary dispatch primitive. |

## C. Private PKI

| Claim | Status | Anchor / why |
|-|-|-|
| `Anti-Cheat Integrity Intermediate CA1` embedded at `a.dll:0xf4d50` and `b.dll:0x2f46c0` | VERIFIED | Byte-identical cert blob; 1,511 bytes DER; serial prefix `f57160a5190e5908`; `sha256WithRSAEncryption`. |
| `Anti-Cheat Integrity Intermediate CA10` as a separate intermediate | UNRESOLVED | May be a second ASN.1-adjacency artifact of the same class as the retracted "CA11" (the byte after `CA1` can be `0x30`, a SEQUENCE marker that some dumpers render as a trailing `0`). Carried over from upstream analysis as probable but not byte-anchored. Verification plan: hex-level re-dump of the embedded cert's issuer field. See `FORTNITE_EAC_COMPLETE.md` §14. |
| `Anti-Cheat Integrity CA11` as a root CN | SUPERSEDED | ASN.1 adjacency artifact; canonical CN is `Anti-Cheat Integrity Intermediate CA1`. See `docs/00_glossary.md`, `docs/19_driver_signature_and_cert_chain.md`, `FORTNITE_EAC_COMPLETE.md` §14. |
| Root CN (exact string) | UNRESOLVED | Hash-pinned; not shipped as a full cert. Exact CN currently believed to be `Anti-Cheat Integrity CA` but not byte-anchored. |
| `EasyAntiCheat Oy` + `Epic Games Inc.` co-signer confusion | UNRESOLVED | Master dossier presents the signer and certificate subject in a confusing way. Signer / issuer / publisher / timestamp-authority roles need to be separated. Flagged in round 5. |

## D. Crypto primitives

| Claim | Status | Anchor / why |
|-|-|-|
| AES primitives in agent DLL (SHA-256 K @ `0x1800f69c0`, SHA-512 K @ `0x1800f9110`, SHA-1 NI @ `0x1800a2400`, CRC32C @ `0x1800f6d00`, TLS 1.2 PRF labels, RFC 3526 DH-2048 prime) | VERIFIED | Byte-level scan, cycle 2 G014. |
| AEAD mode = GCM | RECONSTRUCTED | AES primitives byte-present; mode strings present in agent DLL. The decryptor sits behind VMP at `a.dll + 0x18221a000` and the mode cannot be pinned statically. "GCM" carried forward from prior community notes. |
| ChaCha20 / Poly1305 / Ed25519 | SUPERSEDED (as NOT PRESENT) | 0 OIDs across all binaries (cycle 2 crypto scan). Earlier claims that ChaCha20-Poly1305 was used or that signatures were Ed25519 are refuted. |
| RSA (12 pubkey OIDs in driver `.rdata`, first at `0x2C035B6`) | PARTIAL | OID count + first-offset carried over from prior community notes. See the §24.4 note about Authenticode-directory overlap. |
| SELF_CHECK uses RSA signing | PARTIAL | The signing-path is RSA-shaped from the byte-anchored primitives, but the full SELF_CHECK chain is protected and the static corpus cannot confirm or disprove the end-to-end RSA interpretation. Keep provisional. |

## E. IPC

| Claim | Status | Anchor / why |
|-|-|-|
| Primary IPC channel: `DeviceIoControl` on `\Device\EasyAntiCheat_EOS` with 15 IOCTLs | VERIFIED | Device object + IOCTL inventory byte-walked; `0x22E043` dispatch shape is byte-proven (cycle 1 G010). |
| Named-pipe channel exists as a legacy / fallback | UNRESOLVED | Three competing pipe names across the corpus (`\\.\pipe\EasyAntiCheat_EOS`, `\\.\pipe\EasyAntiCheat_<session-guid>`, `\\.\pipe\EOS_EAC_<session>`); the authoritative name for the current Nov-2026 build is not byte-anchored. See `docs/VERIFY.md` §3 and `docs/62_protocol_recreation.md` Part 3. |
| Pipe frame grammar (`EACP` magic, 16-bit opcode + flags, CRC32) | RECONSTRUCTED | Carried over from prior community notes; not byte-anchored against the current build. |
| Service-emulator wire format (four 32-bit fields: length, sequence, opcode, flags) | INFERRED (synthetic) | The service emulator implements a **different** wire format than the one `docs/56` describes. It is a protocol mock to run tests against, not a faithful reconstruction. |
| 3 named events + 64 KB shared memory | VERIFIED (surface) / RECONSTRUCTED (header) | The 3 event names and the mapping name are byte-anchored. The shared-memory header layout is reconstructed, not byte-verified (docs/62 §3.4). |
| `REMOTE_MODULE_LOAD` opcode transport | UNRESOLVED | Shape modelled; delivery surface (pipe vs. IOCTL vs. CDN pull) not byte-anchored. |

## F. Configuration files

| Claim | Status | Anchor / why |
|-|-|-|
| `pbrules.bin` / `rules.bin` file layout (header, magic, section-tag list) | WAITING | The file itself is **not present** in the extracted artifact set. Layout is reconstructed from the shipped PEs' crypto primitives + prior community notes. See `docs/57_rules_bin_format.md`. |
| `EACRULES2026` HKDF `info` string | WAITING | Reconstruction; not byte-anchored against a real `pbrules.bin`. |
| `game.bin` per-game hash catalogue | PARTIAL | String match for `game.bin` + the catalogue-signer OID is byte-anchored; file layout is reconstructed. |
| On-disk `corpus/binaries/eac_config/base.bin` integrity catalogue (magic `EAC\0`, version **5.0**, **162 files**) | VERIFIED | Epic Anti-Cheat Integrity Tool v3.0.1 (`EOS_AntiCheatTools-win32-x64-2.4.2.zip` from the EAC-site SDK v1.20.1.2 package) `list` decodes it with no key/cert/TPM material and prints all 162 paths. Manifest: `corpus/binaries/eac_config/base.bin.manifest.txt`; see `docs/62` Part 14, `EOS_SDK_1_20_1_2_VENDOR_BASELINE.md` §11. Supersedes the "sealed, TPM/b.dll only" note in `EAC_SERVER_PROTOCOL.md` §4.5. |
| `base.cer` role | VERIFIED | Catalogue signing certificate: tool `-incert` default `base_public.cer`; error `CertificateCNMismatch - check ProductId`; "certificate issued from your game's hash catalogue CA". Subject `CN=prod-fn`, issuer `Anti-Cheat Integrity Intermediate CA1`. |
| `runtime.conf` contents | VERIFIED | Tool `list` output: Version 1, max active client instances 1, crash reporter N/A, game binary anti-tamper solution None. |
| Vendor SDK v1.20.1.2 header facts (result codes 12000..12011, `EOS_ACCVT_*` 0..15, `ClientSystemConfig` bits, `PersistentSetting`, `AuthenticationTimeout` 40..120, `RegisterTimeoutSeconds` 10..120, 512-byte message caps, `PEER_SELF = -1`, `bIsServer` flag, API versions) | VERIFIED (header) | Vendor headers in `EOS-SDK-61032899-Release-v1.20.1.2.zip`; stock DLL 1.20.1.2 shares all 55 AC export names + slots with Fortnite's. See `research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md`. |

## G. Telemetry and scanners

| Claim | Status | Anchor / why |
|-|-|-|
| Telemetry endpoint host `api.epicgames.dev` | VERIFIED (surface) | String match + static TLS pin walk; HTTP-level path semantics not byte-anchored. |
| HTTPS over Schannel; TLS 1.2 RSA-only cipher-suite allowlist | VERIFIED | Static libcurl + Schannel confirmed in cycle 2 crypto scan. |
| Theia telemetry semantics; flag-ID groupings; "event name → ban cause" causal claims | COMMUNITY | Presence of a telemetry string in a binary does not prove what the backend does with it. Keep as observed event names only; do not state that a particular event causes a ban or account review. |
| New Linux/Proton telemetry keys in service 1.6.0: `AntiCheat.Info.LinuxLaunchCompatInfo`, `AntiCheat.Info.LinuxPlatformRequirement` | VERIFIED (presence) / COMMUNITY (semantics) | Strings byte-present in the Dec-pin service EXE `.rdata`. Send path + backend handling unverified. See `docs/64` §8. |
| 25 (byte-confirmed) + 5 (inferred) ErrRpt_* registry values = 30 | PARTIAL | See `FORTNITE_EAC_COMPLETE.md` §4.5 — Info02..06 are inferred from a contiguous crash-frame-index assumption, not direct string-scan hits. |

## H. Fortnite-side integrity surface

| Claim | Status | Anchor / why |
|-|-|-|
| Page-encryption / 500-page-cap exception-dispatcher behaviour | COMMUNITY | Observed in community reports from prior cycles. Not re-verified against the current Nov-2026 FortniteClient build. |
| Mid-game ban (fast-drop vs. delayed-queue) behaviour | COMMUNITY | Same as above. |
| `IOnlineAntiCheatCommon` / `IAntiCheatModularFeature` UE5 interfaces | COMMUNITY | Carried over from prior notes; not re-anchored. |

## I. Kernel surface (blinder PoCs lean on these)

| Claim | Status | Anchor / why |
|-|-|-|
| `ObRegisterCallbacks` altitude `395000` | UNRESOLVED | Legacy community value; not corroborated by the latest live sweep. Keep flagged as unverified across all docs that reference it. |
| `PiDDBCacheTable`, `MiLocateVad`, `MmUnloadedDrivers` byte patterns (in `pocs/eac-blinder-integrated/blinder.h`) | COMMUNITY | Lifted from older community references; not rechecked against the Nov-2026 Windows kernel. Loading a stale pattern is a bugcheck route. See the banner at the top of `pocs/eac-blinder-integrated/README.md`. |
| ETW-TI provider GUID | VERIFIED | From `docs/02` Part 6. |

## J. OPSEC / provenance

| Claim | Status | Notes |
|-|-|-|
| Whole-repo identifier scan clean | PARTIAL | Published-doc + PoC surface: clean against the author's custom blacklist. `corpus/` + `original/`: redacted separately with a 500 KB per-file cap; files over the cap were skipped to keep memory bounded. See `CHANGELOG.md` → "Scope limitation (acknowledged 2026-12-08, review rounds 3 + 4)". |
| Custom redactor rule file publicly reproducible | NOT REPRODUCIBLE | The rule file contains the literal blacklist tokens and is held outside the repository. Readers can reproduce coverage of the usual high-entropy secret classes via TruffleHog / Gitleaks / detect-secrets; the project-specific identifier classes can be verified via placeholder-presence grep. |
| Third-party `eos.json` credential block in `corpus/eacemu/` | UNRESOLVED | `client_secret` + `server_client_secret` retained verbatim because the bundle was publicly circulated and reportedly Epic-matchmaker-rejected. Credential-validity has not been independently established; redaction plan is in `docs/THIRD_PARTY.md`. |
| CONTRIBUTORS list | SUPERSEDED (10-handle fiction → single-author) | Prior 10-handle contributor list was invented; now replaced with a single author. Readers should not mistake citations to public discussions for independent technical review. |
| Historical `corpus/_prior_repo_clone/` | WAITING | Older snapshot retained verbatim. A clean current working tree does not automatically mean that subtree is clean; separate review deferred. |

## K. Build + runtime

| Claim | Status | Notes |
|-|-|-|
| Every PoC compiles with MSVC 14.51.36231 (VS 2026) + WDK 10.0.26100.0 | PARTIAL | Compile hashes recorded in `corpus/_manifests/POC_BUILD_VERIFY.md`. The hashes depend on MSVC version + CRT ABI + linker flags; another builder with the same toolchain should get the same hashes. **Successful compile does not demonstrate**: correct runtime behaviour, ABI compatibility with a live EAC peer, successful driver load, safe unload, Fortnite integration. |
| End-to-end runtime integration (emulator ↔ real Fortnite / blinder ↔ real EAC) | NOT TESTED PUBLICLY | No reproducible runtime-integration evidence shipped in this repo. If you run the PoCs on a host you control and get runtime failures, those are discovery; don't read compile success as integration success. |

---

## L. Known-open items (self-admitted; reviewer round 5 wants these explicit)

The CHANGELOG lists these as open. They remain open. Do not read a documentation update elsewhere in the repo as closing one of them unless the row above moves to `VERIFIED`.

**New opens from the Dec-7 drop** (added 2026-12-09, see `docs/64`):

11. **VMENTER census for the Dec-7 driver.** Old 12,056 figure was byte-anchored against the Nov-17 sample; the Dec driver added +24 M1-constant sites and changed VMP region sizes. Not re-run statically. Needs NoVmp/Unicorn chain tooling.
12. **Dispatcher base + K3 formula re-derivation** from the new VMP entry stub at driver RVA `0x2A37F8`. The Nov formula `next = K3 + K1 + VIP + 0x140003dc3` is unverified for the Dec sample.
13. **Hash-dispatch catalog re-emission** for `0xE56C1A3F52D83A47` across all three major binaries (1,200 driver + 561 a.dll + 2,002 b.dll sites). The Nov catalog `EAC_HASH_DISPATCH_CATALOG.md` is stale. The user-mode extension (dispatch now protects user-mode scanners too) is a genuinely new research surface.
14. **b.dll syscall-stub re-census** with the corpus's actual stub-prologue pattern (not the naive `B8 imm32; 0F 05; C3` regex). Nov figure: 106 stubs; Dec raw `0F 05` count rose 265 → 274.
15. **`.pdata` −86 in driver vs +299 in b.dll** — strong signal of code migration from kernel to agent. Function-level diff worth a dedicated pass.
16. **Linux/Proton telemetry send paths** — trace `AntiCheat.Info.LinuxLaunchCompatInfo` + `AntiCheat.Info.LinuxPlatformRequirement` in service 1.6.0 `.rdata` through the serializer into HTTPS transport; map the new event schema.
17. **IOCTL set re-anchor for the Dec driver.** 3 unaligned candidates `0x22E0C3`, `0x22E0DB`, `0x22E0F3` above the Nov max; expected random-noise hits for a 46 MB blob are 2–3. Not statically confirmable; dynamic capture required.

**Legacy opens** (carried forward from prior rounds):

1. ~~Current `a.dll` / `b.dll` export/ordinal RVA re-anchoring~~ — **closed for Dec-7 sample** (new RVAs byte-verified in `docs/64` §6, §7). The Nov-17 RVA re-anchor was skipped because the Nov sample was superseded.
2. Driver `.rdata` RSA / secp256r1 / module-manifest offsets (rows B.6, B.7, B.8).
3. `pbrules.bin` / `game.bin` layout and the `EACRULES2026` info string (rows F.1, F.2, F.3).
4. Historical named-pipe framing (row E.3).
5. Fortnite-side exception-dispatcher / page-encryption / mid-game-ban observations (rows H.1, H.2).
6. Current `ObRegisterCallbacks` altitude (row I.1).
7. 13 of the 15 IOCTL handler shapes (row B.4).
8. CA10 certificate-chain entry (row C.2).
9. Service EXE SHA-256 (row A.4).
10. Defensive-research framing vs. offensive-evasion C sources — reconciled in `SECURITY.md` (review round 5); keep this row open until the next reviewer agrees the reconciliation holds.

---

## M. Do not read as closed

These are the specific phrases that should **never** appear in this repo unqualified, because they overstate the evidence:

- "Full-stack byte-verified" → use "byte-verified for the structural anchors in the table above; reconstructed / unresolved everywhere else".
- "Faithful service-protocol emulator" → use "protocol mock with synthetic wire format".
- "Full installation" (for `cli_install`) → use "registry skeleton seed; step 7 of 7 only".
- "Complete uninstall" → use "registry skeleton removal; SCM services and dropped binaries are untouched".
- "Finished blinder" → use "scaffolding + infrastructure; load-bearing policy TODOs remain".
- "Reproducible from the shipped sample" (for pipe-protocol claims) → use "reconstructed; no live tracer is shipped".
