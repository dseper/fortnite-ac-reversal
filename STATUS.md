# Claim status matrix

Statuses used across the repo:

| Status | Meaning |
|-|-|
| `VERIFIED` | Directly observed in the pinned binary (PE walk, byte-level string scan, section-table confirmation, hash match) or in vendor headers/tools. Reproducible via `docs/VERIFY.md`. |
| `PARTIAL` | Some aspect (export, offset, string, hash) is verified; semantics beyond that are reconstructed. |
| `RECONSTRUCTED` | Inferred from disassembly + prior public RE + behaviour. |
| `INFERRED` | Inferred from behaviour or structural analogy. No direct anchor. |
| `COMMUNITY` | Carried over from community notes; not independently re-verified. |
| `UNRESOLVED` | Insufficient evidence; open. |
| `SUPERSEDED` | Corrected or rotated by a newer build/pass. |
| `WAITING` | Blocked on an artifact not present in the corpus. |

**Last pin:** 2026-12-14 (EOS SDK v1.20.1.2 vendor baseline added; Dec-7 EAC pin unchanged).
**Dec-7 drop (two-stage):** driver TDS `0x6B16DF11` (2026-12-07 07:05:53 UTC),
`a.dll` TDS `0x6B16EC65` (2026-12-07 08:05:57 UTC), `b.dll` TDS `0x6B16EC05`
(2026-12-07 08:04:21 UTC), service EXE TDS `0x6B03D856` (2026-11-23
06:08:22 UTC, version 1.6.0). Full deltas: `docs/64_dec_2026_update_delta.md`.

---

## A. Binaries and pins

| Claim | Status | Anchor |
|-|-|-|
| `EasyAntiCheat_EOS.sys` TDS `0x6B16DF11`, 46,965,920 B, SHA prefix `3a2527b3...` | VERIFIED | PE header (Dec pin). |
| `EasyAntiCheat_EOS.sys` TDS `0x6AFBE7DD`, 46,171,808 B, SHA prefix `3eabcfe9...` | SUPERSEDED | Nov pin, kept for delta reference. |
| `a.dll` TDS `0x6B16EC65`, 37,152,184 B, SHA prefix `6f8514ad...` | VERIFIED | Dec pin. |
| `a.dll` TDS 2026-11-17 13:34:50 UTC, SHA prefix `28b0756d...` | SUPERSEDED | Nov pin. |
| `b.dll` TDS `0x6B16EC05`, 24,872,960 B, SHA prefix `f4a01cb1...` | VERIFIED | Dec pin. |
| `b.dll` TDS 2026-11-17 13:40:14 UTC, SHA prefix `c4d06ee4...` | SUPERSEDED | Nov pin. |
| Service EXE TDS `0x6B03D856`, 1,043,896 B, SHA prefix `8f4a4434...`, version 1.6.0, build string `Nov 23 2026 06:08:10` | VERIFIED | Dec pin. |
| Service EXE SHA prefix `0bbe6d48...`, version 1.5.9 | SUPERSEDED | Equals the stock `EasyAntiCheat_EOS_Setup.exe` shipped in the EAC-site SDK package (`research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md` §11.4). |
| `a.dll` export RVAs Dec pin: `a=0xCCCAA`, `b=0xCCD15`, `c=0xCCD49`, `d=0x4D9AA`, `e=0xCCD86` | PARTIAL | Table shape + ordinals verified; function roles inferred. |
| `a.dll` export RVAs Nov pin: `a=0xC7837`, `b=0xC7892`, `c=0xC78C1`, `d=0x2DDB2`, `e=0xC78F3` | SUPERSEDED | Rotated in Dec drop. |
| `b.dll` 5 NONAME ordinals Dec pin: `0x13AB2E`, `0x2483C0`, `0x325060`, `0x13A97C`, `0x308510` | PARTIAL | Export table verified; semantics not. |
| `b.dll` 5 NONAME ordinals Nov pin: `0x4FEA3`, `0x22DE30`, `0x30A0E0`, `0x4FCE2`, `0x2F2760` | SUPERSEDED | Rotated in Dec drop. |
| Fortnite Release 44.00 (CL 61084164) | VERIFIED | Current client pin. |

## B. Driver internals

| Claim | Status | Anchor |
|-|-|-|
| Driver entry RVA Dec pin `0x2A37F8` | VERIFIED | PE optional header. |
| Driver entry RVA Nov pin `0x27C438` | SUPERSEDED | Rotated. |
| Driver section table **8** (Dec) | VERIFIED | One 31,744 B unnamed section removed vs Nov's 9. |
| Driver `.pdata` 5,546 RUNTIME_FUNCTIONs (Dec) | VERIFIED | -86 vs Nov. |
| 12,056 driver / 18,844 cross-binary VMENTER sites (Nov) | SUPERSEDED | Dec census not yet run. |
| 15 IOCTL codes `0x22E007..0x22E06B` | VERIFIED (Nov) / UNRESOLVED (Dec) | Byte-walked on Nov; Dec static scan zero aligned hits (codes computed in VM); candidates `0x22E0C3`, `0x22E0DB`, `0x22E0F3` unconfirmed. |
| Handler shapes for the 15 IOCTLs | PARTIAL (2 of 15) | Only 2 bodies resolved. |
| RSA SPKI OID anchor `0x2C035B6` (Nov) | UNRESOLVED | Not re-anchored for Dec. |
| secp256r1 OID `0x303F8E` (Nov) | SUPERSEDED | Dec offset not re-derived. |
| 45-tag module manifest offset Dec `0x334AE0` | VERIFIED | Tag list identical to Nov. |
| 45-tag manifest offset Nov `0x303530` | SUPERSEDED | Moved. |
| Hash-dispatch finalizer constant Dec `0xE56C1A3F52D83A47` | VERIFIED | 1,200 driver sites; 561 `a.dll`; 2,002 `b.dll`. |
| MurmurHash3 M1 `0xFF51AFD7ED558CCD` (Nov) | SUPERSEDED | Zero occurrences in Dec driver. |
| splitmix64 32-bit golden `0x9E3779B1` in `b.dll` | VERIFIED | x160 both pins. |
| splitmix64 64-bit golden `0x9E3779B97F4A7C15` in driver | PARTIAL | 1 to 2 occurrences Nov to Dec. |

## C. Private PKI

| Claim | Status | Anchor |
|-|-|-|
| `Anti-Cheat Integrity Intermediate CA1` at `a.dll:0xf4d50`, `b.dll:0x2f46c0` | VERIFIED | Byte-identical 1,511 B DER; serial prefix `f57160a5190e5908`; `sha256WithRSAEncryption`. |
| CA templates `Anti-Cheat Integrity Intermediate CA1` + `Anti-Cheat Integrity CA1` | VERIFIED | Also literal in Epic's `anticheat_integritytool.exe` v3.0.1 (`EOS_SDK_1_20_1_2_VENDOR_BASELINE.md` §11.1). |
| `Anti-Cheat Integrity CA10` as separate intermediate | UNRESOLVED | Likely the same ASN.1 adjacency artifact as `CA11` (`0x30` = SEQUENCE tag). |
| `Anti-Cheat Integrity CA11` as root CN | SUPERSEDED | Adjacency artifact; real CN is `Anti-Cheat Integrity Intermediate CA1`. |
| Exact root CN string | UNRESOLVED | Believed `Anti-Cheat Integrity CA`, not byte-anchored as full cert. |
| `EasyAntiCheat Oy` vs `Epic Games Inc.` signer roles | UNRESOLVED | Signer/issuer/publisher/TSA roles need separating in the master dossier. |

## D. Crypto primitives

| Claim | Status | Anchor |
|-|-|-|
| AES primitives in agent DLL (SHA-256 K `0x1800f69c0`, SHA-512 K `0x1800f9110`, SHA-1 NI `0x1800a2400`, CRC32C `0x1800f6d00`, TLS 1.2 PRF labels, RFC 3526 DH-2048 prime) | VERIFIED | Byte scan. |
| AEAD mode = GCM | RECONSTRUCTED | Mode strings in agent; decryptor behind VMP at `a.dll + 0x18221a000`. |
| ChaCha20 / Poly1305 / Ed25519 | SUPERSEDED (NOT PRESENT) | 0 OIDs across binaries. |
| RSA (12 pubkey OIDs in driver `.rdata`, first at `0x2C035B6`) | PARTIAL | Carried from prior notes. |
| SELF_CHECK uses RSA signing | PARTIAL | Signing path RSA-shaped; chain protected. |

## E. IPC

| Claim | Status | Anchor |
|-|-|-|
| Primary IPC: `DeviceIoControl` on `\Device\EasyAntiCheat_EOS`, 15 IOCTLs | VERIFIED | Device object + IOCTL inventory; `0x22E043` dispatch byte-proven. |
| Named-pipe channel (legacy/fallback) | UNRESOLVED | Three pipe-name variants across corpus; none byte-anchored. |
| Pipe frame grammar (`EACP` magic, 16-bit opcode + flags, CRC32) | RECONSTRUCTED | From prior notes. |
| Service-emulator wire format — EACP model implemented (docs/56): magic + opcode + flags + len + CRC32C, HELLO/WELCOME/AUTH/AUTH_OK/CONFIG handshake | RECONSTRUCTED (model, not byte-anchored) | `pocs/eac-service-emu` (handshake verified end-to-end); legacy 16-byte echo kept for compat. The real build's pipe framing/opcodes stay UNRESOLVED. |
| 3 named events (manual-reset) + 96 MiB shared memory (`0x6000000`) | VERIFIED (surface + size) / RECONSTRUCTED (header) | Names + `CreateFileMappingW` size byte-anchored (corpus Stage 58/68, svc `0x00424412`); header layout reconstructed (`'EACS'` model magic; real adll gate is seed-dependent `0x9B9BDCD5` at `0x18009beef`). |
| `REMOTE_MODULE_LOAD` opcode transport | UNRESOLVED | Delivery surface not byte-anchored. |

## F. Configuration files

| Claim | Status | Anchor |
|-|-|-|
| `pbrules.bin` / `rules.bin` layout, magic, section tags | WAITING | File not in corpus; layout reconstructed. |
| `EACRULES2026` HKDF info string | WAITING | Reconstruction. |
| `game.bin` per-game hash catalogue | PARTIAL | String + signer OID anchored; layout reconstructed. |
| On-disk `corpus/binaries/eac_config/base.bin` (magic `EAC\0`, catalogue version 5.0, 162 files) | VERIFIED | Epic Anti-Cheat Integrity Tool v3.0.1 `list` decodes it without key/cert/TPM; manifest at `corpus/binaries/eac_config/base.bin.manifest.txt`; `docs/62` Part 14. |
| `base.cer` role | VERIFIED | Catalogue signing cert: tool `-incert` default `base_public.cer`; "certificate issued from your game's hash catalogue CA". Subject `CN=prod-fn`, issuer `Anti-Cheat Integrity Intermediate CA1`. |
| `runtime.conf` contents | VERIFIED | Tool `list`: Version 1; max active client instances 1; crash reporter N/A; game binary anti-tamper solution None. |
| Vendor SDK v1.20.1.2 header facts (result codes 12000..12011, `EOS_ACCVT_*` 0..15, `ClientSystemConfig` bits, `PersistentSetting`, `AuthenticationTimeout` 40..120, `RegisterTimeoutSeconds` 10..120, 512-byte message caps, `PEER_SELF = -1`, `bIsServer` flag, API versions) | VERIFIED (header) | `research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md`. |

## G. Telemetry and scanners

| Claim | Status | Anchor |
|-|-|-|
| Telemetry host `api.epicgames.dev` | VERIFIED (surface) | String match + TLS pin walk; HTTP path semantics not anchored. |
| HTTPS over Schannel, TLS 1.2 RSA-only cipher allowlist | VERIFIED | libcurl + Schannel scan. |
| Event-name semantics / ban-cause attribution | COMMUNITY | Presence of a telemetry string does not prove backend use. |
| New Linux/Proton keys in service 1.6.0: `AntiCheat.Info.LinuxLaunchCompatInfo`, `AntiCheat.Info.LinuxPlatformRequirement` | VERIFIED (presence) / COMMUNITY (semantics) | Strings in Dec service `.rdata`; send path unverified. |
| 25 byte-confirmed + 5 inferred `ErrRpt_*` registry values = 30 | PARTIAL | Info02..06 inferred. |

## H. Fortnite-side integrity surface

| Claim | Status | Anchor |
|-|-|-|
| Page-encryption / 500-page-cap exception-dispatcher behaviour | COMMUNITY | Not re-verified on current client. |
| Mid-game ban (fast-drop vs delayed-queue) | COMMUNITY | Same. |
| `IOnlineAntiCheatCommon` / `IAntiCheatModularFeature` interfaces | SUPERSEDED (absent in 44.10 reflected surface) | Zero hits across 2.46M fnames / 467,680 gobjects / 247,311 symbols in CL-61568780; `ModularFeature` hits are DLSS only. `docs/65` §5. |
| Fortnite 44.10 client integrity surface: unnamed trailing RX glue section (`0x1E1C6000`, 520 KB, 3,529 xrefs), EOS `EOS_AntiCheatClient_*` delay-load block (14 imports), reflected AC classes (`FortAntiCheatBlueprintLibrary`, `SBO_AntiCheatChecked`, `AntiCheatSystemConfigErrorUI`, `IsUsingBattlEye`) | VERIFIED (44.10) | `docs/65_fortnite_44_10_client_surface.md`; artifacts in `corpus/fortnite_side/44.10_CL-61568780/`. Pairing with the Dec-7 EAC pin vs this client build is UNRESOLVED (`docs/65` header). |
| EAC page-protection watch: user-mode `VirtualProtect` on exe `.rdata` vtable page → internal error `0xEAC02014`; `LdrpVectorHandlerList` audit (no VEH outside signed modules) | VERIFIED (observed, single-source) | `docs/66` §1–§2. |
| Doc 59 Part 2.5 call-stack spoof satisfiable on 44.10: 80-frame synthetic chain (in-exe return sites, simple-unwind `.pdata` pool, deltas `{0x28,0x38,0x48,0x58}`), `RtlVirtualUnwind`-validated | PARTIAL (pool independently reproduced by `pocs/stackspoof_pool/`: 136,834 eligible functions, 286,290 return sites, 6 G0 `jmp rbx` candidates; runtime walk still single-source) | `docs/66` §3; `pocs/stackspoof_pool/`. |
| Glue-section xref claims (doc 65 §2): `ProcessEvent` zero glue refs, `FName::ToString` sole active keystone | VERIFIED (independent census, 3,692 refs vs 3,529) | `pocs/glue_xref/`. |
| `FortPlayerPawn.ServerSetAimbotDetection(bool)` client RPC — sent once/session with `0` by observed internal; server semantics unknown | VERIFIED (presence+call) / UNRESOLVED (server handling) | `docs/66` §4. |

## I. Kernel surface

| Claim | Status | Anchor |
|-|-|-|
| `ObRegisterCallbacks` altitude `395000` | UNRESOLVED | Legacy community value. |
| `PiDDBCacheTable`, `MiLocateVad`, `MmUnloadedDrivers` patterns in `pocs/eac-blinder-integrated/blinder.h` | COMMUNITY | Not rechecked on Nov 2026 Windows kernel; a stale pattern is a bugcheck route. |
| ETW-TI provider GUID | VERIFIED | See `docs/12_kernel_callbacks.md`. |

## J. OPSEC / provenance

| Claim | Status | Notes |
|-|-|-|
| Whole-repo identifier scan | PARTIAL | Published docs + PoC surface scanned; `corpus/` + `original/` redacted separately with a 500 KB per-file cap. |
| Custom redactor rule file reproducible | NOT REPRODUCIBLE | Rule file holds literal blacklist tokens and stays out of the repo; use TruffleHog/Gitleaks/detect-secrets for generic secret classes. |
| Third-party `eos.json` credential block in `corpus/eacemu/` | UNRESOLVED | `client_secret` / `server_client_secret` retained from the publicly circulated bundle; validity unverified; redaction policy in `docs/THIRD_PARTY.md`. |
| `CONTRIBUTORS.md` | VERIFIED | Single author (`jhon2f`). |
| `corpus/_prior_repo_clone/` | WAITING | Older snapshot retained verbatim; not re-reviewed. |

## K. Build and runtime

| Claim | Status | Notes |
|-|-|-|
| PoCs compile with MSVC 14.51.36231 + WDK 10.0.26100.0 | PARTIAL | Compile hashes in `corpus/_manifests/POC_BUILD_VERIFY.md`. Compile success does not imply correct runtime behaviour, ABI compatibility with a live EAC peer, driver-load safety, or Fortnite integration. |
| End-to-end runtime integration (emulator <-> real Fortnite / blinder <-> real EAC) | NOT TESTED | No runtime-integration evidence shipped. |

---

## L. Open items

Dec-7 drop follow-ups (`docs/64`):

1. VMENTER census for the Dec-7 driver (old 12,056 was Nov-only).
2. Dispatcher base + K3 formula re-derivation from driver entry RVA `0x2A37F8`; Nov formula `next = K3 + K1 + VIP + 0x140003dc3` unverified for Dec.
3. Hash-dispatch catalogue re-emission for `0xE56C1A3F52D83A47` (1,200 driver + 561 `a.dll` + 2,002 `b.dll` sites).
4. `b.dll` syscall-stub re-census using the actual stub-prologue pattern (Nov: 106 stubs; Dec raw `0F 05` count 265 to 274).
5. `.pdata` -86 driver vs +299 `b.dll` function-level diff.
6. Linux/Proton telemetry send-path trace (`AntiCheat.Info.LinuxLaunchCompatInfo`, `LinuxPlatformRequirement`).
7. IOCTL set re-anchor for the Dec driver (`0x22E0C3`, `0x22E0DB`, `0x22E0F3` candidates need live capture).

Long-standing opens:

8. Driver `.rdata` RSA / secp256r1 / module-manifest offsets re-anchor.
9. `pbrules.bin` layout and `EACRULES2026` info string.
10. Historical named-pipe framing.
11. Fortnite-side exception-dispatcher / page-encryption / mid-game-ban observations.
12. `ObRegisterCallbacks` altitude.
13. 13 of 15 IOCTL handler shapes.
14. CA10 certificate-chain entry.
15. Private `pbrules.bin` / `game.bin` rules artifacts (integrity `base.bin` is solved; rules blob still absent).
