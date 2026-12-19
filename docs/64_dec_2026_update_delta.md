# 64 — December 2026 EAC update — delta dossier

**Old pin:** Nov 17 2026 PE build (file-system mtime ~Nov 20 2026).
**New pin:** Dec 7 2026 PE build (service EXE separately pinned Nov 23 2026 — two-stage release).
**Last updated:** 2026-12-09. Static byte-level diff against both samples. Raw artifacts (strings, cert blobs, per-binary reports, delta tables) are not included.

> **Scope:** static byte diff only. Dynamic verification (VMENTER census, dispatcher-base re-derivation, IOCTL set live re-anchor, b.dll syscall-stub re-extraction) is not included and remains `UNRESOLVED` in `STATUS.md`.

---

## 1. Identity anchors (new sample)

| Binary | Size (B) | PE TimeDateStamp | Entry RVA | SHA-256 (prefix) |
|-|-:|-|-|-|
| `EasyAntiCheat_EOS.sys` (driver) | 46,965,920 | `0x6B16DF11` = **2026-12-07 07:05:53 UTC** | `0x2A37F8` | `3a2527b3f15d0c89…` |
| `EasyAntiCheat.packed.dll` (a.dll launcher) | 37,152,184 | `0x6B16EC65` = 2026-12-07 08:05:57 UTC | `0x9D819` | `6f8514ad6e70c550…` |
| `EasyAntiCheat_EOS.dll` (b.dll agent) | 24,872,960 | `0x6B16EC05` = 2026-12-07 08:04:21 UTC | `0x143A` | `f4a01cb149d956e0…` |
| `EasyAntiCheat_EOS.exe` (service) | 1,043,896 | `0x6B03D856` = **2026-11-23 06:08:22 UTC** | `0x83770` | `8f4a4434f796c183…` |

**Two-stage release.** The service EXE's embedded build string is `Nov 23 2026 06:08:10`; its PE TDS matches. Driver + a.dll + b.dll share a Dec-7 TDS cluster. Service 1.6.0 shipped first; kernel + agent followed ~2 weeks later.

Old-pin anchor confirmation (Nov 17 pin SHA-256s match the STATUS.md row A.1–A.3 values exactly). The old → new deltas apply against those samples.

## 2. Signing — unchanged

- Signer leaf: same `CN=Epic Games Inc.` EV cert, SHA-1 THP `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`, DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1, valid 2026→2029-02-01.
- TSA: same `DigiCert SHA256 RSA4096 Timestamp Responder 2026 1` (`51D9ABDA…C439`).
- Cert blob hashes differ old→new only because of fresh per-signature serials and countersignatures — **no key rotation**.
- `b.dll` still unsigned (manual-map payload — invariant).
- Private PKI (`Anti-Cheat Integrity Intermediate CA1` + `CA10` — see STATUS.md § C) is **not re-anchored** here.

## 3. Hash-dispatch constant rotated and extended

| | Old (Nov 17) | New (Dec 7) |
|-|-|-|
| Finalizer constant | `0xFF51AFD7ED558CCD` (Murmur3-M1) | **`0xE56C1A3F52D83A47`** (non-canonical, custom) |
| Driver `.text` sites (movabs imm64) | 1,176 | **1,200** (+24) |
| `a.dll` occurrences | 0 | **561** (new surface) |
| `b.dll` occurrences | 0 | **2,002** (new surface) |
| Service EXE occurrences | 0 | 0 |

- **Clean rotation** — zero residual occurrences of the old M1 constant in the new driver. This is a swap, not a coexistence.
- **User-mode extension** — the dispatch scheme is now present in both launcher and agent, where the Nov build had splitmix64 variants only in user-mode.
- Unchanged invariants: `b.dll` splitmix 32-bit golden `0x9E3779B1` ×160; xxhash-P1 64-bit ×4; driver splitmix64 `0x9E3779B97F4A7C15` 1→2 occurrences.

**Re-scan recipe for the new constant.** Little-endian representation: `47 3A D8 52 3F 1A 6C E5`. Section-level `grep -c` that byte sequence per binary, then ±64 B movabs-salt extraction (same method as the Nov pin's `EAC_HASH_DISPATCH_CATALOG.md` §2; the Nov catalog is stale for new-build VAs).

**STATUS impact.** `STATUS.md` row B.9 (MurmurHash3 fmix64 M1 constant) is **SUPERSEDED for the Dec pin** — current constant is `0xE56C1A3F52D83A47`. The custom-variant-structure finding (not standard Murmur3 fmix64) still holds; the imm64 rotated.

## 4. Module manifest — tags identical, offset moved

- 45 tags, byte-identical list (same `ClfC…SmMs` ordering; `IZ` still absent — the Nov cut was permanent).
- File offset `0x303530` → **`0x334AE0`**. Single-candidate scan in each build; scanner found exactly one manifest per sample.
- Any tooling anchored on the old offset or old VA `0x1402fe990` must re-derive against the new driver.

## 5. Driver structural changes

- **Section table 9 → 8.** One small unnamed section (31,744 B raw) removed; the surviving small unnamed section grew 32,076 → 32,868 B.
- **Large unnamed VM section** (Characteristics `0x68000000`): 42,700,800 → 43,360,256 B (**+659,456**) — VM bytecode blob grew ~1.5%.
- `.text`: 2,602,084 → 2,762,788 B (**+160,704**), entropy 6.727 → 6.735.
- `.rdata`: 694,324 → 700,248 B (+5,924).
- `.pdata`: 5,632 → 5,546 RUNTIME_FUNCTIONs (**−86 functions** despite .text growth — more code migrated under VM, or functions merged).
- `SizeOfImage`: 46,493,696 → 47,288,320. `DllCharacteristics` unchanged (`0x1E0`).
- `__security_init_cookie` default `0x2B992DDFA232`: still present ×2 (compile-time default unchanged).
- Imports: 1 DLL / 1 function in both builds (ntos import table remains minimal/obfuscated).

## 6. a.dll (launcher) changes

- `.text` +19,110 B; `.data` (packed payload, entropy 7.997 — encrypted / compressed store) **+721,456 B raw**; `.rdata` −2,196 B.
- Exports: still exactly 5 (`a`, `b`, `c`, `d`, `e`); all RVAs rotated:

| Export | Old RVA | New RVA |
|-|-|-|
| `a` | `0xC7837` | `0xCCCAA` |
| `b` | `0xC7892` | `0xCCD15` |
| `c` | `0xC78C1` | `0xCCD49` |
| `d` | `0x2DDB2` | `0x4D9AA` |
| `e` | `0xC78F3` | `0xCCD86` |

- `.pdata` count identical (810 functions).
- Tool-blacklist plaintext set: **all 15 strings present, identical counts** (BattlEye, ACE-BASE, EchoAC, Cheat Engine, Xenos Injector, HideToolz, WinDbg, LiveKD, PCHunter64, PowerTool, CPU-Z, WinIO, RWDrv, WinPmem, WinDivert). No plaintext additions detectable (list may also live in VM data).
- `error_*` codes: **53 → 53**, identical set.
- Text-level overlay shift: one candidate `Corrupt AC index` → `Corrupt  index` — boundary artifact possible, low confidence.
- URLs: 14 → 14, identical set.
- New surface: `0xE56C1A3F52D83A47` ×561 (§3).

## 7. b.dll (agent) changes

- `.text` **+107,912 B** (2,693,658 → 2,801,570); unnamed VM section +516,096 B; `.pdata` **2,901 → 3,200 functions (+299)**.
- Exports: still 5 unnamed ordinals, all RVAs rotated:

| Ordinal | Old RVA | New RVA |
|-|-|-|
| 1 | `0x4FEA3` | `0x13AB2E` |
| 2 | `0x22DE30` | `0x2483C0` |
| 3 | `0x30A0E0` | `0x325060` |
| 4 | `0x4FCE2` | `0x13A97C` |
| 5 | `0x2F2760` | `0x308510` |

- Static imports: still **0** (manual-map invariant holds).
- Raw `0F 05` (syscall) byte count: 265 → 274 (+9). Includes data-region false positives — the corpus's 106 syscall-stub figure uses a specific stub-prologue pattern that the static diff's naive regex did not match in either build. Re-census is a follow-up.
- New surface: `0xE56C1A3F52D83A47` ×2,002 (§3). Splitmix golden ×160 unchanged.

## 8. Service EXE (`EasyAntiCheat_EOS.exe`) changes — smallest diff, clearest semantics

- **`ProductVersion` `1.5.9` → `1.6.0`.** Embedded build string: `Nov 23 2026 06:08:10`.
- `.text` essentially flat (−208 B); `.rdata` +64 B; **`.rsrc` +2,728 B** (new version block); `.reloc` +28 B. `SizeOfImage` unchanged (1,060,864).
- Imports: **identical** — 9 DLLs / 245 functions, no additions or removals.
- **New telemetry keys** (the semantic find):
  - `AntiCheat.Info.LinuxLaunchCompatInfo`
  - `AntiCheat.Info.LinuxPlatformRequirement`

  Linux/Proton launch-compatibility reporting is now a first-class telemetry event family. This matches the public trend of EAC-EOS probing Proton launch requirements; see `external_research/hendev75-fortnite-linux-cheat.md` for the Linux/Proton external research.
- Named objects **unchanged**: `Global\EasyAntiCheat_EOSBin` (96 MiB section = `0x6000000`, svc `CreateFileMappingW` at `0x00424412`, corpus Stage 58/68; an earlier "64 KB" note here was wrong), 3 named events (manual-reset), registry roots, driver service name `EasyAntiCheat_EOSSys` (transient; the user-mode service is `EasyAntiCheat_EOS`).
- URLs: 18 → 18, identical set. `api.epicgames.dev` remains the only plaintext endpoint; no `modules-cdn` or legacy `service.easyanticheat.net` strings in either build.

## 9. IOCTL surface — unresolved statically

- Aligned dword scan (`0x22E000..0x22E0FF`): **zero** hits in both drivers. IOCTL codes are computed at runtime inside VM — consistent with the Nov pin's 12/15 VMP-fronted finding.
- Unaligned scan surfaced 3 odd-code candidates in the new driver only: `0x22E0C3`, `0x22E0DB`, `0x22E0F3` (all above the Nov pin's max `0x22E06B`), plus `0x22E06F` in new a.dll/b.dll. Expected random-noise hit count for a 46 MB blob is ~2–3, so these are **not statically confirmable**. Flagged for dynamic capture.
- The 15-IOCTL set `0x22E007..0x22E06B` can only be re-verified live (kernel-debug VM or the `corpus/dynamic_capture/` kits).

## 10. What did NOT change (invariants re-confirmed)

- Signing key, chain, TSA.
- `b.dll` unsigned, 0 static imports, 5 unnamed exports.
- `a.dll` 5 named exports `a..e`; 31 static imports (2 DLLs).
- All named objects, events, section names.
- Tool blacklist plaintext set (15 strings).
- `error_*` code set (53).
- URL sets.
- Manifest tag list (45).
- Default security cookie value.
- Pipe channel: still no plaintext `\\.\pipe\` strings in any build (name likely VM-computed — the three-variant uncertainty in STATUS.md E.2 persists).
- `DllCharacteristics` on every binary.
- Private PKI (`Intermediate CA1` + `CA10`) — not re-anchored; no evidence of change.

## 11. STATUS.md impact (cross-reference)

| STATUS.md row | Dec update impact |
|-|-|
| A.1 driver PE TDS | **ROTATED.** New TDS `0x6B16DF11` = 2026-12-07 05:05:53 UTC. New SHA prefix `3a2527b3…`. |
| A.2 `a.dll` PE TDS | **ROTATED.** New TDS `0x6B16EC65` = 2026-12-07 08:05:57 UTC. |
| A.3 `b.dll` PE TDS | **ROTATED.** New TDS `0x6B16EC05` = 2026-12-07 08:04:21 UTC. |
| A.4 service EXE SHA | **PARTIAL → VERIFIED (new).** New SHA prefix `8f4a4434…`; version 1.5.9 → 1.6.0. Old prefix `0bbe6d48…` was from the Sep-9 build and did verify against that sample. |
| A.7 `a.dll` export RVAs | **ROTATED.** All 5 named-export RVAs changed — see §6. |
| A.8 `b.dll` NONAME ordinal RVAs | **ROTATED.** All 5 ordinal RVAs changed — see §7. |
| B.1 driver VMENTER 12,056 | **UNRESOLVED (new pin).** Not recomputed in this static pass; needs NoVmp/Unicorn re-run. |
| B.6 RSA SPKI anchor `0x2C035B6` | **UNRESOLVED (new pin).** Driver layout drifted; absolute offset likely stale. |
| B.7 secp256r1 OID `0x303F8E` | **UNRESOLVED (new pin).** Same caveat. |
| B.8 Manifest offset `0x303530` | **MOVED.** New offset `0x334AE0`. See §4. |
| B.9 Murmur3 fmix64 M1 constant | **ROTATED.** `0xFF51AFD7ED558CCD` → `0xE56C1A3F52D83A47`; dispatch extended into a.dll + b.dll. See §3. |
| G.1 Telemetry endpoint | Unchanged (`api.epicgames.dev` still the only plaintext endpoint). |
| G.3 Theia / telemetry semantics | **Extended.** New Linux/Proton telemetry keys — see §8. |
| C.1–C.5 Private PKI | Unchanged (chain, TSA, unsigned `b.dll` all invariant). |

## 12. Open follow-ups

1. **VMENTER census** on the new driver (NoVmp + Unicorn chain tooling from `corpus/tools/`; not re-run here).
2. **Dispatcher base + K3 formula** re-derivation from the new VMP entry stub at `0x2A37F8` — not attempted statically.
3. **IOCTL set re-verification** — dynamic only (§9). Requires the `corpus/dynamic_capture/` kits.
4. **`b.dll` syscall-stub re-census** with the corpus's actual stub-prologue pattern (not the naive `B8 imm32; 0F 05; C3` regex). Old pin: 106 stubs.
5. **Linux telemetry keys** — trace `LinuxLaunchCompatInfo` / `LinuxPlatformRequirement` send paths in svc 1.6.0 (xref the strings at `.rdata` through the serializer into the HTTPS transport) to map the new event schema.
6. **`.pdata` −86 driver vs +299 b.dll** — strong signal of code migration from kernel to agent. A function-level diff once symbols / handlers are re-resolved is worth a dedicated analysis.
7. **Hash-dispatch catalog re-emission** — **RESOLVED**: re-emitted at `pocs/hash_dispatch/dec_2026_m1_catalog.json` + `dec_2026_m1_sites.json` (driver 1,200, a.dll 561, b.dll 2,002, service 0; all with VAs + salts), regenerable with `pocs/hash_dispatch/reemit_dec2026.py`. The Nov pin's `EAC_HASH_DISPATCH_CATALOG.md` remains stale for the old pin only.
