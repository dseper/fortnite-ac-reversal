# pocs/

Five compilable PoCs that collectively stand up a drop-in replacement for
the real EAC-EOS stack, or blind the real one from inside the kernel. Plus
three helper kits — a named-object decrypt, a hash-dispatch call-site
enumerator, and the TLS pin static-xref harness.

### Sample-pin reconciliation (Dec 2026 drop)

Pinned sample timestamps and source mapping:

| Sample | PE `TimeDateStamp` (authoritative) — Dec 2026 pin | PE `TimeDateStamp` — Nov 17 2026 pin (SUPERSEDED) | Source used in PoC |
|-|-|-|-|
| `EasyAntiCheat_EOS.sys` | **2026-12-07** (driver, 46,965,920 B) | `0x6AFBE7DD` = 2026-11-17 05:36:29 UTC (46,171,808 B) | **Dec-7 2026 build is the primary pin**; Nov-17 retained for diff reference — see `docs/64_dec_2026_update_delta.md` §5 for byte-level delta |
| `a.dll` | **2026-12-07** (37,152,184 B) | 2026-11-17 13:34:50 UTC (36,403,128 B) | Dec-7 pin; export names `a,b,c,d,e` unchanged; RVAs moved — see `docs/64` §6 |
| `b.dll` | **2026-12-07** (24,872,960 B) | 2026-11-17 13:40:14 UTC (24,245,760 B) | Dec-7 pin; 5 NONAME ordinal shape unchanged; RVAs moved + `.pdata` +299 — see `docs/64` §7. A **Feb 2026 b.dll** sample was historically used by `pocs/eac-emu-stub/b_dll_ordinals.c` for RVA-layout anchoring (NONAME shape has been structurally stable Feb → Nov → Dec; RVA values rotate every drop). |
| `EasyAntiCheat_EOS.exe` (service) | **2026-11-23** (1,043,896 B, Service/1.6.0) | 1,041,336 B, Service/1.5.9 | Nov-23 stage of the two-stage Dec drop; new Linux/Proton telemetry keys — see `docs/64` §8 |

The Dec 2026 drop ships in two PE-TDS stages: service EXE at 2026-11-23
(v1.6.0 + new Linux/Proton telemetry keys), followed by driver + `a.dll`
+ `b.dll` at 2026-12-07. Signing chain, cert leaf, driver altitude, 15
IOCTL range (base code `0x22E0`), named objects, pipe names, and
EAC/BattlEye handshake all remain invariant across the drop.

The PE TimeDateStamp is ground truth; the "Nov 20 2026" file-system mtime
for driver / `b.dll` / `a.dll` is not the PE timestamp. **The current pin
for every PoC below is the Dec 2026 drop.** Offsets rotate per build;
re-derive from the target sample before trusting any claim. The per-PoC
READMEs retain the Nov-17 pin as the diff baseline; see STATUS.md §A for
the per-row evidence tier and `docs/64` for the full byte-level delta.

| Dir | What | Build toolchain |
|-|-|-|
| [`eac-emu-stub/`](eac-emu-stub/) | Drop-in `EasyAntiCheat_x64.dll` stub: 10 named EOS anti-cheat exports + NONAME ordinals 20–26 (classic EAC 5-ordinal shape in `b_dll_ordinals.c`) | MSVC 14.51.36231 |
| [`eac-service-emu/`](eac-service-emu/) | Service emulator — EACP pipe protocol model (HELLO/WELCOME/AUTH/CONFIG, CRC32C), 3 manual-reset events, 96 MiB shared section, `ErrRpt_*` seed, TPM stubs, setup CLI + foreground `serve` mode | MSVC 14.51.36231 |
| [`eac-launcher-wrapper/`](eac-launcher-wrapper/) | Launcher wrapper `a.dll` replacement — 5 named exports `a,b,c,d,e` at byte-verified RVAs | MSVC 14.51.36231 |
| [`eac-kernel-blinder/`](eac-kernel-blinder/) | Kernel driver that neuters the EAC driver's callback surface | MSVC 14.51.36231 + WDK 10.0.26100.0 |
| [`eac-blinder-integrated/`](eac-blinder-integrated/) | Loader-integrated blinder v0.3 with `response_faker` (local ban suppression) | MSVC 14.51.36231 + WDK 10.0.26100.0 |
| [`adll_namedobj/`](adll_namedobj/) | Static decrypt harness for the launcher's four named-object probes at `adll @ 0x18009bd6d..0x18009bea2` | Python 3.11 |
| [`hash_dispatch/`](hash_dispatch/) | Call-site inventories for the driver/a.dll/b.dll hash-dispatch surfaces — **Dec pin re-emitted**: 1,200 driver + 561 a.dll + 2,002 b.dll sites of `0xE56C1A3F52D83A47` with VAs + salts (`dec_2026_m1_catalog.json`, `dec_2026_m1_sites.json`, `reemit_dec2026.py`); Nov-pin catalogs retained | Python 3.11 |
| [`tls_pin/`](tls_pin/) | TLS pin static-xref harness + setup-wrapper caller walker | Python 3.11 |
| [`fn4410_keystones/`](fn4410_keystones/) | Verifier for the 14 Fortnite 44.10 AOB keystone signatures (exactly-once-at-recorded-RVA check against a real client image) | Python 3.11 |
| [`stackspoof_pool/`](stackspoof_pool/) | Re-derives the doc-66 §3 stack-spoof frame pool from `.pdata` + Capstone (136,834 eligible functions, 286,290 return sites, 6 G0 `jmp rbx` candidates on 44.10) | Python 3.11 + capstone |
| [`glue_xref/`](glue_xref/) | Xref census of the 44.10 glue section: 3,692 outgoing refs, `ProcessEvent` zero — byte-checks doc 65 §2 | Python 3.11 + capstone |
| [`shipping_exe_seal/`](shipping_exe_seal/) | Static + live probe for the 44.10 on-disk shipping-EXE seal: section table, ciphertext stats, TLS exit-gate stub, live MEM_IMAGE protections (`seal_probe.py`) | Python 3.11 + pefile + capstone |

## Composition modes

| Goal | Build chain |
|-|-|
| **Full emulation** — fake EAC, no real one running | `eac-service-emu` + `eac-launcher-wrapper` + `eac-emu-stub` |
| **Blinding** — real EAC running, scans neutered | `eac-kernel-blinder` (v0.1) or `eac-blinder-integrated` (v0.3, preferred) |
| **Hybrid** | `eac-blinder-integrated` + selective user-mode stub swaps |

For emulation all three emulator components must come up in order:
service → launcher-wrapper → agent stub. For blinding,
`eac-blinder-integrated` is the recommended build for Fortnite.

Cross-PoC contracts (verified consistent): blinder IOCTLs
`0x800–0x803` and the `BLINDER_STATUS` struct match between
`main.c` and `loader_example.c` (`blinder_ctl.exe`) in both blinder
dirs; the service-emu seeds the same `QuoteKeyStatus=2` clean value
the integrated faker's registry hook forces. The service pipe speaks
the docs/56 EACP frame model + HELLO/WELCOME/AUTH/CONFIG handshake
(CRC32C, model opcode numbers — real numbers not byte-verified; see
`eac-service-emu` README). Known open seams: `adll_namedobj` needs a
live-captured obfuscation seed (see its script output) before it can
decrypt, and the service's shared-memory header magic is a model value
(the real adll gate is seed-dependent — see `eac-service-emu` README).

## What `response_faker` intercepts (v0.3)

The integrated blinder adds a `response_faker` layer that intercepts five
EAC ban side-effects locally:

| EAC side-effect on ban decision | Interception point |
|-|-|
| Telemetry POST to `api.epicgames.dev` | `NtDeviceIoControlFile` hook drops AFD sends matching `/sdkevents`, `/eteventstream`, `AppID=EOSSDK.AntiCheatExt.*`, `AppID=easyanticheat` |
| `OnClientIntegrityViolated` → game disconnect | Pattern-scan agent dispatch, inline-hook short-circuit when violation flag set |
| `EOS_AntiCheatClient_PollStatus` returning ban | Deferred user-mode patch (via `PsCreateProcess` notify) → always returns `EOS_NOT_FOUND` |
| `ErrRpt_*` registry writes recording violation | `NtSetValueKey` hook rewrites to clean (`QuoteKeyStatus=2`, `ErrRpt_GameState=0`, `GameCrash=0`) |
| TPM quote request | Stub ready to extend (documented, not plugged) |

The active bitmask bit 6 (`0x40`) reports the response faker as installed.

## Server-side

None of these bypass server-side session signing. See
[`docs/60_eac_emulation_reality.md`](../docs/60_eac_emulation_reality.md) Part 2 for
the signature-chain analysis. The emulator track runs Fortnite against
a stand-in local EAC; the server still refuses the handshake because
`game.bin` is signed by the private CA. The blinder track suppresses
local effects of a ban decision; the server-side record of the decision
is not touched.

## Build environment

- Kernel pieces: WDK 10.0.26100.0, MSVC 14.51.36231+, test-signing OR a
  byovd manual-map path (VBS / HVCI disabled or exploited — see
  `../external_research/hd2mem-bypass-pattern/README.md` for the toggle
  recipe).
- User-mode pieces: MSVC 14.51.36231+, plain `cl.exe` + `link.exe` via
  `build.bat`.
- Python helpers: Python 3.11 + `capstone` + `pefile` for the static
  harnesses.

Offset tuning: every PoC has at least one byte-pattern or RVA constant
that must be re-derived per EAC build. Current pins in source are the
**Dec 2026 drop** (driver + a.dll + b.dll PE TDS 2026-12-07, service
PE TDS 2026-11-23); the Nov 17 2026 PE-build rows are retained only as
the diff baseline. See the sample-pin reconciliation above and
`docs/64_dec_2026_update_delta.md`.
