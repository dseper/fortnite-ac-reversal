# Fortnite Anti-Cheat Reversal

Reverse-engineering notes on Fortnite's anti-cheat stack — the kernel
driver, the user-mode agent, and the backend ban pipeline.

> **The short version:** Fortnite uses Easy Anti-Cheat (EOS).
> Four pieces work together: a kernel driver, a Windows service,
> a launcher, and an in-game agent. This repo documents how they
> fit, how they talk, and what is actually verified vs. guessed.

---

## Start here (5 minutes)

New to this repo? Read in this order:

1. **This page** — the overview and the diagram below.
2. **[`FORTNITE_EAC_COMPLETE.md`](FORTNITE_EAC_COMPLETE.md)** — the whole
   stack on one page.
3. **[`STATUS.md`](STATUS.md)** — what is proven, what is inferred,
   what is still open. Check this before trusting any claim.

Then pick a path below based on what you care about.

---

## How the pieces fit together

```
   GAME PROCESS
   │
   ├─ Launcher DLL loads the agent into the game
   │        │
   │        ▼
   ├─ Agent (in-game) ── sends scan reports ──┐
   │                                          ▼
   ├─ EOS SDK ── session + integrity checks ─►  Epic servers
   │                                          │
   └─ Windows service ── talks to ─┐          ▼
                                   ▼     verdict: allow /
                            Kernel driver   kick / ban
```

In plain words:

- **Kernel driver** (`EasyAntiCheat_EOS.sys`) — runs at the deepest
  level. The service talks to it with 15 commands (IOCTLs).
- **Service** (`EasyAntiCheat_EOS.exe`) — a background Windows service.
  It is the bridge between the driver and everything else.
- **Launcher** (`a.dll`) — starts the game protected. It loads the
  agent into the game process without a normal DLL load (manual-map).
- **Agent** (`b.dll`) — lives inside the game. It scans and sends
  reports back. It has **zero normal imports** — on purpose.
- **EOS SDK** (`EOSSDK-Win64-Shipping.dll`) — Epic's public SDK inside
  the game. The game uses it to start/stop anti-cheat sessions and
  receive integrity warnings.
- **Fortnite client itself** — also has its own small layer:
  an obfuscated glue section inside the shipping EXE, plus a few
  reflected anti-cheat classes (rate limiting, system checks).
  See [doc 65](docs/65_fortnite_44_10_client_surface.md).

Trust anchor: everything is tied together by Epic's private PKI —
`Anti-Cheat Integrity Intermediate CA1` — and a signed per-build
catalogue (`base.bin` + `base.cer`). If the signature doesn't check
out, the session doesn't start.

---

## Which binaries this repo is pinned to

These are the exact files the findings were measured on
(Dec 7, 2026 drop; service shipped earlier, Nov 23):

| File | Role | Size | Built |
|---|---|---:|---|
| `EasyAntiCheat_EOS.sys` | Kernel driver | 47 MB | 2026-12-07 |
| `EasyAntiCheat.packed.dll` (`a.dll`) | Launcher | 37 MB | 2026-12-07 |
| `EasyAntiCheat_EOS.dll` (`b.dll`) | In-game agent | 25 MB | 2026-12-07 |
| `EasyAntiCheat_EOS.exe` | Windows service v1.6.0 | 1 MB | 2026-11-23 |

- Full hashes & timestamps: this table's source is
  [`docs/64_dec_2026_update_delta.md`](docs/64_dec_2026_update_delta.md)
  (what changed vs. the Nov 17 build).
- Stock EOS SDK v1.20.1.2 cross-check:
  [`research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md`](research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md).
- Fortnite client builds referenced:
  **44.00** (CL-61084164) and **44.10** (CL-61568780, Dec 17 dump —
  [doc 65](docs/65_fortnite_44_10_client_surface.md)).

> ⚠️ **Constants rotate every build.** Offsets, hashes, and export
> addresses below are only true for the pins above. Re-derive them
> against your own copy — [`docs/61_reversal_workflow.md`](docs/61_reversal_workflow.md)
> is the checklist.

---

## Pick your path

### I want the big picture

| Goal | Read |
|---|---|
| Whole stack, one file | [`FORTNITE_EAC_COMPLETE.md`](FORTNITE_EAC_COMPLETE.md) |
| Read everything in order | [`docs/README.md`](docs/README.md) |
| What's verified vs. guessed | [`STATUS.md`](STATUS.md) |
| Plain-text companion | `FORTNITE_EAC_RESEARCH_FINAL.txt` |

### Kernel driver internals

| Goal | Read |
|---|---|
| Architecture overview | [`docs/10_architecture_overview.md`](docs/10_architecture_overview.md) |
| Driver load, callbacks, scans | `docs/11` – `docs/29` (see [`docs/README.md`](docs/README.md)) |

### In-game agent & launcher

| Goal | Read |
|---|---|
| Agent layout & scanners | [`docs/30_usermode_module_layout.md`](docs/30_usermode_module_layout.md) |
| Launcher, service, preflight | [`docs/36_launcher_and_easy_services.md`](docs/36_launcher_and_easy_services.md) |
| Launcher error keys | [`docs/48_launcher_strings_and_errors.md`](docs/48_launcher_strings_and_errors.md) |
| Module CDN & wire format | [`docs/50_eac_module_cdn_and_onwire_format.md`](docs/50_eac_module_cdn_and_onwire_format.md) |
| Pipe protocol (service ↔ agent) | [`docs/56_pipe_protocol.md`](docs/56_pipe_protocol.md) |
| `rules.bin` format | [`docs/57_rules_bin_format.md`](docs/57_rules_bin_format.md) |

### EOS SDK & the Fortnite client

| Goal | Read |
|---|---|
| EOS touchpoints (how the game calls EAC) | [`docs/37_eos_sdk_touchpoints.md`](docs/37_eos_sdk_touchpoints.md) |
| Full EOS export tables | [`docs/47_eossdk_full_export_walk.md`](docs/47_eossdk_full_export_walk.md) |
| UE5 anti-tamper integration | [`docs/38_ue5_antitamper_integration.md`](docs/38_ue5_antitamper_integration.md) |
| Fortnite 44.10 client surface (Dec 17 dump) | [`docs/65_fortnite_44_10_client_surface.md`](docs/65_fortnite_44_10_client_surface.md) |
| In-process internal observations — what detectors actually trip on (44.10) | [`docs/66_internal_observations_44_10.md`](docs/66_internal_observations_44_10.md) |
| Shipping EXE on-disk seal, TLS exit gate, live image (44.10) | [`docs/67_shipping_exe_ondisk_seal.md`](docs/67_shipping_exe_ondisk_seal.md) |
| BattlEye coexistence | [`docs/43_battleye_coexistence.md`](docs/43_battleye_coexistence.md) |

### Bans, HWID & the backend

| Goal | Read |
|---|---|
| How a report becomes a ban | [`docs/40_backend_verdict_pipeline.md`](docs/40_backend_verdict_pipeline.md) |
| Ban types & enforcement ladder | [`docs/41_ban_taxonomy.md`](docs/41_ban_taxonomy.md) |
| HWID / fingerprinting | [`docs/42_hwid_fingerprinting.md`](docs/42_hwid_fingerprinting.md) |
| Ban traces & cleaner map | [`docs/58_cleaner_ban_traces.md`](docs/58_cleaner_ban_traces.md) |
| Telemetry channel | [`docs/39_telemetry_channel.md`](docs/39_telemetry_channel.md) |

### Building, emulating, reproducing

| Goal | Read |
|---|---|
| EAC emulation — what's realistic | [`docs/60_eac_emulation_reality.md`](docs/60_eac_emulation_reality.md) |
| Protocol recreation dossier | [`docs/62_protocol_recreation.md`](docs/62_protocol_recreation.md) |
| Reversal workflow & checklist | [`docs/61_reversal_workflow.md`](docs/61_reversal_workflow.md) |
| Cheat architectures & detection | [`docs/59_cheat_architectures.md`](docs/59_cheat_architectures.md) |
| Build timeline & history | [`docs/63_build_timeline_and_history.md`](docs/63_build_timeline_and_history.md) |
| Dec 2026 update delta | [`docs/64_dec_2026_update_delta.md`](docs/64_dec_2026_update_delta.md) |

---

## Proof-of-concepts (`pocs/`)

Small, buildable demos of the ideas above. MSVC, Windows 11,
C/C++17 (Python for the helpers).

| Folder | What it does |
|---|---|
| [`pocs/eac-emu-stub/`](pocs/eac-emu-stub/) | Stub exports for the EOS anti-cheat interface + agent ordinals |
| [`pocs/eac-service-emu/`](pocs/eac-service-emu/) | Fake service: pipe server, shared memory, setup CLI |
| [`pocs/eac-launcher-wrapper/`](pocs/eac-launcher-wrapper/) | Replacement launcher exporting `a`–`e` |
| [`pocs/eac-kernel-blinder/`](pocs/eac-kernel-blinder/) | Kernel driver demo that neuters EAC callbacks |
| [`pocs/eac-blinder-integrated/`](pocs/eac-blinder-integrated/) | Loader-integrated blinder (v0.3) with response faker |
| [`pocs/adll_namedobj/`](pocs/adll_namedobj/) | Decryptor for the launcher's named-object table (Python) |
| [`pocs/hash_dispatch/`](pocs/hash_dispatch/) | Finds the hash-dispatch call sites (Python) |
| [`pocs/tls_pin/`](pocs/tls_pin/) | TLS-pin xref harness (Python) |
| [`pocs/fn4410_keystones/`](pocs/fn4410_keystones/) | Verifies the 14 Fortnite 44.10 keystone AOB signatures against a real client image (Python) |
| [`pocs/stackspoof_pool/`](pocs/stackspoof_pool/) | Re-derives the doc-66 stack-spoof frame pool (136,834 eligible functions, 6 G0 sites) from `.pdata` (Python) |
| [`pocs/glue_xref/`](pocs/glue_xref/) | Census of the glue section's outgoing xrefs; byte-checks doc 65 (ProcessEvent zero refs) (Python) |
| [`pocs/shipping_exe_seal/`](pocs/shipping_exe_seal/) | Static + live probe for the 44.10 on-disk shipping-EXE seal: section table, ciphertext stats, TLS exit-gate stub, live MEM_IMAGE protections (Python) |

> **Honest limit:** none of these PoCs bypass Epic's server-side
> session signing. `base.bin` / `base.cer` are signed by Epic's
> private PKI — see
> [`docs/60_eac_emulation_reality.md`](docs/60_eac_emulation_reality.md) Part 2.

---

## Key facts (Dec 2026 pin)

The numbers everything else is measured against:

- **Driver:** entry `0x2A37F8`, 8 sections, manifest at file
  offset `0x334AE0`. Hash-dispatch constant `0xE56C1A3F52D83A47`.
- **Launcher `a.dll`:** exports `a`=`0xCCCAA`, `b`=`0xCCD15`,
  `c`=`0xCCD49`, `d`=`0x4D9AA`, `e`=`0xCCD86`.
- **Agent `b.dll`:** 0 static imports, 5 unnamed export ordinals
  (`0x13AB2E`, `0x2483C0`, `0x325060`, `0x13A97C`, `0x308510`).
- **Service EXE:** v1.6.0, AES-GCM pipe framing, RSA session signing.
- **EOS SDK:** 1,086 exports — 27 client + 28 server anti-cheat.

These rotate per build. Drift-check them before reuse.

---

## How to read the evidence tags

Every claim in the docs carries a tag. In order of strength:

| Tag | Means | Trust it? |
|---|---|---|
| `[byte]` | Read directly from a binary (headers, strings, disassembly) | ✅ Hard fact |
| `[hdr]` | From Epic's EOS SDK headers | ✅ Vendor-stated |
| `[tool]` | From Epic's own tools in that SDK package | ✅ Vendor output |
| `[pkg]` / `[pdb]` | Package metadata / public symbols | ✅ Vendor file |
| `[inf]` | Inferred from structure or behaviour — no byte proof | ⚠️ Reasonable guess |
| `[ext]` | External public source, cited inline | ⚠️ Check the source |

Per-claim status (verified / partial / inferred / open) lives in
[`STATUS.md`](STATUS.md). If it's not VERIFIED there, don't treat it
as fact.

---

## Reproduce it yourself

You'll need an EAC install matching the pin above
(`EasyAntiCheat_EOS.sys`, the DLLs, the service EXE, cert bundle), plus:

- [ ] Ghidra 12.2 **or** IDA Pro 9.1+
- [ ] NoVmp (`corpus/tools/`) for the VMProtect pass
- [ ] WDK 10.0.26100.0 + MSVC 14.51.36231 (kernel PoCs)
- [ ] Python 3.11 (extraction scripts in `corpus/extract/`)

Exact versions & environment: [`TOOLS.md`](TOOLS.md).

---

## Repo layout

| Path | What's in it |
|---|---|
| `FORTNITE_EAC_COMPLETE.md` | Master dossier (everything, one file) |
| `docs/` | Numbered docs — the main reading order |
| `research/` | Flat dossiers by topic |
| `pocs/` | Proof-of-concept code (C/C++, Python helpers) |
| `corpus/` | Raw evidence: traces, devirt chains, binaries |
| `external_research/` | Third-party corpora & public references |
| `original/` | Early plain-text teardowns |
| `STATUS.md` | Claim-by-claim verification matrix |
| `CHANGELOG.md` | Per-update record of verified/changed claims |

---

## License & credits

MIT for the research text and PoC source. Third-party artifacts keep
their upstream terms — see [`docs/THIRD_PARTY.md`](docs/THIRD_PARTY.md).

Single author: see [`CONTRIBUTORS.md`](CONTRIBUTORS.md).
