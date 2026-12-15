# research/ — flat notebook

Flat research notes by surface. Each file is a self-contained dossier,
cited into from `docs/`, cited into from `FORTNITE_EAC_COMPLETE.md`, and
cited from `pocs/` where relevant. The numbered `docs/` tree is the
reading-order view of this evidence; `research/` is the bench notebook.

Files are grouped by subject below. Every file is byte-anchored against
the Nov 20 2026 driver pin + Feb 2026 `b.dll` pin + Nov 20 2026 `a.dll`
pin unless the YAML front-matter says otherwise.

---

## EAC — detection surface

| File | What |
|-|-|
| [`EAC_DETECTION_SURFACE.md`](EAC_DETECTION_SURFACE.md) | Canonical detection atlas — §A kernel observation points, §B user-mode scanner surface, §C.1 hook integrity, §C.2 memory integrity, §D enumeration surface, §E encrypted named-object probes |
| [`EAC_NAMED_OBJECT_DETECTIONS.md`](EAC_DETECTION_SURFACE.md#E-encrypted-named-object-probes) | *(absorbed into `EAC_DETECTION_SURFACE.md` §E)* |

## EAC — obfuscation and dispatch

| File | What |
|-|-|
| [`EAC_OBFUSCATION_AND_DISPATCH.md`](EAC_OBFUSCATION_AND_DISPATCH.md) | §A obfuscation layers (VMProtect, custom VM, CFG flattening, anti-debug, anti-dump); §B hash-dispatch (MurmurHash3-style fmix64 + splitmix64 catalog) |

## EAC — pipeline and lifecycle

| File | What |
|-|-|
| [`BAN_PIPELINE_WALKTHROUGH.md`](BAN_PIPELINE_WALKTHROUGH.md) | Vertical trace — one detection, kernel scan → agent report → service pipe → backend verdict → banner |
| [`EAC_BAN_TRIGGERS_CATALOG.md`](EAC_BAN_TRIGGERS_CATALOG.md) | The signal catalog `BAN_PIPELINE_WALKTHROUGH` iterates against. Scoring model + signal weights per master §16.4/§16.5 |
| [`EAC_SESSION_LIFECYCLE.md`](EAC_SESSION_LIFECYCLE.md) | Horizontal counterpart — one session, cold start → handshake → steady-state → teardown |
| [`EAC_SERVER_PROTOCOL.md`](EAC_SERVER_PROTOCOL.md) | Wire-level dossier for the service ↔ backend protocol |
| [`EAC_BYPASS_SURFACE_ANALYSIS.md`](EAC_BYPASS_SURFACE_ANALYSIS.md) | Statically-observable brittle points, fresh-reversal (2026-12-07 pass). Distinct from `docs/23_`/`docs/44_` historical surface |

## EAC — binaries, crypto, emulation

| File | What |
|-|-|
| [`EAC_SOURCE_BINARIES_MANIFEST.md`](EAC_SOURCE_BINARIES_MANIFEST.md) | The authoritative file manifest every other dossier derives VA + timestamp + size claims from |
| [`EAC_BINARY_ARCHITECTURE.md`](EAC_BINARY_ARCHITECTURE.md) | PE forensics for every shipped image |
| [`EAC_CRYPTO_PRIMITIVES.md`](EAC_CRYPTO_PRIMITIVES.md) | Primitive scan across all four binaries (SHA sites, AES, RSA, TPM, TLS, Zstd) |
| [`EAC_EMULATION_SPEC.md`](EAC_EMULATION_SPEC.md) | Faithful emulator spec — what a stand-in service + launcher + agent must minimally answer for the stack to boot |
| [`EAC_EOS_SDK_INTEGRATION.md`](EAC_EOS_SDK_INTEGRATION.md) | Full EOS SDK wire-up — 55+ `EOS_AntiCheat*` exports, delta vs classic EAC |
| [`EOS_SDK_1_20_1_2_VENDOR_BASELINE.md`](EOS_SDK_1_20_1_2_VENDOR_BASELINE.md) | Stock EOS SDK v1.20.1.2 (CL 61032899, EAC-site download) cross-check — vendor header enums/versions/constants, integrity tool v3.0.1 on `base.bin` (catalogue v5.0, 162 paths), stock bootstrapper, `en_us.cfg` delta, public PDB, `.eos` layout |

## EAC — tooling and harnesses

| File | What |
|-|-|
| [`EAC_TOOLKIT.md`](EAC_TOOLKIT.md) | §A static tooling (Ghidra, NoVmp, capa, pefile); §B dynamic tooling (Frida, Unicorn, ETW, ProcMon, mitm) |
| [`TLS_PIN_HARNESS.md`](TLS_PIN_HARNESS.md) | TLS pin static-xref harness + setup-wrapper caller walker + install-time telemetry capture |
| [`ADLL_NAMEDOBJ.md`](ADLL_NAMEDOBJ.md) | §A static inventory of the 4 encrypted probes at `adll @ 0x18009bd6d..0x18009bea2`; §B Frida runtime harness |

## Epic — external surface

| File | What |
|-|-|
| [`EPIC_EXTERNAL_SURFACE.md`](EPIC_EXTERNAL_SURFACE.md) | Consolidated — §A zone inventory + CT retry delta; §B identity backbones (Okta, Cloudflare Access, ALB OIDC, client-id catalog, workforce-credential posture); §C deployment taxonomy (Argo-CD, .ol-zone); §D adjacent vanity sweep |
| [`EPIC_SRE_CATALOG.md`](EPIC_SRE_CATALOG.md) | Statuspage decode — 594 lines of self-contained Statuspage correlation; cross-cited from `EPIC_EXTERNAL_SURFACE.md` §C |
| [`EPIC_AI_SURFACE.md`](EPIC_AI_SURFACE.md) | Epic's internal AI platform — Claude Code deployment, Portkey LLM gateway, art-ops tier, canary / live / staging split |
| [`EPIC_FAB_CREDENTIAL_SURFACE.md`](EPIC_FAB_CREDENTIAL_SURFACE.md) | §A FAB plane (DNS state, live-12 auth, WebSocket + CORS); §B Accredible credential vendor (Spotlight, Credential Viewer, favicon pivot) |
| [`DRMP_DOSSIER.md`](DRMP_DOSSIER.md) | Small self-contained probe dossier for one unclassified Epic subdomain (status: `UNKNOWN`, every claim cited) |

---

## Relation to `docs/`

`docs/` is the reading-order split of the master dossier
(`FORTNITE_EAC_COMPLETE.md`). `research/` is where each surface was
first written up before being folded into the numbered set. A doc in
`docs/` that cites a file here is citing the primary source; a research
file that overlaps a `docs/` file is the extended version, usually with
more raw traces and less narration.

If a claim conflicts between a `docs/` file and a `research/` file, the
shipped-binary bytes are ground truth; cite the one that includes the
VA, not the one that doesn't.
