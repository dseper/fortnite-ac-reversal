# docs/ — numbered reading order

The numbered set under `docs/` is the structural reference. Each doc
covers one subject: architectural claim, byte evidence, detection vector,
historical bypass surface, references. The flat notes under `research/`
hold supplementary material; the numbered docs hold across build drops.
`FORTNITE_EAC_COMPLETE.md` at the repo root is the single-file superset;
the numbered set is the navigable split.

`emulator_analyses/` sits next to this file — three case studies of
real-world EAC-EOS emulators and bypasses, analysed from the shipped
artifacts (binaries + source where public).

## Reading paths

- **Fast tour:** `00_glossary.md` →
  `10_architecture_overview.md` → `30_usermode_module_layout.md` →
  `41_ban_taxonomy.md` → `60_eac_emulation_reality.md`.
- **Kernel only:** `10` → `11` → `12` → `13` → `14` → `15` → `16` →
  `17` → `18` → `19` → `20` → `21` → `22` → `23` → `24` → `25` → `26` →
  `27` → `28` → `29`.
- **User-mode only:** `30` → `31` → `32` → `33` → `34` → `35` → `36` →
  `37` → `38` → `39`.
- **Backend / ban pipeline:** `39` → `40` → `41` → `42` → `54` → `55`.
- **Detection surface at a glance:** `22` + `23` + `31` + `34` + `41` +
  `44` + `46` + `59`.
- **Bypass surface (historical / public):** `23` + `44` + `52` + `59`.
- **Build / recreate:** `56` → `57` → `62` → `60` → `pocs/README.md`.
- **Reverse / reproduce:** `61` → `53` → `research/` → `corpus/`.

## The map

| Range | Scope |
|-|-|
| `00` | Glossary — terms, layers, acronyms |
| `10` – `29` | Kernel: driver load, callbacks, handle stripping, memory scans, DSE / HVCI / VBS, hypervisor detection, PatchGuard, TSC, cert chain, physical memory, IOCTL surface, module integrity, historical bypass surface, hash dispatch catalogs, b.dll syscall table, IOCTL handler walk, minifilter altitude table, per-thread context |
| `30` – `39` | User mode: module layout, hooks, env scans, input integrity, overlay / window, DXGI / GPU, launcher + Easy services, EOS SDK touchpoints, UE5 anti-tamper, telemetry channel |
| `40` – `42` | Backend: verdict pipeline, ban taxonomy (enforcement ladder + scoring model), HWID (collection + spoofing + clean-reset) |
| `43` – `49` | Historical surface: BattlEye coexistence, user-mode bypass surface, references + BYOVD CVE map, UC thread catalog, EOSSDK export walk, launcher strings + `error_*` keys, VMP/Themida coverage map |
| `50` – `55` | Nov 2026 additions: module CDN + on-wire format, EAC-EOS binary internals fresh reversal, Linux EAC v2 port surface, external research index, Fortnite backend client surface, backend fork sprawl + endpoint drift |
| `56` – `63` | Protocol / rebuild / history: pipe protocol end-to-end, rules.bin + pbrules.bin format, cleaner ban-trace catalog, cheat architectures + detection surface, EAC emulation reality, reversal workflow + checklist, protocol-recreation dossier, build timeline + history |
| `64` – `65` | Dec 2026 update delta (EAC binaries); Fortnite 44.10 client-side surface from the Dec 17 dump (trailing-RX glue census, EOS delay-load block, reflected AC classes + negatives) |
| `66` – `67` | 44.10 in-process observations (page-protection watch, VEH audit, call-stack / RPC surface); shipping-EXE on-disk seal, TLS exit gate and live image |

Every numbered doc follows the same five-section contract (Overview,
Internals, Detection Vectors, Known Bypass Surface (historical /
public), References) with YAML front-matter pinning the sample
binaries each claim is derived from. Some large docs (e.g. `10_`,
`30_`, `42_`) append absorbed sub-docs as additional top-level
sections after the five-section body — these are marked with a
horizontal rule and a clear heading.
