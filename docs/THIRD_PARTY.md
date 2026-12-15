# Third-party artifacts - provenance and licensing

Inventory of material in this repo that is not original to the author.
The MIT license at the repo root covers the author's research text and PoC
source only; third-party executables, captures, certificates and upstream
research artifacts keep their upstream terms.

Columns: **Origin** (upstream project, forum, researcher, vendor),
**License** (as best determined; `UNKNOWN` = not established),
**Redistribution** (status for this repo), **Notes**.

## 1. Upstream research dossiers (`external_research/`, `research/`)

| Artifact | Origin | License | Redistribution | Notes |
|-|-|-|-|-|
| `external_research/hendev75-fortnite-linux-cheat.md` | hendev75 (GitHub) | UNKNOWN | Text summary and excerpts only | Annotation, not a copy. |
| `external_research/notes/uc_*.txt` | UnknownCheats threads | Forum TOS | Short quotes with thread URL | No full-thread dumps. |
| `research/EAC_*.md`, `research/EOS_*.md`, `research/EPIC_*.md`, `research/*` | Author's synthesis; references upstream | MIT (author portion); upstream citations retained | OK | Each file cites upstream sources inline. |
| `corpus/dossiers/*` | Mixed upstream dossiers | Mixed / UNKNOWN | Cited; not standalone copies | Indexed in `corpus/INDEX.md`. |

## 2. Third-party binaries and bundles (`corpus/eacemu/`, `corpus/more_ac/`, `corpus/binaries/`)

| Artifact | Origin | License | Redistribution | Notes |
|-|-|-|-|-|
| `corpus/eacemu/eos.json` (desire-market bundle) | `desire-market` emulator bundle, publicly circulated | UNKNOWN | Credential fields `client_secret` / `server_client_secret` redacted in `docs/analysis/01-desire-market-emulator.md` | Full bundle from the upstream source. |
| `corpus/eacemu/eac_pack_extracted/EasyAntiCheat/Certificates/base.bin` | Real EAC install, bundled by the emulator author | Epic Games proprietary | Epic-proprietary; kept for completeness in `corpus/` | Byte-identical to what ships in installed EAC-EOS products. |
| `corpus/eacemu/spoof.sys`, `eacemu_emu.dll`, `eacemu_game.exe` | `desire-market` emulator | UNKNOWN | Upstream-only; retained for cross-reference | 1970-01-01 timestamp wipe on `eacemu_emu.dll` noted in `docs/analysis/01`. |
| `corpus/more_ac/eac-eos-fortnite-analysis-main_[unknowncheats.me]_/` | UnknownCheats-hosted upstream analysis kit | UNKNOWN | Removed from the tree | No longer present. |
| `corpus/binaries/*` | EAC-shipped binaries from installed-Fortnite sample | Epic Games proprietary | Epic-proprietary; fingerprinting only | Size-limited copies; see `corpus/GITHUB_SIZE_LIMITED.md`. |

## 3. Cert and TLS artifacts (`corpus/*/Certificates/`)

| Artifact | Origin | License | Redistribution | Notes |
|-|-|-|-|-|
| `base.cer` (Fortnite leaf) | Installed EAC install | Epic Games proprietary | Analysis published; raw DER retained for cross-reference | Subject `CN=prod-fn`; issuer `Anti-Cheat Integrity Intermediate CA1`. |
| Embedded intermediate certs (`a.dll:0xf4d50`, `b.dll:0x2f46c0`) | Embedded in EAC binaries | Epic Games proprietary | Analysis only | 1,511 B DER each; byte-identical in both DLLs. |

## 4. Toolchain references (`TOOLS.md`)

| Tool | Origin | License | Redistribution | Notes |
|-|-|-|-|-|
| MSVC 14.51.36231 (Visual Studio 2026) | Microsoft | Microsoft toolchain license | Not redistributed | PoC `build.bat` invokes `cl.exe`. |
| WDK 10.0.26100.0 | Microsoft | Microsoft WDK license | Not redistributed | Kernel-blinder PoCs only. |

## 5. Not covered

- Session-scoped working files.
- Link-outs to forum threads (forum TOS apply to the source).
- `corpus/_prior_repo_clone/` - earlier snapshot retained verbatim;
  inherits whatever license the original sibling has.

## Reporting a provenance issue

Open an issue tagged `provenance:fix` with the file path and correction.
