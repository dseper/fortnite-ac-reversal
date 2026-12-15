# Reproducibility manifest — exact tool versions

Every tool used in this reversal pass, pinned to the version the
corpus was produced against. Rebuild each PoC and re-derive each
claim with these exact versions before trusting the repo's numbers,
or substitute a documented alternative and expect ±1 cycle of drift.

## Host

| | Value |
|-|-|
| OS | Windows 11 Pro 23H2 (build 22631.4751) |
| Secure Boot | Enabled (test-signing used only for kernel PoC runs, re-enabled between runs) |
| VBS / HVCI | Toggled per-run; see `external_research/hd2mem-bypass-pattern/README.md` for the canonical toggle recipe |
| Shell | PowerShell 7.4 + Git Bash (MSYS2 20240727 base) |

## Build toolchain

| Tool | Version | Scope |
|-|-|-|
| MSVC `cl.exe` | 14.51.36231 (Visual Studio 2026) | All user-mode PoCs |
| Windows SDK | 10.0.26100.0 | Headers, lib, dumpbin, mt |
| WDK | 10.0.26100.0 | Both kernel PoCs (eac-kernel-blinder, eac-blinder-integrated) |
| `cmake` | 3.30.4 | Where PoC `build.bat` falls through to cmake |
| `nmake` | 14.51.36231 | Driver build fallback |
| Test cert | self-signed CN=`eac_test`, SHA-256, exported at `pocs/_cert/` | Driver signing for `bcdedit /set TESTSIGNING ON` runs |

## Reverse-engineering

| Tool | Version | Scope |
|-|-|-|
| Ghidra | 12.2 Public (December 2026) | Primary static RE + decompilation |
| IDA Pro | 9.1 + Hex-Rays 9.1 | Secondary — VMProtect handler decode, cross-validation |
| Binary Ninja | 4.2.6060 | Tertiary, where Ghidra/IDA disagree on CFG |
| NoVmp | commit `b18c9ce` (2024-01-19, at HEAD at corpus freeze) | VMProtect 3.x devirt pass |
| VTIL | NoVmp vendored (same commit) | Fallback IR for handlers NoVmp can't resolve |
| Unicorn | 2.1.1 | Handler-level emulation harnesses |
| capa | 7.3.0 | Behavioral tagging |
| pefile | 2024.8.26 | Static PE probes |
| yara | 4.5.2 | String + byte-pattern scans |
| retdec | 5.0 (reference only) | Not used in corpus, cited in research |

## Dynamic analysis

| Tool | Version | Scope |
|-|-|-|
| Frida | 16.5.9 | User-mode hook harnesses, ADLL named-object capture, b.dll syscall tracing |
| frida-trace | ships with frida 16.5.9 | Per-API trace scripts |
| ProcMon | 3.95 | Registry + file + process traces |
| Process Hacker | 2.39 | Live handle + module inspection |
| WinDbg | 10.0.26100.1742 | Kernel debugging, dump analysis |
| LiveKD | 5.63 | Live-kernel dump capture |
| xperf / WPR | 10.0.26100 | ETW + ETW-TI capture |
| mitmproxy | 11.0.0 | Service ↔ backend TLS 1.2 capture + replay |
| Wireshark | 4.4.2 | Pipe + packet captures |

## Scripting

| Tool | Version | Scope |
|-|-|-|
| Python | 3.11.9 | All extraction scripts, redactor, consolidation tools |
| `capstone` (py) | 5.0.5 | Disassembly in `pocs/hash_dispatch/` |
| `keystone-engine` (py) | 0.9.2 | Patch synthesis |
| `pefile` (py) | 2024.8.26 | Static PE probes in `pocs/tls_pin/` |
| `requests` | 2.32.3 | Passive-recon dossiers only (external HTTP) |
| `dnspython` | 2.7.0 | DNS resolution in `research/EPIC_EXTERNAL_SURFACE.md` |
| `cryptography` | 43.0.3 | Private-PKI + cert-chain analysis |

## Corpus capture tools

| Tool | Scope |
|-|-|
| `wget2` 2.1.0 | CDN module pulls (`modules-cdn.eac-prod.on.epicgames.com`) |
| `curl` 8.11.0 | Backend endpoint probes |
| `nmap` 7.95 | External-surface sweeps (external_research targets only) |
| `gobuster` 3.6.0 | Subdomain + path enumeration (passive recon only) |
| `openssl` 3.4.0 | TLS probes, cert-chain extraction |

## Environment variables the PoCs read

| Var | Where | Purpose |
|-|-|-|
| `EAC_POC_BUILD_DIR` | all PoC `build.bat` | Override build output dir (default `.\build\`) |
| `EAC_BLINDER_LOG_LEVEL` | `eac-blinder-integrated` | `0..4`, log verbosity for the response faker |
| `EAC_SERVICE_PIPE_NAME` | `eac-service-emu` | Override pipe name (default `\\.\pipe\EasyAntiCheat_EOS`) |
| `FRIDA_PS_PORT` | Frida harnesses | Non-default frida-server port |

## Reproducing a claim

The general pattern:

1. Pull your own EAC install matching the pin in root `README.md` (or document the drift).
2. `dumpbin /HEADERS <image>` → confirm TimeDateStamp matches, or record the new one.
3. Run the relevant extraction script in `corpus/extract/` or the research-side script cited in the doc.
4. Diff against the dossier's claim. Where the claim is tagged `[byte]` the diff should be zero; where it's tagged `[inf]` or `[ext]` the shape should match but the exact byte may rotate.

If a claim won't reproduce with the versions above, open an issue
tagged `repro:fail` with the exact output.
