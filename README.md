# fortnite-ac-reversal

Reverse-engineering notes on Fortnite's EasyAntiCheat-EOS stack: the kernel
driver, the manually-mapped user-mode agent, the launcher DLL, the service
EXE, the EOS SDK integration, Fortnite's own integrity layer, and the
HWID / telemetry surface behind the ban pipeline. Dec 2026 build pass.

## Current sample set (Dec 7 2026 pin)

| Binary | Size | PE TimeDateStamp | SHA-256 prefix |
|-|-:|-|-|
| `EasyAntiCheat_EOS.sys` (driver) | 46,965,920 B | `0x6B16DF11` = 2026-12-07 07:05:53 UTC | `3a2527b3...` |
| `EasyAntiCheat.packed.dll` (`a.dll`, launcher) | 37,152,184 B | `0x6B16EC65` = 2026-12-07 08:05:57 UTC | `6f8514ad...` |
| `EasyAntiCheat_EOS.dll` (`b.dll`, agent) | 24,872,960 B | `0x6B16EC05` = 2026-12-07 08:04:21 UTC | `f4a01cb1...` |
| `EasyAntiCheat_EOS.exe` (service, v1.6.0) | 1,043,896 B | `0x6B03D856` = 2026-11-23 06:08:22 UTC | `8f4a4434...` |

The service shipped first as 1.6.0 (Nov 23); driver, `a.dll` and `b.dll`
followed in the Dec 7 drop. Per-binary delta against the Nov 17 sample:
[`docs/64_dec_2026_update_delta.md`](docs/64_dec_2026_update_delta.md).

Vendor baseline: [`research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md`](research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md)
cross-checks the stock EOS SDK v1.20.1.2 (CL 61032899, EAC-site package)
headers, tools and samples against the Fortnite pins.

```
      driver  (EasyAntiCheat_EOS.sys, 47 MB, VMProtect 3.x)
         |
         |  DeviceIoControl on \Device\EasyAntiCheat_EOS
         |  15 IOCTLs 0x22E007..0x22E06B
         |
      service EXE (EasyAntiCheat_EOS.exe, 1.6.0)
         |  primary channel: DeviceIoControl on \Device\EasyAntiCheat_EOS
         |  legacy/fallback: named pipe \\.\pipe\EasyAntiCheat_EOS
         |  3 named events, 64 KB shared memory
         |  framing: AES-GCM + RSA session signing
         |
      launcher DLL (a.dll, 37 MB, exports a..e)
         |
         |  manual-map into the game process
         v
      agent (b.dll, 25 MB, 0 static imports)
         |
         |  per-tick scans -> REPORT_* opcodes -> telemetry channel
         v
      api.epicgames.dev  ->  verdict pipeline  ->  kick / queue / HWID ban
```

The game process reaches the agent through a trust path anchored at
`Anti-Cheat Integrity Intermediate CA1` (Epic private PKI) and a per-build
integrity catalogue (`base.bin` + `base.cer`, plus `runtime.conf`).

## Repo layout

```
.
├── FORTNITE_EAC_COMPLETE.md      master dossier (single file)
├── FORTNITE_EAC_RESEARCH_FINAL.txt   plain-text research companion
├── README.md
├── CHANGELOG.md                  per-update record of verified/changed claims
├── CONTRIBUTORS.md
├── CITATION.cff
├── LICENSE                       MIT
├── SECURITY.md
├── STATUS.md                     claim-status matrix
├── TOOLS.md                      toolchain versions
├── docs/                         numbered reading order + analysis
├── research/                     flat research dossiers by surface
├── pocs/                         PoCs (C/C++), helpers (Python)
├── external_research/            third-party corpora and public references
├── original/                     early plain-text teardowns
└── corpus/                       dossiers, devirt chains, traces, binaries
```

## Where to start

| I want to... | Start here |
|-|-|
| See the whole stack on one page | [`FORTNITE_EAC_COMPLETE.md`](FORTNITE_EAC_COMPLETE.md) |
| Read in order | [`docs/README.md`](docs/README.md) |
| Check what is verified vs inferred | [`STATUS.md`](STATUS.md) |
| Kernel driver internals | [`docs/10_architecture_overview.md`](docs/10_architecture_overview.md) |
| User-mode agent / scanners | [`docs/30_usermode_module_layout.md`](docs/30_usermode_module_layout.md) |
| Launcher, service, preflight | [`docs/36_launcher_and_easy_services.md`](docs/36_launcher_and_easy_services.md) |
| EOS SDK touchpoints | [`docs/37_eos_sdk_touchpoints.md`](docs/37_eos_sdk_touchpoints.md) |
| EOSSDK export tables | [`docs/47_eossdk_full_export_walk.md`](docs/47_eossdk_full_export_walk.md) |
| Launcher error keys | [`docs/48_launcher_strings_and_errors.md`](docs/48_launcher_strings_and_errors.md) |
| Module CDN + on-wire format | [`docs/50_eac_module_cdn_and_onwire_format.md`](docs/50_eac_module_cdn_and_onwire_format.md) |
| Pipe protocol | [`docs/56_pipe_protocol.md`](docs/56_pipe_protocol.md) |
| `pbrules.bin` / `rules.bin` format | [`docs/57_rules_bin_format.md`](docs/57_rules_bin_format.md) |
| Ban traces / cleaner map | [`docs/58_cleaner_ban_traces.md`](docs/58_cleaner_ban_traces.md) |
| Cheat architectures + detection | [`docs/59_cheat_architectures.md`](docs/59_cheat_architectures.md) |
| EAC emulation | [`docs/60_eac_emulation_reality.md`](docs/60_eac_emulation_reality.md) |
| Reversal workflow / checklist | [`docs/61_reversal_workflow.md`](docs/61_reversal_workflow.md) |
| Protocol recreation dossier | [`docs/62_protocol_recreation.md`](docs/62_protocol_recreation.md) |
| Build timeline and history | [`docs/63_build_timeline_and_history.md`](docs/63_build_timeline_and_history.md) |
| HWID fingerprinting | [`docs/42_hwid_fingerprinting.md`](docs/42_hwid_fingerprinting.md) |
| Ban taxonomy | [`docs/41_ban_taxonomy.md`](docs/41_ban_taxonomy.md) |
| Backend verdict pipeline | [`docs/40_backend_verdict_pipeline.md`](docs/40_backend_verdict_pipeline.md) |
| EOS SDK v1.20.1.2 vendor baseline | [`research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md`](research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md) |
| Fortnite 44.10 client surface (in-process glue, EOS delay-load, reflected AC classes) | [`docs/65_fortnite_44_10_client_surface.md`](docs/65_fortnite_44_10_client_surface.md) |

## PoCs

All MSVC, Windows 11, C / C++17 (plus Python helpers).

| Dir | What |
|-|-|
| [`pocs/eac-emu-stub/`](pocs/eac-emu-stub/) | Two stubs: `eac_emu_stub.def` (EOS client-side anti-cheat interface exports + legacy EAC exports ords 20-26) and `b_dll_ordinals.def` (replacement exports at ords 1-5 for the b.dll agent) |
| [`pocs/eac-service-emu/`](pocs/eac-service-emu/) | Service emulator: pipe server, 3 named events, 64 KB shared memory, `ErrRpt_*` seed, TPM stubs, setup CLI |
| [`pocs/eac-launcher-wrapper/`](pocs/eac-launcher-wrapper/) | Launcher wrapper `a.dll` replacement: exports `a,b,c,d,e` |
| [`pocs/eac-kernel-blinder/`](pocs/eac-kernel-blinder/) | Kernel driver that neuters the EAC driver's callback surface |
| [`pocs/eac-blinder-integrated/`](pocs/eac-blinder-integrated/) | Loader-integrated blinder v0.3 with `response_faker` |
| [`pocs/adll_namedobj/`](pocs/adll_namedobj/) | Decrypt kit for the launcher's named-object table (Python) |
| [`pocs/hash_dispatch/`](pocs/hash_dispatch/) | Call-site enumerator for the fmix64 / splitmix64 dispatch sites (Python) |
| [`pocs/tls_pin/`](pocs/tls_pin/) | TLS-pin static-xref harness + setup-wrapper caller walker (Python) |

None of the PoCs bypass server-side session signing: `base.bin` / `base.cer`
are signed by Epic's private PKI. See
[`docs/60_eac_emulation_reality.md`](docs/60_eac_emulation_reality.md) Part 2.

## Build anchors (Dec 2026)

- Driver `EasyAntiCheat_EOS.sys`: TDS `0x6B16DF11`, 46,965,920 B, entry RVA `0x2A37F8`, 8 sections, 45-tag manifest at file offset `0x334AE0`.
- `a.dll`: 37,152,184 B, exports `a`=`0xCCCAA`, `b`=`0xCCD15`, `c`=`0xCCD49`, `d`=`0x4D9AA`, `e`=`0xCCD86`.
- `b.dll`: 24,872,960 B, 0 static imports, 5 unnamed ordinals at `0x13AB2E`, `0x2483C0`, `0x325060`, `0x13A97C`, `0x308510`.
- Service EXE: 1,043,896 B, `ProductVersion` 1.6.0, PE32 WOW64, build string `Nov 23 2026 06:08:10`.
- Hash-dispatch finalizer constant: `0xE56C1A3F52D83A47` (1,200 driver / 561 `a.dll` / 2,002 `b.dll` sites); legacy splitmix64 `0x9E3779B185EBCA87` retained in agent.
- Signing leaf: `CN=Epic Games Inc.`, THP `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`, DigiCert G4 CodeSigning CA1 -> DigiCert Trusted Root G4.
- Pipe AEAD: AES-GCM. TLS 1.2 (Schannel/libcurl). RSA session signing.
- EOSSDK-Win64-Shipping.dll: 47,839,632 B, 1,086 exports, 27 `EOS_AntiCheatClient_*` + 28 `EOS_AntiCheatServer_*`.

Constants rotate per build. Re-derive against your own pulled binaries;
[`docs/61_reversal_workflow.md`](docs/61_reversal_workflow.md) is the
checklist.

## Evidence tiers

- `[byte]` — read from the shipped binary (PE walk, string scan, disassembly).
- `[hdr]` — vendor SDK header text (`EOS-SDK-61032899-Release-v1.20.1.2`).
- `[tool]` — Epic tool output from that SDK package.
- `[pkg]` / `[pdb]` — package metadata / public symbol file from that SDK package.
- `[inf]` — inferred from behaviour or structure; no direct byte anchor.
- `[ext]` — external public source, cited inline.

Per-claim status lives in [`STATUS.md`](STATUS.md).

## Reproduction

You need the pulled EAC install matching the pin above
(`EasyAntiCheat_EOS.sys`, `.dll`, `.exe`, `a.dll`, cert bundle), plus:

- Ghidra 12.2 or IDA Pro 9.1+
- NoVmp (`corpus/tools/`) for the VMProtect pass
- WDK 10.0.26100.0 + MSVC 14.51.36231 for the kernel PoCs
- Python 3.11 for the extraction scripts in `corpus/extract/`

Exact versions and environment variables: [`TOOLS.md`](TOOLS.md).

## License

MIT for the research text and PoC source; third-party artifacts keep their
upstream terms — see [`docs/THIRD_PARTY.md`](docs/THIRD_PARTY.md).
