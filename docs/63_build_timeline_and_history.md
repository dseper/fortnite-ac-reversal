# 63 — Build timeline and history

*Covers: Fortnite's BattlEye → dual-stack → EAC → EAC-EOS anti-cheat evolution, 2017-present, with build fingerprints at each transition.*

---


Changelog from historical EAC (2018 Fortnite integration) to current Fortnite builds, showing which details changed relative to the architecture docs. Includes Fortnite-specific EAC history (BattlEye → dual-stack → EAC-only → EAC-EOS).

---

## Current build fingerprint (two-stage Dec 2026 drop: service 1.6.0 PE TDS 2026-11-23; driver + a.dll + b.dll PE TDS 2026-12-07)

> **Delta against the prior pin** (driver PE TDS 2026-11-17; file-system mtime ~2026-11-20; client signed 2026-11-26) is recorded byte-for-byte in `docs/64_dec_2026_update_delta.md`. Prior-pin rows below are retained for diff reference and marked SUPERSEDED where the Dec sample moved the field.

### Current sample set (Dec 2026 drop — primary pin)

| Artifact | Size (B) | SHA256 (prefix) | PE TimeDateStamp | Version |
|-|-|-|-|-|
| `EasyAntiCheat_EOS.sys` (kernel driver) | 46,965,920 | *(Dec-7 corpus, see `docs/64` §1)* | 2026-12-07 | — |
| `EasyAntiCheat.packed.dll` (`a.dll`, launcher wrapper) | 37,152,184 | *(Dec-7 corpus)* | 2026-12-07 | — |
| `EasyAntiCheat_EOS.dll` (`b.dll`, bundled scanner) | 24,872,960 | *(Dec-7 corpus; unsigned, null RSDS GUID)* | 2026-12-07 | — |
| `EasyAntiCheat_EOS.exe` (user-mode service, 32-bit PE32) | 1,043,896 | *(Nov-23 corpus)* | 2026-11-23 | **1.6.0** (was 1.5.9) |

Primary deltas (full table in `docs/64`):
- **Driver EP**: `0x27C438` → `0x2A37F8` *[SUPERSEDED / VERIFIED]*
- **Driver sections**: 9 → **8** (VM-section consolidation)
- **Driver `.pdata` function count**: 5,632 → **5,546** (−86)
- **b.dll `.pdata` function count**: prior → **+299 vs Nov**
- **Hash-dispatch constant (M1)**: `0xFF51AFD7ED558CCD` → **`0xE56C1A3F52D83A47`** (LE: `47 3A D8 52 3F 1A 6C E5`)
- **Module manifest file offset**: `0x303530` → **`0x334AE0`**
- **Service**: 1.5.9 → **1.6.0**; new Linux/Proton telemetry keys `AntiCheat.Info.LinuxLaunchCompatInfo` + `AntiCheat.Info.LinuxPlatformRequirement`
- Signing chain, driver altitude, cert pins, IOCTL base code, 15-IOCTL range, named objects, and EAC/BE handshake pipes remain unchanged across the drop.

### Prior pin — Nov 2026 (SUPERSEDED, retained for diff reference)

| Artifact | Size (B) | SHA256 | PE TimeDateStamp |
|-|-|-|-|
| `EasyAntiCheat_EOS.sys` (kernel driver, Nov) | 46,171,808 | `3eabcfe97e8a2bde0b3db1ab1645c66c8183f053588699d3409d93d2235c5d2b` | `0x6AFBE7DD` = 2026-11-17 05:36:29 UTC |
| `FortniteClient-Win64-Shipping_EAC_EOS.exe` (game-side EAC-aware launcher) | — | `ece78de48adf5793902f312ea520822530120c2ab240e016531daab21024283b` | signed 2026-11-26 |
| `EOSSDK-Win64-Shipping.dll` (pinned reference build; current live DLL post-Nov-26 drifted) | 47,891,344 (latest signed) | `35d96029...635b60` (latest signed 2026-11-09); pinned pre-Nov-26 build `7c3310271c39c19b140554f7263813853ce3c116636f7cb1c85ba35c056811e2` | MSVC link.exe; VERSIONINFO leaks Perforce changelist `59613098@Fortnite` |
| `eac_usermode_<13-digit>.dll` (rotating usermode stub, 8 Nt*VirtualMemory hooks) | 21,432 | `052c169c1f7384e119a75ca02e12e808237647076ac2522d0487e0a0fc527112` | signed by EasyAntiCheat Oy via DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1 |
| `EasyAntiCheat_EOS.dll` (Nov `b.dll`, **UNSIGNED**, loaded from service ciphertext at runtime, zero imports, 5 unnamed ordinals) | 24,245,760 | `c4d06ee450c2770588416228a5692265c68e9ae7cb199b19c19c8af8784b5dc0` *[Nov pin — see Dec row above for current corpus]* |
| `EasyAntiCheat.packed (1).dll` (Nov `a.dll`, post-stripped toolchain, null RSDS GUID, 20d 18h signing delay vs TDS flagged as anomaly) | 36,403,128 | `28b0756d2be21386ae826511deafec906976cf7e10db6e34856ad3b863ecd6e7` *[Nov pin — see Dec row above]* |
| `EasyAntiCheat_EOS.exe` (Nov service, v1.5.9, 32-bit PE32, WOW64 `0x14C`) | 1,041,336 | `0bbe6d48f45fc155f1c1d029df8de67f221b7329010164eda2dd06d7978340b9` *[Nov pin — superseded by 1.6.0 Nov-23 drop above]* |

Signing cert — current leaf (driver, EOSSDK, game-side launcher, service exe):
- Subject: `CN=Epic Games Inc., O=Epic Games Inc., L=Cary, S=North Carolina, C=US`
- Thumbprint: `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`
- Serial: `098C9339B51A60B6D52F36B70B5FAAA7`
- Chain: leaf → `DigiCert G4 CodeSigning CA1` → `DigiCert Trusted Root G4`
- Valid: 2026-02-02 → 2029-02-01
- TSA: `DigiCert Timestamp Responder 2026 1`
- CAB-F policy OID: `2.23.140.1.3` (EV code signing)
- HSM-backed EV CS key; ONE key signs all six Epic PEs. *(Source: live-verified cycle 3 signtool scan.)*
- Toolchain split: MSVC `link.exe` (EOSSDK — leaks Perforce changelist in VERSIONINFO); `lld-link` (driver + service + launcher — ASCII `"LLD PDB."` in RSDS-GUID tail); post-stripped (`a.dll`, `b.dll` — null RSDS GUID). Zero VMProtect section-name hits across all seven binaries — section names stripped everywhere.

> **Legacy leaf:** the "EasyAntiCheat Oy" leaf (expired 2026-10-29, still valid via timestamp counter-sig) applies only to `EasyAntiCheat_EOS_Setup.exe`; the live `.sys` / `.dll` / client-launcher / service-exe are all signed under the Epic Games Inc. leaf above.

> **Hash attribution:** `0bbe6d48...340b9` (attributed in community notes to "the driver v3.2.0.0", per MinaMeow) is the **service EXE** (1 MB, 32-bit PE32), not the driver. The driver in the current build is 46 MB with SHA256 `3eabcfe9...5d2b` *(live-verified cycle 3)*.
>
> **User-mode stub vs. scanner:** Doc 01 §95-98 (citing UC thread 772331) describes the bundled `EasyAntiCheat_EOS.dll` as a "forwarder/loader stub" with the real scanner dropped at runtime to `%WINDIR%\System32\eac_usermode_<Random>.dll`. In the current build the usermode stub at `%WINDIR%\System32\eac_usermode_<13-digit-random>.dll` (21,432 B, SHA256 `052c169c...7112`) is a **thin Nt\*VirtualMemory shim** (8 hooks: `NtAllocate/Read/Write/Protect/Query/Free/Flush/SetInformationVirtualMemory`; single global in-flight dword at `0x18000406c`, single global bypass byte at `0x180004068`; rotation is SESSION/SERVICE-DRIVEN — live cycle 3 observed 127s quiescence when service stopped), and the bundled 24 MB `b.dll` *[unverified: historical claim that it is itself the manual-map target]* carries scanner logic. The usermode stub is a syscall arbitrate shim, not a scanner.

---

## Part 1 — Fortnite's anti-cheat history

| Period | Anti-cheat | Notes |
|-|-|-|
| 2017 (launch — early BR) | **BattlEye** | Original Fortnite AC |
| 2017-2018 | BattlEye + EAC experiments | Epic began testing EAC integration before acquiring EAC |
| 2018 (October) | **Epic acquires Easy Anti-Cheat Oy** | Finnish company founded 2006; Epic now owned both the game and the AC |
| 2018-2021 | **BattlEye + EAC dual stack** | Both ACs ran simultaneously; cheat devs had to defeat both |
| 2021 | **EAC only** (BattlEye dropped) | Epic consolidation move |
| 2022+ | EAC migrating Classic → EOS variant | `EasyAntiCheat_EOS.*` stack |
| 2023+ | VMProtect 3.x, bundled hook baselines | Byte-scan of the Nov-20 driver found zero Ed25519 OIDs (see Crypto below); current signatures are RSA / ECDSA-P256. |
| 2024+ | ETW-TI subscription, `env_worker` drift detection | |
| 2024+ | TPM attestation via `EacQuoteKey` | Hardware-rooted trust |
| 2025+ | `PsSetCreateProcessNotifyRoutineEx2` with veto | Win11 23H2+ only |
| 2025+ | AES-256-GCM rules.bin | Up from AES-128-CBC |
| 2025+ | Daily correlation cadence | Down from weekly ban waves |

The dual-stack period (2018-2021) was unusual — both ACs ran in parallel. Each caught different cheat categories. **Fortnite private-server emulators specifically target the pre-2021 dual-stack configurations or earlier where defeat conditions differ.**

---

## Part 2 — Current-build headline changes

### Kernel driver

- **Expanded BYOVD matching.** *[unverified against current corpus]* `DRIVER_LIST` used to return name + hash; prior notes say current builds also return image size, signer cert thumbprint, and the Microsoft WDAC vulnerable-driver block-list state.
- **`PsSetCreateProcessNotifyRoutineEx2` on Win11 23H2+.** *[unverified against current corpus]* The newer kernel surface allows veto on process creation; corpus does not currently anchor this to a byte site in the Nov-20 driver.
- **ObRegisterCallbacks altitude moved.** *[unverified against current corpus]* Community notes list the old altitude as `"321000"`; the current altitude string has not been re-extracted in cycles 1-3.
- **Single static import.** Byte-verified (live cycle 3 PE scan): the only static import in `EasyAntiCheat_EOS.sys` is `FLTMGR.SYS!FltRegisterFilter`. Everything else is name-resolved through the VMP unpack stub. `DllCharacteristics = 0x01E0` (HIGH_ENTROPY_VA + DYNAMIC_BASE + FORCE_INTEGRITY + NX_COMPAT); **GUARD_CF is NOT set**, and `LoadConfig.GuardCFFunctionCount = 0` with `GuardFlags = 0x100` (`IMAGE_GUARD_RF_INSTRUMENTED` only) — CFG target table absent, CFG not enforced in the driver.
- **Minifilter dispatch table is a decoy.** `FLT_REGISTRATION` at `0x140311e00` (Size `0x70`, Version `0x203`); `OperationRegistration` at `0x1403122f0` with four `0x20`-byte entries. Index-2 entry uses a custom `0xFF` major (VA `0x140312330`, file offset `0x310d30`) with PreOp VA `0x1402480e4` and body `0x14038d940` (VMENTER seed `0xc16b54338d570354`). **6,464-line devirt shows ZERO FLT-ABI touches** in the body — no `PCFLT_CALLBACK_DATA` reads, no `FltGet*`, no `IRP_MJ` compare, no string compare. FltMgr never dispatches `MJ=0xFF` under V203. Verdict: **anti-analyst honeypot**, not a real minifilter hook. *(Source: cycle 2 G009.)*
- **Driver service is transient.** `EasyAntiCheat_EOSSys` kernel service **does not exist in the registry at rest** — the `.sys` is loaded via `NtLoadDriver` at game launch and torn down after. Persistent anchors do survive under `HKLM\SOFTWARE\WOW6432Node\EasyAntiCheat_EOS`: `ErrRpt_LastInitInfo1` (last driver kernel VA, e.g. `0xFFFFF80674450000`), `ErrRpt_LastInitInfo2` (loaded image size, e.g. `0x02C57000`), and `Attestation\QuoteKeyStatus = 0x2` with `QuoteKeyStatusCode = 0x0` (TPM AIK provisioned, `TPM_RC_SUCCESS`). AppCompatCache (Win11 10-timestamp format, 567 entries on reference host) is a passive SYSTEM-readable cross-reboot evidence surface. *(Source: cycle 3 live.)*
- **Driver signature DB.** 41 sub-patterns across 19 outer parent records (26 contiguous section-tag groups, 3 section tags: `.text`, `PAGE`, `PAGEKD`), replacing the earlier "24 rules" figure. Record format is 24-byte sig hash + 4-byte sub-pattern count + 4-byte zero pad (outer); 4-byte zero + 4-byte count + 4-byte zero (nested); 8-byte section tag + 4-byte size + 4-byte flags + N-byte pattern + N-byte mask (per sub-pattern). Primary target CONFIRMED = `ntoskrnl.exe` (28/41 sub-patterns land in a kernel-image section matching the rule's own tag; `PAGEKD` is unique to `ntoskrnl`/`securekernel`). *(Source: cycle 1 G004.)*
- **User-mode service surface.** `EasyAntiCheat_EOS` service: `WIN32_OWN_PROCESS`, 32-bit (WOW64 `0x14C`), `DEMAND_START`, `LocalSystem`. `PROTECTION_LEVEL=NONE` (not PPL), `SERVICE_SID_TYPE=NONE`, empty `RequiredPrivileges`, empty `FailureActions`, default inherited ACL. SCM SDDL carries a non-default `(A;;RPWPRC;;;WD)` ACE granting Everyone `SERVICE_START + SERVICE_STOP + READ_CONTROL` — explains Epic Launcher's no-UAC start. *(Source: cycle 3 live.)*

### Crypto (byte-verified, 2026-12-05)

**Byte-scan of the current build shows neither Ed25519 signatures nor ChaCha20-Poly1305: neither is present in any of the four primary binaries scanned** (no Ed25519 OID, no ChaCha20 strings, no Poly1305 strings).

Actual crypto surface in the current build (byte-verified unless flagged):

- **Hashing primitives (byte-verified, cycle 2 G014)**: SHA-256 K-table at `0x1800f69c0`, SHA-512 K-table at `0x1800f9110`, SHA-1 NI constants at `0x1800a2400`, CRC32C constants at `0x1800f6d00`. TLS 1.2 PRF labels present in agent DLL. RFC 3526 DH-2048 prime embedded.
- **AES Rcon attribution:** the sites `a.dll!0x1800f3ee0` and `a.dll!0x1800f3f38` are power-of-2 / saturating-bitmask tables, not AES Rcon.
- **a.dll `.data` ciphertext blob**: `0x180103000`, 22,272,811 B, Shannon entropy = 8.0000, χ² = 210.9 → ciphertext-class; primitive is NOT statically attributable because the decryptor sits behind the VMP stub at `0x18221a000`.
- **Signatures** *(partial verification — community-reported, re-extracted strings present)*: RSA (prior scan: 12 RSA public-key OIDs embedded in driver; 24 RSA references in service). ECDSA-P256 OID (`secp256r1`) present. No Ed25519 OID.
- **Symmetric encryption** *(string-level — ciphertext primitive not statically attributable, see blob above)*: `AES-128-CBC`, `AES-128-GCM`, `AES-256-CBC`, `AES-256-GCM` string labels all present in agent DLL. Pipe encryption is almost certainly AES-GCM (ChaCha20-Poly1305 strings are absent).
- **TLS**: TLS 1.2 PRF labels present ("master secret", "key expansion", "client finished", "server finished", "extended master secret"). No TLS 1.3 labels anywhere scanned.
- **TLS curves** *(string-level)*: secp256r1, secp384r1, secp521r1, secp256k1, secp224r1, secp192r1, brainpoolP256r1, brainpoolP384r1, brainpoolP512r1.
- **Compression**: zstd magic-byte hits confirmed in agent DLL. Oodle statically linked in launcher wrapper (codec set: Kraken, Selkie, Mermaid, Leviathan, Hydra, BitKnit, LZB16, LZBLW, LZHLW, LZNA, LZNIB).
- **Internal integrity / dispatch hashing**: see hash-algorithm section below.

### Hash-dispatch algorithm (characterized — not a standard Murmur)

Previous builds (MinaMeow v3.2.0.0) used the splitmix64 finalizer constant `0x9E3779B185EBCA87` — 1071 sites in driver.

**Current driver uses MurmurHash3's first multiplier as a reused constant, in a CUSTOM finalizer:**

```
0xFF51AFD7ED558CCD — 1,132/1,176 image-wide call sites confirm the custom-variant structure
```

SplitMix64's `0x9E3779B185EBCA87` has **0** occurrences in the current driver. The dispatch hash itself was rotated.

**The routine is not standard Murmur3 `fmix64`** *(source: cycle 2 G022)*. The byte-verified characterization is a **custom variant**: M1 (`0xFF51AFD7ED558CCD`) reused twice, variable right-shift derived from the top-4 bits of the first multiply, XOR-with-input terminator. Murmur's second finalizer constant `0xC4CEB9FE1A85EC53` is absent.

**Corollary (cycle 2 G022):** the ~1,059 `imm64` constants flagged in community notes as "unresolved precomputed hashes" are **not hashes**. They are per-call-site salts/multipliers `imul`'d with the hash **output** of a runtime register input, producing a composite table index. 51M hash evaluations × 11 schemes × 3 transforms yielded **zero preimages** — no preimage exists for these constants because they are not hash outputs. Hash-reverse tables built against them produce false negatives.

Agent DLL (`b.dll`) still has 4 sites of the old splitmix64 constant — different hash functions per module.

Record walker magic: the old `0xE7AECCAE` and multiplier `-0x5163F18C` both have 0 occurrences; new magic not yet identified.

**K3 extraction (cycle 2 G008):** hardcoding "K3 at body+52" misses 127 primary handlers (shifts 164 others when 1-3 extra `movabs rdx; mov [r12+0x1a0+8n], rdx` blocks push K3 to `+70`/`+88`/`+106`). The fix walks the tail anchor `49 03 8C 24 C0 00 00 00 48 B8 <K3:8> 48 01 C8 FF E0`. Universe grew 9,064 → 9,191 (zero unmatched), unique K3s 4,877 → 5,007, plus 101 null-K1 orphans caught. One corrected K3: handler `0x141faf5a5` K3 is `0x5c66e913d2f10ada` (the earlier `0xd0e899d0ba13a537` value was wrong).

### Scanners

- **Dual frame-capture path.** *[unverified against current corpus]* DXGI OutputDuplication plus Win32 `Graphics.Capture` on Win11.
- **Integrity hash set expanded.** *[unverified against current corpus]* Current builds reportedly hash `ntdll.dll`, `kernelbase.dll`, `win32u.dll`, and `dxgi`/`d3d11` stubs on top of game modules.
- **Hook-detector baselines moved on-DLL.** *[unverified against current corpus]* Reportedly from `\KnownDlls` to bundled known-good pages.
- **New `env_worker` thread.** *[unverified against current corpus]* Reported ~30s cadence environmental-consistency pass over SMBIOS / MAC / disk serials / machine GUID.
- **Service-side NtQSI class 0x40 chain (BYTE-VERIFIED, cycle 2 G016)**: service `EasyAntiCheat_EOS.exe` VA `0x43232F` calls `NtQuerySystemInformation` with class `0x40` = `SystemExtendedHandleInformation` (phnt naming; NOT winternl's `SystemEmulationProcessorInformation`). Chain: `NtQSI(0x40)` → `OpenProcess(0x40)` → `DuplicateHandle(0x100000)` → `NtQueryObject(2 = ObjectTypeInformation)` at VA `0x432596` → `"File\0"` UTF-16LE XOR filter. Resolver fn `0x431F50` has exactly one caller (`0x424D5E`).
- **Side-channel surface (BYTE-VERIFIED, cycle 2 META8)** — 7 anchored sites: CPUID-sandwiched RDTSC burst at `0x1400780f4`; LFENCE/RDMSR/LFENCE sandwich at `0x1401ae48e`; CPU-primitive dispatcher at `0x1400c76xx`; RDPMC handler at `0x14045efd9`; RTM XABORT_DEBUG trap at `0x1402481c0`; CET `rdsspq`/`incsspq` at `0x140249a66`; WRMSR/RDMSR verify shell at `0x140080919`. **Byte-verified absences**: no `PAGE_GUARD`, no SGX/PKRU, no plaintext LBR/BTS/PT MSR constants.
- **ETW-TI integration.** *[unverified against current corpus]* Reportedly subscribes to `Microsoft-Windows-Threat-Intelligence`.

### Telemetry

- **All transport consolidated to `api.epicgames.dev`.** *[unverified against current corpus]* Legacy `service.easyanticheat.net` endpoints resolve but return 410.
- **Pipe AEAD: AES-GCM, not ChaCha20-Poly1305** — no ChaCha20 or Poly1305 strings present in any scanned binary. Pipe is almost certainly AES-GCM (both `AES-128-GCM` and `AES-256-GCM` strings present in agent DLL; primitive itself gated behind the a.dll VMP decryptor at `0x18221a000`).
- **Compression with a baked dictionary.** Telemetry body is zstd — confirmed by zstd magic bytes (`0x28B52FFD`) at agent DLL offset `0x233B87`.
- **IPC path (byte-verified, cycle 1 G010).** Usermode stub's IPC dispatcher at VA `0x180002902` opens `\\.\EasyAntiCheat_EOS` via `CreateFileW` **each call (no handle caching)**, issues IOCTL `0x22E043` (FILE_DEVICE_UNKNOWN, Access R/W, Function `0x810`, METHOD_NEITHER), passes a 40-byte record as **both** input and output, then async-closes via `QueueUserWorkItem(NtClose)`. `0x22E043` is the `Nt*VirtualMemory` arbitrate channel; the note in `DETECTION_ioctl_semantics.md §4.7` describing it as an inline/constant-reply IOCTL is refuted. Trampoline semantic is log-and-arbitrate: build 40-byte record, submit, if `al != 0` the driver supplied an override at `[rsp+0x38]/[rsp+0x48]` and the real ntdll syscall **never executes**; if `al == 0` the call forwards to the cached real ntdll fnptr. 15 IOCTLs total, range `0x22E007..0x22E06B`, all METHOD_NEITHER; 13/15 handler shapes still require live + WinDbg to resolve (G005 dynamic kit).
- **anticheatlauncher.log (cycle 1 G025 + cycle 3 live).** Grammar: `[HH:MM:SS:mmm] [Platform] [Component] [Level] <msg>`. Known blacklist-error strings include `"QyqIMfzFuANpZHyRak"` and `"WinPmem"` at code 206. Known success code 301 (`"Easy Anti-Cheat successfully loaded in-game"`). **HWID/PII-free** — contains no `MachineGuid`, no CPU/disk serial, no MAC, no `EpicAccountId`.
- **Flag family `0x1Cxx` — environmental fingerprint anomalies.** *[unverified against current corpus]*
- **Correlation cadence.** *[unverified against current corpus]* Shortened from weekly to daily; high-severity chains trigger near-realtime bans.

### Current build — launcher wrapper (packed.dll / a.dll) pre-flight blocks

The launcher wrapper (`EasyAntiCheat.packed (1).dll`, 36 MB) performs pre-flight environment checks before game launch. Error keys new in this build:

- `error_dtrace_enabled` — Windows Dynamic Tracing (DTrace) must be off
- `error_dotlocal` — DotLocal DLL redirection must not be present (anti-hijack)
- `error_patched_boot_loader` — UEFI boot loader (bootmgr/winload) integrity — detects BlackLotus-class bootkits
- `error_missing_secure_core_feature` — Windows 11 Secure-Core feature required on compatible hardware
- `error_unsupported_arm64` — ARM64 Windows explicitly not supported
- `error_win10_22h2_required` — minimum OS raised to Windows 10 22H2
- `error_unrecognized_blacklisted_driver` — generic unrecognized driver category
- `error_kernel_modified` — PatchGuard-equivalent kernel integrity check
- `error_driver_verifier_enabled` — Driver Verifier running → block
- `error_case_sensitive_game_path` — per-directory case-sensitivity (NTFS modern feature) blocks

### Current build — tool/driver blacklist (plaintext in packed.dll)

Explicit named-tool blocks that fire in pre-flight. Every entry is a literal byte-string match:

**Anti-cheat conflicts** (refuses to run alongside):
- BattlEye, ACE-BASE (Chinese AC), EchoAC (Chinese AC), MyhProt2

**Cheat / cheat-dev tools:**
- Cheat Engine, Xenos Injector, HideToolz, Global Hack, Iuebesks

**Reverse-engineering / debug tools:**
- WinDbg, LiveKD, PCHunter64, PowerTool X64, WIN64AST (Chinese RE suite), Windows Kernel Explorer, BlEM, CAIs, WinD64, TermDD

**System / BYOVD-source tools:**
- CPU-Z (BYOVD source — cpuz141.sys / cpuz149.sys), WinIO (BYOVD), RWDrv (BYOVD), WinPmem (memory forensics driver), WinDivert (packet filter driver)

**Streaming / overlays:**
- Moonlight Engine (NVIDIA GameStream FOSS clone)

**Exploit variant fingerprints:**
- "SMEP Bypass (B)", "SMEP Bypass (C)" — specific SMEP bypass code variants detected by name

### Current build — EAC concepts

**EAC's own private PKI — "Anti-Cheat Integrity CA"**

Agent DLL contains strings for an internal CA chain. The label `Anti-Cheat Integrity CA11` is a **byte-adjacency artifact**, not a real CN: the byte immediately following `"CA1"` in the ASN.1 stream is `0x31`, the SET-OF tag and also ASCII `"1"`; a flat string dump misreads the tag as a trailing character. The real intermediate CN is `Anti-Cheat Integrity Intermediate CA1`. *(Source: live-verified cycle 3.)*

- `Anti-Cheat Integrity Intermediate CA1` (byte-verified)
- `Anti-Cheat Integrity Intermediate CA10` *[unverified against current corpus; may be a second ASN.1 artifact. Treat with caution.]*

EAC runs its own CA independent of Microsoft WDAC. Used for signing internal artifacts (game catalogs, pushed scanner modules, server-session attestations). Error string `"EAC index certificate revoked"` confirms EAC maintains its own cert revocation.

**Per-game `game.bin` hash catalog** *[unverified against current corpus]*

Agent DLL contains strings referencing a `game.bin` file. Semantic (reported): per-game hash catalog shipping with each title, signed by EAC's Anti-Cheat Integrity CA. Lists expected hashes for game files. Scanner validates every game file against it at launch. Error strings reported:
- `game_error.error_catalogue_corrupted`
- `game_error.error_catalogue_not_found`
- `game_error.executable_not_hashed`
- `"Unknown game file"`
- `"Untrusted system file"`

**Settings.json (live-verified cycle 3)**: on-disk at `%ProgramFiles%\Epic Games\Fortnite\FortniteGame\Binaries\Win64\EasyAntiCheat\Settings.json` (NOT `%AppData%`). 352 B, 10 flat keys, all string-typed, 4 of which are boolean-as-string.

### Current build — kernel driver structural deltas vs v3.2.0.0

*[unverified against current corpus; the specific RVAs below were measured against the previous build and have not been re-extracted since the 2026-11-17 PE TimeDateStamp driver (file-system mtime ~2026-11-20) landed.]*

- `.text` grew ~54 KB (`0x26F764 → 0x27C464`)
- Entry point RVA moved (`0x26F738 → 0x27C438`)
- Unnamed VM section (VM/handler blob) grew ~6.5 MB (`0x2316000 → 0x28B9000`)
- Manifest tag block offset moved (`0x2CE200 → 0x303530`)
- Manifest tag count 46 → 45 (`IZ` tag removed)
- `.pdata` grew by ~3056 bytes → more `RUNTIME_FUNCTION` entries

**`.pdata` residue in current driver (byte-verified, cycle 1 G029)**: 5,602 `RUNTIME_FUNCTION` records total (1,405 no-handler · 4,094 `EHANDLER` · 69 `EHANDLER|UHANDLER` · 34 `CHAININFO`). All 4,163 exception-carrying `UNWIND_INFO` records route through a single `__C_specific_handler`-shape stub at `0x1400479f8`.

### Remote scanner loading

- **`REMOTE_MODULE_LOAD` pipe opcode.** *[unverified against current corpus]* The launcher pushes signed auxiliary scanner DLLs to the agent at runtime from `modules-cdn.eac-prod.on.epicgames.com`. Not byte-anchored in cycles 1-3.

### Fortnite-side

- **UE5-current integration.** *[unverified against current corpus]* `IOnlineAntiCheatCommon` and `IAntiCheatModularFeature` interfaces, same binding pattern. The pinned Fortnite build anchor is in root `README.md` under "Current-build anchors" (`++Fortnite+Release-44.00-CL-61084164`); the older `43.11-CL-60803671-9C5D6FBE…` anchor appears in some legacy `HKCU GPUAnalytics` captures from an earlier reversal cycle and is retained here only for cross-reference.
- **Shipping exe signature-check on EAC init callback.** *[unverified against current corpus]* Reported: current builds verify both that EAC's init returned success and that the init callback carried an RSA/ECDSA signature over session state that only the real EAC can produce.

---

## Part 3 — What's unchanged

- **Callback APIs.** `PsSetCreateProcessNotifyRoutineEx` (or Ex2), `PsSetCreateThreadNotifyRoutine`, `PsSetLoadImageNotifyRoutine`, `ObRegisterCallbacks`, `CmRegisterCallbackEx`. Same surface, same semantics.
- **Handle strip mechanism.** Same `ObRegisterCallbacks` pre-op pattern, same strip mask.
- **VAD walker approach.** Still the primary method for catching manually-mapped modules.
- **Caller authentication model.** User-mode agent still has to present a signed session blob to the driver at CREATE time.
- **VMProtect 3.x as primary obfuscator.** Ultra-mutation + import protection enabled.
- **No BSOD policy.** The driver does not crash legitimate users on self-hash mismatch — it flags and reports; the backend decides.

---

## Part 4 — What's gone

- **BattlEye.** Dropped around 2021.
- **Legacy `easyanticheat.net` transport.** DNS still resolves, HTTP 410 on new sessions.
- **AES-128-CBC rules.bin.** *[unverified against current corpus]* Reportedly replaced by AES-256-GCM.
- **RSA-PSS rules.bin signature.** Replaced — current signature surface is RSA (12 RSA pubkey OID hits in driver, prior scan) or ECDSA-P256 (`secp256r1` OID hit, prior scan). Byte-scan found zero Ed25519 OIDs (`06 03 2B 65 70`) anywhere scanned — see the Crypto section.
- **Trusting `\KnownDlls` for hook-detector baselines.** Bundled baselines now.

---

## Part 5 — Milestone cheat events (what triggered which EAC changes)

> **Canonical timeline.** Doc 07 Part 21 contains a partial duplicate of this timeline (missing the 2022 LAPSUS$ entry) and is a cross-reference only; this list is canonical.

Specific events that triggered observable EAC changes:

### 2019 — Fortnite Winter Cheat Wave

- Large-scale hypervisor cheat deployment during the holiday season.
- Epic's response: emergency patch adding anti-VM timing checks in mid-December.
- Set the precedent for "major cheat events trigger mid-season EAC updates."

### 2020 — World Cup qualifier scandal

- Multiple accused cheaters in FNCS qualifiers.
- Epic rolled back prize distributions.
- Established the payout-hold policy still in use.

### 2021 — RTCore64.sys crackdown

- Microsoft added RTCore64 to WDAC block list.
- Many Fortnite cheats relied on it.
- Precipitated the move toward manual-mapped drivers + hypervisor cheats.

### 2022 — LAPSUS$ Nvidia breach

- Nvidia code-signing certs leaked.
- Several cheats briefly signed with leaked certs.
- Microsoft revoked within weeks.
- Reinforced the WDAC-at-load-time enforcement pattern.

### 2023 — BlackLotus era

- First publicly-disclosed UEFI bootkit bypass of Secure Boot (via CVE-2022-21894).
- Elite cheat vendors adopted bootkit persistence.
- EAC response: TPM attestation + Measured Boot PCR drift detection.

### 2024 — Project Reboot DMCA wave

- Epic went after Project Reboot derivatives aggressively.
- Multiple repos taken down.
- Private-server operators moved to pseudonymous hosting.

### 2025 — DMA proliferation

- Chinese FPGA DMA cards became $200 commodity.
- Fortnite ban wave specifically targeting DMA players.
- EAC added PCI configuration space enumeration + IOMMU state reporting.

---

## Part 6 — Version-triage quick tips

Identifying the EAC build before reversing:

- **`SplashScreen.png` in the bundle folder** often changes shape when EAC hits a version boundary. Not reliable alone but useful for rough dating.
- **Agent build string in telemetry packets** (`EAC_2026_MM_DD` pattern). Lift from a pipe capture.
- **Signer cert thumbprint on `.sys` + `.dll`.** `signtool verify /pa /v`. Thumbprints and sign dates narrow down the window.
- **IOCTL dispatcher size.** Current-build driver dispatcher is bigger than historical (new IOCTLs added).
- **Imports tab in IDA on the `.sys`.** Exactly one static import (`FLTMGR.SYS!FltRegisterFilter`) → current (everything else is name-resolved at runtime through the VMP unpack stub; byte-verified cycle 3). 50+ imports → pre-2019.
- **Current rules.bin file size + magic** (`EACR` header + GCM structure + RSA or ECDSA-P256 sig at end = current-build; no Ed25519 — see Crypto section).

---

## Part 7 — What might come next

Reasonable predictions based on trajectory (2026-2028):

- **Deeper TPM 2.0 integration** — attestation beyond just EK readout, into PCR-based policy enforcement.
- **Confidential compute** interactions — Intel TDX / AMD SEV-SNP for isolating EAC's own agent from hypervisor cheats.
- **CET integration** — using Control-flow Enforcement Technology against ROP-style cheats.
- **DRTM (Dynamic Root of Trust)** adoption — Windows' Secure Launch becomes EAC's baseline measurement.
- **Vulkan / explicit API hooks** — DXGI frame capture may extend to Vulkan swap chains.
- **AI/ML on the client side** — possible, with lightweight inference running locally to flag in-session anomalies pre-correlation.
- **Longer and more opaque correlation windows** — moving from daily to continuous correlation with Bayesian inference.

None guaranteed; all plausible based on 2026 trends.

---

## Part 8 — Build-triage signals (quick-reference)

| Signal | Location |
|-|-|
| EAC agent build string | Pipe `HELLO` message; also `.rdata` of `EasyAntiCheat_x64.dll` as UTF-8 `"EAC_YYYY_MM_DD"` |
| EAC driver build string | `.rdata` of `EasyAntiCheat.sys`, UTF-16 |
| Fortnite build version | `FortniteGame\Content\Build.version` (text file) OR `.rdata` of shipping exe |
| Fortnite UE engine version | UE5 build string in shipping exe's version info |
| EOS SDK version | `FileVersion` resource of `EOSSDK-Win64-Shipping.dll` |
| Driver signing cert thumbprint | `signtool verify /pa /v` on the `.sys` |
| Driver sign date | `signtool verify /pa /v` timestamp signature |
| Rules.bin build-id | First 8 bytes after the `'EACR'` magic + version field |

Match 3+ of these to pin down the exact build context.

---

**Next:** [01 — On-disk inventory](01-on-disk-inventory.md)
