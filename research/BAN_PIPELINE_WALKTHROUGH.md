---
title: EAC Ban Pipeline — Integrated Walkthrough
status: final
scope: integration-layer over the 42 numbered dossiers + supplemental ~750 byte-verified dossiers
pin: EAC-EOS, Nov 2026 (Fortnite)
evidence_tiers: [byte] / [emu] / [dyn] / [inf] / [ext] / [verify]
---

# EAC Ban Pipeline — Integrated Walkthrough

**Purpose.** Your 42 numbered dossiers each cover a layer. This document traces
**one detection** all the way from a kernel scan firing to a user-visible
error on-screen, stitching the layers together with byte-anchored citations
and marking every transition whose evidence is still `[inf]` or `[ext]` rather
than `[byte]`. Read this as the join-table that turns a dossier library into
an operational trace.

**Evidence conventions.** Every claim carries an inline citation:
- `[byte: file @ VA]` — statically byte-verified from the pinned sample.
- `[byte: negative]` — confirmed absent after a targeted search.
- `[inf]` — inference from byte evidence but not a direct byte observation.
- `[ext]` — external / public contract, not byte-recoverable from client.
- `[dyn]` — only observable with runtime tracing; open work.

Pinned sample: `EasyAntiCheat_EOS.sys` + `EasyAntiCheat_EOS.dll` (adll) +
`EasyAntiCheat_EOS/b.dll` (bdll) + `EasyAntiCheat_EOS.exe` (svc) +
`EasyAntiCheat_EOS_Setup.exe` (launcher) + `EOSSDK-Win64-Shipping.dll`
(SHA-256 `7C33…11E2`, ImageBase `0x180000000`).

---

## §0 The chain in one picture

```
 USER MACHINE                                       EPIC BACKEND
 ───────────────────────────────────────────        ─────────────────────────
                                                    
 (1) HWID collection  ──┐                           
     eossdk/svc/launcher│                           
     + MSRs/CPUID       │                           
     + MachineGuid      │                           
     + MAC/HID/EDID     │                           
                        ▼                           
 (2) Kernel scan fires                              
     driver: 11 scan rules                          
     → sets detection flag                          
     (flag struct offsets                           
      INSIDE VMP exec blob)                         
                        │                           
                        ▼                           
 (3) Agent dispatch     ◄───── 15 b.dll IOCTLs      
     user/kernel bridge        (2 handlers recovered;
                                13 VMP-encoded)     
                        │                           
                        ▼                           
 (4) svc event-emit                                 
     dispatcher @ 0x00413440                        
     numeric case → AntiCheat.* name                
     (23 case values documented)                    
                        │                           
                        ▼                           
 (5) libcurl + Schannel POST ─────────────────────► (6) DataRouter ingest
     application/json                                   api.epicgames.dev/
     User-Agent: Service/1.5.9                           telemetry/data/
     pinned-key [inf]                                    datarouter/api/v1/
                                                        public/data
                                                        AppID=EOSSDK.AntiCheat
                                                        Ext.Service
                                                        UploadType=sdkevents
                                                                │
                                                                ▼
                                                    (7) Correlate / Decide
                                                        [ext] — not byte-visible
                                                                │
                                                                ▼
                                                    (8) Verdict issued
                                                        provider contract via
                                                        EOS_EAntiCheatCommon
                                                        ClientActionReason
                                                        (11 values, 7=Backend
                                                        Violation, 10=Perm)
 (10) Local registry/file ◄──────────────────────── (9) Enforcement push
      flag writes                                        via EOS SDK vtable
     ErrRpt_GameState,                                   offsets +0x10/+0x20/
     ErrRpt_GameCrashInfo*,                              +0x40/+0x80
     QuoteKeyStatus,                                     
     Attestation record                                  
                        │                           
                        ▼                           
 (11) Fortnite kick /                                
      refusal → host-game                            
      Core.PlayerKicked                              
      {KickReason=                                   
       PartyKickPlayerCheating}                      
                        │                           
                        ▼                           
 (12) User-visible banner                           
      62 launcher error_*                            
      keys → .rdata                                  
      localized string                               
```

Arrow (4→5), (6→7), (8→9), and (7↔10) are each a single `[inf]`/`[ext]` hop
documented in §10. The rest of this document follows this flow layer by layer.

---

## §1 Identifier inventory — what EAC reads to label this machine

Sources: `DETECTION_hardware_fingerprint.md`, `42_hwid_fingerprinting.md`,
`DETECTION_registry_watchlist.md`, `EAC_COMPLETE_DETECTION_MAP.md §1`.

### 1.1 The six independent CPU collectors

EAC collects CPU features from **six independent code paths** across its
binaries. A cheater hooking one site leaves the other five untouched —
the discrepancy is itself a signal.

| # | Signal | driver | bdll | adll | svc | launcher | eossdk |
|---|---|---|---|---|---|---|---|
| CPUID 0 vendor | `GenuineIntel` / `AuthenticAMD` | `0x140272010` | `0x18022b994` (XOR-compare) | `0x1800c88b8` | `0x40af17` | `0x1400c5fd4` | `0x1809d17a6` |
| CPUID 1 feat | stepping/family/model, feature flags | `0x140272029` | `0x18022b9ba` (mask `0xfff3ff0`) | `0x1800c88da` | `0x407918`, `0x40af0c` | `0x14011f5d2` | `0x1809d1881` |
| CPUID 7/0, 7/1 | extended features incl. AVX512_BF16 | `0x140272255` | `0x18022ba3c`, `0x18022ba61` | `0x1800c8981` | — | `0x14011f654`, `0x14011f679` | — |
| CPUID 0x24 | AVX10 / APX | — | `0x18022ba71` | `0x1800c8991` | — | — | — |
| CPUID 0x80000002..4 | 48-byte brand string | — | — | — | — | — | `0x1809d1801..0x1809d1835` |
| CPUID 0x80000001/5/8 | ext features, L1 info, phys/virt addr, logical cores | — | — | — | — | `0x1400c5bdf, 0x1400c6086, 0x1400c6096` | `0x180664149..0x180664eb6` |

`[byte]` All call sites confirmed via static disassembly.
`[inf]` No single collector carries a "canonical" HWID — the composite is
assembled from all six readings; the exact combiner lives inside the VMP
exec blob and is not statically recoverable.

### 1.2 MSR / low-level CPU reads (anti-rootkit)

- **MSR `0x834`** (`IA32_X2APIC_LVT_PMI`) — `rdmsr` with `ECX=0x834` at driver
  `0x140385232` and `0x140389e16`. **Dual sites** — a single-site PMI hook
  won't bypass. `[byte]`
- **103 other MSR read sites** — ECX computed at runtime inside VMP handlers,
  file offsets `0x5618 .. 0x350ba7`. SSNs not statically resolvable; needs
  dynamic trace. `[dyn]`
- **XGETBV / XCR0** — driver `0x140272206`, immediately after CPUID vendor
  compare. Feeds VM-detect scoring; `XGETBV` can `#UD` in some hypervisor
  configs, so its reachability is itself a feature. `[byte]`

### 1.3 Timing-based hypervisor detection

- **SGDT + RDTSC bracket** — driver `sgdt @ 0x14038773e` → `rdtsc @ 0x140387741`.
  Classic HV timing probe: SGDT is privileged on real hardware, trapped+emulated
  under HV, measurable latency delta. `[byte]`
- **SIDT + RDTSCP bracket** — bdll `sidt [rax] @ 0x18009fe56` → `rdtscp @ 0x18009fe5e`.
  RDTSCP's ECX output is `IA32_TSC_AUX` (per-CPU); HVs spoof it with different
  strategies than RDTSC. `[byte]`

### 1.4 Hardware-rooted identity (TPM)

- Static import of `tbs.dll!Tbsi_GetDeviceInfo` at svc IAT `0x4cc310`, call
  gate `0x433c26` **requires TPM v2** to proceed. `[byte]`
- AIK material path: `NCryptImportKey "PcpTpmPersistentKeyBlob"` →
  `NCryptExportKey "OpaqueKeyBlob"` → `TPM2_EvictControl (CC=0x120)` under
  `TPM_RH_OWNER` with `TPM_RS_PW`. Persisted at
  `HKLM\SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys\EacQuoteKey`
  (REG_BINARY). `[byte]`
- Delete-then-reprovision at svc `0x41f421 → 0x41f47f (RegDeleteValueW) → RegCloseKey`.
  `[byte]`
- Attestation state record — magic `0x1eac92f3`, DWORD fields
  `QuoteKeyStatus` + `QuoteKeyStatusCode`, magic cmp `0x432c69`. Stored at
  `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation`.
  `[byte]`
- EK certificate via dyn-resolve `TpmCoreProvisioning.dll!TpmRetrieveEkCertificate`
  (`LoadLibraryW` + `GetProcAddress`). `[byte]`
- PCRs 4/5/7/8 + WBCL driven through Microsoft Platform Crypto Provider; feeds
  `error_patched_boot_loader`. `[byte: provider] + [inf: binding]`

### 1.5 Software identity anchors

| Anchor | Source | Call site |
|---|---|---|
| `HKLM\Software\Microsoft\Cryptography\MachineGuid` | `RegOpenKeyExW`+`RegQueryValueExW` | eossdk `0x1809eff5a` |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuild/ProductName/ReleaseId/UBR` | registry reads | svc `0x4127d7`, launcher `0x14001abdf`, eossdk `0x18171026c` |
| `HKLM\SOFTWARE\Epic Games\EOS[\MainService]` install state | registry reads | eossdk `0x181141aad`, `0x18113711d` |
| NIC MAC addresses (full `PhysicalAddress[0..5]`) | `IPHLPAPI!GetAdaptersAddresses` flags=`0x3e` (AF_INET6\|AF_INET) | eossdk `0x181726aa0`, `0x181a58737` |

### 1.6 Peripheral fingerprint (HID / raw input)

- `SetupDiEnumDeviceInfo` launcher `0x1402150e5`;
  `SetupDiEnumDeviceInterfaces` `0x140215047`, `0x140215427`;
  `SetupDiGetDeviceInterfaceDetailA` `0x14021507c`, `0x1402150b2`. `[byte]`
- HID feature report via `DeviceIoControl @ 0x140214ca3` with IOCTL `0xB0192`
  (`IOCTL_HID_GET_FEATURE`). `[byte]`
- Raw-input device info via `GetRawInputDeviceInfoA` with command `0x2000000b`
  (`RIDI_DEVICEINFO`) at launcher `0x1401a346b` and 7 adjacent sites. Returns
  vendor/product/HID-usage-page/keyboard subtype. `[byte]`

### 1.7 bdll direct-syscall surface

- **265 `0F 05` sites** (237 real = 106 main `.text` + 131 anon exec section +
  28 .rdata false-positives).
- SSN computed per-site as
  `SSN = ((V · C1 ⊕ C2) · K) ⊕ (V · C3) ⊕ C4`.
- `V = 0x94D049BB133111EB` (Wyhash multiplier, reused 1973× across image).
- **Provably underconstrained** — ≥ 2³¹ valid `(V, K)` pre-images per target
  SSN. Shared-constant grouping yields **≥ 49 distinct Nt\* APIs**, but
  concrete names require kernel-side syscall trapping. `[byte: structure] + [dyn: names]`

### 1.8 What is NOT collected (byte-verified negative)

The public composite-model literature claims EAC pulls SMBIOS UUID, board
serials, disk serials, DXGI adapter, monitor EDID, USB device serials, and
PCI config. In the pinned sample, **zero plaintext matches** for any of:
`SMBIOS`, `RSMB`, `SystemFirmwareTable`, `EnumSystemFirmwareTables`,
`GetSystemFirmwareTable`, `Enum\PCI\`, `Enum\USB\`, `PCI\VEN_`, `USB\VID_`,
`PhysicalDrive`, `IOCTL_STORAGE_QUERY_PROPERTY (0x2D1400)`,
`IOCTL_DISK_GET_DRIVE_GEOMETRY (0x70000)`, direct `0xCF8/0xCFC` port I/O.
`[byte: negative]` — from `DETECTION_hardware_fingerprint.md §7, §8, §12`.

The primitive to collect them exists — svc dyn-resolves
`GetProcAddress(ntdll, "NtQuerySystemInformation")` at `0x432004..0x432031` —
and `SystemFirmwareTableInformation` (class 76) is a trivial argument to
that primitive. But usage with that specific class is inferred capability,
not byte-observed. `[inf]`

---

## §2 Scan primitive → in-memory flag — the 15 IOCTLs

Sources: `27_ioctl_handlers_full_walk.md`, `DETECTION_ioctl_semantics.md`,
`EAC_COMPLETE_DETECTION_MAP.md §11`.

### 2.1 IOCTL encoding

All 15 share: `DeviceType=0x22` (`FILE_DEVICE_UNKNOWN`), `Access=3` (R+W),
`Method=3` (`METHOD_NEITHER`). Top-level dispatcher `0x1400877C5`;
dispatch itself is **VMProtect-encoded, not fmix64** — the canonical fmix64
second multiplier `0xC4CEB9FE1A85EC53` has **zero occurrences**; what's
reused is `0xFF51AFD7ED558CCD` (1176×), a bespoke VMP mixer. Inverting the
dispatcher to recover IoControlCode→handler without runtime observation is
open work. `[byte: structure] + [dyn: binding]`

### 2.2 Per-IOCTL semantic recovery

| IOCTL | svc code | Handler VA | What it does | Flag populated | Recovery |
|---|---:|---|---|---|---|
| `0x22E007` | `0x801` | `0x1400C79C0` | VM micro-op; `sub r10,rax; call r10` | VM-internal (shared 14753-byte parent `[0xC7788..0xCB129]` +0x238) | VMP |
| `0x22E00F` | `0x803` | `0x1400C74A3` | Interior re-entry (+2) of shared VMP parent | Same VM state slot | VMP |
| `0x22E017` | `0x805` | `0x1400CAEC2` | VM-opcode trampoline, LEA+JMP to `0x1400C8D3A` | Shared VM continuation | VMP |
| `0x22E01B` | `0x806` | `0x1400CB391` | Per-byte iterator; decrypts callback ptr via `movabs K1,K2; imul; xor` → `[rsp+0x40]` | Stack-resident callback | Partial |
| `0x22E01F` | `0x807` | `0x1400CB637` | `SafeDispatch_UserCallback` @ `0x1402482A0`; optional cb at `[rbp+0x1A8]` | Stack canary `[rbp+0x20] xor [rbp+0x18]` — not an auth path | Partial |
| `0x22E023` | `0x808` | `0x1400CC32F` | Reads `r12+{0xE0, 0xE8, 0x150, 0x168}` | VM context slots `+0x0 / +0xC0 / +0x198` | VMP (no `.pdata` entry) |
| `0x22E043` | `0x810` | inline | Constant-reply / ping | — | Inferred |
| **`0x22E047`** | `0x811` | `0x1400CC729` | **PE section walker** — `IMAGE_SECTION_HEADER` stride `0x28`, matches 8-byte Name, writes `image+VirtualAddress` through arg 6, `VirtualSize` zero-ext → R9. Keyed checks `0x823` + `0xE03AA258`. Test key `0x0C47394295C18059`: bias `0x18`, loop dec `1`, success `0x11195901` | `*r15 ← section base`, `*rsi ← VirtualSize` | **Full** — 11/11 synthetic cases pass `probe_ioctl_22e047.py` |
| **`0x22E04B`** | `0x812` | `0x1400576E6` | **VMP VM-handler template** — `next_handler = ctx[0xC0] + new_VIP + KEY3` with `K1=0x864A24965B9EFB16`, `K2=0x58217A2608B1D9B4`, **`KEY3=0x7D138C06E585A82F`** (per-session roll) | Writes new VIP to `[r12]` and `[r12+0x198]`, jumps `rax` | **Full** — no `.pdata` entry (VM dispatch template) |
| `0x22E04F` | `0x813` | `0x1400CD26C` | Integer comparator wrapper — two decrypted indirect calls, second compares returned value against a size | Status-only | Partial |
| `0x22E053` | `0x814` | `0x1400CD4FA` | Two-step indirect-call wrapper; `xor r12d,r12d; mov eax,r12d; ret` success tail | Status-only (0=success) | Partial |
| `0x22E05B` | `0x816` | `0x1400CD89E` | **Path-scan primitive** — walks `[rsi+8]` for `0x2E` (.) / `0x5C` (\\); encrypted tag match `0xB384 / 0x550C / 0xC012`; calls `__memmove_small` + tail-memset | Filename/path validation output | Partial |
| `0x22E063` | `0x818` | `0x1400CDD2E` | **Signature-scan setup** — spills ~20 decrypted constants into `[rsp+0x98..0x1C8]` | Pre-loads 0x100-byte signature template at `[rsp+0x190]` | Partial |
| `0x22E067` | `0x819` | `0x1400CE12D` | **Signature-scan body** — three masked-byte-match loops over 0x100-byte template at `[rsp+0x190]`, three `__memset(0x14027C200)` zero-wipes | Buffer ptr `[rsp+0x128]`, accumulator `[rsp+0x40]`, mask `[rsp+0x120]`, memcmp cb `[rsp+0x140]` | Partial |
| `0x22E06B` | `0x81A` | `0x1400CE405` | **Loaded-module iteration** — stride `0x128`, name-offset struct+`0x26`; inline `strlen` on pointed name; encrypted fn ptr at `[rip+0x246EC1]` | Module-descriptor name match | Partial |

Sparse jump table `0x14031CB30` has 115 signed-i32 entries → VM opcode
handlers `0x1400C78xx..0x1400CA0C5`, **not** IOCTL handlers. 68/115 fall
back to VM epilog `0x1400CA0C5`, 42 unique real targets. `[byte]`

### 2.3 What this surface implies

**Recovered IOCTLs tell us the primitive library.** Two primitives are
fully byte-recovered: a PE section walker (`0x22E047`) and a VMP next-handler
template (`0x22E04B`). The rest are 13 operations the driver exposes to
user-mode: path scanning, signature scanning against a 256-byte template,
loaded-module iteration, integer comparators, callback dispatchers. These
are **the building blocks** — the actual detection rules that call them
sit inside the VMP-encoded dispatcher and are open work.

---

## §3 Flag → outbound telemetry — the event-emit rail

Sources: `39_telemetry_channel.md`, `SVC_TELEMETRY_ENDPOINTS.md`,
`48_launcher_strings_and_errors.md`, `DETECTION_trigger_to_event_xref.md`,
`DETECTION_CATEGORY_TO_EVENT.md`.

### 3.1 Transport

- Statically-linked **libcurl + Schannel**.
- Headers: `User-Agent: Service/1.5.9` (also `Easy Anti-Cheat EOS/1.0.0` on
  classic path), `Content-Type: application/json`.
- `CURLOPT_PINNEDPUBLICKEY` is supported, but `sha256//` pin strings
  **are not in plaintext** anywhere in the binary (`[byte: negative]`) —
  pin values are either obfuscated or runtime-computed.
- Body framing / batching / retry window: `[inf]` only — exact batch sizes
  and timers are not statically carved.

### 3.2 Endpoints

| # | URL (query elided) | AppID | UploadType |
|---|---|---|---|
| 1 | `https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data` | `EOSSDK.AntiCheatExt.Service` | `sdkevents` |
| 2 | `https://datarouter.ol.epicgames.com/datarouter/api/v1/public/data` | `easyanticheat` | `eteventstream` |
| 3 | Same (1,2) with scope `EOSSDK.AntiCheatExt` | — (launcher scope) | — (BootstrapperResult emit) |
| 4 | `https://modules-cdn.eac-gamedev.on.epicgames.com/modules/{productid}/{deploymentid}/{system}` | — | — (manifest, UA `EasyAntiCheat-Client/1.0`) |
| 5 | `https://modules-cdn.eac-prod.on.epicgames.com/modules/{productid}/{deploymentid}/{system}` | — | — (manifest) |

Caldera RACP is **not** mentioned by name in any `source_mds/*` file — the
Caldera host appears in your `recon/` capture analysis and in `pass5/`
findings, but the pinned client dossiers never reference it. That whole
transition between client telemetry and Caldera's RACP identity binding is
`[ext]` for the dossier corpus. See §10 gap 5.

### 3.3 Event-emit dispatcher (svc, @ `0x00413440`)

Called from `0x004267a8` (inside the `0x00425570` ServiceMain event
processor), itself grand-called by the `0x0042b770` state-gated controller.

**Common payload fields**: `entId`, `OSName`, `OSVer`, `BuildId`, `SessionId`.

**Numeric case → event name** (`AntiCheat.*.<name>`). **All byte-verified
emitter VAs**:

| case | event name | emitter VA | distance to producer |
|---:|---|---|---:|
| `-1` default | `AntiCheat.*.Undefined` | `0x004137cb` | `0x38b` |
| `0` | `AntiCheat.Generic.TestValue` | `0x004136ea` | `0x2aa` |
| `1` | `AntiCheat.Error.Bugcheck` | `0x00413636` | `0x1f6` |
| `2` | `AntiCheat.Error.BugcheckDetailed` | `0x00413664` | `0x224` |
| `3` | `AntiCheat.Error.GameTrust` | `0x0041364d` | `0x20d` |
| `4` | `AntiCheat.Error.GameApplicationError` | `0x0041356b` | `0x12b` |
| `5` | **`AntiCheat.Error.IntegrityViolation`** | `0x00413798` | `0x358` |
| `6` | `AntiCheat.Warning.ChunkFailure` | `0x00413765` | `0x325` |
| `7` | `AntiCheat.Warning.GameTerminationAbnormal` | `0x004134e6` | `0xa6` |
| `8` | `AntiCheat.Error.GameHardError` | `0x004137b7` | `0x377` |
| `9` | `AntiCheat.Warning.AbnormalShutdown` | `0x00413779` | `0x339` |
| `10` | `AntiCheat.Error.Launch` | `0x0041360e` | `0x1ce` |
| `11` | `AntiCheat.Warning.BadOSVersion` | `0x00413701` | `0x2c1` |
| `12` | `AntiCheat.Error.ValidateError` | `0x00413683` | `0x243` |
| `13` | `AntiCheat.Info.DriverInitResult` | `0x00413497` | `0x57` |
| `14` | `AntiCheat.Error.ServiceUpdateFailed` | `0x0041372f` | `0x2ef` |
| `15` | `AntiCheat.Info.DriverInitTime` | `0x004136b1` | `0x271` |
| `16` | `AntiCheat.Info.DriverUnloadDuration` | `0x0041359d` | `0x15d` |
| `17` | `AntiCheat.Error.GameException` | `0x00413718` | `0x2d8` |
| `18` | `AntiCheat.Error.NetworkProtocol` | `0x0041369a` | `0x25a` |
| `19` | `AntiCheat.Error.Theia` | `0x00413523` | `0xe3` |
| `20` | `AntiCheat.Info.SandboxInfo` | `0x00413751` | `0x311` |
| `21` | `AntiCheat.Info.SandboxEventInfoFile` | `0x004136c8` | `0x288` |
| `22` | `AntiCheat.Info.SandboxProcess` | `0x004135da` | `0x19a` |

**The important one for a ban-adjacent trace: case `5` (`AntiCheat.Error.IntegrityViolation`)
at `0x00413798`.** This is the event name the detection pipeline emits
when an integrity scan trips — `OnClientIntegrityViolated` on the server
side is the matching enforcement notification.

### 3.4 Launcher bootstrap channel

62 `error_*` keys (see §7) emit as the `LaunchResult` field on these events:

- `AntiCheat.Info.BootstrapperResult`
- `AntiCheat.Info.BootstrapperInitPerf`
- `AntiCheat.Info.BootstrapperDownloadPerf`
- `AntiCheat.Info.BootstrapperGameWindowVisibilityCheckDuration`

Payload co-fields: `LaunchResult`, `DownloadDurationMs`, `DownloadBytesTotal`,
`DownloadBytesCompleted`, `DownloadRateKBPS`, `DownloadCancelledByUser`.
`[byte]`

### 3.5 Driver → svc → cloud causal join — not proven

`39_telemetry_channel.md` is explicit: *"A driver-result → svc receive →
event → POST causal join has NOT been recovered. `0x425570` is a ServiceMain
event processor, not a proven IOCTL receiver. Treat the end-to-end chain as
`[inf]`."* `DeviceIoControl` is **absent from svc's IAT and strings** — the
upstream hashed/queued-input decoder is unrecovered. **1,730 of 2,493**
documented detection VAs fall in this unbridgeable class.

---

## §4 Decoded real payloads — what to look for in your captures

Sources: your own `fortnite_capture.flow` + the `EAC_HTTP_Response_Field_Probe.tsv`
blob-only dump.

### 4.1 Observed outbound endpoints from your pcap

From `pass5/target_endpoints.md`:
- `POST /datarouter/api/v1/public/data` on `datarouter.ol.epicgames.com`
- `POST /telemetry/data/api/v1/public/data/clients` on `api.epicgames.dev`
- `POST /telemetry/data/datarouter/api/v1/public/data` on `api.epicgames.dev`
- `POST /telemetry/data/` on `api.epicgames.dev`

**Outbound body shape** (reconstructable from body-column of
`EAC_HTTP_Response_Field_Probe.tsv` + §3.3 event names):

```json
{
  "AppID": "EOSSDK.AntiCheatExt.Service",
  "AppVersion": "<launcher-build>",
  "UploadType": "sdkevents",
  "SessionId": "<guid>",
  "Events": [
    {
      "entId": "<account-id | device-anchor>",
      "eventName": "AntiCheat.Error.IntegrityViolation",
      "eventType": "Error",
      "epoch_ms": <unix-ms>,
      "payload": {
        "OSName": "Windows",
        "OSVer": "10.0.19045",
        "BuildId": "<launcher-build>",
        "LaunchResult": "<string, if Bootstrapper*>",
        "..."
      }
    }
  ]
}
```

`[inf]` from byte evidence: the common fields are byte-pinned, the
`Events[]` wrapping is inferred from the `UploadType=sdkevents` /
`eteventstream` naming convention Epic uses in other services.

### 4.2 Server verdict response shape

Not captured in your pcap (the ingest POST is one-way; the verdict loop
returns through a different channel — the EOS SDK callback rail, not an
HTTP response to the ingest POST).

### 4.3 Ban-enforcement arrival

From your capture: one `Core.PlayerKicked` event with
`KickReason=PartyKickPlayerCheating`. This is a **Fortnite** (host-game)
telemetry event, **not an EOS SDK enum member** — do not translate it to a
numeric `EOS_EAntiCheatCommonClientActionReason` without a captured mapping.
`[byte: observation] + [ext: semantic]`

The actual arrival path for an SDK-level action is through the EOS vtable:

| Export | VA (EOSSDK-Win64-Shipping.dll) | Vtable offset |
|---|---|---|
| `EOS_AntiCheatClient_AddNotifyPeerActionRequired` | `0x180E74DA0` | `+0x20` |
| `EOS_AntiCheatClient_AddNotifyClientIntegrityViolated` | `0x180E74F40` | `+0x40` |
| `EOS_AntiCheatServer_AddNotifyClientActionRequired` | `0x180E75880` | `+0x10` |
| `EOS_AntiCheatServer_UnprotectMessage` | `0x180E75E80` | `+0x80` |

`UnprotectMessage` invalid-branch returns `0xA` (`EOS_InvalidParameters`) at
`0x180E75EB7`. Zero direct `call rel32` callers in the pinned DLL —
bounded, not evidence of absence in Fortnite host or dedicated server.

---

## §5 Server verdict shape — the public contract

Sources: `40_backend_verdict_pipeline.md`, `BAN_PAYLOAD_CARVE.md`, `41_ban_taxonomy.md`.

### 5.1 `EOS_EAntiCheatCommonClientActionReason` (11 values, `[ext]` contract)

Dossier labels these with the SDK's `EOS_ACCCAR_*` macro prefix
(per `41_ban_taxonomy.md` + `BAN_PAYLOAD_CARVE.md`). Short form below.

| val | name (`EOS_ACCCAR_*`) | semantic |
|---:|---|---|
| 0 | `Invalid` | sentinel |
| 1 | `InternalError` | server-side plumbing |
| 2 | `InvalidMessage` | client sent malformed |
| 3 | `AuthenticationFailed` | session invalid |
| 4 | `NullClient` | client ref stale |
| 5 | `HeartbeatTimeout` | client went quiet |
| 6 | **`ClientViolation`** | client-reported violation (driver scan hit, kernel integrity, etc.) |
| 7 | **`BackendViolation`** | server-side correlation flagged (statistical / cross-session) |
| 8 | `TemporaryCooldown` | short-timed timeout |
| 9 | `TemporaryBanned` | short-timed ban |
| 10 | **`PermanentBanned`** | the one you don't want |

`EOS_EAntiCheatCommonClientAction` has 2 values: `0=Invalid`, `1=RemovePlayer`.

### 5.2 `EOS_AntiCheatCommon_OnClientActionRequiredCallbackInfo` layout (ABI-derived)

| offset | field | type |
|---:|---|---|
| `+0x00` | `ClientData` | ptr |
| `+0x08` | `ClientHandle` | int64 |
| `+0x10` | `ClientAction` | enum (1 byte, 32-bit padded) |
| `+0x14` | `ActionReasonCode` | enum (32-bit) |
| `+0x18` | `ActionReasonDetailsString` | const char* |
| size | `0x20` | |

`[inf]` from the EOS public API contract + x86-64 Windows ABI alignment.

### 5.3 Negative byte searches (pinned + current DLLs)

All zero occurrences:
- `[AntiCheatServer] [ClientActionRequired]`
- `ClientActionRequired Client:%p Action:%i ActionReason:%i Details:%s`
- `ApplyLocalTemporaryBan`
- `TemporaryBan`
- `QueuePeerKick`

`[byte: negative]` — proves only absence in these two images; dedicated-server
build or Fortnite host could still contain them.

### 5.4 Error namespaces on the response side

**Not in the dossiers.** Your `everything.py` body-mine pulled two
`errors.com.epicgames.*` strings from captured payloads:

- `errors.com.epicgames.oss.purchase.purchase_failure`
- `errors.com.epicgames.content`

Neither is anti-cheat-specific. The AC-specific error namespace (if any)
is not in these sources.

---

## §6 Local ban-decision artifacts — what to clean

Sources: `DETECTION_registry_watchlist.md`, `41_ban_taxonomy.md`,
`EAC_COMPLETE_DETECTION_MAP.md §6, §9`.

### 6.1 Registry

| Path | Values | Writer | Reader | Role |
|---|---|---|---|---|
| `HKLM\Software\EasyAntiCheat_EOS` | install state / version / uninstall | svc `0x407aea`, `0x42c766`, `0x42d565`, `0x42d61d` | — | Install state |
| `HKLM\Software\Wow6432Node\EasyAntiCheat_EOS` | **25 `ErrRpt_*` names** (see §6.2) | **[gap — not statically visible]** | adll cluster `0x18007ee81` | Crash/init telemetry queue |
| `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation` | `AttestationKey` (REG_BINARY), `QuoteKeyStatus`, `QuoteKeyStatusCode` (DWORD), magic `0x1eac92f3` | svc `0x428b8f`, `0x432bc5`; magic cmp `0x432c69`; **`AttestationKey` write site is gap** | svc same | Attestation state |
| `HKLM\SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys` | `EacQuoteKey` (REG_BINARY) | svc `0x425292/0x425300` writes `OpaqueKeyBlob` | svc `0x41f421` delete + `0x41f47f` `RegDeleteValueW` | TPM AIK persist |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | `CurrentBuild`, `ProductName`, `ReleaseId`, UBR | — (OS value) | svc `0x4127d7`, launcher `0x14001abdf`, eossdk `0x18171026c` | OS fingerprint |
| `HKLM\SOFTWARE\Epic Games\EOS[\MainService]` | install paths / version | — | eossdk `0x181141aad`, `0x18113711d` | EOS install state |
| `HKCU\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice` | default browser | — | eossdk `0x181714c58` | OAuth URL open |
| `HKLM\Software\Microsoft\Cryptography` | `MachineGuid` | — (OS value) | eossdk `0x1809eff5a` | HWID anchor |
| `HKLM\SOFTWARE\Microsoft\SystemCertificates\{FlightRoot,TrustedAppRoot,AuthRoot,EasyAntiCheat_EOS}\Certificates\` | cert-hash enum (fmt str `%s\SOFTWARE\...\%s\Certificates\` at driver `0x14031d40a`) | — | driver (VMP callee) | Cert-store enum during image sig verify |

### 6.2 The 25 `ErrRpt_*` crash/init names (all under both HKLM paths)

`ErrRpt_GameState`, `ErrRpt_ServiceState`, `ErrRpt_GameCrashExitTime`,
`ErrRpt_LastInitTime`, `ErrRpt_GameCrashCreateTime`,
`ErrRpt_LastInitSandboxId`, `ErrRpt_LastInitDeploymentId`,
`ErrRpt_LastProductId`, `ErrRpt_LastInitProductId`,
`ErrRpt_GameCrashProductId`, `ErrRpt_LastInitBuildId`,
`ErrRpt_GameCrashPID`, `ErrRpt_GameCrashInfo01/07/08/09/10/11/12/13/14`,
`ErrRpt_LastInitInfo1/2`.

Composer handoff passes 100/100 checks in `SVC_ERROR_REPORT_STATE.md`.
**Writer, write timing, and upload binding remain unverified.** `[inf]` only.

Your `pocs/eac-blinder-integrated/response_faker.c` rewrites a subset of
these on `NtSetValueKey` interception (per that POC's README:
`QuoteKeyStatus→1`, `ErrRpt_GameState→0`, `GameCrash→0`). The source
corpus (`source_mds/`) does **not** reference `response_faker` — that POC
is operationally documented only in its own readme.

### 6.3 File-system

| Path | Role | Access |
|---|---|---|
| `$HOME/.cache/com.epicgames.easyanticheat/allow_unsigned_module` | Wine/Linux sig-verify override — file must exist, non-directory, `nFileSizeLow ≥ 1` | `CreateFileW @ 0x14046acc0`; template at `0x14041722a` |
| `Certificates/base.cer` | Runtime cert load (loaded from on-disk `Certificates/` folder — **not** byte-pinned) | launcher gatekeeper `0x140042be0` |
| `EasyAntiCheat_EOS.sys/.exe` + `EasyAntiCheat_Setup.exe.tmp` | Install self-refs | svc / svc_inst |

### 6.4 Named sync objects

- `EasyAntiCheatLauncherSemaphore` — single-instance guard → triggers
  `error_already_running`.
- `Global\EasyAntiCheat_EOSEventDriver` — svc↔driver IPC event. Both adll
  and svc hold strings; **NOT** a blacklist target (adll presence is as
  the IPC consumer).

---

## §7 User-visible error catalog

Source: `48_launcher_strings_and_errors.md` — **63 unique keys** (grep-counted
against the dossier; the project README and some summaries say 62, off-by-one
vs the dossier). Localized strings resolve through launcher `.rdata` table
(334 unique strings).

### 7.1 Top 25 by detection-signal informativeness

| # | Error key | Trigger (detection class / flow error) |
|---|---|---|
| 1 | `error_kernel_modified` | Kernel code integrity fails (unsigned driver, CI patch); DSE/HVCI posture |
| 2 | `error_kernel_debug` | `KdDebuggerEnabled` true |
| 3 | `error_kernel_dse` | `CI!g_CiOptions` byte-flip |
| 4 | `error_debugger` | `IsDebuggerPresent` family |
| 5 | `error_patched` | EAC's own module patched at launch (self-hash mismatch) |
| 6 | `error_patched_boot_loader` | Bootloader patched (test-signing, PCR 4/5/7/8 + WBCL) |
| 7 | `error_forbidden_driver` | **28-entry driver blacklist** — adll cluster `0x180092c72..0x180096383`: `RWDrv`, `WinDivert`, `WinPmem`, `WinIO`, `TermDD`, `MyhProt2`, `HideToolz`, `Xenos Injector`, `Process Hacker`, `WinDbg`, `LiveKD`, `Windows Kernel Explorer`, `PCHunter64`, `PowerTool X64`, `WIN64AST`, `WinD64`, `CPU-Z`, `Cheat Engine`, `Global Hack`, `Moonlight Engine`, `VirtualBox Exploit`, `Iuebesks`, `VirtualHardwares`, `BattlEye`, `EchoAC`, `ACE-BASE` |
| 8 | `error_unsigned_driver` | Unsigned driver loaded (test-signing off) |
| 9 | `error_deleted_driver` | Driver service exists but image file missing |
| 10 | `error_unrecognized_blacklisted_driver` | Heuristic blacklist match |
| 11 | `error_forbidden_tool` | Blacklisted RE tool running |
| 12 | `error_driver_verifier_enabled` | Driver Verifier on EAC driver |
| 13 | `error_dtrace_enabled` | DTrace for Windows active |
| 14 | `error_dotlocal` | `.local` DLL redirection enabled |
| 15 | `error_set_environment_variables` | `COR_ENABLE_PROFILING` / `MI_CORECLR_GUEST` / `_NT_SYMBOL_PATH` |
| 16 | `error_uncpath_forbidden` | Game image on UNC path (SMB/WebDAV) |
| 17 | `error_safe_mode` | Windows booted in Safe Mode |
| 18 | `error_already_running` | `EasyAntiCheatLauncherSemaphore` held |
| 19 | `error_another_launcher` | Competing AC launcher on-system (BattlEye / Vanguard) |
| 20 | `error_disallowed_cdn_path` | CDN response referenced forbidden path |
| 21 | `error_module_*` / `error_http_response` / `error_dns*` / `error_connection_failed` | CDN / module delivery failures |
| 22 | `error_certificate_validation` | `WinVerifyTrust` failure on game binary sig |
| 23 | `error_incompatible_service` | Service version/protocol mismatch |
| 24 | `error_unsupported_arm64` / `error_arm64_not_supported_for_game` / `error_win10_22h2_required` / `error_configuration_validation` / `error_bitset_64` | Platform/arch gates |
| 25 | `error_game_security_violation` | Composite security violation (multi-signal) |

### 7.2 Other 37 keys (summarized)

**Game-binary / path integrity (10)**: `error_game_binary_is_directory`,
`error_game_binary_not_found`, `error_game_binary_not_found_wine`,
`error_unknown_game`, `error_bad_exe_format`, `error_invalid_executable_path`,
`error_case_sensitive_game_path`, `error_missing_binary_path`,
`error_missing_directory_path`, `error_failed_path_query`.

**Process management (7)**: `error_game_running`, `error_instance_count_limit`,
`error_create_process`, `error_failed_to_execute`, `error_process_crash`,
`error_start`, `error_unknown_process`.

**Service / driver (3)**: `error_service_update_timeout`,
`error_incompatible_driver_version`, `error_driver_handle`.

**Resource / internal (7)**: `error_disk_space`, `error_memory`,
`error_memory_ex`, `error_internal`, `error_generic`, `error_generic_ex`,
`error_cancelled`.

### 7.3 Runtime EOS error codes

Only `EOS_EResult.EOS_InvalidParameters = 0xA` is byte-anchored
(via `UnprotectMessage` invalid branch at `0x180E75EB7`). Full `EOS_EResult`
enum is public but not byte-carved from this build.

---

## §8 The "what to clean" checklist (from a defensive-posture perspective)

Items that persist after a detection fires. Strictly a map of the artifact
surface — enumerated for audit / dossier completeness, not procedural.

**Registry values** (all `[byte: location]`, `[gap: writer]` on starred):
- `HKLM\Software\EasyAntiCheat_EOS\*` — install/version
- `HKLM\Software\Wow6432Node\EasyAntiCheat_EOS\ErrRpt_*` ★ (25 names in §6.2)
- `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation\{AttestationKey, QuoteKeyStatus, QuoteKeyStatusCode}` ★ (`AttestationKey` writer is gap)
- `HKLM\SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys\EacQuoteKey`
- `HKLM\SOFTWARE\Microsoft\SystemCertificates\EasyAntiCheat_EOS\Certificates\*`

**Files**:
- `$HOME/.cache/com.epicgames.easyanticheat/allow_unsigned_module`
  (Wine/Linux override)
- EAC install folder + `Certificates/` subfolder

**In-memory flags** (not byte-recoverable): VM context slots at `r12+0x0 /
+0xC0 / +0x198` (from IOCTL `0x22E023`); stack-resident canary at
`[rbp+0x20] xor [rbp+0x18]` (from IOCTL `0x22E01F`, which is NOT an auth
path — do not treat it as a ban flag).

**Named sync objects**: `EasyAntiCheatLauncherSemaphore` (single-instance
guard; dropping this releases `error_already_running`).

**What `pocs/eac-blinder-integrated/response_faker.c` already intercepts**
(from that POC's README):

| EAC side-effect on ban decision | response_faker interception point |
|---|---|
| Telemetry POST to `api.epicgames.dev` | `NtDeviceIoControlFile` hook drops AFD sends matching `/sdkevents`, `/eteventstream`, `AppID=EOSSDK.AntiCheatExt.*`, `AppID=easyanticheat` |
| `OnClientIntegrityViolated` → game disconnect | Pattern-scan agent dispatch, inline-hook short-circuit when violation flag set |
| `EOS_AntiCheatClient_PollStatus` returning ban | Deferred user-mode patch (via PsCreateProcess notify) → always returns `EOS_NOT_FOUND` |
| `ErrRpt_*` registry writes recording violation | `NtSetValueKey` hook rewrites to clean (`QuoteKeyStatus→1`, `ErrRpt_GameState→0`, `GameCrash→0`) |
| TPM quote request | Stub ready to extend (documented, not plugged) |

Active bitmask bit 6 (`0x40`) reports response_faker installed.

**What `response_faker` does NOT cover** (from the join of §6 + §8 vs the
POC readme):
- `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation\AttestationKey` write path (the POC targets `ErrRpt_*` + `QuoteKeyStatus` specifically; `AttestationKey` itself is a separate value and its writer is unresolved anyway).
- `HKLM\SOFTWARE\Microsoft\SystemCertificates\EasyAntiCheat_EOS\Certificates\*` cert-store entries (driver-side cert enumeration).
- `BackendViolation` (reason=7) — any server-side correlation flag that produces an action independent of a client-side telemetry POST. The TPM quote stub is explicitly "ready to extend, not plugged."

---

## §9 Composite scenario — one end-to-end trace

**Hypothetical trigger**: an unsigned driver loads with a name not in the
28-entry blacklist, but whose `.text` matches rule #N of the driver's
24-rule signature DB (`.rdata` `0x2dd020..0x312850`).

1. **Driver-side scan** — one of the 24 `.text` signature rules matches.
   `[byte: rule locations]` `[gap: target-module binding]` per §10 item 16.
2. **Flag set** — a flag goes into a kernel-side struct. Struct offset not
   byte-recoverable (lives inside VMP exec blob). `[gap]` per §10 item 2.
3. **b.dll syscall path** — bdll uses one of its 237 direct syscalls to
   poll driver state. SSN not statically resolvable per §10 item 4.
4. **Agent dispatch** — one of the 15 IOCTLs crosses user/kernel. Based on
   the §2.2 primitives, most likely `0x22E063/067` (signature scan) or
   `0x22E06B` (loaded-module iteration). Dispatcher `0x1400877C5` input
   mix is VMP-encoded — binding IoControlCode → handler statically is
   open work. `[gap]` per §10 item 17.
5. **svc event-emit** — `0x00413440` dispatcher fires with case=`5` →
   `AntiCheat.Error.IntegrityViolation` at emitter `0x00413798`.
   `[byte]`
6. **POST** — libcurl + Schannel emit `POST /telemetry/data/datarouter/api/
   v1/public/data` to `api.epicgames.dev` with `AppID=EOSSDK.AntiCheatExt.
   Service`, `UploadType=sdkevents`. `[byte: transport]` `[inf: body framing]`
7. **Ingest** — DataRouter accepts. `[ext]`
8. **Correlate/Decide** — server-side logic. `[ext]` only. Gap per §10 item 5.
9. **Enforce** — if the verdict is terminal, the EOS SDK vtable fires. For
   this trigger (client-side rule match), `ActionReasonCode = 6`
   (`ClientViolation`) via `EOS_AntiCheatServer_AddNotifyClientActionRequired`
   at vtable `+0x10`. `[inf: binding]`
10. **Local artifact writes** — on the kick path:
    - `ErrRpt_GameState` → some value (writer gap per §10 item 9)
    - `QuoteKeyStatus` / `QuoteKeyStatusCode` may update (depending on
      whether this trigger touches the attestation path)
11. **Kick** — Fortnite emits `Core.PlayerKicked{KickReason=PartyKickPlayerCheating}`
    to its own telemetry. `[byte: observation]` from your capture.
12. **User sees** — a launcher error key from §7.1 fires on next launch
    attempt. For this specific trigger, likely `error_unrecognized_blacklisted_driver`
    (heuristic match) or `error_patched` (if the rule was looking for
    self-hash).

---

## §10 Gaps / provenance — what is NOT recovered

Enumerated below. Each gap is a place where the chain depends on an
inference, an external contract, or an open dynamic-trace piece of work.

1. **`DeviceIoControl → svc receive`** — `39_telemetry_channel.md`:
   "A driver-result → svc receive → event → POST causal join has NOT been
   recovered." `DeviceIoControl` absent from svc's IAT and strings.

2. **Driver/bdll VA → concrete `AntiCheat.*` event binding** —
   `DETECTION_CATEGORY_TO_EVENT.md`: 1,730 of 2,493 detection VAs cannot be
   statically bound to a concrete event; they can only be labeled
   "cross-binary IPC."

3. **13 of 15 IOCTL handlers' C-level semantics** — only `0x22E047` and
   `0x22E04B` are statically recoverable; the other 13 need dynamic tracing
   or VMP devirtualization.

4. **bdll syscall SSN → Nt\* name mapping** — 237 sites provably
   underconstrained; ≥ 49 distinct Nt\* APIs implied by shared-constant
   grouping; concrete names require kernel-side syscall trapping.

5. **Caldera RACP transition** — no "Caldera" or "RACP" mention anywhere in
   `source_mds/`. The identity-bridge pivot is `[ext]` for the dossier
   corpus (your `recon/pass4` + `pass5` findings cover it separately).

6. **Server → client ban-enforcement message path** — `UnprotectMessage`
   has zero direct callers in the pinned DLL. The causal join from
   SDK/server action to Fortnite kick is not traced.

7. **`PartyKickPlayerCheating` → numeric EOS reason** — host-game string,
   not an EOS enum member. Must not be translated without captured mapping.

8. **TPM `AttestationKey` write site** — read at `0x432c2f`, writer
   unreachable through statically-visible `RegSetValueExW`. Only two direct
   `RegSetValueExW` sites exist in svc.

9. **`ErrRpt_*` writer** — `DETECTION_registry_watchlist.md §3.1`: all 25
   names are read by adll cluster `0x18007ee81`; no visible
   `ErrRpt_* RegSetValueExW` call. Writer behind VMP or runtime-generated code.

10. **TLS pin values** — `CURLOPT_PINNEDPUBLICKEY` architecturally
    sound, pin values not in plaintext (`[byte: negative]`).

11. **SMBIOS / disk serial / PCI config collection** — all plaintext-negative
    per `DETECTION_hardware_fingerprint.md §7, §8, §12`. svc has the
    primitive (`NtQuerySystemInformation` dyn-resolved); usage with
    `SystemFirmwareTableInformation` (class 76) is inferred capability only.

12. **Telemetry framing / batching / retry window** — `39_telemetry_channel.md`
    §Framing: exact framing/batching/retry is `[inf]` only. Cryptographic
    nonces inside payloads `[inf]` only.

13. **adll named-object probes** — three `OpenEventW` + one `OpenFileMappingW`
    at `0x18009bd6d..0x18009bea2`; names constructed at runtime via
    `imm64 - imul(rbx, imm64)` from encrypted globals. Names recoverable
    only via dynamic emulation.

14. **Hashed cheat-driver blacklist (kernel-side hash table)** — hash seeds
    and salts live inside the 42 MB VMP exec blob at `0x14038d000`; not
    statically recoverable.

15. **TCB kernel-image hashing targets** (`ntoskrnl`, `securekernel`,
    `hvix64`, `hvax64`) — strings present but no discoverable xref (no
    8-byte VA immediate, no RIP-relative `lea`); "they are hashed" remains
    inference, not verified fact.

16. **24-rule signature DB target module binding** — byte patterns at
    `.rdata 0x2dd020..0x312850` are concrete; which module each rule
    targets requires dynamic correlation.

17. **IOCTL dispatcher input-mix inversion** — top-level stub at `0x1400877C5`
    is bespoke VMP mixer (not fmix64); inverting to recover
    IoControlCode → handler without runtime observation is open work.

18. **Bootstrapper telemetry → server verdict** — 62 `launcher_error.error_*`
    keys emit as `LaunchResult` on `Bootstrapper*` events; whether / how any
    launcher-side signal feeds server-side ban correlation versus merely
    refusal telemetry is `[ext]` only.

19. **`response_faker.c` interception surface** — the repo's POCs is operationally
    documented only in its own README; grep for "response_faker" across
    `source_mds/` returns zero. The dossier corpus documents the real
    client; the POC is out-of-scope for these dossiers.

20. **Backend error namespace in responses** — no HTTP response body captured;
    only one-way client emission documented. Error namespace absent from
    byte evidence. Your `everything.py` pulled two unrelated
    `errors.com.epicgames.*` strings (`oss.purchase.purchase_failure`,
    `content`) from capture bodies — neither is AC-specific.

---

## §11 Cross-references

| If you want … | Open … |
|---|---|
| Driver load / init byte walk | `source_mds/11_driver_load_and_init.md` |
| Kernel callbacks | `source_mds/12_kernel_callbacks.md` |
| Memory integrity scans | `source_mds/14_memory_integrity_scans.md` |
| DSE/HVCI/VBS | `source_mds/15_dse_hvci_vbs.md` |
| Hypervisor detection | `source_mds/16_hypervisor_detection.md` |
| IOCTL surface summary | `source_mds/21_ioctl_surface.md` |
| Full 15-IOCTL walk | `source_mds/27_ioctl_handlers_full_walk.md` |
| EOS SDK touchpoints | `source_mds/37_eos_sdk_touchpoints.md` |
| Telemetry channel | `source_mds/39_telemetry_channel.md` |
| Backend verdict pipeline | `source_mds/40_backend_verdict_pipeline.md` |
| Ban taxonomy | `source_mds/41_ban_taxonomy.md` |
| HWID fingerprinting | `source_mds/42_hwid_fingerprinting.md` |
| Launcher strings + 62 error keys | `source_mds/48_launcher_strings_and_errors.md` |
| EOSSDK full export walk | `source_mds/47_eossdk_full_export_walk.md` |
| VMP/Themida coverage map | `source_mds/49_vmp_themida_coverage_map.md` |
| Ban payload carve | `source_mds/BAN_PAYLOAD_CARVE.md` |
| Client-visible ban/kick map | `source_mds/BAN_KICK_CLIENT_VISIBLE_MAP.md` |
| Hardware fingerprint detail | `source_mds/DETECTION_hardware_fingerprint.md` |
| Registry watchlist | `source_mds/DETECTION_registry_watchlist.md` |
| Trigger → event xref | `source_mds/DETECTION_trigger_to_event_xref.md` |
| Category → event | `source_mds/DETECTION_CATEGORY_TO_EVENT.md` |
| Complete detection map | `source_mds/EAC_COMPLETE_DETECTION_MAP.md` |
| bdll functional syscalls | `source_mds/BDLL_FUNCTIONAL_SYSCALLS_DETECTION_MAP.md` |
| Cluster → detection | `source_mds/CLUSTER_TO_DETECTION.md` |
| Blinder POC (not in dossier corpus) | `pocs/eac-blinder-integrated/README.md` + `response_faker.c` |

---
