# Fortnite EasyAntiCheat (EAC-EOS) — Complete Reversal Dossier

**Target:** EasyAntiCheat Easy-Online-Services variant protecting Fortnite.
**Primary pin (Dec 2026):** two-stage drop - service 1.6.0 PE TDS 2026-11-23, driver + `a.dll` + `b.dll` PE TDS 2026-12-07. Byte-level delta against the Nov 2026 pin is in `docs/64_dec_2026_update_delta.md`.
**Nov 2026 pin (retained for delta reference where noted):** Nov 2026 - driver PE TDS 2026-11-17, service v1.5.9. The body of this dossier was written against the Nov sample; Dec-moved fields (hash constant, manifest offset, driver EP, section count, .pdata counts, service version, Linux telemetry keys) are flagged inline below. Fields not called out as Dec-moved remain invariant.
**Corpus:** internal research tree (~188 k files, ~39 GB across binary samples, chain dumps, live captures).
**Pinned binaries (SHA-256 prefixes, Nov pin):** driver `3EABCFE9…`, service `0BBE6D48…`, b.dll `C4D06EE4…`, a.dll (packed) `28B0756D…`, launcher `70AB63C1…`, EOSSDK `7C331027…`, usermode stub `052C169C…`, Fortnite shipping EXE `451F6188…`.
**Pinned binaries (Dec pin — primary):** driver 46,965,920 B / `a.dll` 37,152,184 B / `b.dll` 24,872,960 B / service 1,043,896 B. SHA-256 prefixes under byte-diff — see `docs/64` §1.
**Capture date:** 2026-12-05 (LiveDump cycle 3) · 2026-12-07 (fresh reversal pass, current pin) · 2026-12-09 (Dec-drop byte-diff propagation).
**Scope:** every structural fact extracted from the research tree — binary internals, kernel driver, user-mode scanner, launcher, service EXE, EOSSDK integration, backend plane, network, HWID stack, VMProtect devirt, IPC lifecycle, detection taxonomy, bypass surface.

---

# 0. Component Map

| Component | File | Arch | Size | Role |
|-|-|-|-:|-|
| Kernel driver | `EasyAntiCheat_EOS.sys` | AMD64 | 46,171,808 B | OS surveillance, 15-IOCTL interface, callbacks + minifilter, VMP-protected |
| Service broker | `EasyAntiCheat_EOS.exe` | i386 | 1,041,336 B | LocalSystem SCM service, TPM attestation, telemetry POST, SCM for driver |
| Service DLL (unpacked) | `EasyAntiCheat_EOS.dll` (`b.dll`) | AMD64 | 24,245,760 B | In-process scanner, 0 imports, PEB-walk+syscall, VMP-protected |
| Service DLL (packed) | `EasyAntiCheat.packed (1).dll` (`a.dll`) | AMD64 | 36,403,128 B | Preflight + manual-mapper, VMP-protected, 5 exports a/b/c/d/e |
| Usermode stub | `eac_usermode_<13-digit>.dll` | AMD64 | 21,432 B | System32 drop, inline hooks 8 Nt*VirtualMemory APIs across loader list |
| Launcher | `FortniteClient-Win64-Shipping_EAC_EOS.exe` | AMD64 | 5,210,040 B | Bootstrapper (prod `Easy Anti-Cheat EOS Bootstrapper/2.0.0`) |
| EOSSDK | `EOSSDK-Win64-Shipping.dll` | AMD64 | 47,839,632 B | 57 EOS_AntiCheat* exports (27 Client + 28 Server + 2 Platform getters) |
| Fortnite client | `FortniteClient-Win64-Shipping.exe` | AMD64 | 505,088,672 B | UE5 game process — packed, 4 unnamed sections (3RW+1RX) |
| Setup | `EasyAntiCheat_EOS_Setup.exe` | i386 | 985,896 B | install/uninstall/repair/qa-factory-reset CLI |

**Install root:** `C:\Program Files (x86)\EasyAntiCheat_EOS\`
**Per-game:** `C:\Program Files\Epic Games\Fortnite\FortniteGame\Binaries\Win64\EasyAntiCheat\{settings.json, SplashScreen.png, Localization\*, Certificates\{base.bin, base.cer}, runtime.conf}`
**Per-user cache:** `%AppData%\EasyAntiCheat\prod-fn\<redacted-deployment-id>\{anticheatlauncher.log, easyanticheat_x64.eac, easyanticheat_x64.eac.metadata}`
**Service log:** `C:\Windows\SysWOW64\config\systemprofile\AppData\Roaming\EasyAntiCheat\service.log`
**Service registry:** `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS` + `…\EasyAntiCheat_EOSSys`
**Attestation registry:** `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation` magic `0x1eac92f3`, TPM persistent handle `0x810eac00`
**TPM quote keys:** `HKLM\SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys\EacQuoteKey`
**ErrRpt_ state:** `HKLM\Software\EasyAntiCheat_EOS` (25 byte-confirmed + 5 inferred = 30 total, see §4.5)
**Named kernel section:** `Global\EasyAntiCheat_EOSBin` — 96 MiB (0x6000000) pagefile-backed; driver image at `+0x1C`
**Named events:** `Global\EasyAntiCheat_EOSEventDriver` / `EOSEventGame` / `EOSEventModule`
**Device:** `\Device\EasyAntiCheat_EOS` symlinked `\DosDevices\EasyAntiCheat_EOS` (`\\.\EasyAntiCheat_EOS`)
**Pipe:** `\\.\pipe\EasyAntiCheat_EOS_<PID>` message mode, overlapped, REJECT_REMOTE_CLIENTS, AES-128/256-GCM, frame magic `EACP`

---

# 1. Kernel Driver — `EasyAntiCheat_EOS.sys`

## 1.1 PE + load

- Image size 46 MiB; `ImageBase = 0x140000000`; `SizeOfImage = 0x2c57000`
- `.text` native `0x140001000..0x14027c464`
- Small secondary exec `0x140385000..0x14038cc00` (31,744 B)
- VMP blob `0x14038d000..0x140c46000` (~40.7 MiB, char `0x68000000`); 4,093 of 5,602 pdata functions inside
- Only static IAT import: `FLTMGR.SYS!FltRegisterFilter` at `0x14031de78` (hint `0xB2`)
- Delivered as byte-mapped PE inside `Global\EasyAntiCheat_EOSBin`; driver bytes at `+0x1C`; magic check `*(DWORD*)mapped XOR r15d == 0x9B9BDCD5`
- Service name: `EasyAntiCheat_EOS` (modern) / `EasyAntiCheat_EOSSys` (driver service row)
- `CreateServiceW` params: `SERVICE_KERNEL_DRIVER`, `SERVICE_DEMAND_START`, `\SystemRoot\System32\drivers\EasyAntiCheat_EOS.sys`, LoadOrderGroup `Base`
- SHA-256: `3EABCFE97E8A2BDE0B3DB1AB1645C66C8183F053588699D3409D93D2235C5D2B`
- Compiler: Clang/LLD + MSVC remnants; PDB `Core.pdb`
- 45-tag manifest at `.rdata 0x1402fe990` / file offset `0x303530` (down from 46; `IZ` removed) — *Dec 2026 drop: manifest file offset moved to `0x334AE0`; tag set unchanged. See `docs/64` §4.*:
  `ClfC ClfI ClfO Clfs CM11 CM13 CM16 CM17 CM20 CM25 CM26 CM27 CM28 CM29 CM31 CM32 CMAl CMCa CMSb CMSc Cont Dcdd Devi EtwB UdMI Uref UsbC WDIs Wdog WfpC WfpS ViMm Nhfs Ntf0 NtFB NtFf NtFL Obtb PcSi Uswd Plcl ScCB SmBf SmMm SmMs`

## 1.2 DriverEntry chain

- PE EP `0x14027c438` (CRT prologue, saves rbx/rdi) — *Dec 2026 drop: driver entry point moved to `0x2A37F8` (image-relative). See `docs/64` §5.*
- → `__security_init_cookie` `0x14027c408` (global cookie `[rip+0xaad79]`, default `0x2b992ddfa232`)
- → wrapper `0x14017d881`
- → VMP ENTRY STUB `0x14046e812`: `lea rsp,[rsp-0x1c0]` (448 B VM frame) → `call 0x14038d063` (primary dispatcher) → `movabs rax, 0x43dfaad29144ae98` (initial VIP seed) → `and rsp,~0xF` → `sub rsp,8` → `jmp 0x142517718` (first VM handler)
- Context register `r12`; `[r12]`=VIP, `[r12+0x198]`=primary op slot, `[r12+0xc0]`=dispatcher base `0x140003dc3`, `[r12+0x190/0x1a0/0x1a8/0x1b0]` secondary slots
- DriverEntry formula: `next = K3 + K1 + VIP + 0x140003dc3 = 0x1404405d8`

## 1.3 Device object

- `IoCreateDeviceSecure` → `\Device\EasyAntiCheat_EOS`
  - DeviceType `0x22` (FILE_DEVICE_UNKNOWN), Flags `0x40` DO_DEVICE_HAS_NAME, Characteristics `0x100` FILE_DEVICE_SECURE_OPEN, StackSize 1, no DeviceExtension
  - Live: DeviceObject `0xffffe282b1b7da70`, SD `0xffffa88eac483de0`, DevObjExt `0xffffe282b1b7dbc0`, ExtFlags `0x800` (DOE_DEFAULT_SD_PRESENT)
- Symlink `\DosDevices\EasyAntiCheat_EOS` + `\GLOBAL??\EasyAntiCheat_EOS`
- Driver Object ACLs: LocalSystem `0x001f01ff` (FULL), Administrators `0x001200a9` (READ|GENERIC_READ|GENERIC_EXECUTE)
- Symlink ACL: Everyone/AC `0x00020001`, LocalSystem/BA `0x000f0001`
- Dispatch:
  - `IRP_MJ_CREATE` + `IRP_MJ_CLOSE` → shared stateless handler at `0xfffff806746248ee`; STATUS_SUCCESS, Information=0, no FsContext
  - `IRP_MJ_DEVICE_CONTROL` → protected dispatcher `0xfffff80674624985` (prologue `0x1400877c5`)
  - All other majors → `nt!IopInvalidDeviceRequest` (`0xfffff8025b510770`)

## 1.4 Live kernel state (EAC_LiveDump.dmp 2026-12-05)

- Win10 19045.1 MP (16 procs); build lab `19041.1.amd64fre.vb_release.191206-1406`
- Kernel base `0xfffff8025b200000`; `PsLoadedModuleList = 0xfffff8025be2a420`
- DriverObject `ffffe282b1a10210` for `\Driver\EasyAntiCheat_EOSSys`
  - Type=4, Size=336, DriverStart `0xfffff80674450000`, DriverSize `0x2c57000`
  - DriverInit `0xfffff806746cc438`; DriverUnload `0xfffff80257f55a10` = `FLTMGR!FltpMiniFilterDriverUnload`
  - MajorFunction[0..1] = CREATE handler; [0xE] = DEVICE_CONTROL; others = IopInvalidDeviceRequest
- `nt!PspCreateProcessNotifyRoutine = fffff8025beec7e0`
- `nt!PspLoadImageNotifyRoutine = fffff8025beec3e0`
- `nt!PspCreateThreadNotifyRoutine = fffff8025beec5e0`

## 1.5 IOCTL surface (15 handlers)

Device `\Device\EasyAntiCheat_EOS`. CTL_CODE: DeviceType `0x22`, Access `3` (R|W), Method `3` (METHOD_NEITHER). Opening requires `GENERIC_READ|GENERIC_WRITE` (FILE_ANY_ACCESS=0 rejected pre-dispatch with STATUS_ACCESS_DENIED). All handlers gate `PsGetCurrentProcess() == session.AuthorizedEprocess`. IOCTL codes XOR-masked with session cookie at dispatch time. Gaps `0x800, 0x802, 0x804, 0x809..0x80F, 0x815, 0x817` default to VM epilog `0x1400CA0C5`.

| Fn | IOCTL | Handler RVA | ArgReg | Role | Confidence |
|-:|-|-|-|-|-|
| 0x801 | **0x22E007** | 0xC79C0 | r9 | GET_MODULE_INFO — 72B struct, fields 0x8/0x10/0x18/0x28/0x30/0x38/0x40 | Inferred |
| 0x803 | **0x22E00F** | 0xCA4A3 | — | READ_MEM — MmCopyVirtualMemory; +0x20 ptrs, +0x10 size, synthetic_irp+0x70 | Low |
| 0x805 | **0x22E017** | 0xCAEC2 | rdx | HASH_QUERY — trampoline into 0x1400C8D3A | Inferred |
| 0x806 | **0x22E01B** | 0xCB391 | rdx | ENUM_HANDLES — PspCidTable scan | Inferred |
| 0x807 | **0x22E01F** | 0xCB637 | — | GET_VAD — +0x8 PID, +0x10 flags, +0x20 VA, irp+0x70 output; calls `SafeDispatch_UserCallback` 0x1402482A0 | Medium |
| 0x808 | **0x22E023** | 0xCC32F | r9 | DRIVER_LIST — `PsLoadedModuleList` dump | Inferred |
| 0x810 | **0x22E043** | inline | — | HWID_READ — inline hot handler, +0x10 size, +0x20 ptr | Inferred |
| 0x811 | **0x22E047** | 0xCC729 (container 0xCC694) | 6-arg native | PE_SECTION_RESOLVER — IMAGE_SECTION_HEADER walk, stride `0x28`, test key `0x0C47394295C18059`, success `0x11195901`; 11/11 PASS | **High** |
| 0x812 | **0x22E04B** | 0x576E6 | r9 | SESSION_AUTH — VMP VM-handler, KEY3 `0x7D138C06E585A82F`; opaque site const `0x16FB9E5B96244A86` | Inferred |
| 0x813 | **0x22E04F** | 0xCD26C | — | CRL_UPDATE — fire-and-forget CA11 CRL refresh | Inferred |
| 0x814 | **0x22E053** | 0xCD4FA | rcx | CALLBACK_DUMP — `PspCreateProcessNotifyRoutine` array walk | Inferred |
| 0x816 | **0x22E05B** | 0xCD89E | r9 | GET_VAD variant — encrypted tag match `0xB384/0x550C/0xC012` | Inferred |
| 0x818 | **0x22E063** | 0xCDD2E | r8 | SELF_CHECK_READ — paired getter to 0x22E067 | Inferred |
| 0x819 | **0x22E067** | 0xCE12D | rcx | SELF_CHECK — masked-byte-match loops, 0x100B sig template | Inferred |
| 0x81A | **0x22E06B** | 0xCE405 | rcx | SESSION_CLOSE — stride `0x128`, name-offset `+0x26` | Inferred |

IOCTL DWORDs never appear as plain immediates in the image (0 byte hits); dispatch is VMProtect 3.x VM-encoded through a sparse jump table at `0x14031CB30` (115 int32-disp32 entries, 71 default). Three handlers (`0x22E007/00F/017`) share one 14,753-byte `.pdata` fn `0xC7788..0xCB129` at offsets `+0x238/+0x2D1B/+0x373A`. No `ProbeForRead`/`ProbeForWrite` in first 0x400B of any handler.

## 1.6 Kernel callbacks

| Family | Tag | Protected entry RVA | VMENTER | Live kernel ptr | Altitude | Notes |
|-|-|-|-|-|-|-|
| PsSetCreateProcessNotifyRoutineEx | `NtFB` | 0x136B3D | 0x140491BCA | fffff8025beec7e0 | — | Create 100 ops, Exit 101; writes 8 UTF-16 ErrRpt values on exit |
| PsSetCreateThreadNotifyRoutine | `NtFf` | 0x137315 | 0x140444F37 | fffff8025beec5e0 | — | Create 71, Exit 78; 0x78B per-thread record; publication slot +0x4e8 via lock cmpxchg |
| PsSetLoadImageNotifyRoutine | `NtFL` | 0x13790A | 0x1403FA0F5 | fffff8025beec3e0 | — | pid=0 kernel path 204 ops; rejects `:` or NULs; excludes `\drivers\` + 5 graphics images |
| ObRegisterCallbacks ×2 | `Obtb` | — | — | — | `327530` | PsProcessType + PsThreadType; access-mask effect unresolved |
| CmRegisterCallbackEx | CM11..CM32 | — | — | — | `327530` | 11 subkey helpers; IRQL mask `0x30F8034EAA055E60` |
| FltRegisterFilter | — | — | 0x1403f55b7 | ffffe282b9837ab0 | `327530` | See §1.7 |
| KeRegisterBugCheckReasonCallback ×2 | — | — | — | — | — | Reason=1 flush state, Reason=2 scrub pages (anti-dump) |
| DbgPrint callback | — | — | — | — | — | Byte-verified |

Inferred: `ExRegisterCallback(\Callback\SetSystemTime)`, `PoRegisterPowerSettingCallback` (invalidates TSC calibration on resume). Registration order: Ob first, scan-worker-dependent next, `PsSetLoadImageNotifyRoutine` last.

### Process-callback helpers
Create path: common `0x1401328C2` (+17 ops), create-only `0x140104F26` (+17).
Exit path: exit-only `0x14018A71C` (+21), `0x14017232B` (+11).
Frame anchor `0x140377D18`.

### ObCallbacks handle stripping
Build-specific identity-transform claim RETRACTED (37/37 probes show ABI mismatch). Generic model (not proven here): strips process handles to `PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE`; thread handles lose `THREAD_SUSPEND_RESUME/GET_CONTEXT/SET_CONTEXT/TERMINATE/SET_INFORMATION`.

### CmRegisterCallbackEx subkey helpers
`AppCompatFlags`, SRP, `Session Manager\AppCompatibility`, `Windows\AppCompat`, `AeDebug`, IFEO, `SafeDllSearchMode`, `RequireSignedAppInit_DLLs`, `AppInit_DLLs`, `AutodialDLL`, `WinSock2\Parameters`.

Specialized behavior:
- **SetValue blocks (STATUS_ACCESS_DENIED, 25+ keys):** `Run`, `RunOnce`, `SafeBoot`, `Active Setup\Installed Components`, Task Scheduler state, `Services`, Font Drivers, `KnownDLLs`, Credential Providers, ContextMenuHandlers, DragDropHandlers, ShellIconOverlayIdentifiers, BHO, `htmlfile\shell\open\command`, Winsock Protocol/NameSpace catalogs
- **Firewall-rule bypass (STATUS_CALLBACK_BYPASS):** Type==REG_SZ, first char 'v'/'V', braced-GUID value name, `Action=Block`, `Active=TRUE` → silently succeeds without writing
- **QueryValue hidden (STATUS_OBJECT_NAME_NOT_FOUND):** AppCompatFlags, Safer\CodeIdentifiers, AppCompatibility, AppCompat, AeDebug, IFEO, SafeDllSearchMode, AppInit_DLLs, AutodialDLL
- **Synthesized `RequireSignedAppInit_DLLs`:** 20-32B buffer → STATUS_CALLBACK_BYPASS with `Type=REG_DWORD`, `Value=1`
- **OpenKeyEx thread-gated:** different behavior for TrackedThreadId vs other threads

## 1.7 Minifilter

- `FLT_REGISTRATION` at `0x140311e00` — Size 0x70, Version 0x0203 (Win 8.1+)
  - `ContextRegistration = 0x1403122b0` (no contexts)
  - `OperationRegistration = 0x1403122f0`
  - `FilterUnloadCallback = 0x140248068`
  - All Instance/GenerateFileName/Normalize/Transaction/Section = NULL
- Operations:
  - [0] `IRP_MJ_CREATE` PreOp `0x14024809a → 0x1403f55b7`, PostOp NULL
  - [1] `IRP_MJ_SET_INFORMATION` PreOp `0x14024809a → 0x1403f55b7`, PostOp NULL
  - [2] sentinel `0xff` PreOp `0x1402480e4 → 0x14038d940`
  - Also hooks `AcquireForSectionSynchronization`
- Live: FLT_FILTER `ffffe282b9837ab0`, name `EasyAntiCheat_EOSSys`, altitude `"327530"` (FSFilter Anti-Virus band 320000-329998), 14 instances (every volume + `\Device\Mup`)
- VMENTER seed `0x374acc68cabbc9c5`; K-triple chain (4 hops) all converge to handler `0x1424adfaa`
- DENY-path 64-bit immediates (opaque VM hashes): `0x35467284573dc008, 0x9e17b4914f047b20, 0x9e17b4914f047b1f, 0xa0921edeadbbbb8c, 0x8d206f0bd2baf90, 0x84cb3a66ec92e5d6, 0xed9c7c73e459a0ee, 0xed9c7c73e459a0ed, 0x5856ced35280d55e`
- Zero match against fmix64 of raw `IRP_MJ_*` (0x00..0x1b)
- Only observed symbolic return: `rax=1` (`FLT_PREOP_SUCCESS_NO_CALLBACK`)

### FileInformationClass watchlist (IRP_MJ_SET_INFORMATION)
10 `FileRenameInformation`, 11 `FileLinkInformation`, 65 `FileRenameInformationEx`, 72 `FileLinkInformationEx`

### 41-record extension table (RVA `0x3276F0`, stride `0x90`, records prefixed SHA1(UTF-16LE(ext)))
Order: `bmp, png, zip, 7z, pptx, dll, exe, lnk, doc, docx, jpg, jpeg, mpg, mp4, avi, ppt, xlsx, xls, gz, db, py, pyc, c, cpp, h, hpp, js, html, htm, bat, cmd, txt, hta, vbe, vbs, wsf, wsc, wsh, scr, msi, (empty)`

Partition native:
- `0x1400AA3CE` (bmp, dll, exe, lnk) returns 1 iff mapped access ∩ `0x10116`, else 2
- `0x1400AA482` — 27 always-1 rows (7z, Office, scripts/source, scr, msi, etc.)
- Protected rows (png, zip, jpg, jpeg, mp4, avi, gz, db, txt) return 1 iff `NameInfo.NamesParsed & 0x8`, else 2
- Empty ext returns 2

Startup-path matcher `0x1400AB945` matches `\Microsoft\Windows\Start Menu\Programs\Startup`. Protected dll section-sync → `FLT_PREOP_COMPLETE + STATUS_ACCESS_DENIED`. 8 MiB cap unverified (three `AND 0x800000` sites appear to be rolling-hash ops).

## 1.8 Hash-dispatched API resolution

The driver has ONE import. Every other kernel API is reached through runtime hash dispatch.

- M1 constant `0xFF51AFD7ED558CCD` — byte-literal LE `CD 8C 55 ED D7 AF 51 FF` *(Nov pin — SUPERSEDED)*
- **Dec 2026 drop: M1 rotated to `0xE56C1A3F52D83A47` — byte-literal LE `47 3A D8 52 3F 1A 6C E5`.** Constant is now also present in `a.dll` and `b.dll` (hash-dispatch spread beyond driver). Occurrence count + `shr reg,0x3c + shr reg,cl` finalizer skeleton re-census pending (STATUS.md § L.13). See `docs/64` §3.
- Occurs **1,176 times** in driver `.text` (Nov pin); 1,132 (96.3%) exhibit `shr reg,0x3c + shr reg,cl` within 56 bytes
- NOT canonical MurmurHash3 fmix64:
  - missing initial `h ^= h >> 33`
  - variable shift amount from top 4 bits of first multiply result
  - no second M2 multiply (M2 `0xc4ceb9fe1a85ec53` has 0 hits)
  - XORs intermediate with original input
- Pseudocode: `rdx = x*M1; sh=(rdx>>60)&0x3f; t=(rdx>>32)>>sh; t^=rdx; t*=M1; t^=x; return t;`
- Per-site structure: `mov rsi,rcx ; movabs r12,SALT ; movabs rax,M1 ; imul rdx,rax ; ... ; imul r14,rax ; xor r14,rsi (= eac_hash(x)) ; imul r12,r14 ; mov rax,[rip+0x30e020] ; neg r12 ; cmp qword ptr [rax+r12],0`
- Representative salts (opaque nonces, NOT API-name pre-images — 51.3M wordlist brute-force produced 0 hits):
  - `0x14000aa94` → `0x08266e79a7b37da5` (minifilter classifier)
  - `0x14000b5aa` → `0x3aa3b181aba9fa2a, 0x48f0908d865218c2, 0x86bfd8adfb17d631`
  - `0x14000babe` → `0x16f40de581d7a029, 0xb5184b21807dc306, 0x237316bdcf16f466`
  - `0x14000eaf4` → `0xa38d58e4a5270bb9, 0x6bad438ed987af21, 0x92de945b2817f969`
  - `0x1400134c9` → `0xfbc1790e23002d07, 0xef1fd7b5f3316cc1, 0x0cf1bf53ad75f205`
  - `0x1400152aa` → `0x6db64c8c28d9368c`
- IRP_MJ_DEVICE_CONTROL dispatcher `0x1400877c5` uses same hash on `shl rsi,0x1c; or rsi,rcx` (DeviceObject,Irp) pair
- Site taxonomy: ~1,100 API resolution, 1 IRP dispatcher, ~30 signature-match/blacklist, ~10 callback re-check, ~35 misc
- Master dispatch table 1 `0x1403137f8..0x140318220` (0x4a30 B, 2,374 QWORDs); 1,758 used slots, 740 wrappers, 2,995 call sites
- Master dispatch table 2 `0x140318480..0x140318b00` (0x680 B, 208 opaque QWORDs; 124 touched)

## 1.9 VMProtect 3.x protection

- Primary dispatcher `0x14038D063` — 9,191 call sites
- Alt dispatcher `0x14038D2B0` — 2,865 sites, inner helper `0x14038D3BB`
- Other dispatchers: `0x1403902AD` (343), `0x14038E90F` (275), `0x14038D18E` (191 epilog), `0x14038D3D8` (70 alt epilog)
- Total VMENTER sites **12,056** driver (100% 0x1C0 stack delta) — matches §23 cross-binary table
- Dispatcher-base `0x140003dc3` installed via helper `0x14038D171`
- Universal VMENTER signature: `lea rsp, [rsp-0x1c0] ; call <dispatcher>` (448 byte stack reserve)
- 5,007 unique K3 opcodes in primary dispatcher
- Classification: 99.9% HASH_FUNCTION; 99.2% deterministic+seed-sensitive
- Handler-exit signature families (top 20 of 103 classes, 2,865 trampolines):
  - #1 (1,258x / 44%) `jmp→jmp→mov→call→lea→call` → ADD/PUSH_REG64
  - #2 (597x / 21%) `sub→jmp→mov→call→lea→call` → PUSH_IMM/PUSH_REG
  - #3 (232x / 8%) `mov→jmp→mov→call→lea→call` → POP_REG
  - #4 (41x) `call→movabs→mov→and→sub→jmp` → VMCALL/VMENTER glue
  - #5 (38x) `movabs→mov→and→sub→jmp→jmp` → VMRET/indirect VMJMP
  - #6 (36x) `lea→ret→mov→call→lea→call` → JCC (textbook VMP idiom)
  - #7 (18x) `mov→and→sub→jmp→jmp→jmp` → direct VMJMP
  - #8 (18x) `ret→jmp→mov→call→lea→call` → JCC variant / flags handler
  - Top 3 = 73% of handlers
- 12 trampoline sites (`.text` → monster): e.g. `0x14000ad82`→`0x140421634`; `0x14000f726`→`0x14048d793`
- Top cluster `0x14038f750` = 3,374 instances = 60.23% of driver
- SplitMix64 M2 `0x94D049BB133111EB` in VMP exec: 1 hit; `0xbf58476d1ce4e5b9` appears 1,174 times in driver `.text`
- Themida NOT present (section-name + VMENTER prologue + constant-set checks against Themida v3.x signature set all negative)

## 1.10 VM Helpers
- `0x14038d063` — Primary context prologue (270B), 9,191 handlers, 9/11 VM entries
- `0x14038d2b0` — Alt prologue (267B), 2,865 handlers, 3/11 entries (dual-VM design)
- `0x14038d3bb` — 29B pop-return / PC-materialization helper
- `0x14038d18e` — Saved-RAX accessor (230B)
- `0x14038d576` — Primary dispatcher (ends `jmp rbx`)
- `0x14038f00f` — Alt dispatcher
- `0x14038d559` — XMM memcpy loop (16B stride)
- `0x14027c375` — `rep stosb` memset, 99,611 calls from VM entry 10

## 1.11 Timing / DSE / HVCI / Hypervisor detection

- Clocks: RDTSC, RDTSCP, QPC via `KeQueryPerformanceCounter`, `KUSER_SHARED_DATA->TickCount`, APIC timer MSRs
- Calibration thread elevated priority, `KeSetSystemAffinityThread` per iter; serialising burst `cpuid;rdtsc;cpuid;rdtsc`
- Baremetal baseline ≈ few hundred cycles; CPUID-trapping HV: thousands–tens of thousands
- `KUSER_SHARED_DATA` cross-check (`|delta_computed - delta_tick| > threshold`)
- DR0-DR3/DR7 snapshot of each game thread via `KeSetKernelRoutine`/APC
- `PoRegisterPowerSettingCallback` invalidates calibration on D-state resume
- DSE/HVCI/VBS inputs:
  - `NtQuerySystemInformation` class 103 `SystemCodeIntegrityInformation`; bits `CODEINTEGRITY_OPTION_TESTSIGN=0x02`, `_ENABLED=0x01`
  - `SystemIsolatedUserModeInformation` (class 0xA5)
  - `SystemCodeIntegrityPolicyInformation`
  - `ExGetFirmwareEnvironmentVariable` on UEFI SecureBoot `{8be4df61-93ca-11d2-aa0d-00e098032b8c}`
  - `BootStatusData`, `SystemBootEnvironment` (`/debug`, `/disable_integrity_checks`, `/noic`)
  - `g_CiOptions` runtime byte (resolved by scanning `ci.dll` export + short pattern)
  - `SystemDmaGuardPolicyInformation` (class 0xCA)
- Test-signing on → Fortnite blocks launch outright
- Driver is HVCI-compatible: no `MEM_WRITE|MEM_EXECUTE` sections
- HV detection signals (8):
  1. CPUID `0x40000000` vendor leaf (`Microsoft Hv`, `KVMKVMKVM`, `VMwareVMware`, `VBoxVBoxVBox`, `XenVMMXenVMM`, `TCGTCGTCGTCG`, `bhyve bhyve `, `QEMU`)
  2. `CPUID.1:ECX[31]` hypervisor-present
  3. TSC skew / VM-exit cost on cpuid;rdtsc
  4. MSR latency probes (`IA32_FEATURE_CONTROL 0x3A`, `IA32_VMX_BASIC`, `LSTAR 0xC0000082`, `IA32_PERF_CTR0`, `IA32_TSC_ADJUST 0x3B`, `IA32_DEBUGCTL 0x1D9`, `VM_CR 0xC0010114`, `HV_X64_MSR_*`)
  5. VMX/SVM feature bits vs HVCI state
  6. EPT/NPT page-walk Spectre-v1-style timing
  7. vmcall/vmmcall magic + Hyper-V TLFS probes (Section 7 has 24 VMCALL insns)
  8. Nested-virt self-check via Hyper-V hypercalls
- MAC OUI blacklist: `00:05:69`, `00:0C:29`, `00:50:56` (VMware), `08:00:27` (VBox), `00:03:FF` (Hyper-V), `00:1C:42` (Parallels)
- VM device/pipe probes: `\\.\VBoxMiniRdrDN`, `\\.\pipe\VBoxTrayIPC`, `\\.\vmci`, `\\.\prl_pci`

## 1.12 PatchGuard coexistence
Uses only documented callbacks + minifilter. No SSDT/IDT/`MSR_LSTAR`/`ObTypeIndexTable`/`PsInvertedFunctionTable` writes. Deliberately avoids resolving PG-internal symbols. Relies on self-hash + callback-table walker + VMProtect handler fingerprinting (12,056 driver VMENTER sites; the 18,844 total reported in §23 is the cross-binary sum over `.sys` + `a.dll` + `b.dll`) + 14-slot context verifier.

## 1.13 Driver signing
Public Authenticode chain:
- Signer `EasyAntiCheat Oy` (CN=Epic Games Inc., Cary, NC)
- Serial `098C9339B51A60B6D52F36B70B5FAAA7`
- Signing CA `DigiCertTrustedG4CodeSigningRSA4096SHA3842021CA1`
- Timestamp CA `DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1`
- Intermediate `DigiCertTrustedRootG4`
- Legacy root `DigiCertAssuredIDRootCA`
- Pinned SHA-256 thumbprint `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`
- Valid 2/1/2026 → 2/1/2029
- WHQL + attestation-signed + timestamp countersig + `/INTEGRITYCHECK`
- Wintrust GUIDs: `00AAC56B-CD44-11D0-8CC2-00C04FC295EE` (GENERIC_VERIFY_V2), `F750E6C3-38EE-11D1-85E5-00C04FC295EE` (GENERIC_CERT_VERIFY)
- Kernel-side ECDSA/RSA keys in `.rdata`: 12 RSA SPKI blobs (OID `06 09 2A 86 48 86 F7 0D 01 01 01`) at `0x14260f9b8..0x142613d17`; 2 `ECS1` ECDSA-P256 keys at `0x1402eaff0`, `0x1402fec70`; `secp256r1` OID at `0x1402d059e`; 0 Ed25519 OIDs

## 1.14 Physical memory watch
Watched routes: `\Device\PhysicalMemory`, `MmMapIoSpace`/`MmMapIoSpaceEx`, `MmCopyMemory(MM_COPY_MEMORY_PHYSICAL)`, `ZwMapViewOfSection` on PM sections, PCIe DMA (PCILeech/Screamer/FPGA), Thunderbolt/external PCIe.

Detection:
- image-load records vulnerable-driver authenticode hash
- big-pool `PAGE_EXECUTE` non-paged alloc without owning image
- IOCTL fingerprint vs known cheat device-object names
- `SystemDmaGuardPolicyInformation`
- DMAR ACPI table scan via `AuxKlibQueryModuleInformation`
- virtual vs physical page-walk cross-read

**DMA/PCIe fingerprinting:** Queries every PCIe function's 256B legacy + 4096B extended config space via ECAM ACPI MCFG or `IRP_MN_READ_CONFIG` to `\Driver\pci`. Bus Master Enable check (Command Register 0x04 bit 2). FPGA detection: Xilinx VID `0x10EE`, Lattice `0x1204`, Altera `0x1172`, Class `0x058000`; Artix-7 / 75T / 35T. Master-Abort anomaly flags. Spoofed-NVMe detection (no MSI-X / wrong BAR size / no OS block device / dup Subsys).

## 1.15 Per-thread context tables

**Shadow table** (owner: `PsSetCreateThreadNotifyRoutine`):
- Record size `0x78` bytes per OS thread
- Publication offset `+0x4e8` within enclosing dispatcher
- Update: `lock cmpxchg`
- Keyed by TID; populated on thread create with stack base, start address, parent-module hint, syscall-heuristic bits
- Cleared on exit

**Private 14-slot callback-context table:**
- 14 records × `0x78B`
- Not kernel-registered; keyed by sentinel ptr
- Used from thread-notify, image-load, Ob pre/post, registry filter, minifilter, bugcheck
- Scan worker is lockless reader

## 1.16 TLV wire format (serializer surface)

- Message layout: `u16 BE magic=0x8001 @+0 ; u32 BE total_length @+2 ; u32 BE class_id @+6 ; body @+0xA`
- Master framer `0x1400055D0` (body 0x1D6B, 24×5 type table)
- Finalizer `0x1400057B0` — patches length, sets `+0x40=1`
- Class-ID triplet table `0x1402CF710` (23×5 slots × 0x3C stride; 115 non-zero of 120; range `0x11F..0x196` = 287-406)
- 13 bound classes: `0x120, 0x131, 0x147, 0x14E, 0x151, 0x153, 0x157, 0x158, 0x165, 0x169, 0x173, 0x176 (IntegrityReport), 0x17A`
- Prelude pair table `0x1402CF580` (33 non-zero pairs, 400B span)
- 15 emit helpers (BYTE, WORD_BE, DWORD_BE ×2, MSG_HEADER, FINALIZER, VERIFIER_READBACK ×2, ROUTER, NOOP, 4× STRING_U16_{0x40/0x200/0x60E/0x84/PAYLOAD_COPY}, COMPOSITE_NESTED)
- IntegrityReport (0x176) serializer `0x140004ED0` size `0x189`: DWORD_BE r14d + DWORD_BE r13d + STRING_U16_0x40 r12 + STRING_U16_0x200 r15 + BYTE ebp + WORD_BE edi

---

# 2. Service DLL `b.dll` (`EasyAntiCheat_EOS.dll`)

## 2.1 PE profile

- AMD64, ImageBase `0x180000000`, 24,245,760 B
- Internal name `b.dll`; UNSIGNED
- 8 sections: `.text` 2.6 MB; `.rdata`; `.data 0x76f94`; unnamed rdata; `_RDATA`; `.reloc`; **unnamed R-X ~20 MB**; `.pdata`
- 5 ordinal-only exports; **ZERO static imports** (no IAT/Delay/IAT)
- No TLS directory
- DllMain stub at `0x18000a9ee` returns TRUE (XOR+keychain, key `0xedcba7230a6debc2`)
- 2,894 total fns; 1,597 native; 6,118 VMENTER sites (primary disp `0x180390136` = 5,025; alt `0x1803902dd` = 1,093)
- VMP section `0x180390000..` ~22 MB
- VMP enter helper `0x180390136` (spills GPR + xmm0..15 to `[rsp+0x10..0x198]`, sub-helper `0x180390247` biases `[rsp+0x70]` by `0xffffffffffc6b50b`)
- VMP exit helper `0x180390039`
- CA1 intermediate cert embedded byte-identical at `0x002f46c0`

## 2.2 SplitMix64 PEB-walk hash dispatch

- Multiplier `0x94D049BB133111EB` (splitmix64-m2)
- Full 8-byte LE pattern `EB 11 31 33 BB 49 D0 94` = **0 hits** (compiler split-loads)
- High-32 `BB 49 D0 94` = **1,973 hits** in b.dll
- Low-32 `EB 11 31 33` = 0 hits
- Per-site shape: (1) mov reg,imm32-hi; (2) shl 32 | or imm32-lo; (3) mov r*,[peb_walk_target_name_hash]; (4) multiply + XOR + remultiply; (5) table-index into `.rdata` function-pointer bucket; (6) `call rax` or `syscall`
- 237 of 1,973 sites hit `0F 05` syscall (106 .text + 131 VMP blob); **94 signature groups**, 83 match an `Nt*` candidate
- Group 0: 129 sites — `NtRaiseException`/`NtWaitForSingleObject` (3-arg r10,rdx,r8 no-stack)
- Group 13: `NtContinue`/`NtDelayExecution`/`NtGetContextThread`
- Group 18: `NtAllocateVirtualMemory`/`NtOpenFile`/`NtQueryVirtualMemory`
- Group 21: `NtFreeVirtualMemory`/`NtOpenProcess`/`NtOpenThread`
- Group 37: `NtProtectVirtualMemory`/`NtQueryInformationProcess`/`NtQueryInformationThread`
- Top candidate across 94 groups: `NtRaiseException` (~40 groups → SEH-driven control flow)
- xxHash64 at `0x18023f0a0` (primes `0x9e3779b185ebca87` / `0xc2b2ae3d27d4eb4f`); used for memory-region fingerprinting (not API-name hashing)

## 2.3 Direct syscall table

- 106 `.text` `0F 05` sites; 61 carry canonical `mov r10,?; syscall` prologue
- 55 unique XOR-immediate keys; only 1 site const-folded: `0x18008dd0b` → SSN `0x0` = `NtAccessCheck` (W11 24H2)
- Pattern A (majority): `imul ecx,esi,K1; xor ecx,K2; imul ecx,ebx; imul eax,esi,K3; xor eax,ecx; xor eax,K4; mov r10,0xffffffffffffffff; mov edx,arg; syscall`
- Pattern B: `xor ebp,[rsp+0x34]; mov eax,ebp; mov r10,r14; xor edx,edx; syscall`
- 55 XOR immediates sample: `0xcc0c3bcd, 0xc13e8e7d, 0xe1050f5c, 0x3687cb5f, 0x42ea42c0, 0x7dfae2c4, 0x1aa03be2, 0x3b3b8163, 0x150c62b5, 0xb6c8fba9, 0x2bc54cb8, 0x1543e399, 0x7e929cae, 0x56a453e9, 0xc75c9d37, 0x0588159a, 0x3daa1c21, 0x3748a51f, 0x327f758b, 0xde8229f1, 0x7774cc47, 0x6e8e8109, 0xe134a059, 0xcffb8f13, 0x682fd360, 0x5b20b0f2, 0xb3d413dd, 0x58495e0d, 0x6a6d7b3a, 0x84c25c65, 0x9f800761, 0xbe075d23, 0xc9a57dd3, 0xa132c109, 0x061268ff, 0x2b330549, 0xc043be60, 0x9a3b4985, 0x9bc715ac, 0x8aed6b61, 0x000c5e04, 0x6755654b, 0x64e0b39e, 0xa2d9af34, 0xb680305a, 0xafe5aa26, 0xc737d5c4, 0x0c4b0e45, 0x7e84dedc, 0x11eec6fd, 0x42378fcc, 0x1cc32ddd, 0xa10c3c0e`
- Top-reused: `0xfa2598` (9×), `0x2bc54cb8` (9×), `0x794f783` (5×), `0x16a35115` (5×)
- Site RVAs span `0x18001916b..0x1802131a8` (full 106 enumerated in `26_bdll_syscall_table.md`)
- Technique: zero IAT, PEB-walk resolves ntdll exports by hash → function-ptr bucket → inline `0F 05`; XOR computes SSN into `eax`; `r10=rcx`; `syscall`; bypasses all ntdll user-mode hooks

## 2.4 Module layout anchors

- SEH router `0x18008ccd2` (11,632B, 2,253 insns, 15 internal syscall sites)
- VMP trap trampolines: `0x18022dda0`, `0x18022ddb0`, `0x18022ddc0` → dispatchers `0x180228f6e`, `0x180228f9a`, `0x180228ff5`
- Normal dispatchers `0x180229021` (vtable[3]) / `0x180229050` (ord-2 full-context)
- Chain targets from vtable paths: `0x1803d5cb4` (seed `0x60b5338ae831018b`), `0x18039e0d2` (seed `0x839042d47fc6882e`, CAS128 via `lock cmpxchg16b xmmword ptr [rsi]`), `0x1803a0690` (seed `0xea830f84e7608f04`)
- Mega-handler `0x1800ac576` is 105,038B orphan (xor=52, imul=192, movabs=231)
- VM interpreter core `0x18009e832` (14,441B): bucketed jump on `movzx ecx, word ptr [r11]` vs thresholds `0x1b3/0x296/0x31a`; jump table at `rip+0x2646b2`
- Localization `.cfg` loader `0x1800f4d14` (21,850B)
- EOS protocol framer `0x1801090e0` (10,660B)
- String-table decryptor `0x1801119a4` (14,274B) with `lock xadd` init-guard
- Cipher-state transform `0x180283a80` (48-byte state, AES-like key schedule layout)
- "Cipher ladder": 86+ near-identical ~2340B fns at `0x18015351c..0x18016b634`
- SplitMix64 `0xbf58476d1ce4e5b9` appears 1,174 times in driver .text

## 2.5 Scanner strings in b.dll

- `Anti-Cheat Integrity Intermediate CA1`, `Anti-Cheat Integrity Intermediate CA10` *(`Anti-Cheat Integrity CA11` is an ASN.1 adjacency artifact - the byte after `CA1` is `0x31` which some parsers rendered as a trailing `1`)*
- `EAC index certificate revoked`, `EasyAntiCheat/Certificates/`
- `Corrupt Easy Anti-Cheat Hash Catalogue`, `Easy Anti-Cheat Hash Catalogue not found`
- `Forbidden module`, `Forbidden tool`, `Unknown game file`, `Untrusted system file`
- `game.bin`
- IPC protocol state: `OnConnect`, `MessageTooLarge`, `MessageTooSmallA/B/C`, `NoConnectionResetV2A..E`

## 2.6 b.dll game_error catalog
`catalogue_corrupted, catalogue_not_found, certificate_revoked, corrupted_memory, corrupted_network, file_forbidden, file_not_found, file_version, module_forbidden, service_unavailable, system_configuration, system_version, tool_forbidden, violation, virtual, executable_not_hashed`

## 2.7 Suspicious DLL list (b.dll fn `0x1801cf9c0`)
`apphelp.dll, bassmidi.dll, bassmididrv.dll, dnsapi.dll, imm32.dll, ntdll.dll, physxupdateloader.dll, scrobj.dll, user32.dll, ws2_32.dll`

## 2.8 Hostile vendor strings
`CSFalconService.exe`, `CrowdStrike`, `McSvHost.exe`, `MsMpeng.exe`, `Windows Defender`

## 2.9 VM primitives / divtrap
- `div r8` at a.dll `0x18005c69d` (85/627 chains halt)
- `div r11` at a.dll `0x180006220` (14 halt)
- `xgetbv` at a.dll `0x1800c89ed` (1 CPU-fault)

## 2.10 b.dll VM step-counts
- 5,025 chains run, 4,741 (94.3%) natural VMEXIT
- 5,020 HASH_FUNCTION + 5 ARITHMETIC
- step-1 unique opcodes 2,758; step-2 unique 5,183; total unique handlers 7,941; classification 99.9%; 1,538,581 handler insns verified
- VM op frequency (step1+2 aggregate): SUB=6133, XOR=4065, ADD=4011, MUL=3853, AND=3750, COMPARE=3234, SHIFT=3022, MEM_DEREF=924, PUSHFQ=587, CAS128=554, CMOV=509, OR=441, NEG=179, SYSCALL=152, CAS64=102, XCHG=95, CAS32=31, ROTATE=20, NOT=19, IN=16, CAS8=15, OUT=12, CPUID=10, PURE_CTRL=5, RDTSC=4, DIV=2

---

# 3. Preflight DLL `a.dll` (`EasyAntiCheat.packed (1).dll`)

## 3.1 PE profile

- AMD64, ImageBase `0x180000000`, on-disk 36,403,128 B (minidump 36,687,872)
- Internal name `a.dll`; **SIGNED** (DigiCert chain, same signer as driver)
- PE timestamp Nov 17 2026 13:40:14 UTC
- 7 sections: `.text` 952 KB; `.rdata` 98 KB; `.data` 34 MB encrypted payload; `.pdata`; `_RDATA` (CFG); `.reloc`; unnamed exec 930 KB
- 689 total fns; 470 native; 242 orphan >500B; 130 heavy-indirect
- 670 VMENTER sites (629 primary via `0x18221a000` + 41 alt via `0x18221a60e`)
- VMP K0 key `0x94d049bb133111eb`; dispatcher base `0x17fffbd3d`
- Chain-walk formula: `next_VA = K3 + K1 + VIP + 0x17FFFBD3D`
- VMP VA footprint `0x18221a125..0x182225707` (0xb5e2 B, 45.5 KB) — most of a.dll is NOT VMP
- CA1 intermediate cert embedded byte-identical at `0x000f4d50`

## 3.2 Exports

| Export | RVA (plain) | RVA (unpacked) | Role |
|-|-|-|-|
| a | 0x1800c7837 → 0x18221ce3b | 0xc56a7 | ServiceMain (inferred) — opens 3 ZwCreateEvent + 6 CS |
| b | 0x1800c7892 → 0x18221f6ed | 0xc5702 | ServiceCtrlHandler |
| c | 0x1800c78c1 → 0x18222083e | 0xc572e | install/register |
| d | 0x18002ddb2 (= `c3` ret decoy) | 0x208aa | Native CPUID / pre-flight entry |
| e | 0x1800c78f3 → 0x182223386 | 0xc575a | uninstall/start |

Export `d` single `0xC3` ret = decoy populating export table for static tools.

## 3.3 Encrypted `.data` payload

- 34 MB `.data` decrypted during `DLL_PROCESS_ATTACH` by `0x1800545AA`
- Multi-pass SUB/XOR chain + page re-protect
- Reverse-pass byte-chaining: iterate backward `len-1 → 1`, `buf[i] = (buf[i] - buf[i-1]) & 0xFF`; finalize byte 0 against seed
- Result: `easyanticheat_x64.unpacked.dll` valid x64 PE, ImageBase `0x180000000`, exports `a/b/c/d/e`, PDB `a.dll`

## 3.4 a.dll VMP VM dispatcher
- 629 step-0 template handlers, 233 step-1 unique, 406 step-2 unique = 639 unique handlers total, 100% classification coverage
- a.dll step-2 opcode frequency: ADD=299, SUB=282, MUL=276, XOR=275, CMP=199, SHIFT=154, MEM_DEREF=30, AND=25, OR=7, XCHG=3
- 11 VMENTER candidates:
  - `0x1800545aa` — PE EntryPoint / VM dispatcher
  - `0x180004760` — XOR+keychain `0x1111111111111111`
  - `0x180003850` — SUB `0x1111111111111111`
  - `0x18001be50` — PUSH imm0
  - `0x180013b20, 0x1800168a0, 0x180008ef0, 0x1800075a0` — ret_exits
  - `0x18001bff0` — SUB key `0x7ffffcf0` (VSP adjust)
  - `0x180020960` — SUB key `0xfffffffffffffff9` (-7)
  - `0x180005e30` — FLAGS handler (ZF/SF/CF/OF)

## 3.5 a.dll VMP call-site stubs (9)

All share shape: load 64-bit rolling constant via movabs, mix via `imul reg,r13/r12/rax`, compute `real_callee = [rip+K] - mixed`, load args, `call reg`. Handlers_lifted 1–5; vip_steps ≤4.
- `0x18000a9ee` — DllMain stub, key `0xedcba7230a6debc2`
- `0x180004550` — memcpy wrapper, key `0xfedcba987654321`
- `0x1800045a0` — ADD sibling
- `0x180005440` — ret_exit chain
- `0x180007e90` — memcpy wrapper
- `0x1800180a0` — VMP junk
- `0x180001420` — object-method dispatch, key `0x35e8b24e9dcf65b1`
- `0x18000df30` — rolling key `0xc579e5efc4fda3f5`
- `0x180013840` — four-arg

## 3.6 a.dll preflight anchors

- Preflight orchestrator `0x18008f1b6` (0x77fe = 30,718B) **fully native** (0 VMP-wrapped nodes across 97-node graph)
- Blacklist strings at `0xFC000-0x101000` (also `0xf2900..0xfd400`)
- 659 strings total in `.rdata`
- VMP anti-debug helper `0x1800472bc` resolves 3 VMP-encrypted IAT thunks via `API_VA = slot_qword - K64*rbx`:
  - slot `0x1800facb8` K `0x64825341ca52e31f` → `CreateEventW` (`0x1800c1f62`)
  - slot `0x1800facc0` K `0xc7492caf88b09b56` → `SetEvent` (`0x1800b1e66`)
  - slot `0x1800facc8` K `0x358ed83b41f1221a` → `CloseHandle` (`0x1800c20e6`)
- Plaintext `CreateThread` IAT thunk `0x180100ab8`
- Watcher-thread spawner `0x1800473a0`

---

# 4. Service `EasyAntiCheat_EOS.exe`

## 4.1 Profile

- **i386 (32-bit)**, 1,041,336 B, ImageBase `0x00400000`
- PE timestamp Sept 9 2026 14:20:48 UTC
- PDB `EasyAntiCheat_EOS_Setup.pdb`
- 7 sections; 5,236 fns; 245 IAT imports from 9 DLLs
- Entry `0x483840`; main `0x42ae10`; ServiceMain `0x42b650`
- Service display `Easy Anti-Cheat Service (EOS)`
- No VMProtect/Themida
- SHA-256 prefix `0BBE6D48F45FC155`

## 4.2 Imports
- KERNEL32 (149)
- SHELL32 (4, incl. `ShellExecuteExW` for UAC)
- ADVAPI32 (39 service APIs)
- ncrypt.dll (4: `NCryptExportKey`, `NCryptFreeObject`, `NCryptImportKey`, `NCryptOpenStorageProvider`)
- VERSION (3)
- ole32 (1 CoTaskMemFree)
- WS2_32 (25)
- CRYPT32 (15)
- tbs.dll (5: `Tbsi_Context_Create`, `Tbsi_GetDeviceInfo`, `Tbsip_Cancel_Commands`, `Tbsip_Context_Close`, `Tbsip_Submit_Command`)
- Statically-linked libcurl + Schannel (TLS via Windows native)

## 4.3 Service CLI verbs
- `install <productid>` — site `0x41ab80`, option_id 1 (copies to `C:\Program Files (x86)\EasyAntiCheat_EOS` + registers `EasyAntiCheat_EOSSys`)
- `uninstall <productid>` — site `0x41acef`, option_id 2 (removes product + `%AppData%\EasyAntiCheat` cache if last game)
- `repair` — site `0x41ab8f`, option_id 3 → setup_action 4 (uninstall + install)
- `verify-installation <productid>` — site `0x41acff`, option_id 4 → setup_action 5 (exit 0 if installed)
- `verify-and-install <productid>` — site `0x41c3b0`, option_id 5 → setup_action 6
- `qa-factory-reset` — site `0x41bb70`, option_id 6 → setup_action 3 (wipes all install + cache dirs)
- `--version` — site `0x41e4f0`, option_id 7
- `--help` — site `0x41e070`, option_id 8
- `--elevated` — option_id 9 (self-relaunch via ShellExecuteExW runas)
- Setup option table at `0x4b19ac`, stride 12B, `{flagA, option_id, verb_str}`

## 4.4 Service installs TWO services

1. **User-mode watchdog** @ `0x41eda5`
   - `SERVICE_WIN32_OWN_PROCESS` (0x10), `SERVICE_DEMAND_START` (0x3), `SERVICE_ERROR_NORMAL` (0x1), LocalSystem
   - DisplayName `"Easy Anti-Cheat (Epic Online Services)"`
2. **Kernel driver** @ `0x428549`
   - `SERVICE_KERNEL_DRIVER` (0x1), `SERVICE_DEMAND_START` (0x3), `SERVICE_ERROR_IGNORE` (0x0)
   - ServiceName/DisplayName `"EasyAntiCheat_EOSSys"`

Service description via `ChangeServiceConfig2W` @ `0x41eea2`: `"Provides security for online multiplayer games."`

Service singleton VA `0x4d45e0` (readers 6); SERVICE_STATUS at `0x004d4670..0x4d4688` (ServiceType / CurrentState [1=STOPPED, 4=RUNNING set at `0x42b728`] / ControlsAccepted=1 SERVICE_ACCEPT_STOP / Win32ExitCode / ServiceSpecificExit / CheckPoint / WaitHint=`0x1388`=5000ms).

## 4.5 ErrRpt_ registry values (`HKLM\Software\EasyAntiCheat_EOS`) — 25 byte-confirmed, 30 with inferred

Builder fn `0x00407a00` (19 RegQueryValueExW reads, 0 direct writers across 8 binaries):

**Init slots (11 — byte-confirmed):**
`ErrRpt_GameState`, `ErrRpt_ServiceState`, `ErrRpt_LastInitTime`, `ErrRpt_LastInitInfo1`, `ErrRpt_LastInitInfo2`, `ErrRpt_LastInitProductId`, `ErrRpt_LastInitSandboxId`, `ErrRpt_LastInitDeploymentId`, `ErrRpt_LastInitBuildId`, `ErrRpt_LastUnloadDuration`, `ErrRpt_LastProductId`

**Crash slots (14 total — 9 byte-confirmed + 5 inferred):**
- Byte-confirmed (9): `ErrRpt_GameCrashProductId`, `ErrRpt_GameCrashPID`, `ErrRpt_GameCrashCreateTime`, `ErrRpt_GameCrashExitTime`, `ErrRpt_GameCrashExitStatus`, `ErrRpt_GameCrashInfo01`, `ErrRpt_GameCrashInfo07`, `ErrRpt_GameCrashInfo08..14` (seven more)
- **Inferred, not byte-confirmed (5): `ErrRpt_GameCrashInfo02`, `…03`, `…04`, `…05`, `…06`** — the string-scan of the 8 binaries produced `Info01` and `Info07..14` as explicit matches; the gap between `01` and `07` is **not** backed by a direct string match in the shipped PEs. The service emulator (`pocs/eac-service-emu/`) nevertheless creates `Info02..06` because a real EAC crash-info writer would almost certainly fill a contiguous range (the slot numbers derive from a crash-frame index, not a sparse dispatch table), and leaving the 5 slots absent would produce a visible drift the launcher could flag. **Treat the existence of `Info02..06` as inferred, not byte-confirmed.** This is the source of the 25-vs-30 count discrepancy between this master dossier (which counts byte-confirmed only) and `docs/62_protocol_recreation.md` + the service emulator (which include the inferred 5).

## 4.6 Shared memory + events

- `Global\EasyAntiCheat_EOSBin` — 96 MiB (`0x6000000`), PAGE_READWRITE, `hFile=-1` (pagefile-backed)
- Created by svc fn `0x004243c0` via `CreateFileMappingW` @ `0x00424412` + `MapViewOfFile` @ `0x00424436`
- Driver image at section offset `+0x1C`; header `[0..0x1C]` = {magic DWORD, size, flags, checksum, handshake status}
- 3 named events (prefix `Global\EasyAntiCheat_EOS...`):
  - `EventModule` @ a.dll `0x1800fff62` / svc `0x004bde7a`
  - `EventDriver` @ a.dll `0x1800ffa02` / svc `0x004bd362`; SetEvent @ `0x00424eff` (shared-section-ready)
  - `EventGame` @ a.dll `0x1800fff1e` / svc `0x004bde36`

## 4.7 Handshake sequence
1. svc `CreateEventW` ×3 → populates shared section
2. svc `SetEvent(EventDriver)` @ `0x00424eff`
3. a.dll `OpenEventW` ×3 (sites `0x18009bd6d`, `0x18009bd89`, `0x18009bdc0`)
4. a.dll `OpenFileMappingW("Global\EasyAntiCheat_EOSBin")` @ `0x18009bea2`
5. a.dll `MapViewOfFile` @ `0x18009bed1`
6. a.dll `WaitForSingleObject(EventDriver)` → `SetEvent(EventModule)` → `SetEvent(EventGame)`
7. on error/shutdown: 3-slot CloseHandle cluster

## 4.8 TPM attestation

- Only TPM2 command manually assembled: `TPM2_EvictControl` (CC `0x120`)
- 115-entry TPM_CC dispatch table at `.rdata 0x4b4d60` (entry 0 CC `0x0144`=`TPM_CC_Startup`)
- Observed commands: `TPM2_Create` (0x153) ×1, `TPM2_Load` (0x157) ×3, `TPM2_Certify` (0x148) ×1
- PCR reads/quotes/certify delegated to NCrypt + Microsoft Platform Crypto Provider
- EK cert via dynamic `TpmCoreProvisioning.dll!TpmRetrieveEkCertificate` (LoadLibraryW/GetProcAddress)
- Persistent handle `0x810eac00` (low word "eac")
- AIK material + status persist under `HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation`
- Stored AttestationKey record magic `0x1eac92f3` (checked @ `0x432c69`)
- Persistent-quote handle at `HKLM\...\Tpm\PlatformQuoteKeys\EacQuoteKey`
- TPM version byte compared `== 2` at `0x433c26`
- Attestation flow: Create(1) → Load(3) → Certify (TPMS_ATTEST signed)
- Keys: `QuoteKeyStatus`, `QuoteKeyStatusCode`, `OpaqueKeyBlob`, `PcpTpmPersistentKeyBlob`

## 4.9 Service event cases (svc dispatcher `0x00413440`, wrapped by `0x00425570`)

| case | Event | Producer VA |
|-:|-|-|
| 1 | AntiCheat.Error.Bugcheck | 0x00413636 |
| 2 | AntiCheat.Error.BugcheckDetailed | 0x00413664 |
| 3 | AntiCheat.Error.GameTrust | 0x0041364d |
| 4 | AntiCheat.Error.GameApplicationError | 0x0041356b |
| 5 | AntiCheat.Error.IntegrityViolation | 0x00413798 |
| 6 | AntiCheat.Warning.ChunkFailure | 0x00413765 |
| 7 | AntiCheat.Warning.GameTerminationAbnormal | 0x004134e6 |
| 8 | AntiCheat.Error.GameHardError | 0x004137b7 |
| 9 | AntiCheat.Warning.AbnormalShutdown | 0x00413779 |
| 10 | AntiCheat.Error.Launch / Generic.TestValue | 0x0041360e / 0x004136ea |
| 11 | AntiCheat.Warning.BadOSVersion | 0x00413701 |
| 12 | AntiCheat.Error.ValidateError | 0x00413683 |
| 13 | AntiCheat.Info.DriverInitResult / Error.Undefined | 0x00413497 / 0x004137cb |
| 14 | AntiCheat.Error.ServiceUpdateFailed | 0x0041372f |
| 15 | AntiCheat.Info.DriverInitTime | 0x004136b1 |
| 16 | AntiCheat.Info.DriverUnloadDuration | 0x0041359d |
| 17 | AntiCheat.Error.GameException | 0x00413718 |
| 18 | AntiCheat.Error.NetworkProtocol | 0x0041369a |
| 19 | AntiCheat.Error.Theia | 0x00413523 |
| 20 | AntiCheat.Info.SandboxInfo | 0x00413751 |
| 21 | AntiCheat.Info.SandboxEventInfoFile | 0x004136c8 |
| 22 | AntiCheat.Info.SandboxProcess | 0x004135da |

## 4.10 Service EOS identity

ProductId / SandboxId / DeploymentId / ClientId:
`1f676c76-80e1-4239-95bb-83d0f6d0da78`
`35138b9a-5d96-4fbd-8e2d-a2440225f93a`
`4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38`
`e2011457-1546-43c5-a5fe-008deee3d3f0`

Example Product ID in svc: `95e760e6a6a447c28dc50db3e78d060f`.
Internal version: `Service/1.5.9` *(Nov pin — SUPERSEDED by Service/1.6.0 in the Nov-23 drop; `docs/64` §8)*.
User-Agents: `Easy Anti-Cheat EOS/1.0.0` (svc), `EasyAntiCheat-Client/1.0` (launcher), `Easy Anti-Cheat EOS Bootstrapper/2.0.0`.

---

# 5. Launcher `FortniteClient-Win64-Shipping_EAC_EOS.exe`

- AMD64, 5,210,040 B, SHA-256 prefix `70AB63C198397E46`
- EntryPoint `0x1402a37c0`; ImageBase `0x140000000`; SizeOfImage `0x502000`
- 411 imports across 15 DLLs (KERNEL32=177, USER32=112, WS2_32=25, GDI32=23, WINMM=21, CRYPT32=16, ADVAPI32=13, IMM32=9, SETUPAPI=6, SHELL32=7, ole32=5, VERSION=3, bcrypt=1, OLEAUT32=1)
- Statically-linked OpenSSL (`sha256WithRSAEncryption`, `pkey_siphash_init`, `CMS_digest_verify`, `cms_Receipt_verify`), SDL2 (180+ SDL_ strings), libcurl (`CURL_SSL_BACKEND`, `CURLOPT_SSLVERSION`)
- Embeds `DigiCert Trusted Root G4` in `.rdata`
- Single-instance semaphore: `EasyAntiCheatLauncherSemaphore`
- Wine support: `wine_get_host_version`, `wine_get_version`, `/tmp/eac_wine_pid_%X`, "Running under Wine on MacOS"
- Namespaces (RTTI): `easyanticheat::launcher::AntiCheatLauncher::{InitializeAntiCheat, Start, OnModuleDownloadProgress, OnModulePrompt, OnGameLaunch, BeginExitPolling, HandleProtectedGameLaunchResult}`, `cWinLoader::InitializeAntiCheat`
- EAC SDK enums: `EAC_ModuleDownloadProgressResult`, `EAC_ProtectedGameLaunchResult`, `EAC_PromptResponse`

### Launcher pipeline (byte-verified)
1. Semaphore `EasyAntiCheatLauncherSemaphore` single-instance
2. Parse `Settings.json`/`DefaultSettings.json` (EOS DeploymentId etc.)
3. Module acquisition from CDN
4. Module signature verify + optional override (`"Module signature verification failed but is being overridden by '%s'"` at VA `0x14041722a`)
5. Ensure `EasyAntiCheat_EOS` service
6. `CreateProcessW` game
7. Pre-flight env gates emit 62 `launcher_error.error_*` keys
8. Active process scan `0x1400d0f50` via `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` + `Process32First/Next` for `DS4Windows.exe` (xref `0x1400d0f6f`) and `InputMapper.exe` (xref `0x1400d0f7f`)

### Launcher env vars
- `EOS_USE_ANTICHEATCLIENTNULL` — null client bypass
- `EOS_ANTICHEAT_BOOTSTRAPPER_IMMEDIATE_EXIT_ON_ERROR`
- `EOS_ANTICHEAT_BOOTSTRAPPER_PROMPT_RESPONSE`
- `EOS_ANTICHEAT_BOOTSTRAPPER_RUN_IN_HEADLESS_MODE`
- `EAC_LAUNCHERDIR`
- `SteamPath`

### Backend kill switch
String: `Anti-cheat service disabled on backend.`

### Settings.json (Fortnite, byte-verified)
```
title=Fortnite
executable=FortniteClient-Win64-Shipping.exe
productid=prod-fn
sandboxid=fn
deploymentid=<redacted-deployment-id>
requested_splash=EasyAntiCheat/SplashScreen.png
wait_for_game_process_exit=true
hide_bootstrapper=false
hide_gui=false
allow_null_client=false
```

---

# 6. Launcher error enum (62 keys)

### Environment / kernel integrity (12)
- `error_kernel_modified` — ntoskrnl/HAL `.text` hash compare (`NEW` Nov-2026)
- `error_kernel_debug` — `KdDebuggerEnabled` / `NtQSI(SystemKernelDebuggerInformation=0x23)` / BCD debug=on
- `error_kernel_dse` — `NtQSI(SystemCodeIntegrityInformation=0x67)` bit `0x02`
- `error_debugger` — `NtQIP(ProcessDebugPort=0x07 / DebugFlags=0x1F / DebugObjectHandle=0x1E)`, `PEB->BeingDebugged`, `CheckRemoteDebuggerPresent`
- `error_patched` — SHA256 compare of each EAC file against baked hashes
- `error_patched_boot_loader` — TPM PCR 4/5/7/8 via `Tbsi_Get_TCG_Log` + WBCL parse (`NEW`)
- `error_safe_mode` — `GetSystemMetrics(SM_CLEANBOOT=67)` / `HKLM\...\Control\SafeBoot\Option`
- `error_dtrace_enabled` — BCD `BCDE_OSLOADER_TYPE_DTRACE_ENABLED` / `\Driver\Dtrace` (`NEW`)
- `error_driver_verifier_enabled` — `NtQSI(SystemVerifierInformation=0x33)` / `VerifyDrivers` registry (`NEW`)
- `error_dotlocal` — `.local` dir / `<exe>.local` file / IFEO `DevOverrideEnable` (`NEW`)
- `error_set_environment_variables` — `COR_ENABLE_PROFILING`/`MI_CORECLR_GUEST` hijack
- `error_uncpath_forbidden` — `PathIsUNCW` match

### Driver / tool blacklists (8)
- `error_forbidden_driver` — rules.bin 0x30/0x31/0x32 against loaded drivers
- `error_unsigned_driver` — "The driver {0} is loaded without valid signature"
- `error_deleted_driver` — "The driver {0} is loaded but its file is missing"
- `error_unrecognized_blacklisted_driver` — heuristic bucket (`NEW`)
- `error_incompatible_driver_version` — version mismatch
- `error_forbidden_tool` — `SystemProcessInformation` image-name compare
- `error_game_security_violation` — composite multi-signal
- `error_driver_handle` — `CreateFileW(\\.\EasyAntiCheat_EOS)` returned INVALID_HANDLE_VALUE

### Game binary / path (10)
- `error_game_binary_is_directory` / `error_game_binary_not_found` / `_wine` / `_is_dot_app` / `_bad_exe_format` / `_invalid_executable_path` / `_case_sensitive_game_path` (NEW) / `_missing_binary_path` / `_missing_directory_path` / `_failed_path_query` / `_unknown_game`

### Architecture / platform (5)
- `error_unsupported_arm64` (NEW) / `error_arm64_not_supported_for_game` / `error_win10_22h2_required` (NEW) / `error_configuration_validation` / `error_bitset_64`

### Launcher / process mgmt (9)
- `error_already_running` / `error_another_launcher` / `error_game_running` / `error_instance_count_limit` / `error_create_process` / `error_failed_to_execute` / `error_process_crash` / `error_start` / `error_unknown_process`

### CDN / module delivery (9)
- `error_disallowed_cdn_path` / `error_module_loading` / `error_module_initialize` / `error_module_not_found` / `error_http_response` / `error_dns` / `error_dns_connection_failed` / `error_dns_resolve_failed` / `error_connection_failed`

### Cryptographic / signing (3)
- `error_certificate_validation` — `WinVerifyTrust` with DigiCert thumbprint `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`
- `error_service_update_timeout`
- `error_incompatible_service`

### Resource / internal (6)
- `error_disk_space` / `error_memory` / `error_memory_ex` / `error_internal` / `error_generic` / `error_generic_ex` / `error_cancelled`

### setup_error family
- `error_encrypted` / `error_not_installed` / `error_rights` / `error_service_ex` / `error_registry` / `error_service` / `error_system`

### game_error family (5+ in launcher; see §2.6 for b.dll full set)
- `error_certificate_revoked`
- `error_file_version`
- `error_system_configuration`
- `error_system_version`
- `error_violation`
- `error_missing_secure_core_feature` — `NtQSI(SystemIsolatedUserModeInformation=0xA5)` + `Tbsi_GetDeviceInfo` + `SystemSecureBootInformation` + `SystemDmaGuardPolicyInformation=0xCA`
- `error_tool_forbidden`
- `error_virtual` — CPUID 0x40000000 vendor brands + MAC OUI

### Linux / Steam Deck (13+)
- `active_hide_pid` / `case_sensitive_game_path` / `dtrace_enabled` / `service_steamruntime` / `service_steamos_gamingmode` / `service_snap` / `kernel_lockdown` / `tpm2_unavailable` / `iommu_disabled` / `kexec_enabled` / `bpf_lsm_unavailable` / `secure_boot_disabled` / `measured_boot_missing`

---

# 7. 24 AntiCheat.* telemetry events

All byte-verified in svc `.rdata`:

**Error (13):** `Bugcheck, BugcheckDetailed, GameApplicationError, GameException, GameHardError, GameTrust, IntegrityViolation, Launch, NetworkProtocol, ServiceUpdateFailed, Theia, Undefined, ValidateError`

**Warning (4):** `AbnormalShutdown, BadOSVersion, ChunkFailure, GameTerminationAbnormal`

**Info (6):** `DriverInitResult, DriverInitTime, DriverUnloadDuration, SandboxEventInfoFile, SandboxInfo, SandboxProcess`

**Generic (1):** `TestValue`

C++ mangled symbol: `easyanticheat::Analytics::LogEventsAsync(cBackgroundWorker&, vector<EventDescriptor>, Destinations)`

---

# 8. Usermode stub `eac_usermode_<13-digit>.dll`

- AMD64, 21,432 B, SHA-256 `052c169c1f7384e119a75ca02e12e808237647076ac2522d0487e0a0fc527112`
- 8 byte-identical copies rotating random basename across restarts
- Dropped to `C:\Windows\System32\eac_usermode_<13-digit>.dll`
- Signed by `EasyAntiCheat Oy`
- EntryPoint `0x180001b28`
- 0 static imports / 0 exports
- 29 pdata-tracked fns
- `.text` 6,712 B

## 8.1 Hook installation (`DLL_PROCESS_ATTACH`)
1. Resolves `LoadLibraryW("ntdll.dll")` via helper `0x1800012c0`
2. Resolves 8 ntdll exports via `0x180001953(hNtdll, name)`
3. Walks `PEB_LDR_DATA.InMemoryOrderModuleList` via `gs:[0x30]→Peb→Ldr→+0x18→+0x30`
4. Per-module installer `0x180001e19(module, flag=1)` rebuilds API names on stack
5. `0x18000206d(module, install_flag, L"ntdll.dll", api_name, &trampoline, original_fnptr)` installs inline hook

**Inline hooks** (not IAT/EAT) placed per-module across EVERY module in PEB loader list.

## 8.2 8 hooked NTAPIs

| Slot | .data fnptr | Name VA | API |
|-:|-|-|-|
| 0 | `[rip+0x2428]` | `0x1800030c0` | **NtAllocateVirtualMemory** |
| 1 | `[rip+0x2413]` | `0x1800030e0` | **NtReadVirtualMemory** |
| 2 | `[rip+0x23fb]` | `0x180003100` | **NtWriteVirtualMemory** |
| 3 | `[rip+0x23e3]` | `0x180003060` | **NtProtectVirtualMemory** |
| 4 | `[rip+0x23ce]` | `0x180003120` | **NtQueryVirtualMemory** |
| 5 | `[rip+0x23b9]` | `0x180003140` | **NtFreeVirtualMemory** |
| 6 | `[rip+0x23a1]` | `0x180003160` | **NtFlushVirtualMemory** |
| 7 | `[rip+0x2389]` | `0x180003180` | **NtSetInformationVirtualMemory** |

## 8.3 Reporting path
Trampolines report observed calls to IPC dispatcher `eac_usermode+0x2902`; opens `\\.\EasyAntiCheat_EOS` with GENERIC_READ|WRITE; calls `DeviceIoControl(0x22E043, ...)` with record ptr RCX + size 0x28 RDX.

## 8.4 Detach
Checks 7 global flags, re-walks list with `flag=0`, uninstalls through same path.

---

# 9. EOSSDK — `EOSSDK-Win64-Shipping.dll`

- AMD64, 47,839,632 B, SHA-256 `7c3310271c39c19b140554f7263813853ce3c116636f7cb1c85ba35c056811e2`
- ImageBase `0x180000000`
- 1,086 total exports; **57** `EOS_AntiCheat*` (27 Client + 28 Server + 2 Platform getters)
- Statically linked: MSVCP140, VCRUNTIME140, CRYPT32, WINTRUST, WS2_32, WINHTTP, KERNEL32, USER32, ADVAPI32 (505 imports across 29 DLLs)
- Custom `.eos` section: 0xa4 (164B) SDK metadata
- 3,104 unique `EOS_*` identifiers
- Interface thunks: `test rcx,rcx; mov rax,[rcx]; mov rax,[rax]; call [rax+SLOT]`
- `EOS_Platform_GetAntiCheatClientInterface` → platform vtable slot `0xe0`
- `EOS_Platform_GetAntiCheatServerInterface` → platform vtable slot `0xe8`
- AntiCheatClient sub-interface vtable `0x181bb4a90` — 53 slots
- AntiCheatServer sub-interface vtable `0x181bb4b80` — 23 slots (stubbed to `_purecall` delay-import `0x181a6e1a8` on client build)

## 9.1 Client API (27 exports @ 0x00..0xd0)

| slot | export | VA |
|-|-|-|
| 0x00 | AddNotifyMessageToServer | 0x180e74c00 |
| 0x08 | RemoveNotifyMessageToServer | 0x180e74c70 |
| 0x10 | AddNotifyMessageToPeer | 0x180e74cd0 |
| 0x18 | RemoveNotifyMessageToPeer | 0x180e74d40 |
| 0x20 | AddNotifyPeerActionRequired | 0x180e74da0 |
| 0x28 | RemoveNotifyPeerActionRequired | 0x180e74e10 |
| 0x30 | AddNotifyPeerAuthStatusChanged | 0x180e74e70 |
| 0x38 | RemoveNotifyPeerAuthStatusChanged | 0x180e74ee0 |
| 0x40 | AddNotifyClientIntegrityViolated | 0x180e74f40 |
| 0x48 | RemoveNotifyClientIntegrityViolated | 0x180e74fb0 |
| 0x50 | BeginSession | 0x180e75010 |
| 0x58 | EndSession | 0x180e75080 |
| 0x60 | PollStatus | 0x180e750f0 |
| 0x68 | GetSystemConfig | 0x180e75160 |
| 0x70 | Reserved02 | 0x180e751d0 |
| 0x78 | GetModuleBuildId | 0x180e75240 |
| 0x80 | GetSystemRequirementStatus | 0x180e752b0 |
| 0x88 | GetPersistentSetting | 0x180e75330 |
| 0x90 | SetPersistentSetting | 0x180e753a0 |
| 0x98 | AddExternalIntegrityCatalog | 0x180e75410 |
| 0xa0 | ReceiveMessageFromServer | 0x180e75480 |
| 0xa8 | GetProtectMessageOutputLength | 0x180e754f0 |
| 0xb0 | ProtectMessage | 0x180e75560 |
| 0xb8 | UnprotectMessage | 0x180e755e0 |
| 0xc0 | RegisterPeer | 0x180e75660 |
| 0xc8 | UnregisterPeer | 0x180e756d0 |
| 0xd0 | ReceiveMessageFromPeer | 0x180e75740 |

## 9.2 Server API (28 exports @ 0x00..0xd8)

| slot | export | VA |
|-|-|-|
| 0x00 | AddNotifyMessageToClient | 0x180e757b0 |
| 0x08 | RemoveNotifyMessageToClient | 0x180e75820 |
| 0x10 | AddNotifyClientActionRequired | 0x180e75880 |
| 0x18 | RemoveNotifyClientActionRequired | 0x180e758f0 |
| 0x20 | AddNotifyClientAuthStatusChanged | 0x180e75950 |
| 0x28 | RemoveNotifyClientAuthStatusChanged | 0x180e759c0 |
| 0x30 | BeginSession | 0x180e75a20 |
| 0x38 | EndSession | 0x180e75a90 |
| 0x40 | RegisterClient | 0x180e75b00 |
| 0x48 | UnregisterClient | 0x180e75b70 |
| 0x50 | ReceiveMessageFromClient | 0x180e75be0 |
| 0x58 | SetClientDetails | 0x180e75c50 |
| 0x60 | SetGameSessionId | 0x180e75cc0 |
| 0x68 | SetClientNetworkState | 0x180e75d30 |
| 0x70 | GetProtectMessageOutputLength | 0x180e75da0 |
| 0x78 | ProtectMessage | 0x180e75e10 |
| 0x80 | UnprotectMessage | 0x180e75e80 |
| 0x88 | RegisterEvent | 0x180e75f00 |
| 0x90 | LogEvent | 0x180e75f70 |
| 0x98 | LogGameRoundStart | 0x180e75fe0 |
| 0xa0 | LogGameRoundEnd | 0x180e76050 |
| 0xa8 | LogPlayerSpawn | 0x180e760c0 |
| 0xb0 | LogPlayerDespawn | 0x180e76130 |
| 0xb8 | LogPlayerRevive | 0x180e761a0 |
| 0xc0 | LogPlayerTick | 0x180e76210 |
| 0xc8 | LogPlayerUseWeapon | 0x180e76280 |
| 0xd0 | LogPlayerUseAbility | 0x180e762f0 |
| 0xd8 | LogPlayerTakeDamage | 0x180e76360 |

## 9.3 Full Platform factory slot map (55 Platform thunks)

Achievements 0xc0, **AntiCheatClient 0xe0, AntiCheatServer 0xe8**, Auth 0x58, Connect 0x60, CustomInvites 0x148, EULATracking 0x178, Ecom 0x68, EpicConnect 0x180, FeatureOverride 0x168, Friends 0x78, GameClips 0x150, IntegratedPlatform 0x158, Inventory 0x138, K3S 0x120, KWS 0x118, Leaderboards 0xd0, Lobby 0x90, Matchmaking 0x170, Metrics 0x50, Moderation 0x160, Mods 0xd8, Parties 0x188, PartiesInternal 0x190, PlayerDataStorage 0xb0, PlayerLease 0x198, Presence 0x80, ProgressionSnapshot 0x100, RTC 0xa0, RTCAdmin 0xa8, Reports 0x108, Sanctions 0x110, Sessions 0x88, Stats 0xc8, TextChatClient 0xf0, TextChatServer 0xf8, TextToSpeech 0x128, TitleStorage 0xb8, UI 0x70, UserInfo 0x98, Weblinks 0x130, WorldInventory 0x140

Non-factory Platform slots: Tick 0x48, GetActiveCountryCode 0x1a8, GetActiveLocaleCode 0x1b8, GetOverrideCountryCode 0x1c0, GetOverrideLocaleCode 0x1c8, SetOverrideCountryCode 0x1d0, SetOverrideLocaleCode 0x1d8, CheckForLauncherAndRestart 0x1e0, GetDesktopCrossplayStatus 0x1e8, SetApplicationStatus 0x1f0, GetApplicationStatus 0x1f8, SetNetworkStatus 0x200, GetNetworkStatus 0x208

## 9.4 Subject/Observer pattern
- Subject vtable `0x181bb4930` — 128 slots, 125/128 target `.text`
- CallbackHolder base vtable `0x181bb55e8`
- Generic AddHolder at slot `0x260` → `0x180a28920`
- 38 `call [reg+0x260]` sites funnel to `AddNotifyClientActionRequired`
- RemoveHolder slot `0x248` → `0x180a2ee40`
- FIRE slots: `0x170, 0x240, 0x270` all → `0x180a28eb0`; `0x290, 0x3d8` → `0x180a305b0`; `0x348` → `0x180a28ea0`
- Clear slot `0x3e0` → `0x180a30b30`
- CallbackHolder struct (0x28): vtable(init `0x181bb55e8`, final `0x181bb4b90`), api_state, ClientData (ref-counted +0xc), NotificationFn, aux
- NotifyManager primary singleton `0x182d1c9e8`; vtable `0x181cdf888` (64 slots); FIRE slot 4 → `0x180a305b0`
- NotifyManager secondary `0x182c7b328`; slot `0x182d41b68`; vtable `0x181c8cb40` (128 slots); 54,394 reader sites
- Arena allocator singleton `0x182d41b68`
- CallbackInfo: `+0x0 ClientData`, `+0x8 ClientHandle`, `+0x10 ClientAction`, `+0x18 ActionReasonDetails`
- Iterator fn `0x181053780`; holder stride `0x28`
- 18 FireNotify trampolines of `0x181034330`; labeled: `Lobby::PreShutdown (0x181039f20)`, `Lobby::Tick (0x18103bd90)`

## 9.5 `EOS_EAntiCheatCommonClientActionReason` enum (11 members)

| Code | Name |
|-:|-|
| 0 | EOS_ACCCAR_Invalid |
| 1 | EOS_ACCCAR_InternalError |
| 2 | EOS_ACCCAR_InvalidMessage |
| 3 | EOS_ACCCAR_AuthenticationFailed |
| 4 | EOS_ACCCAR_NullClient |
| 5 | EOS_ACCCAR_HeartbeatTimeout |
| 6 | EOS_ACCCAR_ClientViolation |
| 7 | EOS_ACCCAR_BackendViolation |
| 8 | EOS_ACCCAR_TemporaryCooldown |
| 9 | EOS_ACCCAR_TemporaryBanned |
| 10 | EOS_ACCCAR_PermanentBanned |

Companion `EOS_EAntiCheatCommonClientAction`: `Invalid=0, RemovePlayer=1`.
UnprotectMessage returns `EOS_InvalidParameters=0xA` on invalid args; early-exit when `[rip+0x1e9aa90] < 2`.

---

# 10. Fortnite integration

- `FortniteBootstrapper.exe` 3,155,896 B → reads `FortniteBootstrapper.ini`
  - `ApplicationPath=./FortniteLauncher.exe`, `ClientDirectory=../../../`, `WaitForExit=1`, `NoOperation=0`
- `FortniteLauncher.exe` 8,213,432 B secondary launcher
- `FortniteClient-Win64-Shipping.exe` 508 MB real game exe; packed; TLS callback `0x15e4f4800` unpacks
- `FortniteClient-Win64-Shipping_EAC_EOS.exe` wrapper launches split-process AC path

### Process chain
`EpicGamesLauncher.exe → FortniteBootstrapper.exe → FortniteLauncher.exe → FortniteClient-Win64-Shipping_EAC_EOS.exe → FortniteClient-Win64-Shipping.exe` (service started independently by `services.exe`)

### Shipping EXE
- 505,088,672 B, SHA-256 `451F6188B6027544D38CA5D8C580EA83719EE8E6D93E463CF5CBF0D5E1428AD9`
- 4 unnamed sections (3 RW + 1 RX)
- Zero plaintext `EOS_AntiCheat`/`EOSSDK`/`KERNEL32`/`NtOpenProcess` strings (VMProtect-style packed)

### UE5 integration
- Session lifecycle: engine calls `EOS_AntiCheatClient_BeginSession/EndSession` around online play
- Callbacks: `AddNotifyMessageToServer`, `AddNotifyClientIntegrityViolated`, `AddNotifyPeerActionRequired`
- Integrity catalog: `EOS_AntiCheatClient_AddExternalIntegrityCatalog`
- NetProtect: `ProtectMessage`/`UnprotectMessage`
- UE5 pak/IoStore signing (`.utoc`/`.ucas`) complementary asset-side anti-tamper
- Shipping build strips editor cheat-manager surface

---

# 11. IPC Lifecycle — Service ↔ Driver ↔ Game Agent

### Step 1 — Service writes signed driver into shared memory
- `CreateFileMappingW(Global\EasyAntiCheat_EOSBin, SEC_COMMIT, 96 MiB)`
- `MapViewOfFile` → validate embedded driver PE + Epic sig chain → memcpy at `+0x1C`
- Header `[0..0x1C]`: magic DWORD, size, flags, checksum, handshake status

### Step 2 — Module event wakes bootstrapper
- `SetEvent(EOSEventModule)` → bootstrapper wakes
- `ZwOpenSection` + `ZwMapViewOfSection` → verify header/sig → manual-map driver at `+0x1C` into `NonPagedPoolNx` → relocs + imports via `MmGetSystemRoutineAddress` → jump EP

### Step 3 — DriverEntry initializes device
- `IoCreateDeviceSecure` + `IoCreateSymbolicLink`
- Dispatch table (CREATE/CLOSE/DEVICE_CONTROL), others → IopInvalidDeviceRequest

### Step 4 — Register kernel callbacks (§1.6)

### Step 5 — Service connects + SESSION_AUTH IOCTL
- `CreateFileW(\\\\.\\EasyAntiCheat_EOS)` returns handle `0x12019f`
- `DeviceIoControl(0x22E04B)`: service PID, nonce, SHA-256 of service image, signed challenge/response against service Authenticode cert, game-session GUID
- Handler at RVA `0x576E6`: `SeQueryInformationToken`, PID match vs captured ServiceProcess, decrypt vs embedded Epic public key

### Step 6 — Driver establishes session
- Alloc per-session context from `NonPagedPoolNx` (tag `EacS`): authorized EPROCESS*, auth expiry `KeQueryInterruptTime`, IOCTL-allowlist bitmap, 128-bit session key, section ptr
- `SetEvent(EOSEventDriver)`

### Step 7 — Routine IOCTLs (§1.5, 15 classes, session-key encrypted)

### Step 8 — Service uploads telemetry (§12)

### Step 9 — Game launches; a.dll decrypts + manual-maps b.dll
- a.dll in-memory decrypt (AES-CTR or ChaCha20, key from service session key or runtime IAT fingerprint XOR)
- Manual-map: `VirtualAlloc` → parse PE → sections → relocs → imports → `VirtualProtect` → TLS → `DllMain(DLL_PROCESS_ATTACH)` with fake HMODULE
- a.dll zeroes encrypted blob post-decrypt

### Step 10 — b.dll ↔ service via named pipe
- Pipe `\\.\pipe\EasyAntiCheat_EOS_<PID>` (or session-guid)
- Mode: `PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS`, overlapped
- Frame header (16B): `uint32_t magic='EACP'; uint16_t opcode; uint16_t flags (0x1 ENCRYPTED AES-GCM, 0x2 ACK_REQUIRED, 0x4 FRAGMENT); uint32_t payloadLen; uint32_t crc32; uint8_t payload[]`
- Encryption: AES-128/256-GCM, 12-byte nonce (8-byte prefix + 4-byte counter), 16-byte tag
- TLS cipher suites in a.dll: `TLS-ECDHE-RSA-WITH-AES-{128,256}-GCM-SHA{256,384}`
- Curves: `secp256r1, secp384r1, secp521r1, brainpoolP{256,384,512}r1`

**Handshake:**
1. `HELLO` Agent→Launcher `{protocolVer, agentBuild[32], processId, bootCookie}` plaintext
2. `WELCOME` Launcher→Agent `{sessionId[16], ephemeralKey[32], serverTime}` plaintext
3. `AUTH` Agent→Launcher `{sessionToken[]}` encrypted
4. `AUTH_OK` / `AUTH_FAIL` `{capsBitmap}` / `{reasonCode}`
5. `CONFIG` `{scan_intervals{module_s, window_s, hook_s, integrity_s, input_s}, enabled_modules_u64, frame_capture_period_s, env_check_period_s}`

**Agent → Launcher opcodes:**
`HEARTBEAT, REPORT_FLAG, REPORT_MODULE_LIST, REPORT_VAD, REPORT_DRIVERS, REPORT_CALLBACKS, REPORT_SCREENSHOT (JPEG/AVIF), REPORT_INPUT_STATS, REPORT_ENV_DRIFT, PIPE_LOG, BAIL`

**Launcher → Agent opcodes:**
`RULES_UPDATE, REQUEST_SCAN, REQUEST_SCREENSHOT, KICK, HARD_KILL, REMOTE_MODULE_LOAD`

### 7 b.dll worker threads
- `scan_worker` — ~2s rotating `tick & 7`
- `pipe_worker` — blocking overlapped I/O
- `telemetry_worker` — batched + Zstd + encrypted
- `integrity_worker` — ~2s jittered, hashes self + game .text + system DLLs
- `input_worker` — continuous mouse/keyboard hooks
- `capture_worker` — server-gated DXGI OutputDuplication + Windows.Graphics.Capture
- `env_worker` — ~30s SMBIOS/MAC/disk serial/MachineGuid drift re-read

### Step 11 — ErrRpt_ persistence on exit/crash
25 REG_BINARY/REG_DWORD values under `HKLM\SOFTWARE\EasyAntiCheat_EOS` via `ZwCreateKey + ZwSetValueKey` from system worker thread. Service reads on next start, POSTs to telemetry, deletes keys.

---

# 12. Backend / Network / Telemetry

## 12.1 Telemetry endpoints

**EOS DataRouter:**
```
https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data
  ?AppID=EOSSDK.AntiCheatExt.Service  (also .Launcher)
  &AppVersion=1.0.0
  &AppEnvironment=Production
  &UploadType=sdkevents
  &SessionId=<...>
```

**Legacy DataRouter:**
```
https://datarouter.ol.epicgames.com/datarouter/api/v1/public/data
  ?AppID=easyanticheat
  &AppVersion=1.0.0
  &AppEnvironment=Production
  &UploadType=eteventstream
  &SessionId=<...>
```

- `Content-Type: application/json` (strictly enforced; 415 on others)
- `User-Agent: Service/1.5.9` / `Easy Anti-Cheat EOS/1.0.0` *(Nov pin; expect `Service/1.6.0` in the Dec drop — bump to be live-verified on next capture)*
- HTTP: statically-linked libcurl + Schannel; 35 Winsock funcs
- Cert pinning: libcurl `CURLOPT_PINNEDPUBLICKEY` (pins not plaintext)
- TLS 1.2 ONLY: ECDHE-RSA-AES-{128,256}-{CBC,GCM}-SHA{,256,384}; DHE-RSA-…; RSA-…; no TLS 1.3, no ChaCha20, no ECDSA
- No per-IP rate limit (20 rapid POSTs → all 204)
- 5 MB JSON accepted; `X-Forwarded-For` ignored
- 204 No Content on minimal `{}` body, no auth, no HMAC

**Datarouter LB siblings:**
- `datarouter.ol.epicgames.com`
- `datarouter-weighted.ol.epicgames.com`
- `datarouter-mobile.ol.epicgames.com`
- `datarouter-public-service-prod.ol.epicgames.com`
- `datarouter-public-service-prod06.ol.epicgames.com` (.net also exists)
- `datarouter-prod-origin.ak.epicgames.com` (Akamai → AWS)
- `metric-public-service-prod.ol.epicgames.com`
- Internal: `datarouter-internal.cfef.live.use1a.on.epicgames.com` → RFC6598 `100.64.4.168`
- Admin plane (.net): `datarouter-admin-service-prod.ol.epicgames.net`

**Error codes:** 1001 missing param, 1002 unauthorized, 1003 forbidden, 1006 badContentType, 1009 method_not_allowed, 1032 authentication_failed. Namespace `errors.com.epicgames.datarouter.*`.

## 12.2 Module CDN (EAC)

- Prod: `https://modules-cdn.eac-prod.on.epicgames.com/modules/{productid}/{deploymentid}/{system}`
- Dev: `https://modules-cdn.eac-gamedev.on.epicgames.com/modules/{productid}/{deploymentid}/{system}`
- Fortnite prod: `https://modules-cdn.eac-prod.on.epicgames.com/modules/prod-fn/<redacted-deployment-id>/win64`
- Platform tags: `win64`, `winarm_x64_x64`, `linux64`, `mac64`, `mac_arm64`
- Deprecated-but-probeable: `win32`, `wow64`, `wow64_win64` (eac_xtract) / `win64_wow64` (lguilhermee) / `linux32`
- Extension map: `win*`/`wow*` → `.dll`; `mac*`/`osx*` → `.dylib`; `linux*` → `.so`; else `.mod`
- Headers: `User-Agent: EasyAntiCheat-Client/1.0`, `Accept: application/octet-stream`, `Accept-Encoding: identity`, `Cache-Control: max-age=0`
- Unauthenticated HTTPS GET; no OAuth, no HWID binding, no session

**Keyless byte-transform cipher (inverse):**
```
if len < 2: short-circuit
out[len-1] += (byte)(3 - 3*len)
for i = len-2 .. 1:
    out[i] += (byte)(-3*i - out[i+1])
out[0] -= out[1]
```
Position-dependent, no key material. After transform: VMProtect-packed PE or Kraken-style container. Stage-2.5 MZ-probe at `buf+12 == 0x5A4D`; if MZ present treat as Oodle Kraken with 4-byte LE decompressedSize prefix, else raw deflate via `tinfl_decompress_mem_to_heap(..., -MZ_DEFAULT_WINDOW_BITS)`.

**Product/deployment reference pairs:**
- Fortnite: `prod-fn` / `<redacted-deployment-id>`
- Fortnite (lguilhermee pair): `b2504259773b40e3a818f820e31979ca` / `47b56979fab54704970a6b1331d1e291`
- Apex: `5dcd88f4e2094a698ebffa43438edc33` / `47a5a1b2e0f64748a96777920ad97fbd`
- Rust: `429c2212ad284866aee071454c2125b5` / `76796531e86443548754600511f42e9e`
- Rage MP: `93b9122497cd407f8d4c3af4af944377` / `fc74efc248be418d91c558bf63fa6235`
- Squad: `55c7dc1d520f4cba8ff261b85059f963` / `5dee4062a90b42cd98fcad618b6636c2`
- Gray Zone Warfare: `320d5d3f30f5495ebae73a8c74bc349d` / `5844bb109c5343f78b8f76f604ae3569`
- Arc Raiders: `9e8b37541e614575b4de303d2c2e44cf` / `35e06571d8ab4de4b98519b624125459`
- Throne & Liberty: `21bf5373a3f1ebc9d1cbe14de40871b0` / `278b7d6708d198db6305102c77abdf50`, sandboxid `9e11c91c1a3047c8e03369eb271f6f50`

**Fortnite EOS AC Product Id:** `xyza7891343Fr4ZSPkQZ3kaL3I2sX8B5`

## 12.3 Fortnite backend surface

### OAuth / Auth plane
- OAuth: `POST /account/api/oauth/token` on `account-public-service-prod03.ol.epicgames.com`
- iOS game clientId: `3446cd72694c4a4485d81b77adbb2141` (accepts `grant_type=password` without MFA)
- Grants: `password, device_auth, exchange_code, authorization_code, refresh_token`
- Device auth create: `POST /account/api/public/account/{account_id}/deviceAuth` → `{deviceId, secret, accountId}`
- MFA: `/id/api/login/mfa` + `/id/api/exchange/generate`
- Pre-entry gate: `POST /fortnite/api/game/v2/grant_access/{account_id}` (403 = soft shadowban)
- EAS/EOS second layer: `api.epicgames.dev/epic/oauth/v2/token` or `/auth/v1/oauth/token` with `external_auth`, scope `basic_profile friends_list presence openid`, `token_type=eg1`
- Switch DeviceCodeAuth: `/account/api/oauth/deviceAuthorization`
- Retry: 5 attempts, 65s wall budget, exp backoff base 1s × factor 1.5 cap 20s; retryable on POSIX errno 54 / WSAECONNRESET 10054
- Refresh: 300s pre-expiry, 5 retries

### Modern clientId roster
PC, iOS, Android, legacy Switch, Switch2 `5fe0f6abc5a94c079a7807892abb1d05`, XSX `db84fa58b60e468ba64e3b17209b56e9`, iOS-new `af43dc71dd91452396fcdffbd7a8e8a9`, PS4US, CN, Kairos, launcherAppClient2, utClient, Valkyrie, EGP.

### MCP / REST endpoints
- Legacy: `fortnite-public-service-prod11.ol.epicgames.com`
- Modern MCP Default: `fngw-mcp-gc-livefn.ol.epicgames.com` → `mcp-gc.live.fngw.ol.epicgames.com`
- Dedicated server MCP: `mcp-ds.live.fngw.ol.epicgames.com`
- Modern locker v4/magpie: `fngw-svc-gc-livefn.ol.epicgames.com`
- Publickey primary: `publickey-service-prod.ecbc.live.use1a.on.epicgames.com`; fallback via ecosec; ed25519 16-byte
- Content: `content-service.bfda.live.use1a.on.epicgames.com/api/content/v4/module/key/batch`
- PRM MOTD: `prm-dialogue-public-api-prod.edea.live.use1a.on.epicgames.com`
- Caldera RACP EAC provisioning: `caldera-service-prod.ecosec/caldera/api/v1/launcher/racp`
- Habanero ranked: `fn-service-habanero-live-public.ogs.live.on.epicgames.com/api/v1/games/fortnite/trackprogress/{user_id}`
- Habanero trackguids: `ranked-br, ranked-zb, ranked-combined, ranked-feral, ranked-figment-*, ranked-bling, ranked-pimlico, ranked-squareclub, Ballistic, OG, Getaway, Fall Guys, Arenas`
- Auxiliary: `/fortnite/api/calendar/v1/timeline, /fortnite/api/storefront/v2/catalog, /lightswitch/api/service/bulk/status?serviceId=Fortnite, /statsproxy/api/statsv2/account/{id}, /eulatracking/api/public/agreements/fn/version/{v}/account/{id}/accept`
- Friends: `/friends/api/v1/{id}/friends/{them}` (POST/DELETE)
- Locker v4: `fngw-svc-gc-livefn/api/locker/v4/{dep}/account/{aid}/{items|cosmetic-data|…}`
- MCP profileIds: `athena, creative, campaign, common_public, common_core, collections, metadata, collection_book_people0, collection_book_schematics0, outpost0, theater0..2, recycle_bin`

### Required headers
`X-Epic-Device-ID` (per-install UUID), `x-xsrf-token` (web), `User-Agent: Fortnite/{build} {os}`, `x-epic-correlation-id`

### Launch recipe
`FortniteLauncher.exe -AUTH_LOGIN=unused -AUTH_PASSWORD=<redacted> -AUTH_TYPE=exchangecode -EpicPortal`

### Hotconfig v2 `livefn.json`
`AppId=livefn`, `EpicApp=FortniteLivefn`, `ModuleName=GameServiceMcp`
HotConfigData.Modules[].Endpoints platform buckets: `Default, DedicatedServer, Windows, PS4, PS5, Switch, XB1, XSX, IOS, Android, Mac, Linux, XboxOneGDK`

### FN-Service subtree
`Account, Caldera, FN-Service, FN-Content, FN-Discovery-Service, FN-Habanero-Service, FN-Hotconfig, Friends, Fulfillment, Launcher, Lightswitch, Links, Party, Persona, Presence, PRMDialog, PublicKey, StatsProxy, UserSearch, Wasp, Wex`

### Error namespace
`errors.com.epicgames.account.oauth.invalid_token, …common.oauth.token_verification_failed, …common.throttled, …common.concurrent_modification_error, …social.party.ping_not_found, …fortnite.player_banned_from_sub_game`

`invalid_grant numericErrorCode 18031` triggers Authorization swap to iOS client.

### Island codes regex
`/^\d{4}-\d{4}-\d{4}$/`

### Matchmaker bucketId grammar
`<buildId>:<ratingType>:<region>:<playlist>`

### UEFN
- Matchmaking: `maxPlayers=16`
- catalogItemId: `1e8bda5cfbb641b9a9aea8bd62285f73`
- Magpie relic executecommand: `/extractablerelics/70329e8f-f377-4a73-90cf-76b7ace87a07/8/`

## 12.4 XMPP / party / realtime

- WebSocket: `wss://xmpp-service-prod.ol.epicgames.com`, `Sec-WebSocket-Protocol: xmpp`
- SASL PLAIN: `\0{account_id}\0{token}` (TLS verify disabled, keepalive 60s)
- JID: `{account_id}@prod.ol.epicgames.com`
- Resource: `V2:Fortnite:{PLATFORM}::{32HEX_UPPER}`
- Platform tokens: `WIN, MAC, IOS, AND, PSN, XBL, SWT, SWT2, GFN, GFNMOBILE, LUNA, LUNAMOBILE, HELIOS, SALMON`
- Parties MUC: `Party-{party_id}@muc.prod.ol.epicgames.com`
- Nicknames: `{display_name}:{account_id}:{resource}`
- System JID: `xmpp-admin@prod.ol.epicgames.com`

**Party notification verbs** (`com.epicgames.social.party.notification.v0.*`): `PING, MEMBER_JOINED, MEMBER_LEFT, MEMBER_KICKED, MEMBER_EXPIRED, MEMBER_DISCONNECTED, MEMBER_NEW_CAPTAIN, MEMBER_REQUIRE_CONFIRMATION, PARTY_UPDATED, MEMBER_STATE_UPDATED, INITIAL_INTENTION, INITIAL_INVITE`

**URN meta keys** (`_s`/`_i`/`_u`/`_j`/`_b`/`_U`/`_d` type suffixes):
`urn:epic:cfg:build-id_s` (strip `1:` prefix, e.g. `"1:3:<CL>"`), `urn:epic:conn:type_s` (`game` vs `disconnected`), `urn:epic:member:dn_s`, `Default:CrossplayPreference_i, SubGame_u, MemberSquadAssignmentRequest_j, AthenaCosmeticLoadout_j, FrontendEmote_j, MpLoadout1_j, LobbyState_j, PartyBuildId_s`

### STOMP realtime
- `wss://connect.epicgames.dev/v2`
- Header `Epic-Connect-Protocol: stomp`, `Epic-Connect-Device-Id` (single-space, load-bearing)
- `statusCode:4019=stale` on ERROR frames
- `CONNECT heart-beat:30000,0`
- `SUBSCRIBE destination:{deploymentId}/account/{accountId}`

### EOS v2 Lobbies / chat / presence
- `/epic/party/internal/v2/parties/{epic_party_id}/members/{account_id}/{join,keep-alive,connect}`
- `/epic/chat/v1/public/{deployment_id}/whisper/{client_id}/{user_id}`
- Party chat `.../conversations/p-{party_id}/messages`
- Presence `/epic/presence/v1/{deployment_id}/{user_id}/presence/{connection_id}`

### Platform constants
`EOS_Platform=WIN, EOS_IntegratedPlatform=EGS, EOS_OnlinePlatformType=100, EOS_ProductName=Fortnite`

---

# 13. HWID fingerprinting

## 13.1 Anchors (composite)
- **CPU:** CPUID vendor/feature/serial leaves (driver 130× raw CPUID, b.dll 62×, a.dll 15×, svc 8×, launcher 19×, eossdk 86×); confirmed primary CPUID fn `0x140272010` (leaf 0 vendor + leaf 1 feature/stepping/family/model)
- **TPM 2.0 EK:** `Tbsip_Submit_Command` → `TPM2_GetCapability(TPM_CAP_HANDLES)` handle `0x810eac00`, `TPM2_ReadPublic` on `0x810eac00`; EK cert via `TpmCoreProvisioning.dll!TpmRetrieveEkCertificate`; AIK material under `HKLM\SYSTEM\CurrentControlSet\Services\Tpm\PlatformQuoteKeys\EacQuoteKey`
- **SMBIOS:** `GetSystemFirmwareTable('RSMB')` / `NtQSI(SystemFirmwareTableInformation)` / physical memory scan; Type 1 (system UUID/SKU/serial/manufacturer/product), Type 2 (baseboard serial/asset tag), Type 3 (chassis serial), Type 4 (CPU serial/features), Type 17 (RAM SPD); filler blocklist `"To be filled by O.E.M."`, `"Default string"`
- **ACPI (34 tables):** XSDT/RSDT, DSDT, SSDT, DMAR, IVRS, MCFG, BGRT, TPM2, SLIC, MSDM, FPDT, OEM1..4, WSMT
- **NVMe/SATA/disk:** direct `IOCTL_STORAGE_QUERY_PROPERTY`, `SMART_RCV_DRIVE_DATA`, `IOCTL_STORAGE_PROTOCOL_COMMAND` (EUI64, NGUID, NQN); `IOCTL_ATA_PASS_THROUGH` ATA IDENTIFY; formatters `:lun=%llx, MBR:%08x, Part:%u, CD:%u`; `$MFT` entry 0, GPT GUIDs, SMART
- **Permanent MAC (4 paths):**
  1. NDIS `OID_802_3_PERMANENT_ADDRESS` via `IOCTL_NDIS_QUERY_GLOBAL_STATS`
  2. ARP table own-entry
  3. `ExUuidCreate`/`ExAllocateUuids` node bytes
  4. PCIe Config Space DSN `0x0003`
- **GPU/Monitor EDID:** `IDXGIAdapter::GetDesc1` LUID; `NvAPI_GPU_GetVbiosVersionString`; PCI config VID/DID vs `Control\Video`; `DISPLAY\*\Device Parameters\EDID`
- **Audio:** `IMMDeviceEnumerator` endpoint GUIDs
- **PnP registry:** `HKLM\System\CurrentControlSet\Enum\<bus>\<device>\<instance>\Properties\{GUID}\<index>`
- **Property GUIDs:** `{b3f8fa53-0004-438e-9003-51a46e139bfc}` DEVPKEY_Device_InstanceId; `{d1885396-39d8-4777-bcff-5e3241483416}` DEVPKEY_Device_HardwareIds
- **Windows identity:**
  - `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`
  - MachineSid, `SqmClient\MachineId`
  - `CurrentVersion\InstallDate` vs `InstallTime`
  - `ProductId`, `DigitalProductId`
  - Volume serials per-drive
- **Epic/EAC identity:** Epic hardware fingerprint (Launcher-derived), EAC hardware ID (EAC-derived), EOS device ID at `%LOCALAPPDATA%\EpicOnlineServices`, payment fingerprint, IP+ASN clustering, social graph

## 13.2 Marker strings
`@TPM62l` (TPM), `3NDMI` (SMBIOS/DMI), `OVCYefi`, `Y~z+_wefI` (EFI/UEFI), `GPU# AO`, `GPuCuY` (GPU/VBIOS hash)

## 13.3 Hardware instruction footprint

| Instr | .text | Section 7 |
|-|-:|-:|
| `CPUID` (0F A2) | 27 | 83 |
| `RDTSC/RDTSCP` | 23 | 566 |
| `RDMSR/WRMSR` | 24 | 150 |
| `INVD/WBINVD` | 23 | 702 |
| `MOV reg, CR0/CR3/CR4` | 64 | 5 |
| `MOV reg, DRx` | 12 | 1,259 |
| `SIDT/SGDT` | 22 | 127 |
| `VMCALL` (0F 01 C1) | 0 | 24 |
| `SwapGS` (0F 01 F8) | 0 | 16 |
| `OUT 0xCF8 / IN 0xCFC` | **0** | **0** (uses HalGetBusDataByOffset / Pci.sys IRP) |

## 13.4 Clean HWID reset layers
Firmware: spoof 4 SMBIOS tables + DMI UUID (firmware/HV); new disk serials (NVMe reflash or HV IOCTL hook); new GPU VBIOS hash or physical swap; new MACs (driver filter); fresh Windows install (new MachineGuid, volume serials, SID); TPM reset (new EK); new EOS device ID; new Epic account/email/payment; residential IP; 30+ days off old friend graph.

## 13.5 Linux HWID path
`/sys/kernel/security/tpm0/binary_bios_measurements` parsed via `tpm2_eventlog`, filters `EV_EFI_VARIABLE_AUTHORITY` for shim/GRUB authority entries.

---

# 14. Private PKI — Anti-Cheat Integrity Intermediate CA1

> **CA11 vs CA1 (2026-12-05):** `Anti-Cheat Integrity CA11` is an ASN.1 parsing artifact — the byte after the `Anti-Cheat Integrity CA1` CN encoding is `0x31` (part of the next ASN.1 field's length / set-marker), which some parsers rendered as a trailing `1`. The canonical CN is `Anti-Cheat Integrity Intermediate CA1`; the parent/root is currently believed to be `Anti-Cheat Integrity CA` (offline, hash-pinned) but the exact root CN is not byte-anchored in corpus.
>
> **CA10 re-check pending (2026-12-08):** the `Anti-Cheat Integrity Intermediate CA10` CN below may be a **second ASN.1-adjacency artifact** of the same class. The CN byte-string for the primary intermediate in the embedded cert ends `...CA1`; the byte sequence `...CA1` followed by `0x30` (a standard ASN.1 SEQUENCE marker for the next field) is observationally similar to `...CA10`, and one of the two upstream string-scans that originally reported "CA10" and "CA11" simultaneously almost certainly misread at least one of them. **The CA10 label below is carried over from upstream analysis and has not been byte-anchored against the current driver sample.** It may represent a genuinely separate purpose-segregated intermediate (probable interpretation; aligns with the two role-segregated signing contexts EAC uses), OR it may be the same `CA1` CN with a trailing ASN.1 marker rendered as `0`. Treat the two-intermediate claim (CA1 + CA10) as **probable but not byte-anchored** pending a hex-level re-dump of the embedded cert's issuer field.

### Hierarchy
- **Root:** `Anti-Cheat Integrity CA` (offline; SPKI SHA-256 hash-pinned; NOT embedded; exact CN pending byte-anchor)
- **Intermediate:** `Anti-Cheat Integrity Intermediate CA1` (embedded in scanner binaries; byte-anchored in `a.dll` at `0xf4d50` and `b.dll` at `0x2f46c0`)
- **Intermediate (probable, not byte-anchored):** `Anti-Cheat Integrity Intermediate CA10` (purpose-segregated issuer per upstream analysis — see CA10 re-check pending note above)
- **Leaf signers:** catalogue signer (game.bin), module signer, session/attestation signer

### Embedded cert locations
- a.dll@`0x000f4d50`, b.dll@`0x002f46c0` — byte-identical CA1 intermediate
- 1511 bytes DER, serial prefix `f57160a5190e5908`
- sigAlg `sha256WithRSAEncryption` (OID `1.2.840.113549.1.1.11`), RSA-2048 or RSA-3072
- 30-year validity 2020-07-15 → 2050-07-14

### Root
- 80-year validity 2020-07-02 → 2100-07-02
- Hash-pinned; NOT in Windows cert store
- Subject: Epic Games / Online Services / North Carolina / Anti-Cheat Integrity CA *(exact CN pending byte-anchor; `CA11` is a parser artifact - see note above)*

### Leaf `base.cer` (Fortnite)
- Path `C:\Program Files\Epic Games\Fortnite\FortniteGame\Binaries\Win64\EasyAntiCheat\Certificates\base.cer`
- 1,140 bytes DER
- Subject `CN=prod-fn`
- Issuer `CN=Anti-Cheat Integrity Intermediate CA1, OU=Online Services, O=Epic Games, L=Cary, ST=North Carolina, C=US`
- Serial `0x59fda3f4fa49dc82`
- Valid 2023-04-17 → 2083-04-17 (60-year)
- sigAlg `sha256WithRSAEncryption`; RSA-2048
- KU (critical) `digital_signature + key_cert_sign + crl_sign`
- BC (critical) `CA=True, pathLength=1`
- SHA-256 `b67db25da454d789c441e397fc82a6d838de0461b05b1ec34667ba1dc7382349`
- SHA-1 `3bb1d6afc35f2e62bd4b4b5ecc9c8b3b34388ed1`

### Catalogue + runtime files
- `base.bin` 62,825 B (binary trust blob)
- `runtime.conf` 1,108 B (encrypted runtime config); first 16 bytes `86 87 49 30 a2 6e a2 34 4f 0f 2b e1 55 17 9e 41`; SHA-256 `23355cbed29a1b5fe44f09786f0ecb94d8e235552c0f5bc7e7c4763113c1d72e`
- `easyanticheat_x64.eac` 32,524,216 B SHA-256 `127DBD7FFCBE0EB3` (post-CDN byte-transform)
- `easyanticheat_x64.eac.metadata` 88 B

### Revocation
Scanner-owned CRL ("EAC index certificate revoked") embedded in `pbrules.bin`; CA11-signed; nextUpdate freshness window; bypasses Windows CryptoAPI chain.

### Wintrust (driver `.rdata`)
`SoftpubAuthenticode, SoftpubCheckCert, SoftpubCleanup, SoftpubInitialize, SoftpubLoadMessage, SoftpubLoadSignature, WintrustCertificateTrust, Certificate, CertCheck, AuthRoot, FlightRoot, TrustedAppRoot, ROOT`

---

# 15. Blacklists

## 15.1 Driver blacklist (rules.bin 0x30/0x31/0x32)
`RTCore64.sys, GPC-U64.sys, ATSZIO64.sys, GDRV.sys, DBUTIL_2_3.sys, WinRing0*.sys, AsIO*.sys, EneIo.sys, NalDrv.sys/iqvw64e.sys (\Device\Nal), AMDRyzenMasterDriver.sys, cpuz141.sys, cpuz149.sys, GLCKIO2.sys, HwRwDrv.sys, rzpnk.sys, piddrv64.sys`

CVE mappings: DBUtil_2_3 CVE-2021-21551; RTCore64 CVE-2019-16098; GDRV CVE-2018-19320; iqvw64e CVE-2015-2291; WinRing0 CVE-2020-14979; ATSZIO64 CVE-2024-33222; AsIO2_64 CVE-2021-28685/28686; EneIo/eneio64 CVE-2020-12446; AMDRyzenMasterDriver CVE-2023-20564/CVE-2020-12928; rzpnk.sys CVE-2017-14398/CVE-2017-9769.

## 15.2 Process blacklist

**Conflicting anti-cheats:** BattlEye, ACE-BASE (Tencent), EchoAC, mhyprot2 ("MyhProt2" misspelled)
**Usermode cheat / injection / RE tools:** Cheat Engine, Xenos Injector, HideToolz, Global Hack, Iuebesks, Moonlight Engine, Process Hacker
**Kernel debuggers / rootkit inspectors:** WinDbg, LiveKD, PCHunter64, PowerTool X64, WIN64AST, Windows Kernel Explorer, BlEM, CAIs, WinD64, TermDD
**BYOVD / packet drivers:** CPU-Z (cpuz141.sys/cpuz149.sys), WinIO, RWDrv, WinPmem, WinDivert
**Streaming:** Moonlight Engine
**Exploit fingerprints:** `"SMEP Bypass (B)"`, `"SMEP Bypass (C)"`, `"VirtualBox Exploit"`, `"VirtualHardwares"`
**Opaque vendor IDs:** B957, S10, S11, S12, S13, N11, N14, XT15, UZF1, 2RT5, 99fT, 2r@W, 01DB42, W2U8_ERROR
**Likely FPs:** TermDD (MS RDP), Iuebesks, Global Hack, BlEM, CAIs, WinD64
**Launcher active-scan processes:** `DS4Windows.exe`, `InputMapper.exe`

## 15.3 Hostile vendor processes (not blocked, flagged)
`MsMpeng.exe, McSvHost.exe, McAfee, CSFalconService.exe, CrowdStrike, Windows Defender`

## 15.4 pbrules.bin rule section types
- `0x01` process UTF-16 name
- `0x02` process path
- `0x03` module SHA256
- `0x04` DLL/module PE signature
- `0x10` driver SHA256
- `0x11` driver name
- `0x20` window class name
- `0x21` window title substring
- `0x30` memory byte pattern + mask (also kernel driver SHA256 in some builds)
- `0x31` driver name
- `0x32` driver signer cert SHA1 thumbprint
- `0x40` generic ASCII/UTF-16 strings
- `0x50` generic byte pattern + mask
- `0x60` Authenticode signer SHA256 whitelist
- `0x70` SMBIOS anomaly list
- `0x71` firmware BIOS version blocklist
- `0x80` aimbot-related mouse driver blocklist / HID anomalies

AES-GCM decrypt + RSA-signed + Zstd compressed (`0x28B52FFD` magic + 8 KB dict).

---

# 16. Detection taxonomy

## 16.1 Flag ID families (higher byte = family, lower = sub-type)
- `0x10xx` Module/VAD/Shellcode/Injection
- `0x11xx` Thread anomalies
- `0x12xx` Handle/API access
- `0x13xx` Window/Overlay
- `0x14xx` Hook/Integrity
- `0x15xx` Driver/Signing
- `0x16xx` Process/Parent
- `0x17xx` Debugger
- `0x18xx` VM/Hypervisor
- `0x19xx` Registry/BCD
- `0x1Axx` Input anomaly
- `0x1Bxx` Frame-capture overlay
- `0x1Cxx` Environmental fingerprint drift
- `0x1Dxx` Server-pushed REMOTE_MODULE_LOAD scanner

## 16.2 Severity levels
- 0 Info (baseline)
- 1 Soft Warning (silent)
- 2 Hard Flag (kick / deferred ban)
- 3 Fatal Violation (immediate terminate)

## 16.3 Enforcement ladder (8 tiers)
1. Kick (immediate)
2. Soft Ban (temporary matchmaking restriction)
3. Shadow Ban (silent flagged queue)
4. Account Hard Ban
5. Platform Hard Ban (Epic-wide)
6. HWID Ban (TPM/SMBIOS/Disk/MAC/GUID composite)
7. IP/Subnet Ban (via WfpC)
8. Payment/Fraud Ban

### Kick strings (observed)
- `ClientWasKicked`
- `Core.PlayerKicked PartyKickPlayerCheating`
- `Core.Disconnect Kicked`
- Ban enum includes `SystemConfigSanctionNotMet` (server-pushed at ready-up)

## 16.4 Scoring model (inferred)
`risk_score = Σ(signal_weight × confidence × decay(age))`
- signal_weight ∈ {1, 5, 20, 100}
- confidence [0.0-1.0] (ML<1.0, kernel=1.0)
- half-life ~14–30 days
- Thresholds: <20 nothing; 20–50 shadow flags; 50–100 competitive lockout; >100 ban-queue; hard-signal (kernel sig hit) = instant lane

## 16.5 Signal weights
- EAC kernel integrity fail — HIGH hard
- EAC kernel known-cheat signature — HIGHEST hard (instant-ban)
- BYOVD / loldriver — HIGH hard
- Usermode DLL hook/patch — HIGH hard
- EOS AC SDK — MEDIUM soft
- Server gameplay ML — MEDIUM soft
- Player reports — LOW soft
- Replay analyzer — MEDIUM soft
- Stream/VOD scanner — MEDIUM soft
- Associated-account graph — HIGH propagated

## 16.6 Delay distribution (inferred)
- Instant (<1h): ~5%
- 24h: ~10%
- 7 days: ~45% (Tue/Wed UTC banwaves)
- 14–30 days: ~30%
- Season-end: ~10%
- Tournament wave: 48h pre-FNCS/cash-cup

## 16.7 14 injection/manipulation detections
1. Classic LoadLibrary DLL — PEB->Ldr + NtFL + pbrules 0x03 (0x10xx/0x0010)
2. Reflective DLL Injection — VadPrivate RWX/RX lacking VadImageMap + PE/MZ (0x10xx/0x0001)
3. Manual DLL Mapping — unbacked exec memory, missing PEB->Ldr, unlinked exception tables, high entropy (0x10xx/0x0001)
4. Process Hollowing — game `.text` CRC/SHA256 mismatch + VadImageMap dirty (0x14xx/0x0030)
5. Process Doppelgänging — NTFS TxF transacted section no committed disk file (0x10xx/0x16xx)
6. Process Herpaderping — hash at ACQUIRE_FOR_SECTION differs post-rename (0x10xx/0x16xx)
7. Phantom DLL Hollowing — SEC_IMAGE PAGE_EXECUTE_WRITECOPY CoW-dirty vs disk (0x14xx/0x0030)
8. Early Bird APC Injection — ETHREAD.Tcb.ApcState walk + ETW-TI NtQueueApcThread (0x11xx/EtwB)
9. Atom Bombing — GlobalAddAtom + NtQueueApcThread → GlobalGetAtomName into RWX (0x11xx/EtwB)
10. COM Hijacking — CmRegisterCallbackEx on `HKCU\Software\Classes\CLSID` + NtFL (0x19xx/0x10xx)
11. Shadow-Mapping SEC_IMAGE — cross-process NtMapViewOfSection via ETW-TI (0x10xx/EtwB)
12. Thread Hijacking — ETW-TI NtSetContextThread cross-process + RIP outside VadImageMap (0x11xx/0x12xx)
13. Ghost Writing — SetThreadContext ROP via ETW-TI + stack-unwind probe (0x11xx/0x14xx)
14. Memory-Mapped File Injection — VadMapped exec view not SEC_IMAGE backed (0x10xx/0x0001)

## 16.8 Continuous anti-debug (11 vectors)
- PEB.BeingDebugged (PEB+0x02)
- NtGlobalFlag (PEB+0xBC; 0x70 = FLG_HEAP_ENABLE_TAIL_CHECK | FREE_CHECK | VALIDATE_PARAMETERS)
- Heap Flags (ProcessHeap.Flags & ForceFlags)
- NtQIP ProcessDebugPort (class 7)
- NtQIP ProcessDebugFlags (class 31)
- NtQIP ProcessDebugObjectHandle (class 30)
- HW breakpoints `GetThreadContext(CONTEXT_DEBUG_REGISTERS)` + kernel `MOV reg, DRx`
- RDTSC single-step delta
- Kernel debugger `NtQSI(0x23)`
- ThreadHideFromDebugger consistency vs ProcessDebugPort
- `ProcessInstrumentationCallback NtQSI(40) != 0` (Nirvana hook)

## 16.9 Continuous anti-VM (8 vectors)
- CPUID 0x1 ECX[31]
- CPUID 0x40000000 vendor brands
- Registry probes (guest additions)
- Device/pipe probes (`\\.\VBoxMiniRdrDN`, `\\.\pipe\VBoxTrayIPC`, `\\.\vmci`, `\\.\prl_pci`)
- MAC OUI prefixes
- APIC ID topology CPUID 0x0B/0x1F
- CPUID 0x16 frequency
- CPUID timing baseline via RDTSC

## 16.10 Window/overlay checks
- `EnumWindows` with `WS_EX_TOPMOST | WS_EX_TRANSPARENT | WS_EX_LAYERED` over game rect
- D3D11/D3D12 SwapChain ownership tag `0x0040`
- Frame capture via `IDXGIOutputDuplication` + Windows.Graphics.Capture on Win11
- JPEG/AVIF encode tag `0x0060`
- Server Vision ML detects ESP/crosshair/boxes
- GPU sibling audit: `NvAPI_GetProcessList` for CUDA/compute contexts

## 16.11 Input integrity
- `WH_MOUSE_LL` + RawInput per-tick dX/dY, sub-pixel distribution, `hDevice` consistency (NULL = synthetic SendInput)
- Time-to-shot after snap, absence of micro-jitter in recoil
- Walks `\Driver\MouseClass` (mouclass.sys/mouhid.sys) AttachedDevice chain + MajorFunction[IRP_MJ_READ]
- Detects Interception, custom Logitech/Razer driver abuse, pbrules 0x80

## 16.12 Hooking/integrity
- System DLL `.text` diff: ntdll, kernel32, kernelbase, user32, win32u, d3d11, d3d12, dxgi, gdi32, gdi32full — against 16 KB clean baselines + disk SEC_IMAGE
- Export pointer re-resolution
- `KiUserCallbackDispatcher` prologue byte check
- VEH chain audit (`LdrpVectorHandlerList`) — flags handlers outside signed modules
- Call-stack unwind: `RtlCaptureStackBackTrace` + `.pdata` — verifies RA in VadImageMap
- Intel PT / LBR abuse: `IA32_DEBUGCTL` MSR (0x1D9)

## 16.13 ETW-TI (`{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`)
Receives src/tgt PID + params + call stack for 8 ops:
- `NtAllocateVirtualMemory` (exec)
- `NtProtectVirtualMemory` (to exec)
- `NtMapViewOfSection` (exec)
- `NtReadVirtualMemory` (cross-process)
- `NtWriteVirtualMemory` (cross-process)
- `NtSetContextThread` (cross-process)
- `NtQueueApcThread` (cross-process)
- `NtCreateThreadEx` (cross-process)

---

# 17. Live network captures (2026-12-05)

Local source `192.0.2.10`, 798,650 packets, 1,345 unique flows.

## 17.1 Top outbound flows
- `74.125.247.128:3478` UDP (STUN/TURN Google) — 88,895 packets
- `3.167.37.97:443` TCP — 65,706 packets (Fortnite content, 503,662 inbound)
- `18.67.76.128:443` TCP — 7,604
- `23.10.105.193:443` TCP — 5,825
- `104.18.16.93:443` TCP (Cloudflare) — 2,246
- `23.15.3.82:443` TCP — 1,748
- `3.237.168.28:9083` UDP — 1,330 (Epic voice/STUN relay)
- `34.104.35.123:80` TCP — 720 (CRL/OCSP)
- `3.237.168.28:15083` UDP — 518
- `13.226.209.54:443` TCP — 360
- `172.64.155.209:443` TCP — 228
- `3.237.168.28:22222` UDP — 21

## 17.2 TLS SNI hostnames (observed counts)
```
cdn2.unrealengine.com                         65
fortnite-vod.akamaized.net                    22
datarouter.ol.epicgames.com                   19
api.epicgames.dev                             17
mcp-gc.live.fngw.ol.epicgames.com             16
cdn-0001.qstv.on.epicgames.com                14
ngx.download.nvidia.com                       12
links-public-service-live.ol.epicgames.com    11
cosmo.fdeb.live.use1a.on.epicgames.com        11
account-public-service-prod.ol.epicgames.com  10
fn-service-discovery-live-public.ogs.live.on.epicgames.com  9
fortnitecontent-website-prod07.ol.epicgames.com              8
gc.svc.live.fngw.ol.epicgames.com              8
launcher-public-service-prod06.ol.epicgames.com 7
cdn1.epicgames.com                             7
cdn-0002.qstv.on.epicgames.com                 7
events-public-service-live.ol.epicgames.com    6
fn-service-habanero-live-public.ogs.live.on.epicgames.com  5
prm-dialogue-public-api-prod.edea.live.use1a.on.epicgames.com  5
account-public-service-prod03.ol.epicgames.com 4
data-asset-directory-public-service-prod.ol.epicgames.com  4
egs-cloudfront-chunks.epicgamescdn.com         3
global-profile-service.game-social.epicgames.com  3
party-service-prod.ol.epicgames.com            3
social-ban-public-service-prod.ol.epicgames.com 3
ds.svc.live.fngw.ol.epicgames.com              3
fngw-svc-ds-livefn.ol.epicgames.com            3
connect.epicgames.dev                          2
fortnite-storage-live.s3.amazonaws.com         2
followers-service-prod.social.live.on.epicgames.com  2
content-service.bfda.live.use1a.on.epicgames.com  2
library-service.live.use1a.on.epicgames.com     1
friends-public-service-prod06.ol.epicgames.com  1
selective-download-egs.distro.on.epicgames.com  1
eulatracking-public-service-prod06.ol.epicgames.com  1
configrules-live.bbca.dev.use1a.on.epicgames.com  1
fn-hotconfigs.ogs.live.on.epicgames.com         1
```

## 17.3 Live telemetry event names (from pcap decrypt)
`SessionStart, Usage.EoshBootstrapOutcome, Launcher.Overlay.Status, Usage.CommandLineArguments, Launcher.MachineStats, EGLv2.Upgrade.Cohort, Launcher.UserSettings, Usage.PortalStateSnapshot, Launcher.ApplicationStateSnapshot, Launcher.PlatformInfo, Launcher.HardwareInfo, Launcher.AppLaunchUri, Launcher.User.Login, Launcher.DownloadSettings, Performance.SignInComplete, Launcher.Login, Launcher.EoshEnabled, Launcher.Performance.Timings, Performance.InitialStartupComplete, PrecheckWorkflow.StateChanging, Eula.Check.Start, Eula.Check.ExpressionsFetchComplete, Launcher.Install.Start, Launcher.Install.Stats, Eula.Check.ExpressionsEvalComplete, Launcher.Performance.LaunchAppTask, Launcher.Install.Launch, Launcher.UnrecognizedMessageReceived, Launch.ActivatedByProtocol, Pedestal.TimeToPawnLoaded, PersistentStorageUsage, Online.Party.TaskRoundTripComplete, InstallBundleManager.BundleRequestStarted, friend_presence_snapshot_in_lobby, Core.ExperimentSeen, FlowRider.ViewOpened, Discovery.GetDiscoverySurfaceV2Complete, DiscoveryUI.DiscoveryMenuV2.Favorites, ECom.PlatformCatalogQuery, Prm.SentRequest, FlowRider.Select, Prm.BackendResponse, Core.DriverCacheInformation, Core.GPUInfo.Capabilities, Core.SettingsSnapshotV2, Discovery.GetDiscoveryPanelPageV2Complete, Online.AsyncOpCompleted, DiscoveryUI.DiscoveryTile.Impression, Interstitials.ContentAvailability, DataAssetDirectory.UpdateCheckComplete, DataAssetDirectory.DadAssetPatchResult, VideoCDNMetrics, VideoRequestMetrics, PlayerContextLocationPerMinute, Matchmaking.ReadyUpBlocked, Matchmaking.Coordinator.PriorityResolution, Matchmaking.ConcurrentAttemptCount, ClientJoin, Matchmaking.Coordinator.GrantLatency, Athena.SessionTokenResult, ContentBeacon.Client.ClientLoadResolvedContentResult, Core.ClientPerformance, Core.Disconnect, Core.ClientLogout, InstallBundleManager.BundleReleaseRequestStarted, InstallBundleManager.BundleReleaseRequestComplete, Motd.SessionInteractions, Social.Friends.Active, Core.IAX.General, Core.CosmeticDownloads.LeaveFrontEnd.V2, Core.ContentDelivery.TimeToStable, Core.GameStateClassNameChanged, Core.GameSessionIDChanged, Discovery.AddPlayHistoryComplete, Core.MapLoadingScreenComplete, Core.TimeToMatch, Combat.ClientPlayerDeath, ClickToGameSessionEnd, Core.PlayerKicked, Social.StayWithSquadResult, Locker.ShuffleRefresh, Core.EndGamePhase_ClientMetrics, Core.BandwidthAllocatorReport, Core.BandwidthAllocatorServiceReport, Online.HttpStats, Core.PlayerReturnToMainMenu, UI.LoadToLobbyReport, DiscoveryUI.VideoPlayback`

### Decrypted events observed
- `Core.PlayerKicked KickReason=PartyKickPlayerCheating`
- `Core.Disconnect Reason=Kicked`
- `Combat.ClientPlayerDeath` during warmup
- `Matchmaking.ReadyUpBlocked RequiresPreDownload`

### Hardware fields (Launcher.MachineStats)
`CPUString, CPU_NumCoresP, CPU_NumCoresL, InstalledMemoryMB, GPUAdapter, GPUVendor, GPUVendorID, GPUDeviceID, GPURevisionID, GPUDriverVerI, GPUDriverVerU, OSString, LauncherDriveName, Language, Locale`

Example EosSessionGuid: `44de25d9-4b86-4dce-ac4c-2f9c0e7e6cf1`
EoshVersion: `5.8.1-58751156+++UE5+Release-EOSH-5.5-62c6c8`
GameSessionID prefix: `FRONTEND-<32hex>`

---

# 18. Linux EAC v2 port

- Kernel-cmdline floor: `lockdown=integrity` (non-negotiable), `lsm=landlock,lockdown,yama,integrity,bpf`, `iommu.passthrough=0`, `intel_iommu=on`, `module.sig_enforce=1`, `sysctl.kernel.kexec_load_disabled=1`
- BPF LSM + IOMMU (VT-d / AMD-Vi) inspected via `/sys/kernel/security/lsm`
- Daemon IPC: abstract-namespace AF_UNIX `SOCK_SEQPACKET` at `@easyanticheat_eos`
- `/proc/net/unix` fingerprint: state `00010000`, type `0005`, flags `01`
- Activation: fd 3, `LISTEN_FDS=1`, `LISTEN_PID=<child>`, `LISTEN_FDNAMES=easyanticheat_eos.socket`, `NOTIFY_SOCKET` set; 10s `READY=1` window via `sd_notify`
- Unit `easyanticheat_eos.socket` (NOT service unit)
- libsystemd.so.0 dlopen'd (only `sd_notify` + `sd_listen_fds` resolved)
- systemctl verbs intercepted: `enable, is-enabled, disable, start, stop, restart, status, is-active, --version`
- Additional error codes:
  - `206` — Secure Boot disabled / unsigned-kernel gate
  - `256` — non-zero TracerPid (anti-debug)
  - `301` — clean game exit
- Success string: `Easy Anti-Cheat successfully loaded in-game`
- OEM OpROM detector string: `OpROMIsAnnoying!`
- Launcher floor: Epic Launcher `0.129.0` (0.122.0 fails)
- NVIDIA open-kernel-module required on Turing+ GPUs
- Out-of-tree modules, kexec, hibernation break PCR replay
- CachyOS signed chain: `linux-cachyos-eac-7.3.7-2`, `systemd-boot-cachyos-signed-262.2_1-1`, `cachyos-eac-signing-key-1-2`
- CachyOS signing fpr: `882DCFE48E2051D48E2562ABF3B607488DB35A47`
- Service log: `~/.cache/com.epicgames.easyanticheat/service.log`
- Installer flow: `easyanticheat_eos_setup install standalone --uid=<uid>` / `verify-installation standalone` / `/usr/local/bin/easyanticheat_eos uninstall standalone --uid=<uid>`
- CDN host (Linux same as Windows)
- Kernel-mode verification: 360-handler `plx.elf` VM (lifted by hzmslx/eac-linux-devirt into compilable PIE `libeac_devirt.so`/`libeac_devirt.dylib`)

---

# 19. Dynamic capture kits (11 under `dynamic_capture/`)

| Kit | Purpose |
|-|-|
| **G002** | Fresh adll Live-Dump Recipe — procdump `-ma -r` + Python `pefile`+`minidump`; outputs `.dmp`, `.image.bin`, `.image.bin.mask`, `.manifest.json`, `.diff.txt` |
| **G005** | Dynamic IOCTL semantics capture — kd.exe bps all 14 resolved handlers; moves 13 handlers to byte-verified field level |
| **G006** | ETW capture for IOCTL 0x22E047 PE-walker — Microsoft-Windows-Kernel-File `{EDD08927-9CC4-4E65-B970-C2560FB5C289}` + Kernel-Process `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}` |
| **G017** | EOSSDK IAT hook via Frida — hooks every `EOS_AntiCheat*` export; **RISK: EAC bans account** |
| **G020** | ETW stub-load + caller-RIP resolver hook — 8 trampoline RVAs byte-verified: `0x20e3, 0x2207, 0x22ff, 0x23f7, 0x250e, 0x25ea, 0x26d9, 0x27f6`; stub SHA-256 constant across 7 rotations |
| **G021** | ETW stub-rotation cadence capture — measures `eac_usermode_<rand>.dll` rotation rate |
| **G023** | 5-probe detection-vector matrix (D3 adll blacklist, D4d ObReg, D2 Nt*VM self-hook, D13 kernel debugger probe) |
| **G024** | ProcMon heartbeat / scan-interval capture — 30 min, 26-rule `.pmc` filter, heartbeat flag (cv ≤ 0.30, count ≥ 10, mean ≥ 10ms); burst flag (cv ≥ 1.5) |
| **G026** | TLS-decrypt cloud detection-rules feed — SSLKEYLOGFILE + pktmon + tshark; mitmproxy fallback |
| **G027** | HVCI/VBS/Secure Boot A/B |
| **G028** | DACL dump on `\Device\EasyAntiCheat_EOS` |
| **META2** | Fortnite game-side IPC capture + decode |
| **META3** | EAC version-history timeline (Winbindex doesn't index EAC — confirmed negative) |
| **META7** | Stub-replacement attack probe — one-byte patch at `.text 0x1FFE`; 4 verdicts: REJECTED/REPLACED_BY_EAC/ACCEPTED_NO_CHECK/MIXED |
| **META9** | Active server-policy probe for `SystemConfigSanctionCheck` ready-up phase |

---

# 20. Historical bypass surface

## 20.1 Kernel-side (12 named)
1. DSE flip `g_CiOptions` — 2008-2018; closed on HVCI
2. SSDT/IDT inline hooks — killed by PG
3. DKOM unlink of callbacks — 2010-2019; countered by callback-table walker
4. Manually-mapped kernel driver — 2015-present; still open
5. BYOVD IOCTL abuse — GDRV, iQVW64, Phymem, Zemana, dbutil; MS blocklist partial
6. PatchGuard suppression (Skywing / Uninformed Vol.3 Art.3 DPC/Timer DPC unqueue)
7. Type-1.5 hypervisor stealth (EPT page shadowing) — OPEN
8. DMA cheating (PCILeech/Screamer/FPGA/MemProcFS) — IOMMU + Kernel DMA Protection mitigation
9. Handle brokers (signed driver + ObOpenObjectByPointer + duplicate) — closed
10. `ci.dll` downgrade — closed by SecureBoot revocation
11. Pre-EAC resident cheat driver — partially closed by `PsLoadedModuleList` sweep
12. Virtualised shadow-stack / CET bypasses — 2022-present
- **CVEAC-2020** (secret.club 2020-04-08): ObCallback integrity bypass

## 20.2 User-mode (34+ named)
- DLL injection (LoadLibrary/APC/hijacked threads)
- Manual mapping (persists)
- Process hollowing of whitelisted names
- Code cave / thread hijack in signed modules
- SysWhispers-class direct syscalls (EAC uses same technique itself)
- ntdll remapping (fresh KnownDLLs file mapping)
- Unhooking / restoring eac_usermode stub bytes
- Hardware breakpoints / VEH-only tooling
- OpenProcess + RPM/WPM from usermode tool
- Abusing existing open handles (lsass/prompt classes)
- Split I/O across processes (proxy reader)
- Telemetry blocking (firewall/hosts) — heartbeat absence is actionable
- MITM with forced-trust CA (libcurl pinning)
- Event replay (session nonces + attestation)
- HWID rotation after ban
- Callback neutering
- Fake EOS_AntiCheatClient session
- Launch-parameter / config tampering
- ScyllaHide-class debugger stealth
- VM/sandbox analysis
- Wine (`wine_get_version` silent gate)
- Stream-proof capture exclusion
- Kernel/DMA-drawn overlays
- Abusing allowlisted overlay frameworks (Discord 2019–2021)
- In-process DXGI hook
- Hookless drawing (external overlay own swapchain)
- Kernel/DMA pixel readback
- Mid-function/IAT-less hook placement
- Hook-restore cycling
- Interception driver renaming/patching
- Abusing legitimate macro surfaces (GHUB)
- **Hardware-in-the-middle (two-PC / DMA + km-box / USB microcontroller)** — dominant surviving class; USB bridges `CH340`, `CP2102`, `FTDI`, `FT601` used by `kmbox B+`, `kmbox Net`, `Makcu`
- VMP static dump + re-pack
- VMP replay-across-sites of VMENTER
- VMP handler-template lift
- Pre-image brute-force on fmix64 salts (51.3M calls, 0 hits — opaque nonces not pre-images)
- Replacing hash kernel with stub (defeated by HVCI/PatchGuard)
- Hooking ntoskrnl export resolution (`MmGetSystemRoutineAddress` not called by EAC)
- Patching splitmix64 constant (compiler const-folds, must patch 1,973 sites)
- Rebuilding PEB (user-mode partial, kernel-side NtFL catches)
- Public devirt: vmpdump partial, vmp-attack (VMP 2.x), secret.club analyses (historical)

## 20.3 UnknownCr1ppl3 fresh-reversal bypass surface (2026-12-07)
- VM stub at RVA `0x1A9D99`; jump plate `0x469017`; native side `0x1A9DDC`; VM entry `0x244E3C8` PC seeded to `-0x168`; target `acc+0x3D99E9`
- Frame-shift gadget `0x38DCF7` slides a 0x190-byte frame by `|PC|` each step
- Lookup chain: `0x44E0B4 → 0x2C2D9FA → 0x4200C1 → 0x19D3754 → 0x3A4B54 → 0x483ED9 → 0x2831329`
- **Decisive match test at `0x19D3789`:** `add rdx,[r12+0xD8] ; sete bl ; cmove rcx,r8`
  - Hit → `0x482761`
  - Miss → `0x3A33DC`
  - Verdict writes at `0x483EE3`, `0x3A4B5E`, `0x483EFB`
- r12 frame layout: `[+0x50]` target hash, `[+0x58]` table base, `[+0x90]` driver base, `[+0xB8/+0xD8/+0x118/+0x190/+0x198]` context slots
- Table entry: 0x128 bytes, hash at `+0x10`, API ptr at `+0x0`
- Decisive resolver key `rdx=rsi=0xB929C359D056048E`
- ntoskrnl discrimination mask `0xFFFFF80000000000`
- 6 resolver calls per run under `BP_MAX=500`
- On-disk driver RVA table at `0x154000`, entry seeds `0x15C413/0x15C42D/0x15C43F/0x15C457`, index `rdi=0x1B561`
- **Force-PASS primitive:** overwrite `[r12+0x50]` before match test (one-byte-wide window)
- `kernemul` user-mode emulator with `KERNEMUL_BP_MAX` knob + CPUID HV-detect probe
- Rust ESP loader chain: dl-runner + mapper + payload + `hyperrev` HV overlay with TPM/HWID spoof
- KVM/QEMU VFIO single- and dual-GPU passthrough with HV-hiding

---

# 21. External research

## 21.1 UnknownCheats threads
- **#781475** — MinaMeow Full Reversal of EAC (DMA/Driver/HWID) [`anti-cheat-research`]
- **#783199** — [EAC][Fortnite] HWID inputs + kernel collection paths
- **#780641** — PatchGuard, VerifierThunk, EAC kernel memory checks
- **#781598** — Driver still worth? (per-user vs public ban cadence)
- **#580817** — Best free internal Fortnite cheat
- **#728387 (sticky)** — Anti-Cheat Research Rules
- **#161321 (sticky)** — Complete Sources & Releases List
- **#776042** — Manual map bypass (BattlEye)
- **#779915** — Autopsy of a dead anti-cheat (VAC, 15 modules rebuilt C++20)
- **#776356** — How to stay undetected with BattlEye Oct 2026
- **#776653** — ACE (Tencent) deep analysis
- **#771566** — BYOVD on BattlEye
- **#742461** — Windows Kernel Driver Temp Spoofer
- **#785321** — ProcMon analysis confirming ProcMon runs alongside EAC
- **#700521** — HyperDbg driver detected by EAC
- **#772331** — MichButChina/yardiuu manual-map disclosure

## 21.2 External repos / research
- gmh5225/awesome-game-security
- NeverSight/NeverC + NeverD (VEH-first MM, page-protection remap, Vulkan implicit-layer injection)
- KACE Kernel-mode Ring-3 Driver Emulator
- Tencent ACE/powervm (hypervisor-adjacent protected-process)
- back.engineering — VMProtect 2 analysis + vmp2 tool + Static Devirtualization of Themida
- secret.club / vmcall — BattlEye series, hypervisor detection, kernel anticheat rationale
- SysWhispers (jthuraisamy)
- ScyllaHide
- Interception driver (oblitum)
- ViGEmBus (nefarius)
- capa (mandiant)
- LOLDrivers
- MCP RE cluster: GhidraMCP, ida-pro-mcp, binary_ninja_mcp, CE-MCP, pcileech-memprocfs-mcp, windbg-copilot, mcp-gdb, x64dbg-mcp, pocsmith, revelix, rampage, apex-re

## 21.3 References
- EOS Anti-Cheat docs `dev.epicgames.com/docs/game-services/anti-cheat`
- EOS API reference `dev.epicgames.com/docs/api-ref`
- Easy Anti-Cheat site `easy.ac`
- BattlEye site `battleye.com`
- Epic support/bans `epicgames.com/help/`
- Microsoft vulnerable-driver blocklist
- Microsoft WPR custom profiles
- Microsoft etl2pcapng (v1.11.0)
- Sysinternals LiveKD, ProcMon
- TCG TPM 2.0 Library Specification

## 21.4 Researchers
MinaMeow, MichButChina, yardiuu, Hug (Dread admin), Alex Ionescu, vmcall (secret.club), h0mbre (RyzenMaster PoC)

---

# 22. Hd2mem (Helldivers 2 memory bypass, parallel to EAC — included for context)

- Target: Helldivers 2 build `26568081`
- `hd2mem.exe` SHA-256 `75F4AD7974F5AE269CF7757CB2FA64BEAF596704F95EC7AD18E39B60E291F1B1`
- Technique: disable VBS/HVCI/Credential Guard/VulnerableDriverBlocklist via BCD + registry to allow unsigned driver (STATUS_PRIVILEGED_INSTRUCTION 0xC0000022 otherwise)
- Scripts: `1-PREPARE.cmd` (disables protection + reboot), `2-MEMORY.cmd` (console), `3-RESTORE.cmd` (from snapshot JSON)
- Registry toggles:
  - `bcdedit /set {current} hypervisorlaunchtype off`
  - `DeviceGuard\EnableVirtualizationBasedSecurity = 0`
  - `DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled = 0`
  - `LSA\LsaCfgFlags = 0` (only if was 1; preserves 2 for UEFI-locked)
  - `CI\Config\VulnerableDriverBlocklistEnable = 0`
- Never writes `vsmlaunchtype` (produces `0xC0000189` STATUS_TOO_LATE on non-VSM machines)
- Backup JSON at `%LOCALAPPDATA%\Hd2Kit\protection-backup.json`
- Recovery boot codes: `0xC0000189, 0xC0000428, 0xC0000225, 0xC000000E`

---

# 23. VMProtect totals across the corpus

| Binary | Primary disp | Alt disp | VMENTER sites | VMP footprint |
|-|-|-|-:|-|
| EasyAntiCheat_EOS.sys | 0x14038d063 | 0x14038d2b0 | 12,056 (P:A 3.21:1) | `0x14038D000..0x142C46000` ~42 MiB |
| b.dll | 0x180390136 | 0x1803902dd | 6,118 (P:A 4.60:1) | `0x180390000..0x181791000` ~22 MiB |
| a.dll | 0x18221a000 | 0x18221a60e | 670 (629+41, P:A 15.34:1) | `0x18221A000..0x1822FD000` ~909 KiB (45.5 KB used) |
| **TOTAL** | | | **18,844** | 100% unique seeds per binary |

**Themida:** NOT present (section-name + VMENTER prologue + constant-set checks all negative).

**Driver K3 opcode inventory:** 5,007 unique in primary dispatcher.
**BDLL handler template:** DOUBLE-WRITE (K1, K2a, K2b, K3) vs driver's single-K2 (K1, K2, K3).

---

# 24. Crypto summary

## 24.1 Hash algorithms
- Driver API dispatch: Murmur fmix64 variant (M1 `0xFF51AFD7ED558CCD`, 1,176 sites — Nov pin) → **Dec 2026 drop: M1 rotated to `0xE56C1A3F52D83A47` and now present in `a.dll`/`b.dll` as well; site count re-census pending.** M2 `0xc4ceb9fe1a85ec53` unused in both pins.
- b.dll PEB-walk dispatch: splitmix64-m2 (`0x94D049BB133111EB`, 1,973 sites)
- xxHash64 at b.dll `0x18023f0a0` (memory fingerprinting)
- Module baseline: SHA-256 Authenticode (PKCS#7 PE)
- `.text` baseline: SHA-256
- Signer fingerprint: SHA-1 of DN+SKI

## 24.2 SHA-1 call sites
- Driver: `0x14001c5fc`, size `0x2bf` (703B)
- b.dll: `0x18000d322`, size `0x2bf` (shared source); 21 misattributed callers actually call `0x18000d5e2` neighbor
- a.dll: `0x1800a22aa`, size `0x181f` (6,175B) — X.509/Authenticode wrapped

## 24.3 SHA-256 call sites
- Driver A: `0x1401737ce` (0xa08/2,568B); SHA-NI
- Driver B: `0x140243410` (0x9f5/2,549B)
- b.dll: `0x1800d4ba4` (0xa06/2,566B)
- a.dll: inside encrypted `.data` `0x180103000..0x182213ec0` (~33MB), runtime materialized
- Roles: A = image/page hashing (SELF_CHECK), B = HWID + session nonce

## 24.4 Symmetric
- **AES-128/256-GCM** — pipe transport; 32B key + 12B nonce; derived per-session via `BCryptKeyDerivation` SP800-108 HMAC-SHA256. The AES primitives (NI paths, SHA-256 K-constants, mode strings) are byte-present in the agent DLL; **exact AEAD mode is not statically attributable** (the decryptor sits behind VMP at `a.dll + 0x18221a000`). "GCM" is carried forward from prior community notes.
- No ChaCha20, no Poly1305 (0 occurrences across all binaries)
- **Note on `0x2C035B6`:** `0x2C035B6` is the file offset of the first **RSA SPKI OID** (`06 09 2A 86 48 86 F7 0D 01 01 01`) in the driver image - i.e. a public-key material anchor, not a symmetric-key field. It falls near, but outside, the Authenticode security directory (which begins at file `0x2C03400` with size `0x52A0`, so ends at `0x2C086A0`) - meaning the `0x2C035B6` RSA anchor **does** lie inside that Authenticode blob, which is a signed hash of the image + certificate chain and legitimately contains RSA OIDs for the signer certs. **Whether this OID hit is in `.rdata` proper or in the Authenticode signing blob is unresolved and can be reconciled only by re-anchoring against the raw PE section/directory table of the Nov 2026 driver sample.** Flagged as "carry-over, unresolved" in §25 residuals.

## 24.5 Asymmetric
- RSA-2048/3072/4096 (24 service, 12 driver, 8 launcher, 1 agent — 12 RSA SPKI blobs in driver `.rdata` at `0x14260f9b8..0x142613d17`)
- ECDSA-P256 (CALG_ECDSA) — 2 ECS1 keys in driver at `0x1402eaff0`, `0x1402fec70`; `secp256r1` OID at `0x1402d059e`
- Curves supported: `secp256r1, secp384r1, secp521r1, brainpoolP{256,384,512}r1`
- Ed25519 — NOT present (0 OIDs)

## 24.6 TLS
- TLS 1.2 ONLY (no 1.3 labels)
- TLS cipher allowlist: `TLS-ECDHE-RSA-WITH-AES-{128,256}-{CBC,GCM}-SHA{,256,384}`, `TLS-DHE-RSA-…`, `TLS-RSA-…`
- No ChaCha20, no ECDSA ciphersuites — RSA server keys only
- mitmproxy default RSA CA works for interception
- Static libcurl + Schannel

## 24.7 Compression
- Zstd magic `0x28B52FFD` at agent offset `0x233B87`
- Oodle codecs in launcher: Kraken, Selkie, Mermaid, Leviathan, Hydra, BitKnit, Lzb16, LZBLW, LZHLW, LZNA, LZNIB, Optimal1-5, HyperFast1-4, SuperFast, VeryFast

## 24.8 TPM 2.0
- Only `TPM2_EvictControl` (0x120) assembled in-process
- Observed CCs: Create (0x153) ×1, Load (0x157) ×3, Certify (0x148) ×1
- Persistent handle `0x810eac00`
- TLS of TPM commands via `tbs.dll!Tbsip_Submit_Command`

## 24.9 Driver signing offsets
- secp256r1 `.sys 0x303F8E`
- RSA OID anchor `.sys 0x2C035B6` *(see §24.4 note — unresolved whether in `.rdata` proper or inside the Authenticode security directory at `0x2C03400 .. 0x2C086A0`; not re-anchored vs current PE section table)*
- Authenticode SHA-256 `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`

---

# 25. Housekeeping / ends

### Build divergence
- svc PE timestamp: Sept 9 2026 14:20:48 UTC (older)
- a.dll + b.dll: Nov 17 2026 13:34:50 / 13:40:14 UTC
- Current build file-system mtimes: ~Nov 20 2026 22:26
- Driver monster section grew 40,189,592 → 46,171,808 (+6 MB) since v3.2.0.0
- svc_exe version: 1.5.9 (Nov pin — SUPERSEDED) → **1.6.0 in the Nov-23 drop** (bundled Setup still 1.5.3 SHA-256 prefix `b8f03456...`, dated 2026-03-17; Setup rev unchanged across the Dec drop)
- Prior reference build: MinaMeow v3.2.0.0 (UC #781475, Nov 14 2026)

### Confirmed vs refuted hypotheses
- **CONFIRMED:** 3 user-mode pieces (not 2); Private PKI — `Anti-Cheat Integrity Intermediate CA1` + `Anti-Cheat Integrity Intermediate CA10` embedded, SPKI-hash-pinned root (exact root CN pending byte-anchor; `CA11` from upstream analysis is an ASN.1 adjacency artifact — see §14); per-game `game.bin` hash catalogue; b.dll zero-import designed for manual-mapping; TPM attestation service-side; mbedTLS statically linked (NOT BoringSSL)
- **REFUTED:** Ed25519 crypto (not present); ChaCha20-Poly1305 upgrade (not present); splitmix64 driver dispatch (MurmurHash3 finalizer); "IZ" manifest tag (removed); 46 manifest tags (now 45); 16-byte hash blob per module (hash table bleeds into code bytes)

### Attack-surface summary
- **Only one import** in entire 46 MB driver (`FltRegisterFilter`)
- **12,056 VMENTER sites** in driver; 100%-unique seeds *(Nov pin — SUPERSEDED; Dec re-census pending, see STATUS.md § L.11)*
- **1,176 Murmur fmix64** dispatch sites; API names non-recoverable (opaque nonces)
- **1,973 splitmix64** sites in b.dll
- **18,844 VMENTER** total across 3 binaries
- **106 direct syscalls** in b.dll bypassing all ntdll hooks
- **15 IOCTL handlers**, all gated on `PsGetCurrentProcess() == AuthorizedEprocess`
- **8 Nt*VirtualMemory APIs** inline-hooked across all loader-list modules
- **ETW-TI** subscribed with Level `0xff` + MatchAnyKeyword `0xffffffffffffffff` (every event)
- **14-instance minifilter** at altitude `327530` (FSFilter Anti-Virus band)
- **2 kernel callback sets** (Ob) at same altitude; 11-subkey registry filter; 4 FileInfoClass rename/link watches
- **TPM EK-bound HWID** with persistent handle `0x810eac00`
- **Private PKI** completely outside Windows cert store (hash-pinned root)
- **Two-tier telemetry** (EOS AntiCheat.* + legacy datarouter) with 24 named events
- **Delay-ban primary enforcement path** (hard signals get instant lane; most bans wave Tue/Wed UTC)
- **Launch refusal ≠ ban** — 62 `launcher_error.error_*` keys only gate entry

---

**Document end. Every structural fact extracted from the research pass is above. Reproduce any claim by pulling the matching EAC install, matching the pinned SHA-256 prefixes at line 5, and following the cite in the relevant numbered doc under `docs/` or the flat notebook under `research/`. The five PoCs under `pocs/` demonstrate the specific checks a replacement stack has to satisfy. External corroboration lives in `external_research/`.**
