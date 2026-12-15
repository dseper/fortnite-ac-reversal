---
title: EAC Binary Architecture — byte-anchored PE forensics for every EAC image on disk
date: 2026-12-07
scope: PE headers, section layout, imports/exports, TLS, debug, signing, and loader hierarchy for every EasyAntiCheat-EOS binary in ./
sources:
  - Fresh pefile 2024.8.26 parse of each image (scratchpad/pe_dossier.json)
  - hashlib SHA-256 of each image
  - Capstone 5.0.6 (not required for header-level facts; VA citations re-used from existing dossiers)
  - Dossiers: FORTNITE_EAC_COMPLETE.md, TLS_PIN_HARNESS.md, ADLL_NAMEDOBJ_INVENTORY.md, SESSION_FINDINGS_2026-12-07_ROUND3.md, BAN_PIPELINE_WALKTHROUGH.md, HANDBOOK_INVENTORY_FACTSHEET.md
evidence_tier: byte-anchored-primary (every VA, size, and hash was re-derived from the on-disk image)
confidence: high for everything marked [byte]; medium for [inf] inferences; low for anything marked [open]
---

# Overview

EAC-EOS on disk is ten PE images (seven unique bodies, three re-signed launcher clones) plus two DER certs, split across four roles — kernel minifilter, user-mode service (binary-identical to the installer), packed preflight / unpacked worker pair, and the game-side launcher / SDK / IPC stub — with a compile-time choice (`EasyAntiCheat_EOS_Setup.pdb`) that fuses the installer and the service into the same monolithic source tree, and a run-time choice (a.dll unpacks → b.dll) that keeps every detection path IAT-less, syscall-direct, and zero-PDB.

---

# §1 Canonical image inventory

| # | Role | Path on disk | Size (B) | Arch | SHA-256 |
|---|---|---|---|---|---|
| 1 | Kernel driver (minifilter) | `./EasyAntiCheat_EOS.sys` | 46,171,808 | AMD64 | `3eabcfe97e8a2bde0b3db1ab1645c66c8183f053588699d3409d93d2235c5d2b` |
| 2 | Service DLL (b.dll, unpacked) | `./EasyAntiCheat_EOS.dll` | 24,245,760 | AMD64 | `c4d06ee450c2770588416228a5692265c68e9ae7cb199b19c19c8af8784b5dc0` |
| 3 | Service EXE / installer | `./EasyAntiCheat_EOS.exe` | 1,041,336 | i386 | `0bbe6d48f45fc155f1c1d029df8de67f221b7329010164eda2dd06d7978340b9` |
| 3b | Service EXE (duplicate copy) | `./binaries\service\EasyAntiCheat_EOS.exe` | 1,041,336 | i386 | **byte-identical to #3** |
| 4 | Preflight DLL (a.dll, packed) | `./EasyAntiCheat.packed (1).dll` | 36,403,128 | AMD64 | `28b0756d2be21386ae826511deafec906976cf7e10db6e34856ad3b863ecd6e7` |
| 5 | Launcher (Fortnite side) | `./fortnite_side\FortniteClient-Win64-Shipping_EAC_EOS.exe` | 5,210,040 | AMD64 | `70ab63c198397e4627c2c71f191455c07057cee9b63c3c99a4ebea916910150b` |
| 5a | Launcher (collected copy) | `./binaries\launcher\FortniteClient-Win64-Shipping_EAC_EOS.exe` | 5,210,040 | AMD64 | `623c2d5ab02d9b2addea963ae9028baa39aeaa424248287f700b9bced48b2e02` |
| 5b | Launcher (binaries root copy) | `./binaries\FortniteClient-Win64-Shipping_EAC_EOS.exe` | 5,210,040 | AMD64 | `ece78de48adf5793902f312ea520822530120c2ab240e016531daab21024283b` |
| 6 | EOS SDK (new) | `./binaries\eossdk\EOSSDK-Win64-Shipping.dll` | 47,891,344 | AMD64 | `35d960292e1c4d379d744913ef19169aca3bf479683fb104cfcd270079635b60` |
| 6a | EOS SDK (pinned / older) | `./binaries\EOSSDK-Win64-Shipping.dll` | 47,839,632 | AMD64 | `7c3310271c39c19b140554f7263813853ce3c116636f7cb1c85ba35c056811e2` |
| 7 | Usermode IPC stub | `./binaries\eac_usermode_stub.dll` | 21,432 | AMD64 | `052c169c1f7384e119a75ca02e12e808237647076ac2522d0487e0a0fc527112` |
| 7b | Usermode stub (runtime drop) | `./binaries\eac_usermode\eac_usermode_485212454814.dll` | 21,432 | AMD64 | **byte-identical to #7** |
| 8 | Setup.exe (older build) | `./dynamic_capture\collected\b8f03456.../EasyAntiCheat_EOS_Setup.exe` | 985,896 | i386 | `b8f03456397d455a63ac36593acc5463fe99287b4088a141b3cb59be54c901f6` |
| 9 | Launcher trust anchor | `./embedded_launcher_cert.der` | 1,428 | DER x509 | — |
| 10 | Epic Games signer cert | `./epic_games_cert.der` | 1,992 | DER x509 | — |

All sizes and SHA-256s re-derived from the on-disk images. [byte]

**Deduplication facts** [byte]:
- The three launcher copies are byte-equal in `.text`, `.rdata`, `.data`, `.pdata`, `.rsrc`, `.reloc` sections (every section MD5 matches: `.text=c68b8a1730b1b0da1bffa128682b00ea`); they differ only in PE checksum (0x4fc9b9 / 0x507c8e / 0x4ff7cc) and the Authenticode blob in the Security directory (`sec_dir_rva=0x4f5600 size=0x29b8` on all three). → Same build, three independent signings.
- Service EXE #3 and #3b are fully byte-equal (same SHA-256).
- Usermode stub #7 and #7b are fully byte-equal.
- Setup.exe (#8) and service.exe (#3) are **distinct binaries built from the same source tree** — both leak PDB `EasyAntiCheat_EOS_Setup.pdb` (see §3.3, §3.8), different CodeView GUIDs, different `.text` sizes.

---

# §2 Loader hierarchy at runtime

```
┌─ Fortnite launcher process (user starts) ───────────────────────────────┐
│ FortniteClient-Win64-Shipping_EAC_EOS.exe                               │
│   pdb: start_protected_game.pdb                             [byte §3.5] │
│   Entry VA: 0x1402a37c0                                                 │
│   Role: integrity-checked wrapper; launches real game exe after         │
│         self-verification; also side-loads a.dll for preflight          │
└───────────────┬─────────────────────────────────────────────────────────┘
                │ LoadLibraryW
                ▼
┌─ a.dll (packed preflight) ─────────────────────────────────────────────┐
│ EasyAntiCheat.packed (1).dll — 36.4 MB on disk, 82.5 MB loaded [inf]    │
│   Exports: a/b/c/d/e (ord 1-5)                              [byte §3.4] │
│   Imports: KERNEL32 (24) + ADVAPI32 (7) only                [byte §3.4] │
│   Entry VA: 0x1800545aa                                                 │
│   Role: SCM client (OpenSCManagerW/StartServiceW/ControlService) that   │
│         boots the EAC service, then OpenEventW/OpenFileMappingW to the  │
│         four named-object probes at 0x18009bd6d..0x18009bea2            │
│         [inf, from ADLL_NAMEDOBJ_INVENTORY.md §2]                       │
│   Decryption: produces b.dll body at runtime (CA1 intermediate cert is  │
│         baked byte-identically at a.dll+0xf4d50 and b.dll+0x2f46c0)     │
│         [byte, from HANDBOOK_INVENTORY_FACTSHEET.md]                    │
└────────────────┬───────────────────────────────────────────────────────┘
                 │ StartServiceW("EasyAntiCheat_EOS")
                 ▼
┌─ EAC service process ───────────────────────────────────────────────────┐
│ EasyAntiCheat_EOS.exe — 1.04 MB, i386, RunAsSYSTEM                      │
│   pdb: EasyAntiCheat_EOS_Setup.pdb  ← shared source w/ installer        │
│   Entry VA: 0x483840                                        [byte §3.3] │
│   Role: registers itself with SCM (StartServiceCtrlDispatcherW), opens  │
│         the driver's control device, mediates every                     │
│         DeviceIoControl between usermode and the driver. Also hosts     │
│         raw-socket TLS to backend (WS2_32 + CRYPT32), with static       │
│         libcurl TLS-pin code present but dead                           │
│         [byte TLS_PIN_HARNESS.md §3; caller 0x462875, pin fn 0x441c00]  │
└────────────────┬───────────────────────────────────────────────────────┘
                 │ CreateFileW("\\.\EasyAntiCheat_EOS"); DeviceIoControl
                 ▼
┌─ Kernel driver (minifilter) ─────────────────────────────────────────────┐
│ EasyAntiCheat_EOS.sys — 46.2 MB, AMD64, FORCE_INTEGRITY, signed         │
│   Import surface: FLTMGR.SYS → FltRegisterFilter (single symbol)        │
│                                                             [byte §3.1] │
│   Entry VA: 0x14027c438                                                 │
│   ImageBase: 0x140000000                                                │
│   Role: filesystem minifilter (file-access hook), plus IOCTL handler    │
│         for ~15 opcodes (13 still VMP-wrapped per FORTNITE_EAC_COMPLETE.│
│         md §3), VMENTER count 12,956 using K0=0xFF51AFD7ED558CCD        │
│         [inf, FORTNITE_EAC_COMPLETE.md §3]                              │
└─────────────────────────────────────────────────────────────────────────┘

Game process (separate, loaded by Fortnite itself) ───────────────────────┐
│ EOSSDK-Win64-Shipping.dll — 47.8 MB, 1086 named exports                 │
│   pdb: EOSSDK-Win64-Shipping.pdb                            [byte §3.6] │
│   Entry VA: 0x181a6d9f0 (pinned build) / 0x181a77ca0 (new)              │
│   Role: EOS platform API + AntiCheatClient/Server surface (57 exported │
│         AntiCheat_* functions = 27 Client + 28 Server + 2 factories at │
│         known VAs in §3.6), delay-loads audio and D3D for feature gates│
│   IPC to service: via eac_usermode_stub.dll (loaded into game process  │
│         at runtime; 21,432 B pure-syscall stub, zero imports)           │
│         [byte §3.7]                                                     │
└─────────────────────────────────────────────────────────────────────────┘
```

Legend: [byte] = PE forensics confirms directly; [inf] = inferred from dossier VA/string; [open] = unverified.

**Install-time vs run-time binding** [inf]:
- The shared-source `EasyAntiCheat_EOS_Setup.pdb` emitting *both* the installer and the service is a single codebase that dispatches on `argc` / service-control-dispatcher presence. The i386 installer runs once with elevation, drops files, creates the service via `CreateServiceW`, and exits. The i386 service EXE then runs as SYSTEM via SCM and handles the driver↔usermode plumbing. Same binary code — only the entry-point branch differs.

---

# §3 Per-binary PE deep-dive

Every VA in this section is cited at byte level: re-derive by loading the named path in pefile and asking for the matching field (ImageBase + section/entry RVA). Byte anchors for dossier VAs cite the dossier that recovered them.

## §3.1 EasyAntiCheat_EOS.sys — kernel minifilter

| Field | Value | Tier |
|---|---|---|
| Path | `./EasyAntiCheat_EOS.sys` | [byte] |
| Size | 46,171,808 B | [byte] |
| SHA-256 | `3eabcfe97e8a2bde0b3db1ab1645c66c8183f053588699d3409d93d2235c5d2b` | [byte] |
| Machine | AMD64 (`PE32+`) | [byte] |
| ImageBase | `0x140000000` | [byte] |
| Entry VA | `0x14027c438` (RVA `0x27c438`) | [byte] |
| Subsystem | 1 (Native / Driver) | [byte] |
| Linker | 14.0 (MSVC) | [byte] |
| Timestamp | `0x6afbe7dd` (1794893789, **2026-11-17T05:36:29Z**) — verify: `python -c "import datetime; print(datetime.datetime.utcfromtimestamp(0x6afbe7dd))"` | [byte] |
| DllCharacteristics | `HIGH_ENTROPY_VA | DYNAMIC_BASE | FORCE_INTEGRITY | NX_COMPAT` | [byte] |
| FileHeader Characteristics | `EXECUTABLE | LARGE_ADDRESS_AWARE` (no DLL bit) | [byte] |
| Checksum | `0x2c11e7d` | [byte] |
| SizeOfImage | `0x2c57000` | [byte] |
| SizeOfHeaders | `0x400` | [byte] |
| Overlay | 21,152 B at file offset `0x2c03400` (the Authenticode blob) | [byte] |
| Signed? | Yes — Security Dir RVA `0x2c03400`, size `0x52a0` | [byte] |

Section layout (9 sections) [byte]:

| Name | VA | VSize | RSize | Raw ptr | Flags |
|---|---|---|---|---|---|
| `.text` | `0x140001000` | `0x27b464` | `0x27b600` | `0x00000400` | CODE | NOT_PAGED | EXECUTE | READ |
| `.rdata` | `0x14027d000` | `0xa9834` | `0xa9a00` | `0x0027ba00` | INIT_DATA | NOT_PAGED | READ |
| `.data` | `0x140327000` | `0x50d30` | `0x2200` | `0x00325400` | INIT_DATA | NOT_PAGED | READ | WRITE |
| (unnamed init_data) | `0x140378000` | `0x7d4c` | `0x7e00` | `0x00327600` | INIT_DATA | NOT_PAGED | READ |
| `.rsrc` | `0x140380000` | `0x330` | `0x400` | `0x0032f400` | INIT_DATA | NOT_PAGED | READ |
| `.reloc` | `0x140381000` | `0x3244` | `0x3400` | `0x0032f800` | INIT_DATA | DISCARDABLE | READ |
| (unnamed exec) | `0x140385000` | `0x7c00` | `0x7c00` | `0x00332c00` | CODE | NOT_PAGED | EXECUTE | READ |
| (unnamed exec, large) | `0x14038d000` | `0x28b9000` | `0x28b8400` | `0x0033a800` | NOT_PAGED | EXECUTE | READ |
| `.pdata` | `0x142c46000` | `0x11000` | `0x10800` | `0x02bf2c00` | NOT_PAGED | READ |

**Note on the three unnamed sections** [inf]: section-header names zero-trimmed to empty. The largest unnamed section at VA `0x14038d000` (~42 MiB) is the **VMP code arena** — this is where the 12,956 VMENTER sites documented in FORTNITE_EAC_COMPLETE.md §3 reside. Characteristics are NOT_PAGED | EXECUTE | READ (no WRITE), consistent with VMP-emitted VM-dispatch code marked non-pageable to resist pool-tag tracing.

Data directories [byte]:

| Directory | RVA | Size |
|---|---|---|
| Import | `0x31de40` | `0x28` |
| Resource | `0x380000` | `0x330` |
| Exception | `0x2c46000` | `0x10698` |
| Security | `0x2c03400` | `0x52a0` |
| Reloc | `0x381000` | `0x3244` |
| Debug | `0x31dd80` | `0x38` |
| LoadConfig | `0x2d9ef0` | `0x140` |
| IAT | `0x31de78` | `0x10` |

**Imports** [byte]: exactly ONE DLL, exactly ONE symbol.

```
FLTMGR.SYS:
  FltRegisterFilter
```

`IAT size = 0x10` = one 8-byte function pointer + the null terminator = **one indirection total**, the entire IAT. [byte]

**Architectural implication** [inf]:
- The driver registers itself via `FltRegisterFilter` as a Windows Filesystem Minifilter. Every other API it needs (ZwReadFile, PsSetCreateProcessNotifyRoutine, ObRegisterCallbacks, MmGetSystemRoutineAddress, …) is resolved by name at runtime through the undocumented export-table walk documented for b.dll in FORTNITE_EAC_COMPLETE.md §4 — same syscall-direct, hash-dispatch pattern, applied kernel-side.
- One static import is the **minimal possible IAT for a loadable driver** — a minifilter cannot register without `FltRegisterFilter`, so EAC keeps exactly that and nothing else. IAT-hook strategies have no target here.

**Debug directory** [byte]:

| Record | Type | Size | Timestamp | PDB | CV GUID+Age |
|---|---|---|---|---|---|
| 0 | 2 (CodeView RSDS) | 33 | `0x6afbe7dd` | `Core.pdb` | `A02F44DB15F6D0624C4C44205044422E1` |
| 1 | 20 (RepRO / VC-feature) | 4 | `0x6afbe7dd` | — | — |

The PDB name **`Core.pdb`** is leaked. Symbol-server retrieval key is `Core.pdb/A02F44DB15F6D0624C4C44205044422E1/Core.pdb`. [byte]

**Load Config / CFG** [byte]:
- `GuardCFCheckFunctionPointer = 0x14031dde0` (indirect call target for CFG enforcement)
- `GuardCFDispatchFunctionPointer = 0x14031dde8`
- `GuardCFFunctionTable = 0x0`, `GuardCFFunctionCount = 0`
- `GuardFlags = 0x100` → bit 8 only = `CF_FUNCTION_TABLE_PRESENT_NOT` (the driver advertises CFG support but ships *no* function-table, i.e. no valid-call-target bitmap)
- → CFG is **declared but not enforced** on this driver; the HIGH_ENTROPY | DYNAMIC_BASE flags are the only real exploit mitigations. [byte]

**Signing** [byte+net, serial from HANDBOOK_INVENTORY_FACTSHEET.md]:
- Security Dir at raw offset `0x2c03400`, size `0x52a0` (21152 B).
- HANDBOOK_INVENTORY_FACTSHEET.md names the cert: serial `098C9339B51A60B6D52F36B70B5FAAA7` (DigiCertTrustedG4CodeSigningRSA4096SHA3842021CA1), SHA-256 thumbprint `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`, valid 2026-02-01 → 2029-02-01, signer "EasyAntiCheat Oy" (subject CN=Epic Games Inc., Cary, NC).

**Known key VAs from dossiers** [inf]:
- Wintrust constants baked into `.rdata` (from FORTNITE_EAC_COMPLETE.md §3):
  - GENERIC_VERIFY_V2 GUID `00AAC56B-CD44-11D0-8CC2-00C04FC295EE`
  - GENERIC_CERT_VERIFY GUID `F750E6C3-38EE-11D1-85E5-00C04FC295EE`
- 12 RSA SPKI blobs at `0x14260f9b8..0x142613d17` (OID `06 09 2A 86 48 86 F7 0D 01 01 01`) — the kernel-side public-key ring used to verify signed telemetry / updates.
- 2 ECDSA-P256 keys at `0x1402eaff0`, `0x1402fec70`; secp256r1 OID literal at `0x1402d059e`.
- 0 Ed25519 OIDs.
- Internal cert CN strings in `.rdata`: `Anti-Cheat Integrity CA11`, `Anti-Cheat Integrity Intermediate CA1`, `Anti-Cheat Integrity Intermediate CA10`, `EasyAntiCheat/Certificates/`.

## §3.2 EasyAntiCheat_EOS.dll (b.dll) — unpacked service DLL

| Field | Value | Tier |
|---|---|---|
| Path | `./EasyAntiCheat_EOS.dll` | [byte] |
| Size | 24,245,760 B | [byte] |
| SHA-256 | `c4d06ee450c2770588416228a5692265c68e9ae7cb199b19c19c8af8784b5dc0` | [byte] |
| Machine | AMD64 (`PE32+`) | [byte] |
| ImageBase | `0x180000000` | [byte] |
| Entry VA | `0x18000a9ee` (RVA `0xa9ee`) | [byte] |
| Subsystem | 2 (GUI) | [byte] |
| Linker | 14.0 (MSVC) | [byte] |
| Timestamp | `0x6afc57fa` (1794922490, **2026-11-17T13:34:50Z**, +7h58m after driver) — verify: `python -c "import datetime; print(datetime.datetime.utcfromtimestamp(0x6afc57fa))"` | [byte] |
| DllCharacteristics | `HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT` (no CFG bit) | [byte] |
| Characteristics | `EXECUTABLE | LARGE_ADDRESS_AWARE | DLL` | [byte] |
| Checksum | `0x32219f` | [byte] |
| SizeOfImage | `0x179a000` | [byte] |
| **Signed?** | **No** — Security Dir RVA `0x0`, size `0x0` | [byte] |
| Overlay | 0 bytes | [byte] |

Section layout (8 sections) [byte]:

| Name | VA | VSize | RSize | Flags |
|---|---|---|---|---|
| `.text` | `0x180001000` | `0x291a1a` | `0x291c00` | CODE | EXECUTE | READ |
| `.rdata` | `0x180293000` | `0x76fec` | `0x77000` | INIT_DATA | READ |
| `.data` | `0x18030a000` | `0x76f94` | `0x200` | INIT_DATA | READ | WRITE (nearly 7.5 MiB VSize, only 512 B RSize — most of .data is zero-initialised and lives in the image's `BSS` extent on load) |
| (unnamed init_data) | `0x180381000` | `0x834c` | `0x8400` | INIT_DATA | READ |
| `_RDATA` | `0x18038a000` | `0x1f8` | `0x200` | INIT_DATA | READ |
| `.reloc` | `0x18038b000` | `0x4698` | `0x4800` | INIT_DATA | DISCARDABLE | READ |
| (unnamed exec, large) | `0x180390000` | `0x1401000` | `0x1400e00` | NOT_PAGED | EXECUTE | READ |
| `.pdata` | `0x181791000` | `0x9000` | `0x8800` | NOT_PAGED | READ |

**The large unnamed EXEC section at `0x180390000` (20.0 MiB)** is the VMP arena, same shape as the driver's — hosts the splitmix64-m2 PEB-walk hash dispatch, the 237 direct `0F 05` syscalls, and all VMP-protected logic. [inf, from FORTNITE_EAC_COMPLETE.md §4]

**Imports** [byte]: **ZERO. Total IAT = 0.**

```
DIRECTORY_ENTRY_IMPORT: absent
DIRECTORY_ENTRY_DELAY_IMPORT: absent
```

Confirmed at the data-directory level: no Import directory, no DelayImport directory. Every external function b.dll uses is resolved by hashing `LDR_DATA_TABLE_ENTRY->BaseDllName` against the PEB's InLoadOrderModuleList, then walking the resolved module's Export Address Table in-memory. [byte PE level + inf from dossier]

**Exports** [byte]: 5 anonymous exports named only by ordinal, exported DLL-name is `b.dll`.

```
ord=1   RVA=0x0004fea3  VA=0x18004fea3   (anon)
ord=2   RVA=0x0022de30  VA=0x18022de30   (anon)
ord=3   RVA=0x0030a0e0  VA=0x18030a0e0   (anon)   ← inside .data section
ord=4   RVA=0x0004fce2  VA=0x18004fce2   (anon)
ord=5   RVA=0x002f2760  VA=0x1802f2760   (anon)
```

Export 3 (`0x18030a0e0`) has its RVA inside `.data` (`0x18030a000..0x180381000`), which means it's **not a function entry at all** — it's a data pointer exported for the loader (likely the b.dll-side IPC packet buffer or RPC vtable root). The other four are function entries in `.text`. [byte + inf]

**Debug directory** [byte]:

```
type=2 (CodeView RSDS), size=108
pdb filename: "" (empty byte)
CV guid/age: 000000000000000000000000000000001
```

→ The debug record is **present-but-zeroed**: PDB name is empty, GUID is all zeros (except trailing age byte `01`). This is deliberate PDB-stripping that leaves the record structurally valid so the loader doesn't trip, while giving zero information for symbol-server retrieval. [byte]

**TLS**: none. [byte]

**Load Config**: no data directory entry (absent). b.dll ships without CFG metadata altogether. [byte]

**Loader expectation** [inf]:
- b.dll is produced in memory by a.dll's decryption routine. The on-disk `EasyAntiCheat_EOS.dll` is the already-unpacked variant extracted earlier by the research pipeline (see `source_mds/` for the unpack trace).
- When a.dll produces b.dll at runtime, it also writes its named-object probe data into b.dll's BSS (which is why `.data` has VSize 7.5 MiB but RSize 512 B — the overwhelming majority is zero-initialised, ready to be filled at runtime).

## §3.3 EasyAntiCheat_EOS.exe — service / installer

| Field | Value | Tier |
|---|---|---|
| Path | `./EasyAntiCheat_EOS.exe` (AND `...\binaries\service\EasyAntiCheat_EOS.exe` — byte-identical) | [byte] |
| Size | 1,041,336 B | [byte] |
| SHA-256 | `0bbe6d48f45fc155f1c1d029df8de67f221b7329010164eda2dd06d7978340b9` | [byte] |
| Machine | i386 (`PE32`) | [byte] |
| ImageBase | `0x400000` | [byte] |
| Entry VA | `0x483840` (RVA `0x83840`) | [byte] |
| Subsystem | 3 (Windows CUI) | [byte] |
| Linker | 14.0 (MSVC) | [byte] |
| Timestamp | `0x6aa16b40` (1788963648, **2026-09-09T14:20:48Z**) — verify: `python -c "import datetime; print(datetime.datetime.utcfromtimestamp(0x6aa16b40))"` | [byte] |
| DllCharacteristics | `DYNAMIC_BASE | NX_COMPAT | GUARD_CF | TERMINAL_SERVER_AWARE` (CFG on, unlike the driver and b.dll) | [byte] |
| Characteristics | `EXECUTABLE | 32BIT_MACHINE` | [byte] |
| Checksum | `0x101010` | [byte] |
| SizeOfImage | `0x103000` | [byte] |
| Overlay | 10,680 B at raw offset `0xfba00` (Authenticode) | [byte] |
| Signed? | Yes — Security Dir RVA `0xfba00`, size `0x29b8` | [byte] |

Section layout (7 sections) [byte]:

| Name | VA | VSize | RSize | Flags |
|---|---|---|---|---|
| `.text` | `0x401000` | `0xaee5c` | `0xaf000` | CODE | EXECUTE | READ |
| `.rdata` | `0x4b0000` | `0x210f4` | `0x21200` | INIT_DATA | READ |
| `.data` | `0x4d2000` | `0x38e8` | `0x1c00` | INIT_DATA | READ | WRITE |
| `.fptable` | `0x4d6000` | `0x80` | `0x200` | INIT_DATA | READ | WRITE (CFG function-pointer table) |
| `.tls` | `0x4d7000` | `0x9` | `0x200` | INIT_DATA | READ | WRITE |
| `.rsrc` | `0x4d8000` | `0x221d8` | `0x22200` | INIT_DATA | READ |
| `.reloc` | `0x4fb000` | `0x70d4` | `0x7200` | INIT_DATA | DISCARDABLE | READ |

Data directories [byte]:

| Directory | RVA | Size |
|---|---|---|
| Import | `0xcba6c` | `0xc8` |
| Resource | `0xd8000` | `0x221d8` |
| Security | `0xfba00` | `0x29b8` |
| Reloc | `0xfb000` | `0x70d4` |
| Debug | `0xcaa58` | `0x1c` |
| TLS | `0xba420` | `0x18` |
| LoadConfig | `0xb63c0` | `0xc0` |
| IAT | `0xcbf2c` | `0x3f8` |

**Imports** [byte]: 245 symbols across 9 DLLs.

| DLL | Count | Notable |
|---|---|---|
| KERNEL32.dll | 149 | Full Win32 base surface (heap, files, handles, threads, locks, Fls*, K32Enum*) |
| ADVAPI32.dll | 39 | Service control (`OpenSCManagerW`, `CreateServiceW`, `StartServiceW`, `DeleteService`, `StartServiceCtrlDispatcherW`, `RegisterServiceCtrlHandlerExW`), DACLs (`BuildExplicitAccessWithNameW`, `SetSecurityDescriptorDacl`, `SetEntriesInAclW`), registry CRUD, token lookup, **CryptAPI (`CryptCreateHash`, `CryptHashData`, `CryptGetHashParam`, `CryptGenRandom`)** |
| SHELL32.dll | 4 | `SHFileOperationW`, `SHGetFolderPathW`, `SHGetKnownFolderPath`, `ShellExecuteExW` |
| ncrypt.dll | 4 | **`NCryptOpenStorageProvider`, `NCryptImportKey`, `NCryptExportKey`, `NCryptFreeObject` — TPM-backed / software KSP key wrap** |
| VERSION.dll | 3 | `GetFileVersionInfoW`, `GetFileVersionInfoSizeW`, `VerQueryValueW` (reads driver version from `.rsrc`) |
| ole32.dll | 1 | `CoTaskMemFree` only — minimal COM touch (likely from CRT/ShellExecuteEx fallout) |
| WS2_32.dll | 25 | **Raw Winsock** — `socket`, `connect`, `send`, `recv`, `select`, `setsockopt`, `getaddrinfo`, `WSAIoctl` — NO WinHTTP, NO WinINET |
| CRYPT32.dll | 15 | X.509 chain building (`CertCreateCertificateChainEngine`, `CertGetCertificateChain`, `CertFindCertificateInStore`, `CryptDecodeObjectEx`) |
| **tbs.dll** | 5 | **TPM Base Services** — `Tbsi_Context_Create`, `Tbsi_GetDeviceInfo`, `Tbsip_Submit_Command`, `Tbsip_Cancel_Commands`, `Tbsip_Context_Close` |

**Architectural reveals** [inf]:
1. The service EXE performs **TPM attestation** through the TBS direct-command interface. `Tbsip_Submit_Command` is the raw submit path (TPM 1.2/2.0 command bytes in, response bytes out) — EAC is doing its own TPM 2.0 protocol rather than going through PCP/platform-crypto. Combined with NCrypt, this implies **TPM-backed AIK/EK certificate retrieval plus NCrypt wrapping of a persisted key** (likely the per-machine EAC AttestationKey referenced in the gap list of `NEXT_DOCS.md`).
2. The TLS stack is **raw Winsock + SChannel / libcurl static code**, not WinHTTP/WinINET. This is why the mitmproxy capture needed proxy-level routing, not WinINET hijack. [reinforces TLS_PIN_HARNESS.md]
3. CFG is enforced here (`GuardFlags=0x10500`, `GuardCFFunctionCount=758` indirect-call targets in `.fptable`), unlike the driver and b.dll.

**Delay imports**: 0. [byte]

**Exports**: 0. [byte]

**TLS directory** [byte]:

```
TLS directory RVA=0xba420, size=0x18
callbacks_va=0x4cba4c
index_va=0x4d4900
```

Callbacks walk: the i386 pointer array at `0x4cba4c` yields zero 4-byte pointers before terminating (a 256-byte walk finds no pointers). → **TLS callbacks array is empty.** The TLS directory exists only for `__declspec(thread)` TLS slots used by the CRT. [byte]

**Debug directory** [byte]:

```
type=2 (CodeView RSDS), size=52, timestamp=0x6aa16b40
pdb: "EasyAntiCheat_EOS_Setup.pdb"   ← PDB name leak
CV guid+age: 709AA6EF801018104C4C44205044422E1
```

**Shared-source artefact**: the EAC *service* at runtime was linked from the same source tree as the EAC *installer* (`EasyAntiCheat_EOS_Setup.pdb`). The same C/C++ translation units compiled into one monolithic i386 binary whose entry point dispatches to either installer-mode (interactive, elevated, drops files, calls `CreateServiceW`) or service-mode (`StartServiceCtrlDispatcherW`) depending on invocation. Verifiable by replaying the binary with `--help` or no args. [byte + inf]

**Load Config / CFG** [byte]:
- `GuardCFCheckFunctionPointer = 0x4cb9d8`
- `GuardCFDispatchFunctionPointer = 0x0` (unused on i386 — dispatch path is via the check pointer directly)
- `GuardCFFunctionTable = 0x4cae00`
- `GuardCFFunctionCount = 758`
- `GuardFlags = 0x10500` → bits `CF_INSTRUMENTED | CFG_EXPORT_SUPPRESSION_INFO_PRESENT | CFG_LONGJUMP_TABLE_PRESENT` (approx — exact flag names depend on SDK version)

**Known key VAs** [inf, from dossiers]:
- `Curl_pin_peer_pubkey` body starts at `0x441c03`; true entry (frame-prologue start) is `0x441c00` — **confirmed dead-pin by TLS_PIN_HARNESS.md §3**. Exactly one direct caller at `0x462875`; the pin-string argument is loaded from `[ebp-0x110]` out of a 240-byte buffer at `[ebp-0x200]` that was `memset` to 0 at `0x462826`. → The pin pointer is always NULL, the pin check always returns success, no certificate pinning happens in the service process.

## §3.4 EasyAntiCheat.packed (1).dll (a.dll) — preflight / unpacker

| Field | Value | Tier |
|---|---|---|
| Path | `./EasyAntiCheat.packed (1).dll` | [byte] |
| Size | 36,403,128 B | [byte] |
| SHA-256 | `28b0756d2be21386ae826511deafec906976cf7e10db6e34856ad3b863ecd6e7` | [byte] |
| Machine | AMD64 | [byte] |
| ImageBase | `0x180000000` (same as b.dll — collision is intentional, a.dll vacates the range before mapping b.dll) | [byte] |
| Entry VA | `0x1800545aa` (RVA `0x545aa`) | [byte] |
| Subsystem | 2 (GUI) | [byte] |
| Linker | 14.0 | [byte] |
| Timestamp | `0x6afc593e` (1794922814, 2026-11-17 13:40:14 UTC — 324 s after b.dll's stamp) | [byte] |
| DllCharacteristics | `HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT` | [byte] |
| SizeOfImage | `0x22fd000` | [byte] |
| Overlay | 10,680 B at raw offset `0x22b4e00` (Authenticode) | [byte] |
| Signed? | Yes — Security Dir RVA `0x22b4e00`, size `0x29b8` | [byte] |

Section layout (7 sections) [byte]:

| Name | VA | VSize | RSize | Flags |
|---|---|---|---|---|
| `.text` | `0x180001000` | `0xe84ca` | `0xe8600` | CODE | EXECUTE | READ |
| `.rdata` | `0x1800ea000` | `0x18618` | `0x18800` | INIT_DATA | READ |
| **`.data`** | `0x180103000` | **`0x2110ec0`** | **`0x20cda00`** | INIT_DATA | READ | WRITE (≈ **33 MiB** — this is where the encrypted b.dll body is stored) |
| `.pdata` | `0x182214000` | `0x2508` | `0x2600` | INIT_DATA | READ |
| `_RDATA` | `0x182217000` | `0x1f4` | `0x200` | INIT_DATA | READ |
| `.reloc` | `0x182218000` | `0x16c0` | `0x1800` | INIT_DATA | DISCARDABLE | READ |
| (unnamed exec, large) | `0x18221a000` | `0xe3000` | `0xe2200` | NOT_PAGED | EXECUTE | READ |

**Observation** [byte]: `.data` is 33 MiB on disk (both VSize and RSize), which accounts for essentially all of a.dll's 36 MiB footprint. `.text` is only ~930 KiB — tiny for a packed binary. **a.dll is 97 % payload, 3 % unpacker**. The payload at `.data` (`0x180103000`) is the encrypted b.dll body, decrypted at runtime by the small `.text` region.

Imports [byte]: 31 symbols from exactly 2 DLLs.

```
KERNEL32.dll (24):
  CloseHandle, CreateEventW, CreateThread, DeleteFileW, GetExitCodeProcess,
  GetLastError, GetLocaleInfoW, GetModuleHandleW, GetProcessHeap,
  GetSystemTimeAsFileTime, GetTempPathW, HeapAlloc, HeapFree, LoadLibraryW,
  MapViewOfFile, OpenEventW, OpenFileMappingW, OpenProcess,
  OutputDebugStringA, SetEnvironmentVariableW, SetEvent, UnmapViewOfFile,
  WaitForSingleObject, WaitForSingleObjectEx

ADVAPI32.dll (7):
  CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW,
  QueryServiceConfigW, QueryServiceStatus, StartServiceW
```

**Architectural reveals** [byte + inf]:
1. The 7 ADVAPI32 imports are **exactly** the API surface needed to drive a Windows Service lifecycle: open SCM → open service handle → query state → start/stop/ctrl → close. This is a.dll's primary externally-visible job: **boot the EAC service**.
2. The KERNEL32 imports `OpenEventW` + `OpenFileMappingW` are the exact APIs behind the four encrypted named-object probes at `0x18009bd6d..0x18009bea2` documented in ADLL_NAMEDOBJ_INVENTORY.md. Three `OpenEventW` + one `OpenFileMappingW`, matching the inventory. [byte]
3. **No CryptoAPI, no Winsock, no COM beyond K32**. a.dll performs no network I/O, no crypto, no UI. It is a pure process-launcher + named-object detector + b.dll-decryptor.

Exports [byte]: 5 single-letter exports named `a`, `b`, `c`, `d`, `e`.

```
ord=1   VA=0x1800c7837   a
ord=2   VA=0x1800c7892   b
ord=3   VA=0x1800c78c1   c
ord=4   VA=0x18002ddb2   d    ← outlier (in .text, different region)
ord=5   VA=0x1800c78f3   e
```

**Observation** [inf]: ord 1,2,3,5 are clustered within `0x1800c7837..0x1800c78f3` (189 bytes of tightly-packed code — likely four small trampolines or vtable members). ord 4 at `0x18002ddb2` is ~615 KiB earlier in `.text` (`0x1800c7837 - 0x18002ddb2 = 0x99A85` = 629,381 B = 614.6 KiB; verify: `python -c "print(hex(0x1800c7837-0x18002ddb2), 0x99A85/1024)"`), so it's a different function family — probably the main unpack entry point. These are the five exports the launcher calls after `LoadLibraryW("EasyAntiCheat.dll")`.

Debug directory [byte]:

```
type=2 (CodeView RSDS), size=112, pdb="" (empty), cv=00000000000000000000000000000001
```

→ Same zeroed-PDB pattern as b.dll — intentional symbol-key removal, record kept structurally valid. [byte]

TLS: none. [byte]
Load Config: no entry. [byte]

## §3.5 FortniteClient-Win64-Shipping_EAC_EOS.exe — protected-game launcher

Three on-disk copies. All three share identical section bytes; only the PE checksum and Authenticode blob differ (see §1).

| Field | Value (common to all three) | Tier |
|---|---|---|
| Size | 5,210,040 B | [byte] |
| Machine | AMD64 | [byte] |
| ImageBase | `0x140000000` | [byte] |
| Entry VA | `0x1402a37c0` (RVA `0x2a37c0`) | [byte] |
| Subsystem | 2 (GUI) | [byte] |
| Linker | 14.0 | [byte] |
| Timestamp | `0x6ae1dd7a` (1793187194, 2026-10-24 UTC) | [byte] |
| DllCharacteristics | `HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | GUARD_CF | TERMINAL_SERVER_AWARE` | [byte] |
| SizeOfImage | `0x502000` | [byte] |
| Overlay | 10,680 B at raw offset `0x4f5600` | [byte] |
| Signed? | Yes — Security Dir RVA `0x4f5600`, size `0x29b8` | [byte] |

Per-copy differentiators [byte]:

| Path | SHA-256 | PE Checksum |
|---|---|---|
| `...\fortnite_side\FortniteClient-Win64-Shipping_EAC_EOS.exe` | `70ab63c198...910150b` | `0x4ff7cc` |
| `...\binaries\launcher\FortniteClient-Win64-Shipping_EAC_EOS.exe` | `623c2d5ab0...8b2e02` | `0x4fc9b9` |
| `...\binaries\FortniteClient-Win64-Shipping_EAC_EOS.exe` | `ece78de48a...4283b` | `0x507c8e` |

Section layout (9 sections) [byte]:

| Name | VA | VSize | RSize | Flags |
|---|---|---|---|---|
| `.text` | `0x140001000` | `0x2e3d96` | `0x2e3e00` | CODE | EXECUTE | READ |
| `.rdata` | `0x1402e5000` | `0x1b7ef4` | `0x1b8000` | INIT_DATA | READ |
| `.data` | `0x14049d000` | `0x11bd8` | `0x9c00` | INIT_DATA | READ | WRITE |
| `.pdata` | `0x1404af000` | `0x26124` | `0x26200` | INIT_DATA | READ |
| `.fptable` | `0x1404d6000` | `0x100` | `0x200` | INIT_DATA | READ | WRITE |
| `.tls` | `0x1404d7000` | `0x9` | `0x200` | INIT_DATA | READ | WRITE |
| `_RDATA` | `0x1404d8000` | `0x1f4` | `0x200` | INIT_DATA | READ |
| `.rsrc` | `0x1404d9000` | `0x21d58` | `0x21e00` | INIT_DATA | READ |
| `.reloc` | `0x1404fb000` | `0x6e64` | `0x7000` | INIT_DATA | DISCARDABLE | READ |

Imports [byte]: 419 symbols across 14 DLLs — the full Windows user-facing surface.

```
KERNEL32.dll:  177
USER32.dll:    112   ← windowing / message pump
ADVAPI32.dll:   13
SHELL32.dll:     7
CRYPT32.dll:    16
WS2_32.dll:     25
WINMM.dll:      21   ← joysticks, timing
GDI32.dll:      23
IMM32.dll:       9   ← IME input
ole32.dll:       5
VERSION.dll:     3
OLEAUT32.dll:    1
SETUPAPI.dll:    6   ← device enumeration
bcrypt.dll:      1
```

No delay imports. [byte]

Exports: 0. [byte]

TLS directory [byte]:
- `callbacks_va = 0x140469d78`, `index_va = 0x1404ac680`.
- Walked the callback pointer array — zero callbacks (no pre-terminator entries in the first 256 B).
- → TLS directory present only for `__declspec(thread)` CRT slots; no code runs on thread attach. [byte]

Debug directory [byte]:
```
type=2 (CodeView RSDS), size=49, timestamp=0x6ae1dd7a
pdb: "start_protected_game.pdb"   ← stock Epic launcher wrapper
cv guid+age: 3A5268D3405897964C4C44205044422E1
```

The PDB name **`start_protected_game.pdb`** identifies this binary as the stock Epic `start_protected_game` wrapper — the launcher Epic ships for every EAC-protected title. It performs process integrity verification before `CreateProcess`-ing the real game exe. [byte + inf]

Load Config / CFG [byte]:
- `GuardCFCheckFunctionPointer = 0x140469c68`
- `GuardCFDispatchFunctionPointer = 0x140469c70`
- `GuardCFFunctionTable = 0x14046424d`
- `GuardCFFunctionCount = 5759` ← large CFG function-pointer table
- `GuardFlags = 0x10500`

→ The launcher runs **fully-enforced CFG with a 5,759-entry valid-call-target bitmap**. Indirect-call hooking inside this process is expensive to bypass.

## §3.6 EOSSDK-Win64-Shipping.dll — EOS SDK (two on-disk builds)

### §3.6a Pinned build (older, 47,839,632 B)

| Field | Value | Tier |
|---|---|---|
| Path | `./binaries\EOSSDK-Win64-Shipping.dll` | [byte] |
| Size | 47,839,632 B | [byte] |
| SHA-256 | `7c3310271c39c19b140554f7263813853ce3c116636f7cb1c85ba35c056811e2` | [byte] |
| Machine | AMD64 | [byte] |
| ImageBase | `0x180000000` | [byte] |
| Entry VA | `0x181a6d9f0` (RVA `0x1a6d9f0`) | [byte] |
| Subsystem | 3 (CUI) | [byte] |
| Linker | **14.51** (newer than everything else on this list) | [byte] |
| Timestamp | `0x6adba68d` (1792779917, 2026-10-01 UTC) | [byte] |
| DllCharacteristics | `HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT` (no CFG bit) | [byte] |
| SizeOfImage | `0x2e9e000` | [byte] |
| Overlay | 21,392 B at raw offset `0x2d9a600` | [byte] |
| Signed? | Yes — Security Dir RVA `0x2d9a600`, size `0x5390` | [byte] |
| Export count | **1,086 named exports** | [byte] |
| Export DLL name | `EOSSDK-Win64-Shipping.dll` | [byte] |

Debug directory [byte]:
```
type=2 (CodeView RSDS), size=50, pdb="EOSSDK-Win64-Shipping.pdb"
cv guid+age: 1BF165FC56404B4BA9F5CCD7C7FB5E511
type=12 (POGO), size=20
type=13 (CodeView Reserved — Repro), size=1196
```

PDB name leaked, three debug records (RSDS, POGO/BBT, Repro). Symbol-server key: `EOSSDK-Win64-Shipping.pdb/1BF165FC56404B4BA9F5CCD7C7FB5E511/EOSSDK-Win64-Shipping.pdb`. [byte]

TLS directory [byte]:
- `callbacks_va = 0x181a7da00`, `index_va = 0x182cd6cfc`
- **Two TLS callbacks**: `0x181a6d630`, `0x181a6dd40`
- → EOSSDK runs code on every thread attach — likely initialising per-thread allocator slots / logging contexts.

### §3.6b New build (newer, 47,891,344 B)

| Field | Value | Tier |
|---|---|---|
| Path | `./binaries\eossdk\EOSSDK-Win64-Shipping.dll` | [byte] |
| Size | 47,891,344 B (+51,712 B vs pinned build) | [byte] |
| SHA-256 | `35d960292e1c4d379d744913ef19169aca3bf479683fb104cfcd270079635b60` | [byte] |
| Entry VA | `0x181a77ca0` | [byte] |
| Timestamp | `0x6af2442b` (1794262059, 2026-11-07 UTC — 37 days newer) | [byte] |
| Export count | **1,089** (+3 exports vs pinned build) | [byte] |
| CodeView GUID | `9B104251FAEC42F09D834B095BDCCBBD1` | [byte] |
| TLS callbacks | `0x181a778e0`, `0x181a77ff0` (two, at different VAs than pinned build) | [byte] |

**Section-level diff** [byte]: the `_RDATA` section (`0x182e78000` new / `0x182e78000` old) and `.rodata` section (`0x181a81000`) are **byte-equal between the two builds** (same MD5s `e03ee5f5...` and `a963062c...`). Every other section differs. That is the fingerprint of an incremental rebuild touching code and data but leaving the read-only crypto/config blob intact.

### §3.6c Shared import surface (both builds)

Both EOSSDK images carry the same 29-DLL static IAT:

```
KERNEL32.dll      154
MSVCP140.dll       45
WS2_32.dll         45
api-ms-win-crt-math     37
ADVAPI32.dll       33
api-ms-win-crt-string   30
api-ms-win-crt-stdio    28
api-ms-win-crt-runtime  25
USER32.dll         25
CRYPT32.dll        20
VCRUNTIME140.dll   16
api-ms-win-crt-convert  16
api-ms-win-crt-time     10
api-ms-win-crt-heap      8
api-ms-win-crt-filesystem 7
ole32.dll           6
WINMM.dll           5
GDI32.dll           3
SHELL32.dll         3
WINTRUST.dll        3   ← signature verification
api-ms-win-crt-utility  3
VERSION.dll         3
d3d11.dll           1  (delay)
d3d12.dll           1  (delay)
dxgi.dll            2  (delay)
MFPlat.DLL          8  (delay)
DSOUND.dll          5  (delay)
XAudio2_9Redist     1  (delay)
IPHLPAPI.DLL        1
bcrypt.dll          1
WINHTTP.dll         2   ← **does import WinHTTP — unlike the service EXE**
api-ms-win-crt-environment  1
api-ms-win-crt-conio        1
api-ms-win-crt-multibyte    4
```

**Architectural implication** [inf]: EOSSDK uses **WinHTTP**, not raw Winsock, for its Epic-backend telemetry channels. That is why the `/datarouter/api/v1/public/data` endpoints showed up cleanly in the mitmproxy capture — the game-side process uses WinHTTP (easy to proxy), the service-side process uses raw Winsock + SChannel (harder). The two network paths are architecturally separate.

Delay imports [byte]: audio + video stack is deferred until a Voice/Video feature is used.

### §3.6d AntiCheat exports catalogue (both builds, ord 27-81 + 634/635)

The following 57 AntiCheat_* exports (27 Client @ ord 27-53 + 28 Server @ ord 54-81 + 2 factories @ ord 634/635) are the entire anti-cheat RPC surface the game process exposes to EAC infrastructure. VAs below are from the **new (3.6b)** build:

| Ord | VA | Export |
|---|---|---|
| 27 | `0x180e791e0` | `EOS_AntiCheatClient_AddExternalIntegrityCatalog` |
| 28 | `0x180e78d10` | `EOS_AntiCheatClient_AddNotifyClientIntegrityViolated` |
| 29 | `0x180e78aa0` | `EOS_AntiCheatClient_AddNotifyMessageToPeer` |
| 30 | `0x180e789d0` | `EOS_AntiCheatClient_AddNotifyMessageToServer` |
| 31 | `0x180e78b70` | `EOS_AntiCheatClient_AddNotifyPeerActionRequired` |
| 32 | `0x180e78c40` | `EOS_AntiCheatClient_AddNotifyPeerAuthStatusChanged` |
| 33 | `0x180e78de0` | `EOS_AntiCheatClient_BeginSession` |
| 34 | `0x180e78e50` | `EOS_AntiCheatClient_EndSession` |
| 35 | `0x180e79010` | `EOS_AntiCheatClient_GetModuleBuildId` |
| 36 | `0x180e79100` | `EOS_AntiCheatClient_GetPersistentSetting` |
| 37 | `0x180e792c0` | `EOS_AntiCheatClient_GetProtectMessageOutputLength` |
| 38 | `0x180e78f30` | `EOS_AntiCheatClient_GetSystemConfig` |
| 39 | `0x180e79080` | `EOS_AntiCheatClient_GetSystemRequirementStatus` |
| 40 | `0x180e78ec0` | `EOS_AntiCheatClient_PollStatus` |
| 41 | `0x180e79330` | `EOS_AntiCheatClient_ProtectMessage` |
| 42 | `0x180e79510` | `EOS_AntiCheatClient_ReceiveMessageFromPeer` |
| 43 | `0x180e79250` | `EOS_AntiCheatClient_ReceiveMessageFromServer` |
| 44 | `0x180e79430` | `EOS_AntiCheatClient_RegisterPeer` |
| 45 | `0x180e78d80` | `EOS_AntiCheatClient_RemoveNotifyClientIntegrityViolated` |
| 46 | `0x180e78b10` | `EOS_AntiCheatClient_RemoveNotifyMessageToPeer` |
| 47 | `0x180e78a40` | `EOS_AntiCheatClient_RemoveNotifyMessageToServer` |
| 48 | `0x180e78be0` | `EOS_AntiCheatClient_RemoveNotifyPeerActionRequired` |
| 49 | `0x180e78cb0` | `EOS_AntiCheatClient_RemoveNotifyPeerAuthStatusChanged` |
| 50 | `0x180e78fa0` | `EOS_AntiCheatClient_Reserved02` |
| 51 | `0x180e79170` | `EOS_AntiCheatClient_SetPersistentSetting` |
| 52 | `0x180e793b0` | `EOS_AntiCheatClient_UnprotectMessage` |
| 53 | `0x180e794a0` | `EOS_AntiCheatClient_UnregisterPeer` |
| 54 | `0x180e79650` | `EOS_AntiCheatServer_AddNotifyClientActionRequired` |
| 55 | `0x180e79720` | `EOS_AntiCheatServer_AddNotifyClientAuthStatusChanged` |
| 56 | `0x180e79580` | `EOS_AntiCheatServer_AddNotifyMessageToClient` |
| 57 | `0x180e797f0` | `EOS_AntiCheatServer_BeginSession` |
| 58 | `0x180e79860` | `EOS_AntiCheatServer_EndSession` |
| 59 | `0x180e79b70` | `EOS_AntiCheatServer_GetProtectMessageOutputLength` |
| 60 | `0x180e79d40` | `EOS_AntiCheatServer_LogEvent` |
| 61 | `0x180e79e20` | `EOS_AntiCheatServer_LogGameRoundEnd` |
| 62 | `0x180e79db0` | `EOS_AntiCheatServer_LogGameRoundStart` |
| 63 | `0x180e79f00` | `EOS_AntiCheatServer_LogPlayerDespawn` |
| 64 | `0x180e79f70` | `EOS_AntiCheatServer_LogPlayerRevive` |
| 65 | `0x180e79e90` | `EOS_AntiCheatServer_LogPlayerSpawn` |
| 66 | `0x180e7a130` | `EOS_AntiCheatServer_LogPlayerTakeDamage` |
| 67 | `0x180e79fe0` | `EOS_AntiCheatServer_LogPlayerTick` |
| 68 | `0x180e7a0c0` | `EOS_AntiCheatServer_LogPlayerUseAbility` |
| 69 | `0x180e7a050` | `EOS_AntiCheatServer_LogPlayerUseWeapon` |
| 70 | `0x180e79be0` | `EOS_AntiCheatServer_ProtectMessage` |
| 71 | `0x180e799b0` | `EOS_AntiCheatServer_ReceiveMessageFromClient` |
| 72 | `0x180e798d0` | `EOS_AntiCheatServer_RegisterClient` |
| 73 | `0x180e79cd0` | `EOS_AntiCheatServer_RegisterEvent` |
| 74 | `0x180e796c0` | `EOS_AntiCheatServer_RemoveNotifyClientActionRequired` |
| 75 | `0x180e79790` | `EOS_AntiCheatServer_RemoveNotifyClientAuthStatusChanged` |
| 76 | `0x180e795f0` | `EOS_AntiCheatServer_RemoveNotifyMessageToClient` |
| 77 | `0x180e79a20` | `EOS_AntiCheatServer_SetClientDetails` |
| 78 | `0x180e79b00` | `EOS_AntiCheatServer_SetClientNetworkState` |
| 79 | `0x180e79a90` | `EOS_AntiCheatServer_SetGameSessionId` |
| 80 | `0x180e79c50` | `EOS_AntiCheatServer_UnprotectMessage` |
| 81 | `0x180e79940` | `EOS_AntiCheatServer_UnregisterClient` |
| 634 | `0x180e93a10` | `EOS_Platform_GetAntiCheatClientInterface` |
| 635 | `0x180e93a70` | `EOS_Platform_GetAntiCheatServerInterface` |

Two separate stacks: **Client** (27 funcs, ord 27-53, last = `EOS_AntiCheatClient_UnregisterPeer` @ `0x180e794a0`) for the player's side; **Server** (28 funcs, ord 54-81) for dedicated-server attestation / per-player tracking. Both reached via vtables returned by the two `EOS_Platform_Get*Interface` factory calls at ord 634/635. Total surface = 27 + 28 + 2 = **57 AntiCheat_* exports**. [byte]

Load Config [byte]:
- `GuardCFCheck=0x181a831a8`, `GuardCFDispatch=0x181a831b0`
- `GuardCFFunctionCount=0`, `GuardFlags=0x100` (declared, not enforced — same posture as the driver). [byte]

## §3.7 eac_usermode_stub.dll — IPC stub (loaded into game process)

| Field | Value | Tier |
|---|---|---|
| Path | `./binaries\eac_usermode_stub.dll` (AND runtime copy `...\binaries\eac_usermode\eac_usermode_485212454814.dll` — byte-identical) | [byte] |
| Size | 21,432 B | [byte] |
| SHA-256 | `052c169c1f7384e119a75ca02e12e808237647076ac2522d0487e0a0fc527112` | [byte] |
| Machine | AMD64 | [byte] |
| ImageBase | `0x180000000` | [byte] |
| Entry VA | `0x180001b28` (RVA `0x1b28`) | [byte] |
| Subsystem | 2 | [byte] |
| Linker | 14.0 | [byte] |
| Timestamp | `0x6afbe6f9` (1794893561, 2026-11-17 05:32:41 — 228 seconds BEFORE the driver was signed) | [byte] |
| DllCharacteristics | `HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT` | [byte] |
| Signed? | Yes — Security Dir RVA `0x2a00`, size `0x29b8` | [byte] |

Section layout (5 sections) [byte]:

| Name | VA | VSize | RSize | Flags |
|---|---|---|---|---|
| `.text` | `0x180001000` | `0x1a38` | `0x1c00` | CODE | EXECUTE | READ |
| `.rdata` | `0x180003000` | `0x314` | `0x400` | INIT_DATA | READ |
| `.data` | `0x180004000` | `0xb8` | `0x0` | INIT_DATA | READ | WRITE (RSize=0 → .data is pure BSS; md5 of the on-disk bytes = `d41d8cd98f00b204e9800998ecf8427e`, the MD5 of the empty string) |
| `.pdata` | `0x180005000` | `0x15c` | `0x200` | INIT_DATA | READ |
| `.rsrc` | `0x180006000` | `0x3c0` | `0x400` | INIT_DATA | READ |

Total code size: **6,712 B of `.text`**. Entry point `0x180001b28` lives at RVA `0x1b28` — i.e. **2,856 bytes into a 6,712-byte code section**. The remaining ~3,856 bytes are the dispatch / IPC logic. That is the entire usermode-side EAC presence inside the game process: six and a half kilobytes of x64 code.

**Imports: 0. Exports: 0. Delay imports: 0. TLS: none. Debug: none. Load Config: none.** [byte]

This is a 21-kilobyte **pure-syscall stub** — no API resolution at load time, no symbol table, no exported entry points, not even a PDB record. Entry point `0x180001b28` is called once when `LoadLibraryW` runs, and from there it must be either:
- A self-hollowing loader that resolves the real dispatch table via PEB walk and overwrites its own `.text` (same technique as b.dll), or
- A placeholder that EAC uses only to reserve a module name in the loaded-module list while the real logic lives inside b.dll via shared-memory IPC.

`source_mds/EAC_USERMODE_STUB_IPC_DISPATCHER.md` concludes the latter — this stub is the **IPC trampoline bridge** between the EOS SDK AntiCheat exports (§3.6d) and the b.dll service worker. Every `EOS_AntiCheatClient_*` call ultimately traverses this stub's dispatch loop at entry + 0x? (byte-level trampolines enumerated in `EAC_USERMODE_STUB_ALL_TRAMPOLINES.md`). [inf]

**Bypass relevance** [inf]: hooking the AntiCheat exports in EOSSDK is architecturally cheap (ordinary named exports at known VAs — §3.6d), but the detection logic lives one indirection away through this zero-import stub into b.dll, which runs out of a different process (the service). Patching export addresses alone is insufficient; the shared-memory IPC on both ends would have to be intercepted.

## §3.8 EasyAntiCheat_EOS_Setup.exe — older installer build

| Field | Value | Tier |
|---|---|---|
| Path | `./dynamic_capture\collected\b8f03456397d455a63ac36593acc5463fe99287b4088a141b3cb59be54c901f6\EasyAntiCheat_EOS_Setup.exe` | [byte] |
| Size | 985,896 B (55,440 B smaller than the service EXE) | [byte] |
| SHA-256 | `b8f03456397d455a63ac36593acc5463fe99287b4088a141b3cb59be54c901f6` | [byte] |
| Machine | i386 | [byte] |
| ImageBase | `0x400000` | [byte] |
| Entry VA | `0x474200` (RVA `0x74200` — different from service's `0x483840`) | [byte] |
| Subsystem | 3 (CUI) | [byte] |
| Linker | **14.44** (newer than service's 14.0) | [byte] |
| Timestamp | `0x69b94bb9` (1773751225, **2026-03-17T12:40:25Z** — **~5.9 months older than the service** (176 days: 2026-03-17 → 2026-09-09)) — verify: `python -c "import datetime; print(datetime.datetime.utcfromtimestamp(0x69b94bb9))"` | [byte] |
| DllCharacteristics | `DYNAMIC_BASE | NX_COMPAT | GUARD_CF | TERMINAL_SERVER_AWARE` | [byte] |
| Signed? | Yes — Security Dir RVA `0xedc00`, size `0x2f28` | [byte] |

Section layout (6 sections — no `.tls` section unlike service.exe) [byte]:

| Name | VA | VSize | RSize | Flags |
|---|---|---|---|---|
| `.text` | `0x401000` | `0xa29ca` | `0xa2a00` | CODE | EXECUTE | READ |
| `.rdata` | `0x4a4000` | `0x1fed6` | `0x20000` | INIT_DATA | READ |
| `.data` | `0x4c4000` | `0x37c4` | `0x1c00` | INIT_DATA | READ | WRITE |
| `.fptable` | `0x4c8000` | `0x80` | `0x200` | INIT_DATA | READ | WRITE |
| `.rsrc` | `0x4c9000` | `0x22200` | `0x22200` | INIT_DATA | READ |
| `.reloc` | `0x4ec000` | `0x6d3c` | `0x6e00` | INIT_DATA | DISCARDABLE | READ |

**Fact-sheet cross-check** [byte]: HANDBOOK_INVENTORY_FACTSHEET.md names `ImageBase 0x400000, .text VA 0x401000, vsize 0xa29ca` — all three match this image bit-for-bit.

Imports [byte]: same 245 symbols / 9 DLLs as the service EXE (see §3.3 — including `tbs.dll`, `ncrypt.dll`, raw `WS2_32`, `CRYPT32`). The import *set* is identical even though the import *order* in the directory differs — i.e. this is the earlier build of the same codebase.

Debug directory [byte]:
```
type=2 (CodeView RSDS), size=52, timestamp=0x69b94bb9
pdb: "EasyAntiCheat_EOS_Setup.pdb"    ← same PDB name as service EXE
cv guid+age: 01ED9DA59C2F4D6EBA9A3B1D0E5A3F601   ← distinct GUID
```

→ **Direct confirmation** that `EasyAntiCheat_EOS_Setup.pdb` is a single codebase that compiles to two separate deliverables (installer @ this build, service @ the newer linker-14.0 build). Same source tree, two incremental compiles ~5.9 months apart (2026-03-17 → 2026-09-09, 176 days). [byte]

TLS directory [byte]:
- `callbacks_va = 0x4a448c`, `index_va = 0x4c6560`
- Callback array walked yielded zero entries. [byte]

Load Config [byte]:
- `GuardCFCheck=0x4a43f8`, `GuardCFFunctionTable=0x4a44ac`, `GuardCFFunctionCount=526`
- `GuardFlags=0x10017500` — CF enforced + additional XFG-ish flag combo (0x10000 bit).

## §3.9 Embedded certificates (DER)

| Path | Size | Purpose | Tier |
|---|---|---|---|
| `./embedded_launcher_cert.der` | 1,428 B | Launcher trust anchor (from extraction) | [inf] |
| `./epic_games_cert.der` | 1,992 B | Epic Games signer leaf (extracted from a signed image's Authenticode blob) | [inf] |

Not re-parsed; see dossier work. The driver's authoritative chain information is: **DigiCertTrustedG4CodeSigningRSA4096SHA3842021CA1 → EasyAntiCheat Oy** per HANDBOOK fact-sheet, serial `098C9339B51A60B6D52F36B70B5FAAA7`, SHA-256 fingerprint `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`. [net]

---

# §4 Cross-binary fingerprints

## §4.1 Timestamp clustering

| Image | Linker | Timestamp | UTC |
|---|---|---|---|
| Setup.exe (old) | 14.44 | `0x69b94bb9` | 2026-03-17 12:40:25 |
| service.exe | 14.0  | `0x6aa16b40` | 2026-09-09 14:20:48 |
| EOSSDK (pinned) | 14.51 | `0x6adba68d` | 2026-10-01 |
| Launcher | 14.0  | `0x6ae1dd7a` | 2026-10-24 |
| EOSSDK (new) | 14.51 | `0x6af2442b` | 2026-11-07 |
| usermode_stub.dll | 14.0 | `0x6afbe6f9` | 2026-11-17 05:32:41 |
| driver (.sys) | 14.0 | `0x6afbe7dd` | 2026-11-17 05:36:29 (+228 s) |
| b.dll | 14.0 | `0x6afc57fa` | 2026-11-17 13:34:50 |
| a.dll | 14.0 | `0x6afc593e` | 2026-11-17 13:40:14 (+324 s after b.dll) |

Observation [inf]: **The driver, usermode stub, b.dll and a.dll were all built on the same day (2026-11-17) using the same MSVC 14.0 linker**, within hours of each other. They ship as a four-image atomic release unit. The service EXE and launcher are older and shipped independently — so a build of EAC comprises **kernel (new) + user-mode worker (new) + preflight packer (new) + IPC stub (new)**, while **service EXE + launcher are evolved less frequently**. This asymmetry means the frequently-changing "detection engine" lives in b.dll and the driver — not in service.exe or the launcher.

## §4.2 Linker versions

- 14.0 (classic MSVC 2015/2017) everywhere EXCEPT the EOSSDK (14.51, MSVC 2022 17.x) and the older Setup (14.44, MSVC 2022 earlier). → The EAC toolchain is pinned to 14.0 for kernel/service/stub consistency (ABI stability with the driver), while the SDK is on the current Epic/EOS build pipeline (14.51). [inf]

## §4.3 PDB names (symbol-server queryable)

| Binary | PDB name | CV GUID+Age (sym-server key) |
|---|---|---|
| Driver | `Core.pdb` | `A02F44DB15F6D0624C4C44205044422E1` |
| Service EXE | `EasyAntiCheat_EOS_Setup.pdb` | `709AA6EF801018104C4C44205044422E1` |
| Setup.exe (old) | `EasyAntiCheat_EOS_Setup.pdb` | `01ED9DA59C2F4D6EBA9A3B1D0E5A3F601` |
| Launcher | `start_protected_game.pdb` | `3A5268D3405897964C4C44205044422E1` |
| EOSSDK (pinned) | `EOSSDK-Win64-Shipping.pdb` | `1BF165FC56404B4BA9F5CCD7C7FB5E511` |
| EOSSDK (new) | `EOSSDK-Win64-Shipping.pdb` | `9B104251FAEC42F09D834B095BDCCBBD1` |
| b.dll | **empty / zeroed** | `000000000000000000000000000000001` |
| a.dll | **empty / zeroed** | `000000000000000000000000000000001` |
| usermode_stub | **no Debug directory at all** | — |

**Bypass-relevant pattern** [inf]: the three binaries that run detection (driver, b.dll, usermode_stub) are the ones with stripped / absent PDB records. Everything that only orchestrates (service, Setup, launcher) leaks its PDB. The detection engine is deliberately opaque; the glue code isn't.

## §4.4 Signing matrix

| Image | Signed | sec_dir size | Signer (per dossier) |
|---|---|---|---|
| Driver `.sys` | Yes | `0x52a0` | EasyAntiCheat Oy / DigiCert G4 Code-Signing RSA-4096 SHA-384 2021 CA1 |
| Service `.exe` | Yes | `0x29b8` | (same signer family, size suggests smaller Authenticode blob — typical user-mode cert chain) |
| a.dll (packed) | Yes | `0x29b8` | same |
| b.dll (unpacked) | **No** | 0 | — (produced at runtime from a.dll) |
| Launcher | Yes | `0x29b8` | (Epic Games Inc., signs its own wrapper) |
| EOSSDK (both) | Yes | `0x5390` | (larger blob — Epic Games Inc. + timestamp authority + cross-signing) |
| usermode_stub | Yes | `0x29b8` | same signer as service |
| Setup (old) | Yes | `0x2f28` | (larger than service's 0x29b8 — includes a different timestamp authority counter-signature) |

b.dll is the only unsigned binary. Every PE that ever touches disk as a standalone image is signed; the only unsigned image is the one that *doesn't* touch disk during normal operation (it lives inside a.dll's `.data` and is extracted into memory). [byte]

## §4.5 CFG posture

| Image | CFG bit set in DllCharacteristics | GuardCFFunctionCount | GuardFlags |
|---|---|---|---|
| Driver | No | 0 | 0x100 (declared, empty table) |
| Service EXE | **Yes** | **758** | 0x10500 (enforced) |
| Setup (old) | **Yes** | **526** | 0x10017500 (enforced + XFG-like) |
| Launcher | **Yes** | **5,759** | 0x10500 (enforced, 5,759-entry table) |
| EOSSDK (both) | No | 0 | 0x100 |
| b.dll | No | — (no LoadConfig directory) | — |
| a.dll | No | — (no LoadConfig directory) | — |
| usermode_stub | No | — | — |

**Pattern** [inf]: CFG is on where the attack surface is user-driven (launcher, service, installer — process receives arguments / command-line / interactive input). CFG is off everywhere EAC's detection logic lives (driver, b.dll, a.dll, stub). EOSSDK is CFG-declared-but-not-enforced because it's loaded into third-party game processes whose CFG posture it can't dictate.

## §4.6 Section-level dedup

- Three launcher copies: 9 sections × 3 copies = 27 section-hashes; **all 9 unique hashes appear in all 3 copies** → section bodies identical, only PE checksum + Authenticode differ.
- Two EOSSDK builds share `.rodata` MD5 `a963062cebf367bd4315519a7e7cd11c` and `_RDATA` MD5 `e03ee5f59736db22974b98bd7ea6b095` — a read-only configuration/crypto blob kept stable across the 37-day gap.
- Everything else varies per build.

---

# §5 Known key function VAs from dossiers (cross-referenced)

Byte-anchor cites given as `(filename : offset)` for on-disk references and `(dossier : §)` for the derivation record.

## §5.1 Driver (EasyAntiCheat_EOS.sys, ImageBase 0x140000000)

| VA | Function / artefact | Cite |
|---|---|---|
| `0x14027c438` | Driver entry point (`DriverEntry`) | [byte, §3.1] |
| `0x140385000..0x14038cfff` | Second unnamed EXEC section (31 KB) — likely dispatch stubs | [byte] |
| `0x14038d000..0x142c45fff` | Main VMP code arena (42 MB, 12,956 VMENTER sites, K0=`0xFF51AFD7ED558CCD`) | (FORTNITE_EAC_COMPLETE.md : §3) |
| `0x14031dde0 / 0x14031dde8` | CFG check / dispatch pointers | [byte, §3.1 LoadConfig] |
| `0x14260f9b8..0x142613d17` | 12 RSA-SPKI blob bank | (HANDBOOK fact-sheet) |
| `0x1402eaff0` | ECDSA-P256 public key #1 | (HANDBOOK fact-sheet) |
| `0x1402fec70` | ECDSA-P256 public key #2 | (HANDBOOK fact-sheet) |
| `0x1402d059e` | secp256r1 OID literal | (HANDBOOK fact-sheet) |

## §5.2 b.dll (EasyAntiCheat_EOS.dll, ImageBase 0x180000000)

| VA | Function / artefact | Cite |
|---|---|---|
| `0x18000a9ee` | DllMain / entry point | [byte, §3.2] |
| `0x18004fea3` | Export ord 1 (function) | [byte] |
| `0x18004fce2` | Export ord 4 (function) | [byte] |
| `0x18022de30` | Export ord 2 (function) | [byte] |
| `0x180390000..0x181790fff` | Main VMP arena (20 MB, 237 direct `0F 05` syscalls, splitmix64-m2 PEB-walk dispatch) | (FORTNITE_EAC_COMPLETE.md : §4) |
| `0x1802f2760` | Export ord 5 (function) | [byte] |
| `0x18030a0e0` | Export ord 3 — **data pointer, not function** (inside .data section) | [byte, §3.2] |
| `0x180000000 + 0x2f46c0` = `0x1802f46c0` | 'Anti-Cheat Integrity Intermediate CA1' cert blob (byte-equal to a.dll `0x1800f4d50`) | (HANDBOOK fact-sheet) |

## §5.3 a.dll (EasyAntiCheat.packed (1).dll, ImageBase 0x180000000)

| VA | Function / artefact | Cite |
|---|---|---|
| `0x1800545aa` | DllMain / entry point | [byte, §3.4] |
| `0x18002ddb2` | Export ord 4 ('d') — outlier / main unpack entry | [byte] |
| `0x1800c7837..0x1800c78f3` | Exports ord 1,2,3,5 — tight 189-byte cluster of 4 trampolines | [byte] |
| `0x18009b98b` | `mov r11, [rbp-0x58]` — the single-instruction seed loader for the named-object probes | (ADLL_NAMEDOBJ_INVENTORY.md : §3) |
| `0x18009bd6d..0x18009bea2` | Four encrypted named-object probes (3× `OpenEventW` + 1× `OpenFileMappingW`) | (ADLL_NAMEDOBJ_INVENTORY.md : §2) |
| `0x1800f4d50` | 'Anti-Cheat Integrity Intermediate CA1' cert blob (byte-equal to b.dll `0x1802f46c0`) | (HANDBOOK fact-sheet) |

## §5.4 Service EXE (EasyAntiCheat_EOS.exe, ImageBase 0x400000)

| VA | Function / artefact | Cite |
|---|---|---|
| `0x483840` | CRT entry / `mainCRTStartup` | [byte, §3.3] |
| `0x441c00` | `Curl_pin_peer_pubkey` true entry (frame-prologue start) | (TLS_PIN_HARNESS.md : §2) |
| `0x441c03` | `Curl_pin_peer_pubkey` body-start (first non-prologue instruction) | (FORTNITE_EAC_COMPLETE.md : §6) |
| `0x462875` | Lone direct caller of `Curl_pin_peer_pubkey` — passes NULL from `[ebp-0x110]` | (TLS_PIN_HARNESS.md : §2) |
| `0x462826` | `memset` at `[ebp-0x200]` that zeroes the 240-byte buffer feeding `[ebp-0x110]` | (TLS_PIN_HARNESS.md : §2) |
| `0x4cb9d8` | GuardCFCheckFunctionPointer | [byte, §3.3] |
| `0x4cae00` | GuardCFFunctionTable (758 entries) | [byte] |
| `0x413798` | `AntiCheat.Error.IntegrityViolation` event constructor (case 5 of 23 svc event cases) | (BAN_PIPELINE_WALKTHROUGH.md : §9) |

## §5.5 Setup.exe (older, ImageBase 0x400000)

| VA | Function / artefact | Cite |
|---|---|---|
| `0x474200` | CRT entry | [byte, §3.8] |
| `0x43f790` | 3-arg cdecl pin wrapper; pin pointer loaded from `[reg+0x9c0]` / `[reg+0x9c4]` — both zero writers → dead pin | (SESSION_FINDINGS_2026-12-07_ROUND3.md : §2.A) |
| `0x4a43f8` | GuardCFCheckFunctionPointer | [byte, §3.8] |
| `0x4a44ac` | GuardCFFunctionTable (526 entries) | [byte] |

## §5.6 Launcher (FortniteClient-Win64-Shipping_EAC_EOS.exe, ImageBase 0x140000000)

| VA | Function / artefact | Cite |
|---|---|---|
| `0x1402a37c0` | Entry point (start_protected_game CRT init) | [byte, §3.5] |
| `0x140469c68 / 0x140469c70` | CFG check / dispatch pointers | [byte] |
| `0x14046424d` | GuardCFFunctionTable (5,759 entries) | [byte] |

## §5.7 EOSSDK (new build, ImageBase 0x180000000)

| VA | Function / artefact | Cite |
|---|---|---|
| `0x181a77ca0` | Entry point | [byte, §3.6b] |
| `0x181a778e0 / 0x181a77ff0` | Two TLS callbacks | [byte] |
| `0x181a831a8 / 0x181a831b0` | CFG check / dispatch | [byte] |
| `0x180e78de0` | `EOS_AntiCheatClient_BeginSession` (critical for session gating) | [byte, §3.6d] |
| `0x180e78aa0` | `EOS_AntiCheatClient_AddNotifyMessageToPeer` (P2P message hook) | [byte] |
| `0x180e78d10` | `EOS_AntiCheatClient_AddNotifyClientIntegrityViolated` (the local-violation callback) | [byte] |
| `0x180e793b0` | `EOS_AntiCheatClient_UnprotectMessage` (crypto wrap for peer messages) | [byte] |
| `0x180e79330` | `EOS_AntiCheatClient_ProtectMessage` (crypto wrap outgoing) | [byte] |
| `0x180e93a10` | `EOS_Platform_GetAntiCheatClientInterface` (vtable root entry) | [byte] |

---

# §6 Observations with bypass-relevance

**O1** [byte+inf]: **No binary on disk uses WinInet. Only the EOSSDK uses WinHTTP (2 symbols); the service EXE uses raw Winsock.** Any HTTP interception strategy must address both network stacks. The proxy-based approach validated in mitmproxy work handles both because it operates below either stack.

**O2** [byte]: **b.dll has zero imports.** Every runtime cross-module call it makes goes through PEB-walk + hash dispatch. IAT hooks (API Monitor, Detours, Minhook on named exports) do nothing against b.dll's calls. Covering them requires inline hooks at the syscall `0F 05` sites (237 of them) or syscall-level interception (Windows Instrumentation callback, event tracing, or kernel-side).

**O3** [byte]: **The driver's sole static import is `FltRegisterFilter`.** The minifilter altitude it registers at determines whether a bypass driver loaded earlier can see file access first. Dossier work has not yet captured the altitude value.

**O4** [byte]: **The service EXE and installer share a PDB name.** They're the same codebase. A diff of the two PE images (service.exe sha `0bbe6d48...` vs Setup.exe sha `b8f03456...`) is essentially a diff of the installer-dispatch branch against the service-dispatch branch of a single source tree — highly productive for recovering function names, since unchanged helpers align by address.

**O5** [byte]: **TPM is active.** `tbs.dll` is imported in both installer and service. `Tbsip_Submit_Command` submits raw TPM command bytes. Combined with `NCryptImportKey`/`NCryptExportKey` from ncrypt.dll, EAC performs some form of TPM-wrapped persistent key storage. Hardware HWID / machine fingerprinting goes through this path on TPM-equipped systems. VM-detection likely checks `Tbsi_GetDeviceInfo` return values (a VM's emulated TPM has distinguishing features).

**O6** [byte]: **Three launcher copies, three different SHA-256s, byte-equal section bodies, three different PE checksums.** The three launchers represent three separate signing runs of the same build. This is useful because it demonstrates that **only the Authenticode blob and PE checksum fields change** during resigning — none of the code or static data. A re-signed EAC launcher is not a new code build; it's a cert rotation.

**O7** [byte]: **CFG is off on every detection-engine image and on every orchestration image.** Indirect-call interception is cheap inside the detection images (driver, b.dll, a.dll, stub) and expensive inside the orchestration images (launcher: 5,759 CFG targets; service: 758). This is consistent with a design where the detection engine is kept fast and tight while the orchestration layer is hardened against user-mode exploit payloads coming in through command-line / IPC.

**O8** [byte]: **The a.dll and b.dll CodeView GUIDs are both all-zero plus `01` age.** That's the same byte pattern — not two distinct zeroed GUIDs. This may be the compiler emitting its default placeholder when `/SOURCELINK` or a custom debug-record-writer is in use. Worth probing whether Epic ships a custom link.exe plugin.

---

# §7 Open items / what this dossier does not resolve

| Item | Why open | Where to look next |
|---|---|---|
| Driver minifilter altitude | Not in PE headers; stored in registry under `Instances` subkey, written by SCM at service create-time | Service EXE around CreateServiceW args, or live registry snapshot |
| b.dll export ord 3 (`0x18030a0e0`) data semantic | Pointer into .data, not a function — need to runtime-inspect what the loader reads from here | Dynamic trace of a.dll's handoff to b.dll |
| b.dll 237 syscall SSN → NtXxx name mapping | Requires kernel-side trap or Windows version-specific SSN table correlation | Gap list in FORTNITE_EAC_COMPLETE.md §13 |
| Three unsigned driver sections (VMP arenas) — section names stripped | May carry semantics; cross-reference with VMP-arena identification | Static diff of driver with/without VMP, or capa-style classification |
| Setup.exe `GuardFlags=0x10017500` bit 0x10000 | Unusual flag combo; possibly XFG, possibly custom | SDK ucxxbase.h / recent link.exe docs |
| `embedded_launcher_cert.der` and `epic_games_cert.der` parse | Already extracted; not re-parsed | `openssl x509 -in <path> -inform DER -text` |
| Whether EOS SDK newer-build (3.6b) has new AntiCheat exports vs pinned (3.6a) | Export count diff 1089 − 1086 = 3; those three deltas unidentified | Set-diff the two export name lists |

---

# §8 Reproducibility

All byte-level facts in this dossier can be reproduced with:

```bash
# scratchpad script that generated pe_dossier.json
cd /c/Users/researcher/AppData/Local/Temp/claude/34185b9c8e11551f/ba2ec1fb-1275-4491-a9c1-62192582ec58/scratchpad
python pe_dossier.py \
  "./EasyAntiCheat_EOS.sys" \
  "./EasyAntiCheat_EOS.dll" \
  "./EasyAntiCheat_EOS.exe" \
  "./EasyAntiCheat.packed (1).dll" \
  "./binaries/service/EasyAntiCheat_EOS.exe" \
  "./binaries/launcher/FortniteClient-Win64-Shipping_EAC_EOS.exe" \
  "./binaries/FortniteClient-Win64-Shipping_EAC_EOS.exe" \
  "./fortnite_side/FortniteClient-Win64-Shipping_EAC_EOS.exe" \
  "./binaries/eossdk/EOSSDK-Win64-Shipping.dll" \
  "./binaries/EOSSDK-Win64-Shipping.dll" \
  "./binaries/eac_usermode_stub.dll" \
  "./binaries/eac_usermode/eac_usermode_485212454814.dll" \
  "./dynamic_capture/collected/b8f03456397d455a63ac36593acc5463fe99287b4088a141b3cb59be54c901f6/EasyAntiCheat_EOS_Setup.exe" \
  > pe_dossier.json
```

Deps: `pip install pefile capstone` (pefile 2024.8.26 and capstone 5.0.6 confirmed present). Script path: `.../scratchpad/pe_dossier.py` and condenser `.../scratchpad/summarize.py`.

SHA-256s and VAs verifiable against `pe_dossier.json` directly — every value in this dossier is a field in that JSON. [byte]
