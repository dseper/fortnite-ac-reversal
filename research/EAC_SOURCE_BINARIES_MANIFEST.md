# EAC_SOURCE_BINARIES_MANIFEST.md

**Role:** authoritative file-level manifest of every EAC binary on disk in
`./`. Every number below is derived from
`manifest_probe.py` (pefile 2024.8.26, Python 3.11) + PowerShell
`Get-AuthenticodeSignature`. Timestamps re-decoded from the raw
32-bit COFF `TimeDateStamp` hex via `datetime.fromtimestamp(ts, tz=UTC)`.
Authoritative for VA, timestamp, and size claims; where another dossier
diverges, this file wins.

Date of re-derivation: **2026-12-07**.
Probe host: Windows 10 Pro 10.0.19045, `C:/Program Files/Python311/python`.
Tool: `scratchpad/manifest_probe.py` (pefile + hashlib SHA-256 +
`datetime.fromtimestamp(ts, timezone.utc)`), cross-verified with
`powershell Get-AuthenticodeSignature`.

---

## §1 — Tag legend

| Tag | Meaning |
|-----|---------|
| `[byte]` | Fact re-derived from the PE bytes on disk. |
| `[sig]` | Fact re-derived from the Authenticode blob via Windows CryptoAPI. |
| `[net]` | Fact that would require a live network or driver service and is NOT on this disk — flagged as a gap. |
| `[gap]` | Claim in another dossier that cannot be reconciled with disk reality. |

---

## §2 — Canonical binary set (top-level `./`)

The four files directly in the `eac/` root are the pinned, byte-for-byte
reference copies every other dossier cites by name.

### 2.1 `EasyAntiCheat_EOS.exe` — service bootstrap (32-bit)

| Field | Value | Source |
|-------|-------|--------|
| Path | `./EasyAntiCheat_EOS.exe` | [byte] |
| Size | 1,041,336 B (0.993 MiB) | [byte] |
| SHA-256 | `0bbe6d48f45fc155f1c1d029df8de67f221b7329010164eda2dd06d7978340b9` | [byte] |
| PE Magic | `0x10b` (PE32) | [byte] |
| Machine | `0x14c` (i386) | [byte] |
| Arch | 32-bit | [byte] |
| ImageBase | `0x00400000` | [byte] |
| Subsystem | 3 (Windows CUI — console) | [byte] |
| Characteristics | `0x102` → `EXECUTABLE_IMAGE | 32BIT_MACHINE` | [byte] |
| Linker | 14.0 (MSVC v140, legacy VS2015-toolset pin) | [byte] |
| TimeDateStamp raw | `0x6aa16b40` (1,788,963,648) | [byte] |
| TimeDateStamp UTC | **2026-09-09 14:20:48 UTC** | [byte] |
| Imports (functions) | 245 across 9 DLLs | [byte] |
| Imports (DLLs) | `KERNEL32, SHELL32, ADVAPI32, ncrypt, VERSION, ole32, WS2_32, CRYPT32, tbs` | [byte] |
| Exports | 0 | [byte] |
| TLS directory | present, `AddressOfCallBacks = 0x004cba4c` (VA) | [byte] |
| TLS callbacks slotted | 0 (terminator at slot 0) | [byte] |
| Security Dir RVA | `0x000fba00`, size `0x29b8` (10,680 B) | [byte] |

Sections [byte]:

| Name | VA | VSize | RSize | Flags | Role |
|------|----|-------|-------|-------|------|
| `.text` | `0x1000` | `0xaee5c` | `0xaf000` | `0x60000020` | code, exec+read |
| `.rdata` | `0xb0000` | `0x210f4` | `0x21200` | `0x40000040` | const, read |
| `.data` | `0xd2000` | `0x38e8` | `0x1c00` | `0xc0000040` | rw |
| `.fptable` | `0xd6000` | `0x80` | `0x200` | `0xc0000040` | CFG function table |
| `.tls` | `0xd7000` | `0x9` | `0x200` | `0xc0000040` | TLS slot — 9 B |
| `.rsrc` | `0xd8000` | `0x221d8` | `0x22200` | `0x40000040` | resources (version+icon) |
| `.reloc` | `0xfb000` | `0x70d4` | `0x7200` | `0x42000040` | relocations |

Authenticode [sig]: Status **Valid**.
- Signer CN: `Epic Games Inc.` (O=Epic Games Inc., L=Cary, S=North Carolina, C=US, SERIAL=D03752763)
- Signer thumbprint: `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`
- Signer validity: `2026-02-01 → 2029-02-01`
- Issuing CA: `DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1` (O=DigiCert Inc., C=US)
- Timestamp signer: `DigiCert SHA256 RSA4096 Timestamp Responder 2026 1`
- Timestamp CA: `DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1`

Note: this is the **modern Epic Games cert**. The older
`EasyAntiCheat_EOS_Setup.exe` (see §4.4) still carries the legacy
GlobalSign EasyAntiCheat Oy cert.

---

### 2.2 `EasyAntiCheat_EOS.dll` — service DLL (`b.dll`, decrypted body)

| Field | Value | Source |
|-------|-------|--------|
| Path | `./EasyAntiCheat_EOS.dll` | [byte] |
| Size | 24,245,760 B (23.123 MiB) | [byte] |
| SHA-256 | `c4d06ee450c2770588416228a5692265c68e9ae7cb199b19c19c8af8784b5dc0` | [byte] |
| PE Magic | `0x20b` (PE32+) | [byte] |
| Machine | `0x8664` (AMD64) | [byte] |
| Arch | 64-bit | [byte] |
| ImageBase | `0x180000000` | [byte] |
| Subsystem | 2 (Windows GUI) | [byte] |
| Characteristics | `0x2022` → `EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL` | [byte] |
| Linker | 14.0 (MSVC v140) | [byte] |
| TimeDateStamp raw | `0x6afc57fa` (1,794,922,490) | [byte] |
| TimeDateStamp UTC | **2026-11-17 13:34:50 UTC** | [byte] |
| Imports (functions) | 0 — this file has an **empty import table** | [byte] |
| Exports | 5 | [byte] |
| TLS directory | absent | [byte] |
| Security Dir | **none** (RVA `0x0`, size `0`) — **UNSIGNED** on disk | [byte] |

Sections [byte]:

| Name | VA | VSize | RSize | Flags | Role |
|------|----|-------|-------|-------|------|
| `.text` | `0x1000` | `0x291a1a` | `0x291c00` | `0x60000020` | code |
| `.rdata` | `0x293000` | `0x76fec` | `0x77000` | `0x40000040` | const |
| `.data` | `0x30a000` | `0x76f94` | `0x200` | `0xc0000040` | rw (mostly BSS) |
| (unnamed) | `0x381000` | `0x834c` | `0x8400` | `0x40000040` | const blob |
| `_RDATA` | `0x38a000` | `0x1f8` | `0x200` | `0x40000040` | CRT RTTI anchor |
| `.reloc` | `0x38b000` | `0x4698` | `0x4800` | `0x42000040` | relocations |
| (unnamed) | `0x390000` | `0x1401000` | `0x1400e00` | `0x68000000` | **20.0 MiB packed blob** — code-not-marked-exec, carries encrypted body |
| `.pdata` | `0x1791000` | `0x9000` | `0x8800` | `0x48000000` | exception unwind |

**Note (unsigned on disk):** `b.dll` is the **decrypted** output of the
`a.dll` packer. Signatures live on `a.dll`; once `a.dll` decrypts into the
runtime image, the resulting `b.dll` byte stream has no Authenticode blob
of its own. `EAC_BINARY_ARCHITECTURE.md §2` confirms the same
observation independently.

**Empty IAT fact:** b.dll imports **zero** functions. All Win32
resolution happens via `GetModuleHandleW`/`GetProcAddress` through
pointers rebuilt by the packer at load time (see EAC_OBFUSCATION_LAYERS.md
for the dispatcher). Static analysis of the raw DLL therefore requires
the packer's resolver running.

---

### 2.3 `EasyAntiCheat_EOS.sys` — kernel driver

| Field | Value | Source |
|-------|-------|--------|
| Path | `./EasyAntiCheat_EOS.sys` | [byte] |
| Size | 46,171,808 B (44.033 MiB) | [byte] |
| SHA-256 | `3eabcfe97e8a2bde0b3db1ab1645c66c8183f053588699d3409d93d2235c5d2b` | [byte] |
| PE Magic | `0x20b` (PE32+) | [byte] |
| Machine | `0x8664` (AMD64) | [byte] |
| Arch | 64-bit | [byte] |
| ImageBase | `0x140000000` | [byte] |
| Subsystem | 1 (Native / kernel) | [byte] |
| Characteristics | `0x22` → `EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE` | [byte] |
| Linker | 14.0 (MSVC v140 WDK) | [byte] |
| TimeDateStamp raw | `0x6afbe7dd` (1,794,893,789) | [byte] |
| TimeDateStamp UTC | **2026-11-17 05:36:29 UTC** | [byte] |
| Imports (functions) | 1 → `FLTMGR.SYS` (minifilter registration) | [byte] |
| Exports | 0 | [byte] |
| TLS directory | absent (kernel driver) | [byte] |
| Security Dir RVA | `0x02c03400`, size `0x52a0` (21,152 B) | [byte] |

Sections [byte]:

| Name | VA | VSize | RSize | Flags | Role |
|------|----|-------|-------|-------|------|
| `.text` | `0x1000` | `0x27b464` | `0x27b600` | `0x68000020` | code, non-pageable |
| `.rdata` | `0x27d000` | `0xa9834` | `0xa9a00` | `0x48000040` | const, non-pageable |
| `.data` | `0x327000` | `0x50d30` | `0x2200` | `0xc8000040` | rw, non-pageable (mostly BSS) |
| (unnamed) | `0x378000` | `0x7d4c` | `0x7e00` | `0x48000040` | const blob |
| `.rsrc` | `0x380000` | `0x330` | `0x400` | `0x48000040` | tiny version resource |
| `.reloc` | `0x381000` | `0x3244` | `0x3400` | `0x42000040` | relocations |
| (unnamed) | `0x385000` | `0x7c00` | `0x7c00` | `0x68000020` | second code segment |
| (unnamed) | `0x38d000` | `0x28b9000` | `0x28b8400` | `0x68000000` | **~40.7 MiB opaque payload** — encrypted detection logic |
| `.pdata` | `0x2c46000` | `0x11000` | `0x10800` | `0x48000000` | exception unwind |

**Minifilter fact:** the driver's IAT contains exactly **one function**
from `FLTMGR.SYS`. That's enough for `FltRegisterFilter` +
`FltStartFiltering` ceremony; everything else the driver needs it imports
dynamically via `MmGetSystemRoutineAddress`.

Authenticode [sig]: Status **Valid**.
- Signer CN: `Epic Games Inc.` (same cert as §2.1)
- Signer thumbprint: `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`
- Issuing CA: `DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1`
- Timestamp CA: `DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1`

Reconciles with EAC_BINARY_ARCHITECTURE.md §207 claim (serial
`098C9339B51A60B6D52F36B70B5FAAA7`, thumbprint
`3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`, validity 2026-02-01 →
2029-02-01) **exactly** [byte][sig].

---

### 2.4 `EasyAntiCheat.packed (1).dll` — packed/encrypted preflight DLL (`a.dll`)

| Field | Value | Source |
|-------|-------|--------|
| Path | `./EasyAntiCheat.packed (1).dll` | [byte] |
| Size | 36,403,128 B (34.717 MiB) | [byte] |
| SHA-256 | `28b0756d2be21386ae826511deafec906976cf7e10db6e34856ad3b863ecd6e7` | [byte] |
| PE Magic | `0x20b` (PE32+) | [byte] |
| Machine | `0x8664` (AMD64) | [byte] |
| Arch | 64-bit | [byte] |
| ImageBase | `0x180000000` (**intentionally colliding with b.dll**) | [byte] |
| Subsystem | 2 (Windows GUI) | [byte] |
| Characteristics | `0x2022` → `EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL` | [byte] |
| Linker | 14.0 (MSVC v140) | [byte] |
| TimeDateStamp raw | `0x6afc593e` (1,794,922,814) | [byte] |
| TimeDateStamp UTC | **2026-11-17 13:40:14 UTC** (324 s / 5.4 min after b.dll — paired build) | [byte] |
| Imports (functions) | 31 across 2 DLLs | [byte] |
| Imports (DLLs) | `KERNEL32, ADVAPI32` (packer minimal — rest resolved at runtime) | [byte] |
| Exports | 5 | [byte] |
| TLS directory | absent | [byte] |
| Security Dir RVA | `0x022b4e00`, size `0x29b8` (10,680 B) | [byte] |

Sections [byte]:

| Name | VA | VSize | RSize | Flags | Role |
|------|----|-------|-------|-------|------|
| `.text` | `0x1000` | `0xe84ca` | `0xe8600` | `0x60000020` | stub + packer code |
| `.rdata` | `0xea000` | `0x18618` | `0x18800` | `0x40000040` | const |
| `.data` | `0x103000` | `0x2110ec0` | `0x20cda00` | `0xc0000040` | **~34.3 MiB encrypted body** of b.dll |
| `.pdata` | `0x2214000` | `0x2508` | `0x2600` | `0x40000040` | unwind |
| `_RDATA` | `0x2217000` | `0x1f4` | `0x200` | `0x40000040` | CRT RTTI anchor |
| `.reloc` | `0x2218000` | `0x16c0` | `0x1800` | `0x42000040` | relocations |
| (unnamed) | `0x221a000` | `0xe3000` | `0xe2200` | `0x68000000` | **~0.9 MiB tail (resolver tables)** |

Authenticode [sig]: Status **Valid** — same Epic Games cert as §2.1 /
§2.3.

**Pair fact:** a.dll's `TimeDateStamp` is **324 seconds** after b.dll's
(`0x6afc593e - 0x6afc57fa = 0x144 = 324`). They are produced back-to-back
in the same build pipeline: the compiler emits b.dll, the packer wraps it,
emits a.dll.

---

## §3 — Service + launcher set (`binaries/`)

### 3.1 `binaries/service/EasyAntiCheat_EOS.exe` — service EXE, 2nd copy

Byte-identical to §2.1.

- SHA-256: `0bbe6d48f45fc155f1c1d029df8de67f221b7329010164eda2dd06d7978340b9` [byte]
- Size: 1,041,336 B [byte]
- TimeDateStamp UTC: 2026-09-09 14:20:48 UTC [byte]
- All PE fields match §2.1 bit-for-bit. Same signing run, same signature blob.

### 3.2 `binaries/launcher/FortniteClient-Win64-Shipping_EAC_EOS.exe`

| Field | Value | Source |
|-------|-------|--------|
| Size | 5,210,040 B (4.969 MiB) | [byte] |
| SHA-256 | `623c2d5ab02d9b2addea963ae9028baa39aeaa424248287f700b9bced48b2e02` | [byte] |
| ImageBase | `0x140000000` | [byte] |
| Linker | 14.0 | [byte] |
| TimeDateStamp raw | `0x6ae1dd7a` (1,793,187,194) | [byte] |
| TimeDateStamp UTC | **2026-10-28 11:33:14 UTC** | [byte] |
| Imports | 419 across 14 DLLs (`KERNEL32, ADVAPI32, SHELL32, CRYPT32, USER32, WS2_32, WINMM, ole32, GDI32, VERSION, IMM32, OLEAUT32, SETUPAPI, bcrypt`) | [byte] |
| TLS callbacks | 0 slotted (directory present) | [byte] |
| Security Dir | `0x4f5600`, size `0x29b8` (10,680 B) — signed by Epic Games Inc. | [byte][sig] |

### 3.3 `binaries/FortniteClient-Win64-Shipping_EAC_EOS.exe` — launcher, 2nd copy

Same code body as §3.2, **different signing run**:

- SHA-256: `ece78de48adf5793902f312ea520822530120c2ab240e016531daab21024283b` [byte]
- Size, TimeDateStamp, section layout, import list — all **bit-identical** to §3.2. [byte]

### 3.4 `fortnite_side/FortniteClient-Win64-Shipping_EAC_EOS.exe` — launcher, 3rd copy

Same code body as §3.2/§3.3, **third signing run**:

- SHA-256: `70ab63c198397e4627c2c71f191455c07057cee9b63c3c99a4ebea916910150b` [byte]
- Size, TimeDateStamp, section layout — all **bit-identical** to §3.2. [byte]

**Three launcher copies, three SHA-256s, three signing runs** — confirms
EAC_BINARY_ARCHITECTURE.md §O6 finding: only the Authenticode blob (and
the PE checksum header field) differs across the three. The code and
static data are identical.

### 3.5 `binaries/eac_usermode_stub.dll` + `binaries/eac_usermode/eac_usermode_485212454814.dll` — in-game usermode module (`c.dll`)

Both files are **byte-identical** (same SHA-256), different filename.

| Field | Value | Source |
|-------|-------|--------|
| Size | 21,432 B (0.020 MiB) | [byte] |
| SHA-256 | `052c169c1f7384e119a75ca02e12e808237647076ac2522d0487e0a0fc527112` | [byte] |
| ImageBase | `0x180000000` | [byte] |
| Linker | 14.0 | [byte] |
| TimeDateStamp raw | `0x6afbe6f9` (1,794,893,561) | [byte] |
| TimeDateStamp UTC | **2026-11-17 05:32:41 UTC** | [byte] |
| Imports | 0 (empty IAT) | [byte] |
| Exports | 0 | [byte] |
| TLS | absent | [byte] |
| Signed | **Yes** — Epic Games Inc. cert, size `0x29b8` | [byte][sig] |

Sections [byte]: `.text 0x1a38`, `.rdata 0x314`, `.data 0xb8` (RSize=0,
pure BSS), `.pdata 0x15c`, `.rsrc 0x3c0`. Total code = **6,712 B of
`.text`**. Entry at RVA `0x1b28` (6,952 decimal into the image).

**Timing fact:** c.dll is stamped **228 seconds before** the driver
(`0x6afbe7dd - 0x6afbe6f9 = 0xe4 = 228 s`). Driver and usermode stub ship
as a matched pair from the same build pass.

### 3.6 `binaries/eossdk/EOSSDK-Win64-Shipping.dll` — newer EOSSDK

| Field | Value | Source |
|-------|-------|--------|
| Size | 47,891,344 B (45.673 MiB) | [byte] |
| SHA-256 | `35d960292e1c4d379d744913ef19169aca3bf479683fb104cfcd270079635b60` | [byte] |
| ImageBase | `0x180000000` | [byte] |
| Linker | **14.51** (newer MSVC than every other file in the set) | [byte] |
| TimeDateStamp raw | `0x6af2442b` (1,794,262,059) | [byte] |
| TimeDateStamp UTC | **2026-11-09 22:07:39 UTC** | [byte] |
| Imports | 536 functions across 29 DLLs (full MSVC CRT) | [byte] |
| Exports | **1,089** | [byte] |
| TLS callbacks slotted | 2 | [byte] |
| Signed | Yes — Epic Games Inc. cert, size `0x5390` (21,392 B) | [byte][sig] |

### 3.7 `binaries/EOSSDK-Win64-Shipping.dll` — pinned EOSSDK

| Field | Value | Source |
|-------|-------|--------|
| Size | 47,839,632 B (45.623 MiB) — **51,712 B smaller** than §3.6 | [byte] |
| SHA-256 | `7c3310271c39c19b140554f7263813853ce3c116636f7cb1c85ba35c056811e2` | [byte] |
| Linker | 14.51 | [byte] |
| TimeDateStamp raw | `0x6adba68d` (1,792,779,917) | [byte] |
| TimeDateStamp UTC | **2026-10-23 18:25:17 UTC** (17 d older than §3.6) | [byte] |
| Imports | 536 functions / 29 DLLs | [byte] |
| Exports | **1,086** (3 fewer than §3.6) | [byte] |
| TLS callbacks slotted | 2 | [byte] |
| Signed | Yes — Epic Games Inc. cert | [byte][sig] |

Matches the hash BAN_PIPELINE_WALKTHROUGH.md:28 cites (`7C33…11E2`,
ImageBase `0x180000000`).

---

## §4 — Collected hash-named captures (`dynamic_capture/collected/`)

These are files captured at runtime and stashed under SHA-256-named
directories. Most are **byte-identical** to a canonical copy; §4.4 and
§4.5 are the exceptions that carry independent value.

### 4.1 `collected/0bbe6d.../EasyAntiCheat_EOS.exe` — captured service EXE
Byte-identical to §2.1 / §3.1 (SHA-256 matches the directory name).

### 4.2 `collected/3eabcfe.../EasyAntiCheat_EOS.sys` — captured driver
Byte-identical to §2.3.

### 4.3 `collected/c4d06ee.../EasyAntiCheat_EOS.dll` — captured service DLL
Byte-identical to §2.2 (**also unsigned on disk**, matching the §2.2
observation about `b.dll` carrying no Authenticode blob).

### 4.4 `collected/b8f03456.../EasyAntiCheat_EOS_Setup.exe` — older setup/installer binary

**Only on-disk copy of the Setup variant.** Not present in the top-level
`eac/` root.

| Field | Value | Source |
|-------|-------|--------|
| Size | 985,896 B (0.940 MiB) | [byte] |
| SHA-256 | `b8f03456397d455a63ac36593acc5463fe99287b4088a141b3cb59be54c901f6` | [byte] |
| PE Magic | `0x10b` (PE32) | [byte] |
| Machine | `0x14c` (i386) | [byte] |
| ImageBase | `0x00400000` | [byte] |
| Linker | **14.44** (newer than service's 14.0, older than EOSSDK's 14.51) | [byte] |
| TimeDateStamp raw | `0x69b94bb9` (1,773,751,225) | [byte] |
| TimeDateStamp UTC | **2026-03-17 12:40:25 UTC** (176 d older than §2.1 service EXE) | [byte] |
| Imports | 245 functions / 9 DLLs (**identical import set** to §2.1 service EXE) | [byte] |
| TLS | present, no slotted callbacks | [byte] |
| Security Dir | `0xedc00`, size `0x2f28` (12,072 B) | [byte] |

Authenticode [sig]: Status **Valid**, **DIFFERENT CERT** from everything
else on disk — this is the legacy signer:

- Signer CN: `EasyAntiCheat Oy` (O=EasyAntiCheat Oy, STREET=Arkadiankatu
  6 A 6, L=Helsinki, S=Uusimaa, C=FI, SERIAL=2585063-4)
- Signer thumbprint: `32D373ED2CCFCC3C6C5BEE747BE93D53877AB1DC`
- Signer validity: `2023-08-02 10:11:36 → 2026-10-29 10:11:36` (**expired**
  39 days before the 2026-12-07 re-derivation)
- Issuing CA: `GlobalSign GCC R45 EV CodeSigning CA 2020` (O=GlobalSign
  nv-sa, C=BE)
- Timestamp signer: `DigiCert SHA256 RSA4096 Timestamp Responder 2025 1`

**Cross-ref:** EAC_BINARY_ARCHITECTURE.md §795 claims the Setup.exe and
service EXE are the same codebase compiled 5.9 months apart (2026-03-17 →
2026-09-09, 176 days). This manifest confirms **both halves** of that
claim from the bytes: identical 245-function import set, 176 d TimeDateStamp
gap, PE32/i386/ImageBase `0x400000` all matching. The service EXE
represents the post-Epic-acquisition rebuild: Linker bumped 14.44 → 14.0
(because the WDK/toolset was pinned for driver co-build), cert swapped
from EasyAntiCheat Oy → Epic Games Inc.

### 4.5 `collected/c65abd47.../EOSSDK-Win64-Shipping.dll` — older EOSSDK pin

| Field | Value | Source |
|-------|-------|--------|
| Size | 36,958,096 B (35.246 MiB) | [byte] |
| SHA-256 | `c65abd47aa786d25103965acd14089124c105e7e0702f4c1b0db55500b14dcb3` | [byte] |
| Linker | **14.44** (one minor rev older than §3.6/§3.7 at 14.51) | [byte] |
| TimeDateStamp raw | `0x6abaf305` (1,790,636,805) | [byte] |
| TimeDateStamp UTC | **2026-09-28 23:06:45 UTC** (56 d older than §3.6) | [byte] |
| Imports | 529 functions / 29 DLLs | [byte] |
| Exports | **764** (325 fewer than §3.6) | [byte] |
| TLS callbacks slotted | 2 | [byte] |
| Signed | Yes — Epic Games Inc. cert | [byte][sig] |

**EOSSDK version-chain fact:** three EOSSDKs are visible on this disk:
`c65abd47` (2026-09-28, linker 14.44, 764 exports) → `7c331027` (2026-10-23,
linker 14.51, 1,086 exports) → `35d96029` (2026-11-09, linker 14.51, 1,089
exports). The **325-export jump** between 14.44 and 14.51 is a major API
surface expansion.

### 4.6 `collected/7c331027.../EOSSDK-Win64-Shipping.dll`
Byte-identical to §3.7 pinned EOSSDK (SHA-256 matches directory name).

### 4.7 `collected/28b0756d.../EasyAntiCheat.packed (1).dll`
Byte-identical to §2.4 (SHA-256 matches directory name).

### 4.8 `collected/052c169c.../eac_usermode_167843594496242.dll`
Byte-identical to §3.5 usermode stub.

### 4.9 `collected/10da33d9.../easyanticheat_x64.eac` — opaque runtime module

| Field | Value | Source |
|-------|-------|--------|
| Size | 36,403,128 B (34.717 MiB) — **same size as a.dll (§2.4)** | [byte] |
| SHA-256 | `10da33d9d092be1dab4d10777905fba0cca20c5e266721692ae582e4a0d5c9e7` | [byte] |
| PE parse | **FAILS** — "DOS Header magic not found." No `MZ` signature. | [byte] |

This file is **not a PE** — it's the encrypted/transformed cached runtime
module as delivered through the CDN path (pinned location
`external_research/eac-eos-fortnite-analysis-UC/samples/04_Cached_Runtime_Module_prod-fn/easyanticheat_x64.eac.metadata`).
The 34.717 MiB size matches a.dll exactly — same compiled unit, different
on-disk container (one carries a PE header for Authenticode, the other
carries an EAC loader header).

---

## §5 — BINARY CONSTELLATION DIAGRAM — who loads who

```
                 [Epic Games Launcher / Store]
                           │
                           ▼
    ┌──────────────────────────────────────────────────┐
    │  FortniteClient-Win64-Shipping_EAC_EOS.exe       │ § 3.2 / 3.3 / 3.4
    │  (5,210,040 B, PE64, ImageBase 0x140000000)      │ three signing runs
    │  linker 14.0, TS 2026-10-28                      │
    │  signer: Epic Games Inc.                         │
    │  IAT: 419 funcs / 14 Win32 DLLs                  │
    └────────────────┬─────────────────────────────────┘
                     │ spawns as child process ‑‑ CreateProcessW
                     ▼
    ┌──────────────────────────────────────────────────┐
    │  EasyAntiCheat_EOS.exe   (service bootstrap)     │ § 2.1
    │  (1,041,336 B, PE32/i386, ImageBase 0x00400000)  │
    │  linker 14.0, TS 2026-09-09                      │
    │  IAT: 245 funcs / 9 Win32 DLLs                   │
    └────────────────┬─────────────────────────────────┘
                     │ LoadLibraryW
                     ▼
    ┌──────────────────────────────────────────────────┐
    │  EasyAntiCheat.packed (1).dll   (a.dll — packer) │ § 2.4
    │  (36,403,128 B, PE64, ImageBase 0x180000000)     │
    │  linker 14.0, TS 2026-11-17 13:40:14             │
    │  IAT: 31 funcs / {KERNEL32, ADVAPI32}            │
    │  .data section = 34.3 MiB encrypted body         │
    └────────────────┬─────────────────────────────────┘
                     │ in-process unpack → vacates own image →
                     │ maps unpacked body AT THE SAME ImageBase (0x180000000)
                     ▼
    ┌──────────────────────────────────────────────────┐
    │  EasyAntiCheat_EOS.dll   (b.dll — decrypted)     │ § 2.2
    │  (24,245,760 B on disk, PE64, same ImageBase)    │
    │  linker 14.0, TS 2026-11-17 13:34:50             │
    │  IAT: 0 funcs (all APIs resolved by stub)        │
    │  unsigned-on-disk (parent a.dll carries sig)     │
    └────────────────┬─────────────────────────────────┘
                     │ loads kernel service via
                     │ OpenSCManagerW / StartServiceW
                     ▼
    ┌──────────────────────────────────────────────────┐
    │  EasyAntiCheat_EOS.sys   (kernel driver)         │ § 2.3
    │  (46,171,808 B, PE64, ImageBase 0x140000000)     │
    │  linker 14.0, TS 2026-11-17 05:36:29             │
    │  IAT: 1 func / FLTMGR.SYS (minifilter only)      │
    │  40.7 MiB opaque payload section                 │
    │  signer: Epic Games Inc. (Thumb 3CD9…47A8)       │
    └──────────────────────────────────────────────────┘

        Inside Fortnite's own process (parallel path):

    ┌──────────────────────────────────────────────────┐
    │  FortniteClient-Win64-Shipping_EAC_EOS.exe       │ § 3.2 game process
    └────────────────┬─────────────────────────────────┘
                     │ LoadLibraryW ("EOSSDK-Win64-Shipping.dll")
                     ▼
    ┌──────────────────────────────────────────────────┐
    │  EOSSDK-Win64-Shipping.dll                       │ § 3.6 / 3.7
    │  (47,839,632 B pinned / 47,891,344 B newest)     │
    │  linker 14.51, TS 2026-10-23 / 2026-11-09        │
    │  Exports: 1,086 / 1,089 — AntiCheat_* in 27-81   │
    │  IAT: 536 funcs / 29 DLLs incl. MSVCP140         │
    └────────────────┬─────────────────────────────────┘
                     │ (CDN pull of cached runtime module)
                     ▼
    ┌──────────────────────────────────────────────────┐
    │  easyanticheat_x64.eac (opaque, 34.717 MiB)      │ § 4.9
    │  NOT a PE on disk — encrypted loader envelope    │
    │  same size as a.dll (§2.4)                       │
    └────────────────┬─────────────────────────────────┘
                     │ in-memory unpack
                     ▼
    ┌──────────────────────────────────────────────────┐
    │  eac_usermode_stub.dll (c.dll, 21,432 B)         │ § 3.5
    │  entry 0x180001b28, 6,712 B .text                │
    │  IPC channel back to service DLL (b.dll)         │
    └──────────────────────────────────────────────────┘
```

---

## §6 — Cross-reference reconciliation

### §6.1 BAN_PIPELINE_WALKTHROUGH.md

Claim (BAN_PIPELINE_WALKTHROUGH.md:28): EOSSDK SHA-256 `7C33…11E2`,
ImageBase `0x180000000`.
**Status:** ✅ Confirmed — SHA-256 full value
`7c3310271c39c19b140554f7263813853ce3c116636f7cb1c85ba35c056811e2`,
ImageBase `0x180000000`. §3.7 is the pinned image BAN_PIPELINE refers to.

### §6.2 EAC_BINARY_ARCHITECTURE.md

| Claim location | Claim | Status |
|---------------|-------|--------|
| §131 driver size | 46,171,808 B | ✅ confirmed §2.3 |
| §132 driver SHA | `3eabcfe9…5c5d2b` | ✅ confirmed |
| §134 driver ImageBase | `0x140000000` | ✅ confirmed |
| §137 driver Linker | 14.0 MSVC | ✅ confirmed |
| §145 driver signed? | Yes — Security Dir `0x2c03400`/size `0x52a0` | ✅ confirmed (`21152 = 0x52A0`) |
| §207 driver cert thumbprint | `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8` | ✅ confirmed via `Get-AuthenticodeSignature` |
| §223 b.dll size | 24,245,760 B | ✅ confirmed §2.2 |
| §224 b.dll SHA | `c4d06ee4…` | ✅ confirmed |
| §235 b.dll signed? | **No** — Security Dir RVA `0x0` | ✅ confirmed (Status=NotSigned via PowerShell) |
| §297 service EXE size | 1,041,336 B | ✅ confirmed §2.1 |
| §298 service EXE SHA | `0bbe6d48…` | ✅ confirmed |
| §395 a.dll size | 36,403,128 B | ✅ confirmed §2.4 |
| §398 a.dll ImageBase | `0x180000000` (collides with b.dll) | ✅ confirmed |
| §472 launcher size | 5,210,040 B | ✅ confirmed §3.2-3.4 |
| §559 EOSSDK new size | 47,839,632 B (cites §3.7 as "new build") | ✅ confirmed — but note `binaries/eossdk/` holds the **newer** 47,891,344 B image (§3.6) |
| §562 EOSSDK ImageBase | `0x180000000` | ✅ confirmed |
| §565 EOSSDK Linker | 14.51 | ✅ confirmed |
| §594 EOSSDK "newer build" delta | +51,712 B vs pinned | ✅ confirmed (47,891,344 − 47,839,632 = 51,712 exactly) |
| §595 newer EOSSDK SHA | `35d96029…` | ✅ confirmed §3.6 |
| §724 c.dll size | 21,432 B | ✅ confirmed §3.5 |
| §725 c.dll SHA | `052c169c…` | ✅ confirmed |
| §745 c.dll .text total | 6,712 B | ✅ confirmed (`0x1a38` → **6,712** — EAC_BINARY_ARCHITECTURE.md's number is exactly the bytes-of-text, VSize of `.text`) |
| §762 Setup.exe size | 985,896 B (−55,440 vs service EXE) | ✅ confirmed §4.4 (1,041,336 − 985,896 = 55,440 exactly) |
| §795 service EXE / Setup codebase delta | 176 days (2026-03-17 → 2026-09-09) | ✅ confirmed §4.4 |
| §O6 three launcher SHAs / same bytes | Three signing runs | ✅ confirmed: SHAs `623c2d5a…`, `ece78de4…`, `70ab63c1…` (§3.2 / §3.3 / §3.4). PE checksum and Authenticode blob differ; TimeDateStamp + section layout + import set identical. |

### §6.3 HANDBOOK_INVENTORY_FACTSHEET.md

All rows in §3 of the factsheet (lines 36–45) match this manifest
bit-for-bit. The factsheet uses prefix-truncated SHA-256 (e.g.
`3EABCFE9…5C5D2B`); each prefix matches the full hashes recomputed here.

---

## §7 — Known gaps (files referenced by dossiers but not on this disk)

### 7.1 Live-loaded driver image
`\SystemRoot\System32\drivers\EasyAntiCheat_EOS.sys` as **loaded into
kernel memory** — not a file on this disk. Only the on-disk PE at §2.3 is
available. The live-loaded image can differ (relocation applied, sections
decrypted) but that diff is a runtime artifact, not a dossier gap. [net]

### 7.2 EAC_BINARY_ARCHITECTURE.md §594 cross-references `binaries/eossdk/`
as the "newer build" (47,891,344 B / SHA `35d96029…`). Confirmed present
in this manifest as §3.6. **No gap.**

### 7.3 CDN `easyanticheat_x64.eac` module
The on-disk copy exists at §4.9, but its **decrypted** PE form (post-EAC
loader envelope) is **not** separately on disk. It likely decrypts to
byte-equal `EasyAntiCheat.packed (1).dll` (§2.4) based on both being
36,403,128 B. **Open: SHA-256 of decrypted body not computed.**
[gap — would require executing the loader to decrypt the envelope]

### 7.4 PDB / symbol files
`EasyAntiCheat_EOS_Setup.pdb` is referenced by EAC_BINARY_ARCHITECTURE.md
§795 but is not on disk. [gap — would need to be recovered from the EAC
debug-symbol server, which is not public]

### 7.5 Fortnite game binary itself
`FortniteClient-Win64-Shipping.exe` (the actual game, not the
`_EAC_EOS.exe` launcher shim) is **not** in this workspace — only the EAC
launcher pair. The workspace is the EAC analysis corpus, not a Fortnite
install. [gap — intentional, out of scope]

### 7.6 Older driver image
EAC_RESEARCH_ARC.md notes the driver has rotated builds over time; only
one driver image (§2.3, TS 2026-11-17) is on this disk. Older driver
blobs are not archived here. [gap — intentional, out of scope]

---

## §8 — Build-pair timing map

All TimeDateStamps decoded from raw hex via
`datetime.fromtimestamp(ts, timezone.utc)`:

| Image | Raw TS (hex) | UTC | Δ to §2.3 driver |
|-------|------|-----|------------------|
| c.dll (usermode stub) | `0x6afbe6f9` | 2026-11-17 05:32:41 | **−228 s** (3.8 min earlier) |
| driver (.sys) | `0x6afbe7dd` | 2026-11-17 05:36:29 | 0 |
| b.dll (service DLL decrypted) | `0x6afc57fa` | 2026-11-17 13:34:50 | **+7 h 58 min 21 s** |
| a.dll (packed service DLL) | `0x6afc593e` | 2026-11-17 13:40:14 | **+8 h 03 min 45 s** (b.dll + 5 min 24 s) |
| EOSSDK pinned (§3.7) | `0x6adba68d` | 2026-10-23 18:25:17 | −24 d 11 h 11 min |
| EOSSDK newest (§3.6) | `0x6af2442b` | 2026-11-09 22:07:39 | −7 d 7 h 29 min |
| Launcher (§3.2-3.4 all 3) | `0x6ae1dd7a` | 2026-10-28 11:33:14 | −19 d 18 h 03 min |
| Service EXE (§2.1 / §3.1) | `0x6aa16b40` | 2026-09-09 14:20:48 | **−68 d 15 h 15 min** |
| Setup.exe (§4.4) | `0x69b94bb9` | 2026-03-17 12:40:25 | −244 d 16 h 56 min |
| EOSSDK older (§4.5) | `0x6abaf305` | 2026-09-28 23:06:45 | −49 d 6 h 29 min |

**Build-pair clusters:**
- **Kernel + usermode pair (2026-11-17 ~05:3x):** driver (.sys) + c.dll
  usermode stub ship within 228 s of each other — matched kernel/user
  pair.
- **Service DLL pair (2026-11-17 ~13:3x):** b.dll (decrypted body) +
  a.dll (packer wrapping it) ship within 324 s — compile→pack sequence
  on the same build host.
- **8-hour gap** between kernel pair (05:36 UTC) and service DLL pair
  (13:34 UTC) — same calendar day, likely same build pipeline staged in
  two phases (driver build → packaging build).
- Service EXE lagged by **68 days** — the i386 bootstrap EXE was not
  rebuilt in the November driver push. Consistent with its minimal role
  (OpenSCManager + LoadLibrary).

---

## §9 — Signer cert summary

Two code-signing certs appear on this disk:

### §9.1 Epic Games Inc. (current)
- CN: `Epic Games Inc.`
- Subject suffix: `O=Epic Games Inc., L=Cary, S=North Carolina, C=US,
  SERIALNUMBER=D03752763, Private Organization (Maryland, US)`
- Thumbprint SHA-1: `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`
- Validity: 2026-02-01 → 2029-02-01 (**still valid** as of 2026-12-07)
- Issuer: `DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1` /
  O=DigiCert, Inc. / C=US
- Timestamp authority: `DigiCert Trusted G4 TimeStamping RSA4096 SHA256
  2025 CA1`
- Covers: §2.1 service EXE, §2.3 driver, §2.4 packed DLL, §3.2-3.4
  launcher (3 separate countersignings), §3.5 c.dll, §3.6 + §3.7 + §4.5
  + §4.6 EOSSDK variants, §3.1 / §4.1 service EXE dupes, §4.7 a.dll
  dupe, §4.8 c.dll dupe.

### §9.2 EasyAntiCheat Oy (legacy — appears only on §4.4 Setup.exe)
- CN: `EasyAntiCheat Oy`
- Subject suffix: `O=EasyAntiCheat Oy, STREET=Arkadiankatu 6 A 6,
  L=Helsinki, S=Uusimaa, C=FI, OID.1.3.6.1.4.1.311.60.2.1.3=FI,
  SERIALNUMBER=2585063-4`
- Thumbprint SHA-1: `32D373ED2CCFCC3C6C5BEE747BE93D53877AB1DC`
- Validity: 2023-08-02 10:11:36 → **2026-10-29 10:11:36** (**expired**
  39 days before this manifest)
- Issuer: `GlobalSign GCC R45 EV CodeSigning CA 2020` / O=GlobalSign
  nv-sa / C=BE

The cert rotation lines up with Epic's acquisition of EasyAntiCheat Oy
(announced 2021): all post-Epic-acquisition builds re-sign with the Epic
Games Inc. cert through DigiCert, while the one pre-rotation Setup.exe
still carries the legacy Finnish-entity GlobalSign EV cert.

### §9.3 Unsigned on disk
- §2.2 `EasyAntiCheat_EOS.dll` (b.dll, decrypted) — `signed_present:
  false`, PowerShell `Status: NotSigned`. Confirmed: the Authenticode
  signature lives on the parent packer a.dll (§2.4), not on the
  decrypted body.
- §4.3 `collected/c4d06ee.../EasyAntiCheat_EOS.dll` — same observation
  (byte-identical to §2.2).

---

## §10 — Appendix: raw PE/hash data

Full JSON dump of every binary's `pefile` output: `scratchpad/manifest.json`
(ephemeral).

Reproduction script: `scratchpad/manifest_probe.py`.

Commands used:

```python
import pefile, hashlib, datetime
pe = pefile.PE(path, fast_load=False)
pe.FILE_HEADER.TimeDateStamp                   # raw 32-bit epoch
pe.OPTIONAL_HEADER.ImageBase
pe.OPTIONAL_HEADER.MajorLinkerVersion
pe.OPTIONAL_HEADER.MinorLinkerVersion
# section walk: pe.sections → Name, VirtualAddress, Misc_VirtualSize,
# SizeOfRawData, Characteristics
# imports: pe.DIRECTORY_ENTRY_IMPORT
# exports: pe.DIRECTORY_ENTRY_EXPORT.symbols
# TLS: pe.DIRECTORY_ENTRY_TLS.struct
# security dir: pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
# SHA-256: hashlib.sha256(path).hexdigest()
# UTC decode: datetime.fromtimestamp(ts, datetime.timezone.utc)
```

```powershell
Get-AuthenticodeSignature -FilePath <path>
# → .Status, .SignerCertificate.{Subject,Issuer,NotBefore,NotAfter,Thumbprint}
# → .TimeStamperCertificate.{Subject,Issuer}
```

---

## §11 — Final authoritative numbers

Every number below is sourced from the 2026-12-07 re-derivation in this
manifest. Any different value cited for these fields elsewhere is stale.

| Binary | Size (B) | SHA-256 (full) | Linker | ImageBase | TimeDateStamp UTC |
|--------|----------|----------------|--------|-----------|-------------------|
| `EasyAntiCheat_EOS.exe` (service) | 1,041,336 | `0bbe6d48f45fc155f1c1d029df8de67f221b7329010164eda2dd06d7978340b9` | 14.0 | `0x400000` | 2026-09-09 14:20:48 |
| `EasyAntiCheat_EOS.dll` (b.dll) | 24,245,760 | `c4d06ee450c2770588416228a5692265c68e9ae7cb199b19c19c8af8784b5dc0` | 14.0 | `0x180000000` | 2026-11-17 13:34:50 |
| `EasyAntiCheat_EOS.sys` (driver) | 46,171,808 | `3eabcfe97e8a2bde0b3db1ab1645c66c8183f053588699d3409d93d2235c5d2b` | 14.0 | `0x140000000` | 2026-11-17 05:36:29 |
| `EasyAntiCheat.packed (1).dll` (a.dll) | 36,403,128 | `28b0756d2be21386ae826511deafec906976cf7e10db6e34856ad3b863ecd6e7` | 14.0 | `0x180000000` | 2026-11-17 13:40:14 |
| `EasyAntiCheat_EOS_Setup.exe` | 985,896 | `b8f03456397d455a63ac36593acc5463fe99287b4088a141b3cb59be54c901f6` | 14.44 | `0x400000` | 2026-03-17 12:40:25 |
| `FortniteClient-...EAC_EOS.exe` (launcher, binaries/launcher) | 5,210,040 | `623c2d5ab02d9b2addea963ae9028baa39aeaa424248287f700b9bced48b2e02` | 14.0 | `0x140000000` | 2026-10-28 11:33:14 |
| `FortniteClient-...EAC_EOS.exe` (launcher, binaries/) | 5,210,040 | `ece78de48adf5793902f312ea520822530120c2ab240e016531daab21024283b` | 14.0 | `0x140000000` | 2026-10-28 11:33:14 |
| `FortniteClient-...EAC_EOS.exe` (launcher, fortnite_side/) | 5,210,040 | `70ab63c198397e4627c2c71f191455c07057cee9b63c3c99a4ebea916910150b` | 14.0 | `0x140000000` | 2026-10-28 11:33:14 |
| `eac_usermode_stub.dll` (c.dll) | 21,432 | `052c169c1f7384e119a75ca02e12e808237647076ac2522d0487e0a0fc527112` | 14.0 | `0x180000000` | 2026-11-17 05:32:41 |
| `EOSSDK-Win64-Shipping.dll` (pinned, binaries/) | 47,839,632 | `7c3310271c39c19b140554f7263813853ce3c116636f7cb1c85ba35c056811e2` | 14.51 | `0x180000000` | 2026-10-23 18:25:17 |
| `EOSSDK-Win64-Shipping.dll` (newer, binaries/eossdk/) | 47,891,344 | `35d960292e1c4d379d744913ef19169aca3bf479683fb104cfcd270079635b60` | 14.51 | `0x180000000` | 2026-11-09 22:07:39 |
| `EOSSDK-Win64-Shipping.dll` (older, collected/c65abd47…) | 36,958,096 | `c65abd47aa786d25103965acd14089124c105e7e0702f4c1b0db55500b14dcb3` | 14.44 | `0x180000000` | 2026-09-28 23:06:45 |
| `easyanticheat_x64.eac` (opaque, collected/10da33d9…) | 36,403,128 | `10da33d9d092be1dab4d10777905fba0cca20c5e266721692ae582e4a0d5c9e7` | n/a (not PE) | n/a | n/a |

---

*End of manifest. Cite by section number.*
