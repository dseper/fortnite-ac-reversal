---
title: Shipping EXE On-Disk Seal and Live Image (44.10)
layer: user
status: final
last_updated: 2026-12-21
---

# 67 — Shipping EXE on-disk seal, TLS exit gate, live memory (44.10)

**Pin:** `FortniteClient-Win64-Shipping.exe` as installed under
`C:\Program Files\Epic Games\Fortnite\FortniteGame\Binaries\Win64\`
on 2026-12-21, build string `6.0.0-61568780+++Fortnite+Release-44.10`.
**Companion EAC pin on the same install:** Dec-7 2026 drop (doc 64) —
service EXE and driver SHA-256 match the doc-64 pins.
**Related:** [./65_fortnite_44_10_client_surface.md](./65_fortnite_44_10_client_surface.md)
(unpacked 44.10 image surface), [./66_internal_observations_44_10.md](./66_internal_observations_44_10.md),
[./38_ue5_antitamper_integration.md](./38_ue5_antitamper_integration.md) Part 18.5
(community page-encryption claim).

> **Scope.** What the shipped executable is on disk before launch, the
> TLS-callback exit gate it carries, and what a same-user process sees of
> the live image. Static claims are `[byte]` against the pin below; live
> claims are `[dyn]`. Reproduction: `pocs/shipping_exe_seal/seal_probe.py`.

## Overview

- **On disk the shipping EXE is a sealed container.** Four unnamed sections:
  a 506 MB read-write blob (ciphertext plus a plaintext island), a 4 KB
  random section, a 46 KB resource section, and a 10 KB RX section.
  `EntryPoint = 0`; no import directory; no exception directory. **[byte]**
- **The ciphertext has no structure to attack from the file.** Byte-uniform
  histogram, no repeated 16-byte blocks, no repeating-XOR period, no
  embedded PE and no key/material. The file itself contains no decrypt
  routine, no AES S-box and no AES instruction encodings. **[byte]**
- **The only executable bytes in the file are an exit gate.** A 2,280-byte
  TLS callback at RVA `0x1E35C800` stack-builds `LoadLibraryA`,
  `MessageBoxA`, `ZwTerminateProcess` and the text "Please launch the game
  through the Epic Games launcher.", resolves them by walking the PEB, and
  exits. No branch reads the command line, an environment variable or a
  PEB flag — the exit is unconditional. **[byte]**
- **In memory the image is decrypted and executing**: 326.45 MB of committed
  `MEM_IMAGE` RX in the game process; the largest regions return
  `ERROR_ACCESS_DENIED (5)` on `ReadProcessMemory` even though
  `OpenProcess(VM_READ | QUERY_INFORMATION)` succeeds. **[dyn]**
- **Key holder: unresolved.** Exe, bootstrapper and service carry no AES
  primitives and no decrypt path. The VMP'd driver is the only loader
  left in the chain — INFERRED / UNRESOLVED (§7).

The installed copy cannot stand in for the unpacked 44.10 sample in doc 65
for static addressing until the seal is undone: same build string, different
byte shape (§1 note).

## Internals

### 1. Pin and PE header **[byte]**

Same Win64 directory, measured 2026-12-21:

| File | Size (B) | SHA-256 |
|---|---:|---|
| `FortniteClient-Win64-Shipping.exe` | 506,854,048 | `8cea92f1bafbb4af24bf7196848bc1887ae6e49a56244ae28883f8e805dd0354` |
| `EOSSDK-Win64-Shipping.dll` | 36,760,976 | `93465d33b471f2bcf7a80515f518e70f65f1d5166644f0eabf9d6e6585136195` |
| `FortniteLauncher.exe` | 8,256,952 | `ad53b00dc396f8e60b14c201d260001da5570bc6d2b6f7fd40dc21384e052d4f` |
| `FortniteClient-Win64-Shipping_EAC_EOS.exe` | 7,411,128 | `588f8637d9e9625d8391bed8d52dafbcc77530de97d86e3892978d2fc671b37d` |
| `FortniteBootstrapper.exe` | 3,155,896 | `5e80a8a8f3381bb85fd8b511adceddfd4f372cb8e22c51875b1ee50cdab3f297` |
| `EasyAntiCheat_EOS.exe` (service, v1.6.0) | 1,043,896 | `8f4a4434f796c183b11cdfa281db4d1bc44e09f0ad9cd22db917cfdc485458bf` |
| `EasyAntiCheat_EOS.sys` | 46,965,920 | `3a2527b3f15d0c89bdbfe2e49a8f51fd760598353559ff6fabe760474048da52` |

Service EXE and driver hashes equal the doc-64 pins (Nov-23 service /
Dec-7 driver). Game EXE header:

| Field | Value |
|---|---|
| Machine / Subsystem | `0x8664` / GUI (2) |
| TimeDateStamp | `0` |
| ImageBase | `0x140000000` |
| AddressOfEntryPoint | `0x0` |
| SizeOfImage | `0x1e35d0e8` |
| SizeOfHeaders | `0x1000` |
| CheckSum | `0x1e36fa00` |
| DllCharacteristics | `0x8160` |
| Characteristics | `0x22` (EXECUTABLE_IMAGE, LARGE_ADDRESS_AWARE) |

File size 506,854,048 = `SizeOfImage` `0x1e35d0e8` + `0x29b8` — the
`SECURITY` directory (certificate table at `0x1e35d0e8`, size `0x29b8`).
The runtime dump in `corpus/fortnite_side/44.10_CL-61568780/` (506,843,368 B)
equals this `SizeOfImage` to the byte.

Section table (all four names are 8 NUL bytes):

| # | VA | VSize | RAWptr | Characteristics | Entropy | Content |
|---|---:|---:|---:|---|---:|---|
| 0 | `0x1000` | `0x1e342000` | `0x1000` | `0xc0000000` (RW) | 7.486 | ciphertext + plaintext island |
| 1 | `0x1e343000` | `0x1000` | `0x1e343000` | `0xc0000000` (RW) | 7.961 | random, 4 KB |
| 2 | `0x1e344000` | `0xb400` | `0x1e344000` | `0xc0000000` (RW) | 7.377 | resources: manifest XML, VS_VERSION_INFO |
| 3 | `0x1e35a800` | `0x28e8` | `0x1e35a800` | `0x60000000` (RX) | 1.938 | TLS dir, reloc blob, exit-gate code |

Data directories present: `RESOURCE 0x1e344000 / 0xb320`,
`SECURITY 0x1e35d0e8 / 0x29b8`, `BASERELOC 0x1e35b800 / 0xe`,
`TLS 0x1e35a800 / 0x28`. Absent: import, exception, debug, IAT, delay-import.

> **Two 44.10 samples.** Doc 65 pins `44.10.exe` 505,705,472 B
> `74563ff6...` and the runtime dump 506,843,368 B `33d65955...`. This
> installed copy is 506,854,048 B `8cea92f1...` with the sealed 4-section
> layout. Same build string and same `SizeOfImage` as the runtime dump;
> different on-disk shape. Whether the seal is what the installer writes, or
> the doc-65 copy was produced by an unpacker, is UNRESOLVED.

### 2. Ciphertext statistics **[byte]**

- 8 MiB chunk entropy: 8.000 for every chunk before `0x17800000` and for
  `0x1d000000` / `0x1d800000`; the two chunks overlapping the island
  (`0x17800000`, `0x1c800000`) read 5.139 / 5.431, the island chunks
  1.79 – 2.37, and the last chunk (`0x1e000000`, 3.54 MB, spans the tail of
  section 0 plus sections 1–3) reads 7.995.
- 1 MiB sample at `0x400000`: byte counts min 3,905 / max 4,273, mean
  4,096; chi-square 233.2 over 255 d.o.f.
- Duplicate 16-byte blocks: 0 in each of three 2 MiB samples (raw offsets
  `0x1000`, `0x10000000`, `0x1cb8a000`; 131,072 blocks each) → not ECB.
- Equal bytes at shift 16 / 32 / 256: 0.394% / 0.390% / 0.391% (random
  baseline 1/256 = 0.391%) → no repeating-XOR period.
- Embedded PE image scan: one hit, offset 0 (the file itself).
- Zero AES instruction encodings (`aesenc`, `aesdec`, `aeskeygen`, `aesimc`,
  `pclmulqdq`) in the file; no AES S-box.

What this supports: a strong single-pass cipher over the whole range. What
it does not say: the cipher (AES-* vs ChaCha vs custom), the mode, the key
schedule, or where the key comes from.

### 3. Plaintext island (`0x17aed000` .. `0x1cb8a000`, 84,529,152 B) **[byte]**

Starts with `0xff` padding at `0x17aed000`; holds third-party data only:
ICU 78 C++ RTTI names (`.?AV...@icu_78@@`), `google.protobuf.*` strings,
EpicRtc / webrtc / grpc strings. Keyword scan over the island: zero hits for
`EOS_`, `EOSSDK`, `AntiCheat`, `EAC`, `OnlineSubsystem`, `Sanction`,
`Integrity`, `FortniteGame` class names. An x64 prologue scan finds no
code. The range is exactly `.data` of the 44.10 runtime layout
(`0x17aed000 + 0x509d000 = 0x1cb8a000`).

### 4. TLS exit gate (`0x1e35c800`) **[byte]**

`TLS` directory at `0x1e35a800`: `StartAddressOfRawData 0`,
`EndAddressOfRawData 0`, `AddressOfIndex 0x15e35a828`,
`AddressOfCallBacks 0x15e35a830` → array `[0x15e35c800, 0]`,
`SizeOfZeroFill 0`, `Characteristics 0`.

Code `0x1e35c800 .. 0x1e35d0e8`: 2,280 B, 551 instructions. Stack-building
immediates spell `kernelbase.dll`, `ntdll.dll`, `user32.dll`,
`LoadLibraryA`, `MessageBoxA`, `ZwTerminateProcess` and
`Please launch the game through the Epic Games launcher.`; the routine
walks the PEB loader list, compares export names (case-insensitive), calls
`MessageBoxA(NULL, text, NULL, 0)` and then `ZwTerminateProcess(-1, 0)`.
No branch consumes the command line, an environment variable or a PEB
flag.

Observed: direct `CreateProcess` of the exe exits in under 1 s with exit
code 0; the probe did not capture a window. The shipped image has to be
launched through the launcher chain (§5).

### 5. Launch chain (same install, Dec 21 log) **[dyn] / [byte]**

`FortniteLauncher.exe` — Go, module
`github.ol.epicgames.net/anticheat/caldera-launcher` (build info
`v1.6.6+dirty`):

- `%LOCALAPPDATA%\FortniteGame\Saved\Logs\FortniteLauncher.log`:
  "requesting anticheat provider" → `deployment_id=62a9473a2dca46b29ccf17577fcf42d7`,
  `sandbox_id=fn`; "running fortnite" cmdline =
  `FortniteClient-Win64-Shipping_EAC_EOS.exe ... -fromfl=eaceos -caldera=<JWT> -startup=<uuid> ...`.
- JWT claims: `account_id`, `generated`, `calderaGuid`, `acProvider:
  "EasyAntiCheatEOS"`, `notes`, `pre: true`, `pae: false`, `fallback: false`.
- `FortniteClient-Win64-Shipping_EAC_EOS.exe` (bootstrapper; strings
  `Easy Anti-Cheat EOS Bootstrapper/2.0.0`; 422 imports; its crypto surface
  is ADVAPI32 `Crypt*`, CRYPT32 cert helpers and `BCryptGenRandom`; the
  `ENCRYPTED` / `-----BEGIN` / `DEK-Info` strings are OpenSSL PEM-reader
  code, not a blob decryptor; no AES instruction encodings).
- `EasyAntiCheat_EOS.exe` v1.6.0 (doc-64 hash) and
  `EasyAntiCheat_EOS.sys` (doc-64 hash) are the service/driver pair running.

`%LOCALAPPDATA%\FortniteGame\Saved\Logs\FortniteGame.log` (15:03:55):
`EOSSDK Version 1.20.4410.0-61288907@Fortnite`; Platform Properties
`ClientId=ec684b8c687f479fadea3cb2ad83f5c6 ProductId=prod-fn SandboxId=fn
DeploymentId=62a9473a2dca46b29ccf17577fcf42d7
ProductVersion=++Fortnite+Release-44.10-CL-61568780`; `LoginId=[85adbaf646058c50fc4ed5bf4afacc02]`.

### 6. Live memory of the game process **[dyn]**

Launched through the Epic launcher; `FortniteClient-Win64-Shipping.exe`
pid 16472.

- `OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION)` → handle OK.
- `VirtualQueryEx` walk: 26,026 regions. Committed `MEM_IMAGE` totals:
  RX 326.45 MB, R 223.53 MB, WC 39.43 MB, RW 6.98 MB, RWX 0.00 MB.
  Totals cover every loaded module in the process, not the game module in
  isolation; `EnumProcessModules` failed in the probe.
- `ReadProcessMemory` on the 10 largest `MEM_IMAGE` regions (0x1000 B at
  each base): all `ERROR_ACCESS_DENIED (5)`.

The image is present and executable, but a same-user usermode handle
cannot read it. Same family as the doc-13 handle model; the exact
mechanism is not re-proven here.

### 7. Candidate holders of the key **[inf]**

- Exe: no (no key material, no decrypt code, no S-box).
- Bootstrapper: no (no AES, no blob).
- Service: no (no AES).
- `EasyAntiCheat_EOS.sys` (46,965,920 B): flat entropy 6.67 across the
  whole file, 64 `sha256rnds2` hits, 0 plaintext `Fortnite` / `Shipping` /
  `decrypt` / `EasyAntiCheat` occurrences (4 UTF-16 `EasyAntiCheat` hits
  only). VMP'd. **UNRESOLVED candidate.**
- Not excluded: the launch chain rewrites or maps the image at load time
  (suspended-process patch, minifilter read-time decrypt, in-memory
  rebuild). Not observed.

Doc 38 Part 18.5 (community: `KiUserExceptionDispatcher` page-decrypt,
500-page cap) describes a different, in-process mechanism; this pass did
not re-verify it. Doc 66 §1 records page-protection *watching*
(`0xEAC02014`) on 44.10.

## Detection Vectors

- **Direct execution gate.** Running the shipped exe outside the chain
  never reaches game code — the TLS callback shows the "launch through the
  Epic Games launcher" text and exits. **[byte] / [dyn]**
- **Image read denial.** `OpenProcess(VM_READ)` succeeds; every probed
  image-page read fails `ACCESS_DENIED`. Same-user usermode dumpers get
  nothing. **[dyn]**
- **No static import/exception surface.** No import directory and no
  exception directory in the on-disk PE; nothing for static import/exception
  tooling to anchor on. **[byte]**
- **Page-protection watch (44.10, single-source):** `VirtualProtect` on an
  exe `.rdata` page raised internal error `0xEAC02014` (doc 66 §1). **[byte]**

## Known Bypass Surface (historical / public)

- **Kernel-side read is the read path that bypasses the usermode denial**
  (doc 20 physical-memory / driver-read models; admin required). Not
  exercised in this pass.
- **The on-disk seal defeats static extraction from the installed exe.**
  Static claims about the 44.10 layout (doc 65) are anchored on the
  unpacked sample, not on the installed copy. Where the key lives is an
  open item (STATUS.md §L).
- The community page-encryption description (doc 38 Part 18.5) stays
  COMMUNITY; the on-disk cipher here is a separate whole-file layer.
- Page-protection changes on exe pages are watched (doc 66 §1).

## References

- [./64_dec_2026_update_delta.md](./64_dec_2026_update_delta.md) — Dec-7 EAC pin (driver, service hashes).
- [./65_fortnite_44_10_client_surface.md](./65_fortnite_44_10_client_surface.md) — unpacked 44.10 image, glue section, EOS delay-load block.
- [./66_internal_observations_44_10.md](./66_internal_observations_44_10.md) — page-protection watch, VEH audit.
- [./38_ue5_antitamper_integration.md](./38_ue5_antitamper_integration.md) Part 18.5 — community page-encryption claim.
- [./13_handle_stripping.md](./13_handle_stripping.md), [./20_physical_memory_paths.md](./20_physical_memory_paths.md).
- [./39_telemetry_channel.md](./39_telemetry_channel.md).
- `corpus/fortnite_side/44.10_CL-61568780/` — unpacked 44.10 pin + runtime-dump hashes.
- `pocs/shipping_exe_seal/seal_probe.py` — reproduces §1–§4 (static) and §6 (`--live <pid>`).
