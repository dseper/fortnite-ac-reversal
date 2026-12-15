---
title: EAC Architecture Overview (Fortnite)
layer: kernel
last_updated: 2026-12-05
---
# EAC Architecture Overview (Fortnite)

## Overview

EasyAntiCheat as shipped with Fortnite on the Nov-2026 pinned build is an
EAC-EOS deployment. Byte-verified components
(`BINARIES_PIN_MANIFEST.md`, `ARCHITECTURAL_FACTS.md`):

- Kernel driver: **`EasyAntiCheat_EOS.sys`** (~46 MiB).
- LocalSystem service (i386): **`EasyAntiCheat_EOS.exe`** ("svc").
- Pre-flight loader in the game process: `EasyAntiCheat.packed (1).dll`
  ("a.dll").
- Scanner mapped into the game process (manual-mapped, no IAT):
  **`EasyAntiCheat_EOS.dll`** ("b.dll").
- 21 KiB user-mode inline-hook stub dropped to `C:\Windows\System32`:
  `eac_usermode_<13-digit>.dll`.
- EOS SDK alongside AC in the game process:
  `EOSSDK-Win64-Shipping.dll`.
- Backend verdict pipeline on Epic's side.

Classic names (`EasyAntiCheat.sys`, `EasyAntiCheat.exe`,
`EasyAntiCheat_x64.dll`) are historical labels from pre-EOS EAC titles;
on this build, the `_EOS` names above are what is pinned. This document
maps the layers and their boundaries; layer-specific details live in
their own files.

## Internals

### Component inventory (kernel-adjacent view)

1. **Launcher + svc** —
   `FortniteClient-Win64-Shipping_EAC_EOS.exe` (bootstrap launcher,
   x64) and `EasyAntiCheat_EOS.exe` (service, **i386**, LocalSystem).
   - Launcher starts on game launch and installs / starts the
     `EasyAntiCheat_EOS` service if absent.
   - The service (`svc`) opens a handle to the driver's device object
     `\\.\EasyAntiCheat_EOS` and issues `SESSION_AUTH` as described in
     [`./21_ioctl_surface.md`](./21_ioctl_surface.md). svc is the sole
     `AuthorizedEprocess` for IOCTL calls into the driver on this
     build.

2. **`EasyAntiCheat_EOS.sys`** — kernel-mode component (**46,171,808 B
   / 46 MiB**, `EAC_FINAL_DOSSIER.md` §binaries). Byte-verified facts:
   - Import table contains **exactly one entry** —
     `FLTMGR.SYS!FltRegisterFilter` (IAT VA `0x14031de78`) — a
     minifilter-framework handshake. Every other kernel API is resolved
     at runtime via **custom Murmur fmix64 hash dispatch** (constant
     `0xFF51AFD7ED558CCD`, **1,176 dispatch sites**).
     `ARCHITECTURAL_FACTS.md` §1. **[byte]**
   - **Delivered via a 96 MiB named section**, not a disk-only load:
     `Global\EasyAntiCheat_EOSBin`, driver image at offset `+0x1C`,
     magic check `*(DWORD*)mapped XOR r15d == 0x9B9BDCD5`
     (`ARCHITECTURAL_FACTS.md` §10; `EAC_MASTER_DOSSIER.md` §introduction;
     `EAC_IPC_ARCHITECTURE_CRACKED.md`). **[byte]**
   - Signature chain: public DigiCert Trusted Root G4 Authenticode
     chain (pinned SHA-256 thumbprint
     `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`) **plus** a private
     two-tier "Anti-Cheat Integrity CA11" PKI for operational artifacts
     (`game.bin`, pushed scanner modules); see
     [`./19_driver_signature_and_cert_chain.md`](./19_driver_signature_and_cert_chain.md).
   - Callback suite registered at `DriverEntry`:
     `PsSetCreateProcessNotifyRoutineEx`,
     `PsSetCreateThreadNotifyRoutine`,
     `PsSetLoadImageNotifyRoutine`, two `ObRegisterCallbacks`
     (`PsProcessType` + `PsThreadType`; mask effects unresolved),
     `CmRegisterCallbackEx` (old entry label rejected; dispatch unresolved),
     `FltRegisterFilter` minifilter (`FileInformationClass`
     `{10, 11, 65, 72}`; the cumulative 8 MiB cap is unverified), and two
     `KeRegisterBugCheckReasonCallback` registrations whose old entry labels
     and flush/anti-dump claims are unverified. A reported 14-slot per-thread
     callback-context table remains outside the current controlled proofs.
     See `OBJECT_CALLBACK_EVIDENCE_BOUNDARY.md`,
     `REGISTRY_CALLBACK_EVIDENCE_BOUNDARY.md`, and
     `BUGCHECK_CALLBACK_EVIDENCE_BOUNDARY.md`.
     See [`./12_kernel_callbacks.md`](./12_kernel_callbacks.md).
   - Exposes the 15-handler `0x22E0xx` IOCTL surface for svc
     ([`./21_ioctl_surface.md`](./21_ioctl_surface.md)).
   - Runs memory-integrity scans
     ([`./14_memory_integrity_scans.md`](./14_memory_integrity_scans.md))
     and hypervisor-presence heuristics
     ([`./16_hypervisor_detection.md`](./16_hypervisor_detection.md)).

3. **Game-process modules** — `a.dll`
   (`EasyAntiCheat.packed (1).dll`), `b.dll`
   (`EasyAntiCheat_EOS.dll`, manual-mapped scanner), the
   `eac_usermode_<13-digit>.dll` hook stub, and the EOS SDK. See
   [`./30_usermode_module_layout.md`](./30_usermode_module_layout.md)
   through
   [`./38_ue5_antitamper_integration.md`](./38_ue5_antitamper_integration.md).

4. **Backend** —
   [`./40_backend_verdict_pipeline.md`](./40_backend_verdict_pipeline.md).

### Trust boundaries

| From → To                  | Mechanism                                                           | Threat model (pinned build) |
|----------------------------|---------------------------------------------------------------------|------------------------------|
| svc → Driver               | `DeviceIoControl` on `\\.\EasyAntiCheat_EOS`                        | Device SD restricts open; the IOCTL prologue checks `PsGetCurrentProcess() == session.AuthorizedEprocess` for every handler (set by `SESSION_AUTH`, `0x22E04B`) |
| Game runtime ↔ svc         | Named section `Global\EasyAntiCheat_EOSBin` + named pipes / events  | Section carries driver image at offset `0x1C` with magic check `*(DWORD*)mapped XOR r15d == 0x9B9BDCD5` (`EAC_IPC_ARCHITECTURE_CRACKED.md`) |
| Game runtime → Driver      | Indirect: game ↔ svc ↔ driver; game is **not** the `AuthorizedEprocess` | svc is the only caller the IOCTL prologue accepts on this build |
| svc → Epic backend         | **Direct** HTTPS POST from svc (statically linked libcurl + Schannel) to the two DataRouter endpoints (`SVC_TELEMETRY_ENDPOINTS.md`) | No proxy via game runtime; report blobs are drained from the driver by svc and POSTed to `api.epicgames.dev/.../datarouter` (`AppID=EOSSDK.Anticheat`) and `datarouter.ol.epicgames.com/datarouter` (`AppID=easyanticheat`). See [`./39_telemetry_channel.md`](./39_telemetry_channel.md). |

### Runtime lifecycle

1. Launcher starts, service installs if needed, driver loads at boot or on
   demand (`SERVICE_DEMAND_START`).
2. Launcher does initial-posture queries against the driver: VBS state,
   HVCI, test-signing flag, debugger presence, TSC calibration seed.
3. Game process launches; the launcher loads `a.dll` into it, which
   manual-maps `b.dll` (`EasyAntiCheat_EOS.dll`) and drops the
   `eac_usermode_<13-digit>.dll` stub into
   `C:\Windows\System32`.
4. Driver installs its kernel callbacks (process-create, object, registry,
   image-load) and begins its scan loop.
5. On exit the driver tears callbacks down; the service stays loaded until
   the launcher closes.

### Scope

This file is the index. Every other kernel-layer doc assumes the terminology
established here and in [`./00_glossary.md`](./00_glossary.md).

## Detection Vectors

Overview only — a cheat that (a) blocks the service from starting, (b) causes
the driver's device-object creation to fail, (c) refuses the handshake IOCTL,
or (d) returns inconsistent posture answers between queries will fail an
early-stage check. None of those individually names a cheat; combined with
signals from downstream docs they shape the verdict.

## Known Bypass Surface (historical/public)

Not meaningful at architecture level. See
[`./23_historical_bypass_surface_kernel.md`](./23_historical_bypass_surface_kernel.md)
for the per-component surface.

## References

- Local corpus (byte-verified): `ARCHITECTURAL_FACTS.md` §1 (binaries +
  imports), §4 (DataRouter endpoints), §9 (two trust roots);
  `BINARIES_PIN_MANIFEST.md`; `SVC_TELEMETRY_ENDPOINTS.md`;
  `EAC_IPC_ARCHITECTURE_CRACKED.md`.
- Microsoft Docs — Windows services, kernel-mode driver installation.
  <https://learn.microsoft.com/windows-hardware/drivers/>
- UnknownCheats — EAC subforum index (general background; see
  [`./45_references_and_sources.md`](./45_references_and_sources.md)
  for per-topic threads).


---

## Part 2 — Full kernel driver walkthrough

> **Build scope.** The walkthrough below was written against the 40.2 MB
> v3.2.0.0 reference driver and mixes current-build and older byte
> evidence. Offsets and disassembly details that pre-date 2026-11-20
> have **not** all been re-verified against the current 46.2 MB
> `EasyAntiCheat_EOS.sys` sample (TimeDateStamp `0x6AFBE7DD`, SHA256
> `3eabcfe9…c5d2b`). Structural claims (DriverEntry orchestration,
> callback inventory, IOCTL surface, ETW-TI role, VAD walker role,
> module-manifest tag scheme, hash-dispatch pattern, minifilter altitude)
> hold across both builds; exact RVAs and instruction sequences inside
> each handler require per-build re-derivation. The current-pin
> architectural view is above; the master dossier
> (`../FORTNITE_EAC_COMPLETE.md`) is the current-pin byte reference.

*PE layout, DriverEntry, callbacks, IOCTLs, ETW-TI, VAD walker, 45-tag module manifest, hash dispatch, minifilter.*

The driver is the trust root: security-sensitive decisions are answered
in kernel mode. The driver observes the system through documented kernel
callback APIs — no inline hooking of ntoskrnl, no SSDT hooking, nothing
PatchGuard would flag — and the user-mode agent reports the driver's
observations to Epic's backend.

This document covers the kernel-side reversal: byte-level offsets,
callbacks, IOCTLs, the ETW-TI subscription, the hash-dispatched API
resolver, the flattened command dispatcher, and the 46→45 module manifest.

---

## Part 1 — The binary itself

### Build fingerprint

Current build (Nov 26 2026 Fortnite client PE; driver PE TimeDateStamp `0x6AFBE7DD` = 2026-11-17 05:36:29 UTC; `LIVE_DRIVER_PE_REFINGERPRINT.md`):

```
File size      : 46,171,808 bytes (~46 MB on disk)
Sections       : 9 (unchanged from v3.2.0.0)
Entry point    : 0x27C438 (moved from 0x26F738 in v3.2.0.0)
ImageBase      : 0x140000000
SHA256         : 3eabcfe97e8a2bde0b3db1ab1645c66c8183f053588699d3409d93d2235c5d2b
PE TimeDateStamp: 0x6AFBE7DD  (2026-11-17 05:36:29 UTC)
Signer (leaf)  : Epic Games Inc.
Sign thumbprint: 3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8
Serial         : 098C9339B51A60B6D52F36B70B5FAAA7
Chain          : Epic Games Inc. -> DigiCert G4 CodeSigning CA1 -> DigiCert Trusted Root G4
TSA            : DigiCert Timestamp Responder 2026 1
CAB-F OID      : 2.23.140.1.3  (EV Code Signing; HSM-backed key)
Cert validity  : 2026-02-02 → 2029-02-01
Imports        : ONE — FLTMGR.SYS!FltRegisterFilter (unpack stub only; see Part 6a on the decoy minifilter)
DllCharacteristics : 0x01E0  (HIGH_ENTROPY_VA | DYNAMIC_BASE | FORCE_INTEGRITY | NX_COMPAT)
                   : GUARD_CF NOT set, WDM_DRIVER NOT set
LoadConfig     : GuardFlags=0x100 (IMAGE_GUARD_RF_INSTRUMENTED), GuardCFFunctionCount=0
                   : CFG target table absent — CFG not enforced
```

> **Cert identity.** The leaf is not "EasyAntiCheat Oy"; that is the legacy identity, carried only by `EasyAntiCheat_EOS_Setup.exe` (expired 2026-10-29, chain still verifiable via countersignature timestamp). The current kernel driver, EOSSDK, launcher and client PE are all signed under the single Epic Games Inc. EV key above. The private "CA11" string that appears in some dumps is an ASN.1 string-adjacency artifact — the byte after `CA1` is `0x31` (SET-OF tag, visually ASCII `"1"`). Real intermediate CN is `DigiCert G4 CodeSigning CA1` (with internal label `Anti-Cheat Integrity Intermediate CA1` observed on the companion chain).

Reference prior build (MinaMeow's analysis, UC thread 781475, Nov 14 2026):

```
Driver version : v3.2.0.0 (per MinaMeow; the hash 0bbe6d48...340b9 in
                 that post is EasyAntiCheat_EOS.exe, not the driver)
File size      : 40,189,592 bytes
Entry point    : 0x26F738
Source thread  : https://www.unknowncheats.me/forum/anti-cheat-research/781475-reversal-eac-detection-dma-driver-hwid-collection.html
```

**Growth current build vs v3.2.0.0**: +~6 MB file, +~54 KB `.text`, +~6.5 MB monster section.

Toolchain provenance (byte-verified): zero VMProtect section-name hits anywhere in the 7-binary EAC bundle — section names stripped across the board. Driver + user-mode service + launcher were linked with `lld-link` (RSDS GUID tail carries the ASCII marker `"LLD PDB."` = `4C 4C 44 20 50 44 42 2E`). EOSSDK was linked with MSVC `link.exe` (and leaks a Perforce changelist `59613098@Fortnite` in VERSIONINFO). `bdll` / `adll` are post-stripped with a null debug GUID; `bdll` is unsigned and loaded from service ciphertext at runtime.

### Layout (v3.2.0.0 reference — current-build has shifted offsets, see Part 1)

Reference build: 40 MB driver (v3.2.0.0), 9 sections, entry at end of `.text` (`0x26F738`). The current build (driver TDS 2026-11-20) has grown to 46 MB with entry at `0x27C438` and `.text` extended to `0x27C464` (see Part 1). The *patterns* here apply across builds; numbers may have shifted.

```
.text     0x1000    - 0x26F764   plain MSVC code (~1490 functions w/ unwind)
.rdata    0x270000  - 0x31552C
.data     0x316000  (vsize 0x51740, only 0x2200 raw)
(unnamed) 0x368000  + 0x7B00
.rsrc     0x370000  (version info)
.reloc    0x371000  (0x30DC, 6121 DIR64 entries)
(unnamed) 0x375000  + 0x7E00   <- the "cage" (exec, ~52 KB)
(unnamed) 0x37D000  + 0x2316000 (~35 MB monster section)
.pdata    0x2693000 (0x103E0, 5544 RUNTIME_FUNCTIONs — v3.2.0.0)
          current build: 5,602 RUNTIME_FUNCTIONs:
            1,405 no-handler · 4,094 EHANDLER · 69 EHANDLER|UHANDLER · 34 CHAININFO
            all 4,163 exception-carrying UNWIND_INFO route through a single
            __C_specific_handler-shape stub at 0x1400479f8
```

### Quirks

- **Several raw pointers overlap between sections.** Sloppy on purpose or just sloppy — either way it breaks lazy parsers.
- **Entry point at the END of `.text`** (`0x26F738` in v3.2.0.0; `0x27C438` in the current Nov 20 2026 build). Easy to miss.
- **"Image B" at `0x37D350 – 0x46A616`** — another ~1 MB of plain code with 4054 of its own pdata functions inside the monster section. The rest (`0x46A616` up to `~0x2693000`) is the compressed blob.
- **`.text` internal calls: 7586. Image B internal: 5815. Cross-calls between them: zero.** They only meet through the cage and pointer tables.
- **Import table: exactly ONE import.** `FLTMGR.SYS!FltRegisterFilter` (import dir `0x30CCA0`, IAT `0x30CCD8`). **Never called.** Zero static xrefs. It exists only to force fltmgr to load before `eac.sys`.
- **Debug directory `0x30CBE0`** has entries zeroed, but leftover strings sit right below:
  - `"RSDSd2L"` at `0x30CC18`
  - `"LLD PDB."` at `0x30CC24`
  - **`"Core.pdb"` at `0x30CC30`** — the engine module is called `Core`.
- **~1.1 MB of `.text`** (0x13415F bytes across 60+ islands) has **no `.pdata` coverage**. All hand-written glue: cage entry stubs, trampolines, stack switchers. Islands at:
  ```
  0x23B9BF – 0x24DC00
  0xD0590  – 0xD9E1A
  0x132A31 – 0x1399B1
  0x1472C9 – 0x14D945
  0x222AE  – 0x286ED
  ```

### Entry chain (`0x26F738` — v3.2.0.0 reference; current build entry is `0x27C438`)

> The disassembly below was captured against v3.2.0.0. The current build moved the entry point to `0x27C438` and enlarged `.text` to `0x27C464` — the `[rip + 0xa6a79]` -> `0x316188` displacement and the `0x6595E` main address have not been re-verified against the new build. The structure is representative; exact offsets require per-build verification.

```asm
0x26F708  mov    rax, qword ptr [rip + 0xa6a79]     ; -> 0x316188
0x26F70F  test   rax, rax
0x26F712  je     0x26f72f
0x26F714  movabs rcx, 0x2b992ddfa232
0x26F71E  cmp    rax, rcx
0x26F721  je     0x26f72f
0x26F723  not    rax
0x26F726  mov    qword ptr [rip + 0xa6a63], rax     ; -> 0x316190
0x26F72D  ret
```

Security-cookie companion check (cells `0x316188` / `0x316190`). Then `0x26F738` calls it, then calls the real main with the original `(DriverObject, RegistryPath)` args. **Main is at `0x6595E`** (v3.2.0.0), hand-written prologue, immediately jumps into the cage at `0x3B7FE0`.

---

## Part 2 — The obfuscation stack (byte-level)

The file is **not packed**. `.text` is plain MSVC output. The "protection" is obfuscation layered on top.

### 2.a — The cage (`0x375000 – 0x37D350`)

Unnamed exec section, ~52 KB of small trampolines, mostly no unwind info. Every trampoline shuffles the VM context (r12-relative slots), reloads state from `[r12+0x190]` / `[r12+0x198]`, jumps where it has to.

**Calling convention is "context struct", not x64 ABI.**

Example chain: `0x3B7FE0` thunks into `0x1DFF28`. Other stubs `jmp` to `0xE9C129`, `0x1365BBC`, `0x206D8DE`, `0xBD7D0A`, …

**Cage prologue** — saves everything, sets r12 = ctx frame:

```asm
0x37D00F  mov [rsp+8], r15 ... (push r15/r14/r13/r12/rsi/rdi/rbp/rbx)
          movups [rsp+..], xmm6/xmm10/xmm7/...
          pushfq                       ; save rflags
          lea r12, [rsp+8]
          ret
```

Matching restore epilogue at `0x37D134`.

### 2.b — The stack switcher (`0x23B9BF`)

Appears exactly once in the whole 40 MB. Runs callback logic on a caller-supplied stack. Call chains vanish from normal unwinders.

```asm
0x23B9BF  90            nop
0x23B9C0  57            push rdi
0x23B9C1  48 8B FC      mov  rdi, rsp
0x23B9C4  4C 8B D1      mov  r10, rcx
0x23B9C7  48 8B E2      mov  rsp, rdx        ; <- private stack
0x23B9CA  49 8B C8      mov  rcx, r8
0x23B9CD  49 8B D1      mov  rdx, r9
0x23B9D0  41 FF D2      call r10
0x23B9D3  48 8B E7      mov  rsp, rdi
0x23B9D6  5F            pop  rdi
0x23B9D7  C3            ret
```

### 2.c — The hash mix

**Old build (MinaMeow v3.2.0.0)**: splitmix64 finalizer, constant `0x9E3779B185EBCA87`, 1071 sites.

**Current build**: custom fmix64 variant, primary multiplier `0xFF51AFD7ED558CCD`, 1176 sites in driver `.text`. `0x9E3779B185EBCA87` has **0 occurrences** in the current driver.

> **Custom variant, not standard fmix64.** The routine is NOT standard Murmur3 fmix64. Multiplier `M1` (= `0xFF51AFD7ED558CCD`) is reused twice, the right-shift amount is **variable, taken from the top 4 bits of the first multiply's output**, and the terminator XORs the original input back in. MurmurHash3's second multiplier `0xC4CEB9FE1A85EC53` has 0 sites in the driver. Image-wide, 1,132 of 1,176 call sites confirm the custom-variant structure.
>
> **Per-site salts.** The community claim of "1,059 unresolved hashes" is incorrect. Those 1,059 per-call-site `imm64` constants **are not hash outputs** — they are per-site salts/multipliers that get `imul`'d against the hash output of a runtime register input to produce a composite table index. 51M hash evaluations across 11 schemes and 3 transforms yielded **zero preimages**; the constants were never hash outputs.

**Impact**: hash-reverse tables derived against MinaMeow's splitmix64 constant are invalid for the driver. New tables must be built against `0xFF51AFD7ED558CCD`.

The user-mode agent DLL (`b.dll`) has 4 sites of the old `0x9E3779B185EBCA87` — different hash functions per module.

Pattern:

**Old build (MinaMeow v3.2.0.0) pattern:**

```asm
0x214A7   shl  rdi, 0x1a               ; (arg1 << 26) | arg2  -> packed id
0x214AB   or   rdi, rcx
0x214AE   movabs rax, 0x9E3779B185EBCA87     ; <-- OLD constant (splitmix64)
0x214BB   imul rdx, rax
0x214C2   shr  rbx, 0x20
0x214C9   shr  rcx, 0x3c
0x214CD   shr  rbx, cl                 ; variable shift by top nibble
0x214D0   xor  rbx, rdx
0x214D3   imul rbx, rax
0x214D7   xor  rbx, rdi                ; = final id
```

**Current build** uses the same shape with `movabs rax, 0xFF51AFD7ED558CCD` in place of the splitmix64 constant, plus the custom variant's variable-shift / double-multiply / XOR-with-input tail noted above. Offsets have shifted — the pattern sits further into the enlarged `.text` section.

### 2.d — Hash-dispatched API resolving

The **actual "protection" of the call surface.** Every resolved call looks like the resolver at `0x21495`:

```asm
0x214DA   movabs rax, 0x40AA7C5B80C670F3
0x214E4   imul   rax, rbx              ; rbx = id from (c)
0x214E8   mov    rcx, [rip+0x2E64A1]   ; head pointer cell
0x214EF   neg    rax
0x214F2   mov    rcx, [rcx+rax]        ; <- function pointer, negative index
...
0x214F6   movabs rax, 0x6BDA2DE65E67AC64
0x21500   imul   rax, rbx
...
0x21514   movabs rax, 0xE32AB254512044E6
0x2151E   imul   rax, rbx
0x21522   mov    r9,  [rip+0x2E1397]
0x21529   sub    r9, rax
0x2152C   call   r9
```

**Each call site has its own multiplier constant.** Observed constants:

```
0x40AA7C5B80C670F3    0x6BDA2DE65E67AC64    0x3B93F13D663608E5
0xE32AB254512044E6    0xCE85B092C28DC0C2    0x4184EE92079B85D5
0xC351225F85EEC1CB    0x7544DBE290F73374    0xF429BCED6E7FBF5
0x2702763407B864F8    0x8C4A27E4BC905BC9    0x16A493048208C5AC
```

Head-pointer cells sit in `.data` / `.rdata` (near `0x302xxx`). Per-site index dictionaries live at `0x30B6C0 – 0x30BE14` (arrays of negative-looking dwords, `FFDB45xx` style).

**Result: static analysis shows no API surface; IDA shows nothing.**

### 2.e — Flattening + selector + kill switches (feature flags)

`0x18C0E6 – 0x18FE5D`, size `0x3D77`, one function. All commands get hashed, the selector picks one of 4 jump-table ranges:

```asm
0x18C146  movzx  ecx, word ptr [r8]       ; cmd word from the request record
0x18C14A  imul   eax, edi, 0x2B79
0x18C150  movzx  eax, ax
0x18C153  xor    eax, 0xAF3E
0x18C158  and    eax, ecx                 ; cmd word AND-masks the selector
0x18C15A  imul   ebp, edi, -0x3C
0x18C160  xor    r13b, 0xE5
0x18C164  cmp    eax, 0x1B3               ; range split 1
0x18C169  jle    ...
0x18C16B  cmp    eax, 0x296               ; range split 2
0x18C176  cmp    eax, 0x31A               ; range split 3
          -> movsxd rax,[rcx+rax*4]; add rax,rcx; jmp rax   (4 tables)
```

**The feature-flag bit per handler** — every handler checks its own flag before running:

```asm
0x18C19F  mov  dl, byte ptr [r11+2]      ; flags byte from request record
          mov  eax, r10d; shl eax,5; add eax,r10d; neg eax
          xor  cl, 0x55                   ; shift1 = -(33*k) ^ 0x55
          shr  dl, cl                     ; -> flags >> shift1
          imul ecx, r10d, 0x3C
          xor  cl, 0x1F                   ; mask = (k*0x3C) ^ 0x1F
          and  cl, dl                     ; test = flags & mask
          je   <skip handler>             ; == 0 -> handler is OFF
          cmp  edx, 1                     ; == 1 -> primary path
```

**EAC can switch individual detection routines on/off per session, per game, and remotely by setting bits in the request.** Bypassing one check does not bypass the system: the backend can rotate a flag. This is the trust-score mechanism in practice. See [04 user-mode agent](04-user-mode-agent.md) for the backend side.

Other flattened routines with the same pattern:

```
0x10E7E  – 0x124A4  (0x1626)      0x200F70 – 0x202284 (0x1314)
0x2CFF2  – 0x2E5CB  (0x15D9)      0x21C0C  – 0x222AE  (0x6A2)
0x4D4AA  – 0x4EAA7  (0x15FD)      0xC43FA  – 0xC5A0D  (0x1613)
0xC77A0  – 0xC8DE8  (0x1648)      0x268C00 – 0x269DD7 (0x11D7)
0x914B2  – 0x92E78  (0x19C6)
```

Rule of thumb: **anything ≥ ~`0x600` bytes is flattened.**

### 2.f — The 34 MB blob (plain, not encrypted or compressed)

`0x46A616` up to `~0x2692400` raw. **Plain unencrypted VM stream / handler store.**

The blob is **plain**, not Oodle-compressed (tested in MinaMeow's current-build
teardown, Nov 2026). The Oodle codec names present in `.rdata` at
`0x30C9B0 – 0x30CB48`:

```
Kraken Selkie Mermaid Leviathan Hydra LZHLW LZBLW LZNIB LZNA LZB16
VeryFast SuperFast default BitKnit Too High subandf aggressive disable
Optimal1..Optimal5 HyperFast1..HyperFast4
"newlz chunk type %d = %s [%d->%d]"
```

...are **compiled-in but unused** against this particular blob. The Oodle decompressor is present (part of the 5544 functions), but the "monster section" payload after `0x46A616` is **plain handler/VM stream bytecode** that gets interpreted directly by the custom VM. No decompression step is performed on the blob itself; VMProtect-style handlers walk it in place.

The blob's size (~34 MB) is entirely in-band obfuscation that slows tooling without meaningful protection.

### Implication

The blob **is** the VM program — walking it with an Oodle decoder yields garbage. Understanding it requires reversing the VM interpreter and handler dispatch, then disassembling the bytecode in place.

---

## Part 3 — DriverEntry

Predictable sequence.

### 3.1 — Self image check

Hash own `.text`, compare to baked-in SHA256, bail on mismatch. Catches naive "patch the sys on disk" attacks, which are useless anyway because the file has a WHQL cross-signature.

### 3.2 — Kernel API resolution by name

Older builds (pre-2019) had static imports. Current builds have maybe five imports; everything else is resolved at runtime via `MmGetSystemRoutineAddress`, cached into a global struct, XORed with a per-boot cookie so a kernel memory snapshot does not leak a clean pointer table.

### 3.3 — Device + symlink

```c
IoCreateDevice(drv, sizeof(DEV_CTX), <randomized name>,
               FILE_DEVICE_UNKNOWN, 0, FALSE, &g_devObj);
IoCreateSymbolicLink(L"\\DosDevices\\EasyAntiCheat", <device name>);
```

Device name has a random suffix. Symbolic link name stable because the user-mode agent needs to `CreateFile` it.

### 3.4 — Dispatch

```c
drv->MajorFunction[IRP_MJ_CREATE]         = eac_dispatch_create;
drv->MajorFunction[IRP_MJ_CLOSE]          = eac_dispatch_close;
drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = eac_dispatch_ioctl;
drv->DriverUnload                         = eac_unload;
```

### 3.5 — Callbacks installed

Current builds install:

| Callback | API | Purpose |
|-|-|-|
| Process create | `PsSetCreateProcessNotifyRoutineEx2` (win11 23H2+) <br> or `…Ex` (fallback) | Classify every new process, flag known-bad loaders. Ex2 allows pre-creation veto. |
| Thread create | `PsSetCreateThreadNotifyRoutine` | Flag unusual thread start addresses in protected processes. |
| Image load | `PsSetLoadImageNotifyRoutine` | SHA256 every loaded DLL, match against rules.bin. |
| Handle open (proc) | `ObRegisterCallbacks(PsProcessType)` | **The strip.** |
| Handle open (thread) | `ObRegisterCallbacks(PsThreadType)` | Same, for thread handles. |
| Registry | `CmRegisterCallbackEx` | Watch tamper on EAC keys + CI + BCD. |
| ETW-TI | `EtwRegisterEx` | Subscribe to kernel-asserted suspicious events. |

---

## Part 4 — IOCTL dispatcher

```c
NTSTATUS eac_dispatch_ioctl(PDEVICE_OBJECT dev, PIRP irp)
{
    auto sp = IoGetCurrentIrpStackLocation(irp);
    ULONG raw = sp->Parameters.DeviceIoControl.IoControlCode;
    ULONG code = raw ^ g_dev->ioctlXorKey;

    if (!eac_is_authed(irp->FileObject)) {
        irp->IoStatus.Status = STATUS_ACCESS_DENIED;
        IoCompleteRequest(irp, IO_NO_INCREMENT);
        return STATUS_ACCESS_DENIED;
    }

    switch (code) { /* big switch — see IOCTL inventory below */ }
}
```

### Byte-verified IOCTL surface

The driver exposes **15 IOCTLs**, all `METHOD_NEITHER`, codes in the range `0x22E007 .. 0x22E06B` on `FILE_DEVICE_UNKNOWN`. The symbolic names in the table below are community convention — the raw codes are what the driver dispatches.

**`0x22E043` is byte-proven**: it is the **NtVirtualMemory arbitrate channel** called by the usermode stub's 8 `Nt*VirtualMemory` trampolines (`NtAllocateVM`, `NtReadVM`, `NtWriteVM`, `NtProtectVM`, `NtQueryVM`, `NtFreeVM`, `NtFlushVM`, `NtSetInformationVM`). The stub builds a 40-byte record, submits it as both input and output, and if the driver returns `al != 0` with an override at `[rsp+0x38]/[rsp+0x48]`, the real ntdll syscall is **never executed** — the driver's substituted values are returned instead. If `al == 0` the call forwards to the cached real ntdll fn-ptr. This is a log-and-arbitrate channel, not a pure inline reply.

> **`0x22E043` semantics.** Live-verified behavior is the arbitrate semantic above, not an inline/constant-reply channel.

**13/15 other handler shapes** remain unresolved from static analysis alone. Resolving them requires a live game session + WinDbg on the device object; the symbolic inventory below is community convention that matches dispatcher *shape* but has not been byte-proven per code.

### The XOR key

32-bit, randomized at driver init, stored encrypted with the boot cookie in the device context. Lift live with a kernel debugger; statically it looks like another global.

### Session auth at CREATE time

At first `CreateFile`, the client has to issue `IOCTL_EAC_SESSION_AUTH` with a blob containing:
- The launcher's cert chain
- A signed proof of `(pid, timestamp, nonce)`
- The game pid

Driver verifies the signature chain against a baked-in Epic public key, confirms the pid belongs to a process whose image was launched by an authenticated EAC launcher, and stamps the file object with a trust bit. Without that bit every other IOCTL short-circuits to `ACCESS_DENIED`.

### IOCTL inventory

Symbolic names are community convention; numbers rotate per version.

| IOCTL | Purpose |
|-|-|
| `SESSION_AUTH` | Handshake (covered above). |
| `READ_MEM` | Kernel-side read of target VA range. `polite` path = `MmCopyVirtualMemory`; `attach` path = `KeStackAttachProcess` + `ProbeForRead` + SEH. |
| `WRITE_MEM_PROBE` | Reads one page, hashes, returns hash. Proves to backend that the game's `.text` at offset X still looks like Y. |
| `GET_MODULES` | LDR module list for a pid. |
| `GET_VAD` | **Full VAD tree walk.** The manual-mapped detector's ground truth. |
| `ENUM_HANDLES` | All open handles system-wide filtered to a target pid. Catches pre-callback-race handles + `LIMITED_INFORMATION` escalators. |
| `ENUM_THREADS` | Thread list + start addresses. |
| `PATTERN_SCAN` | Byte-pattern match against a VA range. Expensive, used sparingly. |
| `PROC_INFO` | PEB/TEB fields without touching user memory. |
| `DRIVER_LIST` | Loaded kernel drivers + hashes + signer cert thumbprints + **WDAC block-list match state**. |
| `CALLBACK_DUMP` | Enumerate `PsSet*` callback entries + Ob entries, hash owning driver each. |
| `PHYS_READ` | Physical-memory read via `MmMapIoSpace`. Classic current build; gone on EOS variant. |
| `SELF_CHECK` | Driver signs `(hash || nonce || bootCookie)` with RSA (likely RSA-2048 or RSA-4096; see Part 12 for embedded-key count). Agent forwards to backend. |
| `HEARTBEAT` | Keepalive. |
| `REPORT_FLAG` | Agent → driver: "I found this, add to session report." |

### READ_MEM struct

```c
struct eac_read_in  { HANDLE pid; PVOID va; SIZE_T size; ULONG flags; };
struct eac_read_out { NTSTATUS status; SIZE_T got; UCHAR data[]; };
```

---

## Part 5 — Process / thread / image callbacks

### Process callback

Classifies by image path hash.

- **Game process** → tracked in protected-pid table.
- **Known-bad loader** → flagged.
- **With Ex2 veto flag set** → `CreationStatus = STATUS_ACCESS_DENIED`, creation fails. Used sparingly, only against high-severity blocklist entries.

The driver never kills a running process. Veto is pre-creation only.

### Thread callback

Reacts only on threads in a protected process. Reads `StartAddress` from `ETHREAD` (offset floats by Windows build — EAC has a dynamic resolver), classifies:

| Start address | Verdict |
|-|-|
| Known-good game module | ok |
| EAC's own modules | ok |
| `ntdll!LdrpInitializeThunk` | ok (normal creation path) |
| Non-whitelisted module | flag |
| Not in **any** LDR module | **flag (high severity)** |

That last case is "a thread started in a VAD region with no backing module" — shellcode or a manually-mapped image.

### Image-load callback

Fires on every DLL load. Filters to protected processes. SHA256 first N pages. Matches against rules.bin's module section.

- Hash match → highest severity
- Path-suffix or byte-pattern match → medium
- Unsigned DLL under `system32` → own flag (unusual even outside cheats)

### Image classification extension filters (`0x30BE15`)

```
.ocx (0x30BE15)
.sys (0x30BE1A)
.dll (0x30BE1F)
```

Kernel drivers vs user DLLs vs OCX, sorted by name, case-insensitive helpers at `0x2544B0` family.

### System image anchors (right behind extension filters)

```
0x30BE24  \SystemRoot\System32\ntoskrnl.exe
0x30BE46  \SystemRoot\System32\securekernel.exe
0x30BE6C  \SystemRoot\System32\hvix64.exe
0x30BE8C  \SystemRoot\System32\hvax64.exe
```

Referenced by six record walkers (`0x1F17BA – 0x1F1EBB`, `0x252DC0 – 0x253125`, `0x254BF0 – 0x254C22`, `0x2569A0 – 0x256A54`, `0x25E140 – 0x25E41E`, `0x268C00 – 0x269DD7`). All validate records with an **obfuscated magic**:

```
(*(u32*)record ^ (id * -0x5163F18C)) == 0xE7AECCAE
```

> **Obsolete in the Nov 2026 build.** Both `0xE7AECCAE` and `-0x5163F18C` have **zero occurrences** in the current driver `.text` (byte-scanned Nov 20 2026). The replacement magic is unidentified; this constant does not apply to the current build. The walker addresses above are v3.2.0.0 offsets and must be re-located in the enlarged `.text`.

Version compare at `record+4`, bounds at `+0x110` / `+0x114`.

---

## Part 6 — The handle strip — `ObRegisterCallbacks`

### Registration

```c
OB_CALLBACK_REGISTRATION reg = {
    .Version                     = OB_FLT_REGISTRATION_VERSION,
    .OperationRegistrationCount  = 2,
    .Altitude                    = { L"<rotating number>" },
    .RegistrationContext         = NULL,
    .OperationRegistration       = ops,
};

OB_OPERATION_REGISTRATION ops[2] = {
    { PsProcessType,
      OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
      eac_pre_proc_handle, NULL },
    { PsThreadType,
      OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
      eac_pre_thread_handle, NULL },
};
```

The altitude is a float-as-string. EAC historically used `"321000"` (file-system AV range). Current builds have moved higher (into ~`36xxxx` range) to avoid colliding with newer gamer-focused AV products.

### The pre-op callback

```c
OB_PREOP_CALLBACK_STATUS eac_pre_proc_handle(PVOID ctx,
                                              POB_PRE_OPERATION_INFORMATION op)
{
    if (op->KernelHandle)
        return OB_PREOP_SUCCESS;                      // kernel, skip

    HANDLE targetPid = PsGetProcessId((PEPROCESS)op->Object);
    if (!eac_is_protected(targetPid))
        return OB_PREOP_SUCCESS;

    HANDLE opener = PsGetCurrentProcessId();
    if (opener == targetPid)
        return OB_PREOP_SUCCESS;                      // self

    if (eac_is_trusted_opener(opener))
        return OB_PREOP_SUCCESS;

    ACCESS_MASK* mask = (op->Operation == OB_OPERATION_HANDLE_CREATE)
        ? &op->Parameters->CreateHandleInformation.DesiredAccess
        : &op->Parameters->DuplicateHandleInformation.DesiredAccess;

    *mask &= ~(PROCESS_VM_READ | PROCESS_VM_WRITE
             | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD
             | PROCESS_DUP_HANDLE | PROCESS_SET_INFORMATION
             | PROCESS_SUSPEND_RESUME | PROCESS_TERMINATE);

    eac_telemetry_log(TEL_HANDLE_OPEN_ATTEMPT, opener);
    return OB_PREOP_SUCCESS;
}
```

### Properties of the strip

**1. It is in-place and total.** `OpenProcess` returns a handle that works but is neutered. `NtReadVirtualMemory` on it returns `ACCESS_DENIED`.

**2. "Trusted opener" is authenticode cert-hash on the opener's image.** Renaming a tool to `EasyAntiCheat.exe` does not make it trusted.

**3. The strip is not a block — it is a detection.** EAC logs every attempt with opener pid and command line; the attempt is reported even though the handle succeeded.

### Thread strip mask

```c
THREAD_SET_CONTEXT | THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME
| THREAD_TERMINATE | THREAD_DIRECT_IMPERSONATION
| THREAD_SET_INFORMATION | THREAD_SET_THREAD_TOKEN
```

---

## Part 6a — The decoy minifilter (`FltRegisterFilter`) — not a real hook

The single static import `FLTMGR.SYS!FltRegisterFilter` **does fire** at init, but not as a normal filter.

Byte-verified layout (`GOTCHA_minifilter_decoy.md`):

```
FLT_REGISTRATION  @ 0x140311e00   Size=0x70, Version=0x203
OperationRegistration @ 0x1403122f0   4 entries × 0x20 bytes
  index 0 : IRP_MJ_CREATE          -> PreOp stub (CREATE)
  index 1 : IRP_MJ_SET_INFORMATION -> PreOp stub (SET_INFO)
  index 2 : IRP_MJ = 0xFF          -> PreOp VA 0x1402480e4   <-- the lure
  index 3 : terminator
Filter body  @ 0x14038d940
VMENTER seed = 0xc16b54338d570354
```

**Index 2 uses major function `0xFF`**, which is outside the real Windows `IRP_MJ_*` range (highest real value is `IRP_MJ_PNP = 0x1B`). FltMgr will **never dispatch `MJ = 0xFF`** in V203; the handler at `0x1402480e4` is unreachable through the filter manager.

A 6,464-line devirtualization of the filter body at `0x14038d940` (behind the VMENTER seed) confirms it is a **decoy with no filter behavior**:

- Zero `PCFLT_CALLBACK_DATA` field reads
- Zero `FltGet*` calls
- Zero `IRP_MJ_*` comparisons
- Zero string comparisons against filesystem paths

Nothing in the body touches the minifilter ABI. The filter functions as a decoy: following the `OperationRegistration` table reaches the custom `0xFF` major and a 6,000+ line VM body with no filter behavior. The `0x1402480e4` PreOp VA is **not** the same as the stub VAs at index 0/1 (`0x24809A` region).

**Operational consequence:** The minifilter import is load-order plumbing plus decoy; all real I/O observation happens through the callbacks in Part 5, the Ob strip in Part 6, and the ETW-TI subscription in Part 8.

---

## Part 7 — Registry callback (`CmRegisterCallback`)

Current build watches:

```
HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat         (self)
HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS
HKLM\SYSTEM\CurrentControlSet\Control\CI                     (code integrity)
HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard
HKLM\SYSTEM\CurrentControlSet\Control\BootOptions
HKLM\SYSTEM\Setup                                            (safe-mode)
HKLM\BCD00000000                                             (BCD writes — mounted hive)
HKLM\SOFTWARE\Microsoft\Cryptography                         (MachineGuid)
```

Callback does not block — it logs and flags. **BCD writes while Fortnite is live flag high severity** (where test-signing-mode is toggled).

Note on BCD: the persistent BCD lives on disk at `C:\Boot\BCD` (BIOS) or `EFI System Partition\EFI\Microsoft\Boot\BCD` (UEFI). `HKLM\BCD00000000` is a mount by `bcdedit` and similar tools. Direct file modification bypasses the registry callback but is catchable via NTFS filter / Measured Boot drift.

### Service / persistence surface

The driver watches the service keys above because **its own kernel service entry does not persist**. Live state:

- **No persistent `EasyAntiCheat_EOSSys` kernel service** in the registry at rest. The driver `.sys` is loaded **transiently via `NtLoadDriver`** at game launch, then unloaded (or just left-in-place but service key removed) once the session ends.
- **User-mode service `EasyAntiCheat_EOS`**: `WIN32_OWN_PROCESS`, **32-bit** (`WOW64=0x14C`), `DEMAND_START`, runs as `LocalSystem`. `PROTECTION_LEVEL=NONE` (**not PPL**). `SERVICE_SID_TYPE=NONE`. `RequiredPrivileges` empty. `FailureActions` empty. Default inherited ACL (not hardened).
- **SCM SDDL** carries a non-default `(A;;RPWPRC;;;WD)` ACE granting `Everyone` `SERVICE_START + SERVICE_STOP + READ_CONTROL`. This allows the Epic Launcher to start the service without a UAC prompt, and allows a user-mode spoofer/killer to stop EAC's user-mode side without touching the registry.
- Persistent anchors under `HKLM\SOFTWARE\WOW6432Node\EasyAntiCheat_EOS` survive reboot and can be mined at next launch:
  - `ErrRpt_LastInitInfo1` = `0xFFFFF80674450000` (last driver kernel VA — leaks the prior-session KASLR base to any `HKLM\SOFTWARE` reader).
  - `ErrRpt_LastInitInfo2` = `0x02C57000` (loaded image size).
  - `Attestation\QuoteKeyStatus` = `0x2` (TPM AIK provisioned), `QuoteKeyStatusCode` = `0x0` (`TPM_RC_SUCCESS`).
- AppCompatCache (Win11 10ts format, 567 entries) is a passive `SYSTEM`-readable cross-reboot evidence surface EAC can mine at next launch — "did this binary ever execute on this host" without ever having been running when it did.

---

## Part 8 — ETW-TI subscription (critical current-build addition)

**The Microsoft-Windows-Threat-Intelligence ETW provider.** GUID: `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`.

Kernel ETW provider that emits events **from inside ntoskrnl** for specific suspicious operations. The PPL (Protected Process Light) gate applies to **user-mode consumers** of Microsoft-Windows-Threat-Intelligence — a user-mode process has to be running as PPL (anti-malware-light) to subscribe. **Kernel-mode subscribers (via `EtwRegister` / `EtwRegisterEx`) do not need PPL** — there is no PPL check on the kernel path at all. EAC subscribes from the driver, so the PPL mechanism is not involved; the WHQL cross-signature is what got the driver loaded, not what "qualifies" it for TI.

### What TI reports

Events when a process calls these from any thread:

| Operation | Event |
|-|-|
| `NtAllocateVirtualMemory` with exec protection | Virtual-allocation event |
| `NtProtectVirtualMemory` to change protection | **ProtectVirtualMemory event** |
| `NtMapViewOfSection` with exec | Mapped-view event |
| `NtReadVirtualMemory` cross-process | Cross-process-read event |
| `NtWriteVirtualMemory` cross-process | Cross-process-write event |
| `NtSetContextThread` cross-process | Context-set event |
| `NtQueueApcThread` cross-process | APC-queue event |
| `NtCreateThreadEx` cross-process | Remote-thread event |

Each event includes: **source process, target process, operation parameters, call stack.**

**EAC subscribes via the `EtwB` module** (see Part 10 manifest) and relays suspicious events into its own telemetry.

### Why this breaks spoofers

Direct evidence from the analyzed `desire_market` HWID spoof driver — strings include:

```
shm PATCH_PTE refused (EAC TI ProtectVm)
shm ALLOC refused (EAC TI AllocVm)
```

The spoofer uses shared-memory IPC (`\BaseNamedObjects\EacEmuShm`) for user-mode cheat code to request kernel operations. When the driver detects EAC's TI subscription is active, it **refuses to perform PATCH_PTE or ALLOC on behalf of user-mode**, because those would generate TI events the EAC agent relays.

**The spoofer loses capability when EAC is watching.** Commercial spoofers either:
1. Load **before** EAC's ETW subscription registers (race at boot).
2. Use operations that do not trigger TI events (physical-memory PTE writes, direct MMIO).
3. Accept the restriction and operate in constrained ways.

### Other ETW providers EAC may subscribe to (plausible, not all confirmed)

| Provider | What it reveals |
|-|-|
| `Microsoft-Windows-Kernel-Process` | Process/thread/image events (cross-check against callbacks) |
| `Microsoft-Windows-Kernel-Registry` | Every registry read/write |
| `Microsoft-Windows-Kernel-Audit-API-Calls` | Audited sensitive API calls |
| `Microsoft-Windows-DNS-Client` | DNS queries made by any process |
| `Microsoft-Windows-Winsock-AFD` | Socket operations |
| `Microsoft-Windows-TCPIP` | TCP connection events |
| `Microsoft-Windows-Kernel-PnP` | Device plug/unplug |
| `Microsoft-Windows-USB-USBHUB3` | USB hub events |
| `Microsoft-Windows-Kernel-Image` | Image load events |
| `Microsoft-Windows-Services` | Service state changes |

---

## Part 9 — The VAD walker

This is how EAC catches manually-mapped cheats. The VAD tree is Windows' record of every committed region of virtual memory: every module, heap, `VirtualAlloc`. A manually-mapped DLL does not appear in `PEB->Ldr` (loaded outside `LoadLibrary`), but its allocation still shows as a VAD. The agent asks the driver for the VAD tree, compares against LDR, and anything executable in VAD but missing from LDR is suspect.

```c
NTSTATUS eac_walk_vad(PEPROCESS proc, OUT list)
{
    auto root = (PRTL_AVL_TABLE)((PUCHAR)proc + g_vadRootOffset);
    KeAcquireGuardedMutex(&proc->AddressCreationLock);
    for (auto vad = leftmost(root); vad; vad = inorder_next(vad)) {
        entry.base   = vad->StartingVpn << PAGE_SHIFT;
        entry.size   = (vad->EndingVpn - vad->StartingVpn + 1) << PAGE_SHIFT;
        entry.prot   = decode_protection(vad);
        entry.type   = decode_type(vad);               // Private/Mapped/Image
        if (entry.type == VadImageMap) {
            auto fo = get_file_object(vad);
            resolve_path(fo, entry.path);
        }
        append(list, entry);
    }
    KeReleaseGuardedMutex(&proc->AddressCreationLock);
    return STATUS_SUCCESS;
}
```

The `EPROCESS` `VadRoot` offset floats by Windows build. EAC resolves it dynamically — a small routine fingerprints the running kernel build at init and picks the offset from a table.

---

## Part 10 — The module manifest (plaintext tags)

Four-char plaintext tags preceded by 16-byte blobs. Byte analysis of the new build shows the last few blobs contain x64 code bytes (e.g. `48 8b 00` MOV instructions), suggesting the blobs may be unrelated code tails bleeding into the tag block; this interpretation is unverified.

**Offset moved in Nov 20 2026 build**: `0x2CE200` (v3.2.0.0) → `0x303530` (current).

**Count 46 → 45 in current build** (`IZ` tag removed):

```
ClfC ClfI ClfO Clfs   CM11 CM13 CM16 CM17 CM20 CM25 CM26 CM27 CM28 CM29
CM31 CM32 CMAl CMCa CMSb CMSc   Cont Dcdd Devi EtwB   UdMI Uref UsbC
WDIs Wdog WfpC WfpS   ViMm Nhfs   Ntf0 NtFB NtFf NtFL   Obt b PcSi Uswd
Plcl ScCB SmBf SmMm SmMs
```

The Ntf group tags are `NtFB NtFf NtFL` (capital F) across both builds; MinaMeow's post rendered them as `NtfB NtfF NtfL` (transcription typo).

The prior v3.2.0.0 build also had an `IZ` tag at the end; it is absent in the current build (one manifest module retired or merged).

### Confident mappings

| Tag | What it is |
|-|-|
| `NtfL` | Load-image notify callback (the `.sys`/`.dll`/`.ocx` classifier at `0x30BE15`) |
| `NtfB` | Process-create notify (`PsSetCreateProcessNotifyRoutineEx`) |
| `NtfF` | Thread-create notify (`PsSetCreateThreadNotifyRoutine`) |
| `Ntf0` | Base notify infrastructure |
| `Obt` | `ObRegisterCallbacks` — handle protection for the game process |
| `CM11`..`CM32` | `CmRegisterCallback` handlers, **one variant per supported Windows build** |
| `CMAl` / `CMCa` / `CMSb` / `CMSc` | Registry operation families |
| `WfpC` / `WfpS` | Windows Filtering Platform callouts (C = callout layer, S = stream) |
| `ClfC` / `ClfI` / `ClfO` / `Clfs` | WFP classify callbacks (`In`/`Out`/`Stream`) |
| `Wdog` | Watchdog — self-checks |
| `Devi` / `UsbC` | Device tree + USB class — **DMA surface detection lives here** |
| `SmBf` | SMBIOS fingerprint |
| `ViMm` | Memory introspection |
| `Cont` / `Dcdd` | Container/message library |
| `EtwB` | ETW subscription (including TI) |

**Everything is per-module and feature-flagged** (section 2.e). The backend can hot-plug detection modules per game by setting bits in the request. The plaintext tags + hashes let the loader do that.

### Hook list by module tag

```
PsSetCreateProcessNotifyRoutineEx       <- NtfB
PsSetCreateThreadNotifyRoutine          <- NtfF
PsSetLoadImageNotifyRoutine             <- NtfL  (.sys/.dll/.ocx classifier @ 0x30BE15)
ObRegisterCallbacks                     <- Obt   (handle protection)
CmRegisterCallback(Ex)                  <- CM11..CM32 + CMAl/Ca/Sb/Sc
WFP callouts + classify in/out/stream   <- WfpC, WfpS, ClfC, ClfI, ClfO, Clfs
device/PnP + USB class                  <- Devi, UsbC
ETW                                     <- EtwB
watchdog                                <- Wdog
memory introspection                    <- ViMm
SMBIOS fingerprint                      <- SmBf
container/message lib                   <- Cont, Dcdd
```

### What is NOT present

- **No SSDT patching.**
- **No inline patching of anything.**
- **No IAT overwrites.**

Everything EAC does is **official callback interfaces plus its own obfuscation**.

---

## Part 11 — Scan worker — timer rotation

Runs on a 5-second loop, rotating through scans so no single tick is unboundedly expensive:

| `tick & 7` | Scan |
|-|-|
| 0 | VAD scan all protected processes |
| 1 | Thread enumeration |
| 2 | Handle enumeration |
| 3 | Module list diff vs previous |
| 4 | Self-integrity hash |
| 5 | Driver list scan |
| 6 | Callback-table dump |
| 7 | Cross-process hook heuristics |

Current builds added a second worker on a ~30s cadence doing an **environmental consistency pass**: pulls SMBIOS via WMI, compares to session-init cached values, flags drift. This is the spoofer drift detector.

---

## Part 11a — Rules / signature database (byte-anchored)

The **41-sub-pattern** signature database embedded in the driver — historically miscounted as "24 rules" in community notes — is byte-verified as:

- **41 sub-patterns** (not 24), grouped into **26 contiguous section-tag groups**, under **19 outer parent records**.
- Three recognised section tags: `.text`, `PAGE`, `PAGEKD`.
- Record format (outer): 24-byte `sig_hash` + 4-byte `subpat_count` + 4-byte zero-pad.
- Nested header: 4-byte zero + 4-byte count + 4-byte zero.
- Per sub-pattern: 8-byte `section_tag` + 4-byte `size` + 4-byte `flags` + N-byte `pattern` + N-byte `mask`.
- **Primary target confirmed: `ntoskrnl.exe`.** 28 of 41 sub-patterns land in a kernel-image section matching the rule's own section tag. The `PAGEKD` tag is unique to `ntoskrnl` / `securekernel`, which pins intent.

This is the structure PatchGuard-adjacent integrity scans walk when the `.sys` compares live kernel bytes against baked-in canonical patterns. It is **not** a cheat-signature table — it is a *kernel-image sanity table*, measuring whether `ntoskrnl` still looks like `ntoskrnl`.

---

## Part 11b — Side-channel / instrumentation anchors

Byte-anchored primitive sites in the driver. Each is a single-site occurrence — not a repeating pattern — and each is behind the cage/VM so the plain `.text` addresses below are indicative, not callable:

| VA | What |
|-|-|
| `0x1400780f4` | CPUID-sandwiched RDTSC burst (TSC fingerprint / anti-VM timing baseline) |
| `0x1401ae48e` | `LFENCE / RDMSR / LFENCE` sandwich (serialized MSR read) |
| `0x1400c76xx` | CPU-primitive dispatcher (feature-flag + primitive select) |
| `0x14045efd9` | RDPMC handler |
| `0x1402481c0` | RTM `XABORT_DEBUG` trap (hardware-TSX probe) |
| `0x140249a66` | CET `rdsspq` / `incsspq` (shadow-stack probe) |
| `0x140080919` | WRMSR/RDMSR verify shell (round-trip check) |

Byte-verified absences: **no `PAGE_GUARD`, no SGX / PKRU, no plaintext LBR / BTS / PT MSR constants.** EAC is not using processor-trace or branch-record capture from the driver at this build.

---

## Part 12 — Self-anti-tamper

Driver verifies, periodically:

- Its own `.text` against a baked-in SHA256.
- That its callbacks are still registered (its `PsSet*` entries were not unlinked).
- That the `ObCallbacks` table still contains its entry.
- That its device object is still present.

**Policy: avoid bugchecks on integrity mismatch.** On self-hash mismatch the session is flagged at maximum severity; the game does not crash and the ban follows from the backend verdict. Bugchecking legitimate but unusual configurations is avoided.

### Driver self-sign (SELF_CHECK IOCTL)

The driver signs `(hash || nonce || bootCookie)` with an **RSA private key**. The signed blob is forwarded to the backend, which verifies it with the corresponding public key. Fresh signatures per request (nonce + bootCookie) prevent replay.

What is embedded vs resolved at runtime:
- **Embedded in `.rdata`**: the 12 RSA **public** keys used for verification (session-attestation roots, rules.bin signing pubkey, self-check verifier pubkeys). These are plaintext SubjectPublicKeyInfo blobs — see offsets below.
- **NOT embedded as a plain key constant**: the RSA **private** signing key itself. It is resolved at runtime — most likely TPM-sealed material unwrapped at driver init, or a key the user-mode service hands over the shared pipe during session setup. The driver has a key *handle* in memory while running, not a static key blob that can be pattern-matched in `.rdata`.

Byte-scan of the driver found 12 RSA SubjectPublicKeyInfo OID matches (`06 09 2A 86 48 86 F7 0D 01 01 01`) in `.rdata` and zero Ed25519 OID matches (`06 03 2B 65 70`). The driver's signing path is RSA, not Ed25519. One `secp256r1` OID match at offset `0x303F8E` suggests ECDSA-P256 is also supported for alternate paths.

### Extracting the RSA signing material (hints)

- Cross-reference from the SELF_CHECK IOCTL handler.
- The driver contains 12 RSA public keys embedded in `.rdata` (first @ `0x2C035B6`). These are probably: multiple Epic session-attestation pubkeys (for rotation), Anti-Cheat Integrity CA root + intermediate pubkeys, rules.bin signing pubkey, and self-check verification pubkeys.
- The private signing key is **not** stored as a plain key constant — it is wrapped (TPM-sealed material unwrapped at init, or handed over the pipe at session setup). It is not found by grepping `.rdata`; trace from the SELF_CHECK handler through the key-unwrap routine.
- Sig is likely 256 bytes (RSA-2048) or 512 bytes (RSA-4096), not 64 bytes.

Even if the key material were extracted, the backend verifies the key matches the expected driver version; a different signing key is not recognized.

---

## Part 13 — PatchGuard / HVCI / DMA Protection context

What the driver has to coexist with.

### PatchGuard (Kernel Patch Protection)

Periodically verifies a set of kernel structures and `.text` regions. Modifications → bugcheck `CRITICAL_STRUCTURE_CORRUPTION` (0x109).

Protected (non-exhaustive):

| Structure | What is protected |
|-|-|
| `ntoskrnl.exe` `.text` | Inline hooks = bugcheck |
| `SSDT` | Patching = bugcheck |
| `IDT` | Hooking = bugcheck |
| `GDT` | Modifications = bugcheck |
| Syscall MSRs (`LSTAR`, etc.) | Rewriting = bugcheck |
| `PsInvertedFunctionTable` | Exception table |
| `KiServiceTable` | System call table |

**Everything EAC does is legal callback territory.** Any cheat driver has to coexist with EAC's callbacks without breaking the semantics EAC expects.

### HVCI (Hypervisor-Protected Code Integrity)

When enabled:
- Kernel pages marked executable must have a valid Microsoft-rooted signature.
- No kernel-mode `rwx` pages.
- Driver loads outside the Microsoft signing chain are rejected by the hypervisor.

**Implications for cheat drivers:**
- **BYOVD on an HVCI-enabled system is harder.** The vulnerable driver loads but arbitrary mapped code has to pass the hypervisor's integrity check too.
- `kdmapper` fails on HVCI-enabled systems unless specifically designed for HVCI bypass.
- EAC reports HVCI state as part of environmental fingerprint. Systems with HVCI off are a data point. **Turning HVCI off to run a cheat is itself a soft flag.**

### DMA Protection / Kernel DMA Protection

- UEFI firmware's `DMA Protection` setting.
- Windows' `Kernel DMA Protection` policy.
- VT-d / AMD-Vi (IOMMU) state.

When enabled, **PCIe devices can only DMA into memory the OS has explicitly mapped for them.** Breaks external DMA cheats cleanly.

EAC reports DMA Protection state. Systems with it off while a DMA cheat is active is a correlation data point.

### WDAC (Windows Defender Application Control)

Block list for vulnerable drivers, updated by Microsoft quarterly. EAC's `DRIVER_LIST` IOCTL returns each loaded driver's WDAC-match state.

Known block-listed vulnerable drivers (representative subset):

```
RTCore64.sys       (MSI Afterburner — arbitrary MSR R/W)
GPC-U64.sys        (GPC — physical memory R/W)
ATSZIO64.sys       (ATSZ — arbitrary MSR + I/O)
GDRV.sys           (Gigabyte — arbitrary I/O port)
DBUTIL_2_3.sys     (Dell — arbitrary MSR R/W)
WDLoadNTDriver.sys / WinRing0*.sys (arbitrary MSR)
AsIO.sys           (ASUS — arbitrary I/O port + MSR)
EneIo.sys          (ENE — physical memory read)
NalDrv.sys         (Intel Nahimic — arbitrary MSR)
AMDRyzenMasterDriver.sys  (MSR + memory primitives)
cpuz141.sys / cpuz149.sys  (MSR + physical memory)
GLCKIO2.sys        (GIGABYTE — primitive)
HwRwDrv.sys / HpqKbFiltr.sys  (various HP)
rzpnk.sys          (Razer Synapse — CVE-2022-27235-ish)
piddrv.sys / piddrv64.sys  (memory primitives)
```

**EAC flags on WDAC-match regardless of whether the signature is still valid.** Microsoft revokes faster than Epic's rules.bin updates.

---

## Part 14 — Image-B (the hidden ~1 MB code)

Separately worth calling out: the `0x37D350 – 0x46A616` region inside the "monster section" contains ~1 MB of plain code with 4054 pdata functions of its own. Zero cross-calls to `.text`. Only accessible via the cage and pointer tables.

This is where the most-sensitive routines live — the pin check implementation, the rules.bin decryptor, the RSA signing path (see Part 12; RSA confirmed by byte-scan OID evidence). Researchers refer to it as "Image B."

Reversing Image B is essentially a separate subproject — its calling convention, its internal pointer table, its handler entries are all isolated from the "normal" code at `.text`.

---

## Part 15 — Correctness checklist

Values that rotate per build and must be re-derived from the target binaries:

- [ ] Device name (random suffix)
- [ ] Symbolic link name
- [ ] `ObCallbacks` altitude string
- [ ] IOCTL XOR key
- [ ] Numeric IOCTL codes (after XOR)
- [ ] `ObCallback` strip mask for process AND thread
- [ ] Baked-in Epic pubkey location (for session_auth verification)
- [ ] Baked-in Epic pubkey location (for self-check signing)
- [ ] 45-tag module manifest content (46 in older builds; current is 45 after `IZ` removal — should match the list in Part 10 ± version-rotations)
- [ ] Handler feature-flag table layout
- [ ] Record walker magic constant
- [ ] Oodle blob offset + size
- [ ] Image B boundaries

All these rotate across builds; the architecture does not.

---

**Next:** [03 — User-mode launcher](03-user-mode-launcher.md)
