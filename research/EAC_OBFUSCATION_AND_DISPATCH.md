---
title: "EAC obfuscation and dispatch"
last_updated: 2026-12-08
---

# EAC obfuscation and dispatch

§A catalogs the obfuscation layers present in the driver + agent
binaries. §B catalogs the two hash-dispatch families used to resolve
runtime indirect calls: MurmurHash3-style `0xFF51AFD7ED558CCD` dominates
the Nov 2026 build; legacy splitmix64 `0x9E3779B185EBCA87` survives at
four agent sites only.

---

## A. Obfuscation layers — VMProtect, custom VM, CFG flattening, anti-debug, anti-dump

## Overview

EAC ships four PEs and runs them through **seven** largely orthogonal obfuscation layers:

| # | Layer                                       | Primary binary             |
|---|---------------------------------------------|----------------------------|
| A | VMProtect-style x64 virtualization          | driver, b.dll, (Setup.exe) |
| B | fmix64-variant hash-dispatch API resolver   | driver (1176x), b.dll (1973x), a.dll (565x) |
| C | Per-site encrypted named-object / string    | a.dll runtime, b.dll runtime |
| D | Polymorphic control-flow (opaque preds, register renaming, pop/push prolog chaining) | driver, b.dll, a.dll |
| E | Zero-IAT import hiding (hash-resolved, no rebase table) | b.dll (0 imports), driver (1 import) |
| F | Anti-debug plumbing                         | driver (DR/CR bus), b.dll (TEB walk), svc (direct IAT), a.dll (string probes) |
| G | Anti-VM plumbing                            | driver (cpuid/rdtsc/sidt/sldt/sgdt/smsw), a.dll (env/vendor string probes) |

The seven layers compound. For example, a single detection call site in the driver is: (1) emitted from the VMP front-end (so it sits inside the big VM blob, not plain x64), which invokes (2) a hash-dispatch stub whose key is produced by a per-site fmix64 variant, whose table pointer is read from a .rdata slot that was (3) populated at `DriverEntry` by decrypting an encrypted-named-object. The anti-tool string compared against a probed process name was (3) decrypted from a per-key seed, and the lookup table itself is (4) addressed through an opaque "neg idx into table-end" form. The caller (5) has no IAT entry for `PsGetProcessImageFileName` (it was resolved by hash), so `pefile` reports that the driver only imports `FltRegisterFilter`. If the consumer of the resolved call attempts to run under a hypervisor, (6) one of the 30 cpuid probes or 32 rdtsc probes fires and routes through a different error-path.

Byte-cited coverage estimates (file sizes, section-size percentages, pattern-count floors):

- **driver**: 46,171,808 B total. .text is 2,602,596 B (5.6%). An **unnamed CODE+READ section at VA 0x14038d000, vsize 0x28b9000 (41 MiB, 92.5% of image)** holds the VMP bytecode / handlers. Coverage ceiling: 92.5% of code mass is VMP'd.
- **b.dll**: 24,245,760 B total. .text is 2,693,658 B (10.7%). An **unnamed CODE+READ section at VA 0x180390000, vsize 0x1401000 (20 MiB, 86.5% of image)** holds the VMP bytecode. Coverage ceiling: 86.5%.
- **a.dll (packed)**: 36,403,128 B total. **.data at VA 0x180103000, vsize 0x2110ec0 (33 MiB, 92.9% of image), characteristics 0xC0000040 (R+W, no EXEC), entropy 7.997** — this is the encrypted/packed payload, not a VMP blob. At runtime it expands into an 82,486,617 B image (`adll_loaded_v2.dmp`). That runtime image is itself virtualized by the same VMP-style VM as the driver and b.dll.
- **svc (i386)**: 1,041,336 B. No VMP blob, no hash-dispatch, normal MSVC-linked service EXE. All obfuscation on svc lives in TLS-pin plumbing and config-decryption plumbing, documented in `TLS_PIN_HARNESS.md`.

---

## A. VMProtect-style virtualization

### A.1 The telltales

VMProtect x64 leaves no `"VMProtect"` ASCII in any of the four PEs (`data.count(b"VMProtect")` returns 0 across all four — scanned whole file). No `.vmp0`/`.vmp1` section names either. The protector is either a stripped VMProtect build or a custom-tuned derivative. The structural fingerprint is strong:

1. **A single giant CODE+READ section** carrying the VM bytecode + handler table + the per-VMENTER stubs. It is the last code section in the image and is almost always unnamed.
2. **VMENTER stubs of the shape**: `push imm32 ; call/jmp rel32 -> inside the giant section`. These sit inside .text and hand execution off to the VM.
3. **Handler tables inside the giant section**: 30,073 `call rel32` instructions internal to the driver's VMP blob — i.e. the handlers chain-call each other (standard VMP internal control-flow).
4. **High-but-not-maximal entropy** on the blob (driver 6.668, b.dll 6.658). Code-like, not solid-encrypted — because handlers are the x64 machine code that runs, with bytecode interleaved.

Section geometry (from `pefile`):

```
driver EasyAntiCheat_EOS.sys  base=0x140000000
  .text       VA=0x001000    vsize=0x0027b464  chars=0x68000020  (CODE+EXEC+READ)   ← stubs/vmenters
  .rdata      VA=0x27d000    vsize=0x000a9834  chars=0x48000040  (IDATA+READ)      ← hash tables
  .data       VA=0x327000    vsize=0x00050d30  chars=0xc8000040  (R+W)
  (unnamed)   VA=0x38d000    vsize=0x028b9000  chars=0x68000000  (EXEC+READ)       ← VMP blob, 41 MiB
  .pdata      VA=0x2c46000   vsize=0x00011000

b.dll EasyAntiCheat_EOS.dll  base=0x180000000
  .text       VA=0x001000    vsize=0x00291a1a  chars=0x60000020  (CODE+EXEC+READ)
  .rdata      VA=0x293000    vsize=0x00076fec  chars=0x40000040
  .data       VA=0x30a000    vsize=0x00076f94  chars=0xc0000040
  (unnamed)   VA=0x390000    vsize=0x01401000  chars=0x68000000  (EXEC+READ)       ← VMP blob, 20 MiB
  .pdata      VA=0x1791000   vsize=0x00009000
```

### A.2 Byte-level VMENTER sites

Filtering `push imm32 ; call rel32` where the call target lands inside the VMP blob yields a strict lower bound of VMENTERs:

- **driver**: 50 strict push+call vmenters + 9 strict push+jmp vmenters + 170 plain `call rel32` crossings from .text into the blob. Every push+call vmenter target collapses to one of **two dispatcher entrypoints**: 0x14038d18e and 0x14038d3d8 (both at the start of the VMP blob).
- **b.dll**: 28 strict push+call vmenters + 143 plain-call crossings. Dispatchers at 0x180390039 and 0x180390405.
- **a.dll (packed)**: has no VMP blob in this form — its VM is in the packed payload and comes online only after runtime unpack.
- **svc**: no VMP. The 388 push+call sites in .text are ordinary x86 calls inside the service's own .text.

Representative byte run (driver push+call vmenter at VA 0x1400fe7c7):

```
file 0x00fdbc7 | VA 0x1400fe7c7 | push imm32 ; call rel32 -> 0x141f06ae6 (inside the 41-MiB blob)
```

The polymorphic vmenter forms VMProtect also uses (not counted in the 50) include:

- `mov eax, imm32 ; add rax, rcx ; jmp rax` (indirect dispatch through a register)
- `mov rax, [r12+0xb8] ; add rax, imm32 ; jmp rax` (vtable-anchored dispatch)
- Example at VA 0x14000ba9d — the full polymorphic prolog:

```
0x14000ba95:  mov word ptr [rax + rax*8], fs      ; junk
0x14000ba9d:  stc                                  ; junk
0x14000ba9e:  rol byte ptr [rsi + 0x460b50df], 1   ; junk — long-opcode block to pack the .text
0x14000baa5:  add rax, rcx
0x14000baa8:  jmp rax                              ; vmenter via register
0x14000baaa:  mov eax, 0x457b8e
0x14000baaf:  add rax, qword ptr [r12 + 0xb8]
0x14000bab7:  jmp rax                              ; another vmenter via register
```

Because the polymorphic forms don't match the simple `68 ?? ?? ?? ?? E8 ?? ?? ?? ??` byte pattern, a byte-sweep gives a **count floor**, not an exact VMENTER count. `FORTNITE_EAC_COMPLETE.md` §driver cites 12,956 VMENTER sites; that number is a **byte-sequence sweep** (counting any `push imm32 ; <ctrl>`) over the entire 46 MiB file including the blob, so it double-counts jump-tables and byte-aligned data. The strict-pattern readings:

| Binary | strict push+call  | strict push+jmp  | plain-call crossings (.text -> blob) |
|--------|-------------------|------------------|--------------------------------------|
| driver | **50**            | **9**            | **170**                              |
| b.dll  | **28**            | **0**            | **143**                              |

### A.3 Coverage estimate

Section-size estimate (code-mass fraction that is virtualized):

- **driver**: 41,004 KiB blob / 2,541 KiB .text ≈ **94.1% of executable mass is VMP'd** (blob / (.text + blob)).
- **b.dll**:  20,484 KiB blob / 2,630 KiB .text ≈ **88.6%**.
- **svc**:    0% (no blob).

This is an upper bound: it assumes every byte of the blob is live VMP code. Realistically the blob holds handler blocks + bytecode streams + alignment padding, so **meaningful** coverage (functions of interest) is closer to the portion the devs chose to virtualize — the handbook claims the 15 driver IOCTLs are 13/15 VMP'd (`BAN_PIPELINE_WALKTHROUGH.md`), the integrity-scan paths in b.dll are fully VMP'd, and the ciphertext-table constructors are fully VMP'd. The packed-a.dll has its own VMP after unpack (confirmed below).

### A.4 Live runtime cross-check: a.dll

In `adll_loaded_v2.dmp` (82 MiB expanded a.dll), `push imm32 ; call rel32` into the biggest section counts **more than 842** sites — the dump is itself a VMP image once unpacked. The runtime image carries:
- 4 fmix64 C1 constant sites at 0x480ba47, 0x489042f, 0x48905aa, 0x48909c2 (reused imported routines from b.dll),
- 565 splitmix64 M2 sites inherited from the packed .text (`EasyAntiCheat.packed (1).dll` carries exactly 565 of these),
- 11 rdtscp sites, 605 cpuid sites.

---

## B. Murmur3-fmix64 variant hash-dispatch API resolver

This is the main anti-reverse surface. Every kernel API the driver calls (and every ntdll routine b.dll/a.dll calls) goes through it. The mechanism is labelled "splitmix64-m2" for b.dll/a.dll and "Murmur3-fmix64" for the driver; **both** are the same algorithmic shape with a different multiplier constant per binary.

### B.1 Algorithm (recovered from byte run at driver VA 0x14000aa94)

```asm
; prolog — standard MS x64 callee-saved save
0x14000aa94  push r15 ; push r14 ; push r13 ; push r12 ; push rdi ; push rsi ; push rbp ; push rbx
0x14000aaa0  sub  rsp, 0x48

; the hash
0x14000aaa4  mov    rsi, rcx                     ; rcx = input key x (the hash seed from the caller)
0x14000aaa7  movabs r12, 0x8266e79a7b37da5       ; per-site mixing constant C_site
0x14000aab1  movabs rax, 0xff51afd7ed558ccd      ; <<<< driver multiplier M (fmix64 C1)
0x14000aabb  mov    rdx, rcx                     ; rdx = x
0x14000aabe  imul   rdx, rax                     ; rdx = x * M
0x14000aac2  mov    r14, rdx
0x14000aac5  shr    r14, 0x20                    ; r14 = (x*M) >> 32
0x14000aac9  mov    rcx, rdx
0x14000aacc  shr    rcx, 0x3c                    ; rcx = (x*M) >> 60
0x14000aad0  shr    r14, cl                      ; r14 = ((x*M)>>32) >> ((x*M)>>60)
0x14000aad3  xor    r14, rdx                     ; r14 ^= x*M
0x14000aad6  imul   r14, rax                     ; r14 *= M
0x14000aada  xor    r14, rsi                     ; r14 ^= x               <--- fmix64-variant "shifted finalize"
0x14000aadd  imul   r12, r14                     ; r12 = r14 * C_site
0x14000aae1  mov    rax, qword ptr [rip + 0x30e020]   ; <-- driver hash table pointer
0x14000aae8  mov    r15, r12
0x14000aaeb  neg    r15                           ; r15 = -(x fmixed * C_site)
0x14000aaee  cmp    qword ptr [rax + r15], 0      ; negative-index lookup into table-end
```

Reduced to pseudo-code:

```c
uint64_t h(uint64_t x, uint64_t M, uint64_t C_site) {
    uint64_t t  = x * M;
    uint64_t s  = (t >> 32) >> ((t >> 60) & 0x3F);
    uint64_t y  = (s ^ t) * M;
    uint64_t y2 = y ^ x;              // fmix64-shifted finalize
    return y2 * C_site;               // per-site poly-constant mixing
}
```

This is **a fmix64 with the second constant replaced by a per-call-site random 64-bit constant** — defeats signature-scanning on both `0xFF51AFD7ED558CCD` and `0xC4CEB9FE1A85EC53` together (the canonical second constant 0xC4CEB9FE1A85EC53 appears **0 times** in the driver image).

### B.2 Multipliers by binary

Computed by direct literal count (whole image and .text slice):

| Multiplier constant                   | Role                | driver .text | b.dll .text | a.dll_pk .text | svc .text | adll_loaded (global) |
|---------------------------------------|---------------------|-------------:|------------:|---------------:|----------:|---------------------:|
| `0xFF51AFD7ED558CCD` (fmix64 C1)      | driver dispatcher   | **1176**     | 0           | 0              | 0         | 4                    |
| `0xC4CEB9FE1A85EC53` (canonical C2)   | (unused — hidden)   | 0            | 0           | 0              | 0         | 4                    |
| `0x94D049BB133111EB` (splitmix64 M2)  | b.dll + a.dll disp  | 0            | **1973**    | **565**        | 0         | 565                  |
| `0x9E3779B97F4A7C15` (splitmix delta) | (not used as disp)  | 0            | 0           | 0              | 0         | 0                    |
| `0x87C37B91114253D5` (Murmur3 M1 C1)  | not used at scale   | 0            | 0           | 0              | 0         | 1                    |
| `0x811C9DC5` (FNV-1a 32 offset)       | small helper        | 0            | 0           | 0              | **2**     | 8                    |

**Headline numbers**:
- **driver: 1176 fmix64-C1 literal sites in .text** — matches the handbook's "1176-site mechanism" exactly.
- **b.dll:  1973 splitmix64-M2 literal sites in .text**.
- **a.dll (packed): 565 splitmix64-M2 literal sites** (and the runtime dump carries exactly 565, confirming the packer doesn't re-rename the constant).

### B.3 Per-site polymorphism — register rename

The constant-load destination register is chosen randomly per site. Distribution across b.dll's 1973 sites (REX.W + B8+r encoding — all 16 GPRs):

```
rax=1142  r8=270  rdx=203  r9=164  r10=94  r11=49  rsi=22
rcx=16    rdi=5   r14=3    r15=3   rbx=2   rbp/rsp/r12/r13=0
```

Rax dominates (1142/1973 = 58%) but every non-stack GPR is used — the hash loader is renamed per-site by the obfuscator. Signature-scan rules must bind the constant, not the register.

### B.4 The hash table

Driver dispatcher-first-site at VA 0x14000aae1:
```
mov rax, qword ptr [rip + 0x30e020]       ; RIP after insn = 0x14000aae8
                                           ; table @ 0x14000aae8 + 0x30e020 = 0x140318b08
```
Table at VA 0x140318b08 lives in **.rdata** at file offset 0x317508, and the first 16 qwords are pseudo-random:

```
0x140318b08  0xdbecd963498ebbb8
0x140318b10  0xace5b4eefd2338c8
0x140318b18  0xd6c211ff5bbffc90
0x140318b20  0x730523d5f7a8d858
0x140318b28  0x74ac493838551160
...
```

These are either (a) hash→API-pointer mappings that get populated at `DriverEntry` by resolving each hash against the exported routine set of ntoskrnl+hal, or (b) ciphertext constants that get decrypted to the mapping table at runtime. The `cmp [rax + r15], 0` test (with `r15 = -(mixed * C_site)`) is the standard negative-index-into-table-end form — the table is accessed from the END, going backwards.

b.dll dispatcher-first-site at VA 0x180001069:
```
mov r8, qword ptr [rip + 0x2f4ca0]        ; RIP after insn = 0x180001070
                                           ; table @ 0x180001070 + 0x2f4ca0 = 0x1802f5d10
```
b.dll hash-table lives in .rdata at file offset 0x2f4d10; first 16 qwords:
```
0x1802f5d10  0x8d1cab44574072f6
0x1802f5d18  0xd486ceb16d7b1b40
0x1802f5d20  0x02b0e78f5d3eb91a
0x1802f5d28  0x97811423fe84beaf
...
```

a.dll (packed) dispatcher-first-site at VA 0x180003784:
```
mov rcx, qword ptr [rip + 0xf90d5]        ; RIP after insn = 0x18000378b
                                           ; table @ 0x18000378b + 0xf90d5 = 0x1800fc860
```

### B.5 How to resolve a hash to an API name

Static decode flow (no runtime needed):
1. Enumerate exports of every DLL EAC could reach: `ntoskrnl.exe`, `hal.dll`, `fltmgr.sys`, `ntdll.dll`, `kernel32.dll`, `kernelbase.dll`, `advapi32.dll`, `user32.dll`, `ws2_32.dll`, `crypt32.dll`, plus EOSSDK exports.
2. For each export name, compute the hash as `h(seed, M, C_site)` for **some seed** — the seed is either a constant per-DLL or a constant-per-process baked into the binary. For the driver, the seed is proposed to be the loaded base of ntoskrnl (resolved via `PsLoadedModuleList`).
3. Pre-build a `{hash: name}` table over all candidate APIs; iterate the 1176 caller sites; look up each site's constant tuple `(M, C_site)` from disassembly; invert the hash.

Example resolver call site (driver VA 0x14000b682):

```
0x14000b67c  push rsi
0x14000b67d  push rbx
0x14000b67e  sub  rsp, 0x28
0x14000b682  mov  rax, rcx                        ; rcx = key
0x14000b685  movabs r8, 0xff51afd7ed558ccd         ; M
0x14000b68f  mov  r9, rdx
0x14000b692  imul r9, r8                           ; r9 = key * M
0x14000b696  mov  r10, r9 ; shr r10, 0x20
0x14000b69d  mov  rcx, r9 ; shr rcx, 0x3c
0x14000b6a4  shr  r10, cl ; xor r10, r9
0x14000b6aa  imul r10, r8 ; xor  r10, rdx
0x14000b6b1  mov  bl, byte ptr [rax + 8]            ; <--- inline fetch from caller-supplied object
0x14000b6b4  mov  rsi, qword ptr gs:[0x188]         ; <--- kernel GS: KPCR.CurrentThread
0x14000b6bd  movabs rax, 0x8c058e655b774333          ; next per-site mixing constant
```

The `gs:[0x188]` read is *KPCR.PRCB.CurrentThread* — classic kernel resolver preamble (thread-local hash seed material).

### B.6 Why `pefile` under-reports imports

The driver's declared IAT is exactly one entry:
```
FLTMGR.SYS!FltRegisterFilter @ 0x14031de78
```
Every other kernel API (NtCreateFile, PsSetLoadImageNotifyRoutine, ObRegisterCallbacks, ZwQuerySystemInformation, ExAllocatePoolWithTag, MmGetSystemRoutineAddress, etc.) is resolved through the 1176 hash-dispatch sites. `pefile` therefore shows only `FltRegisterFilter`, and the dossier handbook lists the driver as "hash-resolved": the IAT is a decoy for the MS filter-manager API only, because the OS requires at least one import to recognise this as a filter driver.

b.dll's IAT is **entirely empty**. 1973 hash-dispatch sites + **106 real `syscall` instructions in .text** carry every kernel call (whole-file `0F 05` byte-scan is 265, but 131 of those hits fall inside the 20-MiB VMP blob as encoded bytecode / handler-immediates rather than real `syscall` opcodes, and 28 more are byte-aligned noise in .rdata/.data/.pdata — byte-verified).

---

## C. String & named-object obfuscation

Documented in detail in `ADLL_NAMEDOBJ_INVENTORY.md`; summarised here with byte-level cites.

**None of the four PEs carry plaintext for anti-tool names, anti-VM vendor names, blocklist driver names, or the error-code universe.** All of those strings materialise only in the runtime image.

String-level scan (driver + b.dll + a.dll_pk + svc, whole file):

```
"VBoxGuest":    0   0   0   0
"VMware":       0   0   0   0
"vmtoolsd":     0   0   0   0
"Cheat Engine": 0   0   1   0     (adll_pk has it as encrypted(?) copy near 0xfef1f1)
"frida":        0   0   0   0
"mitmproxy":    0   0   0   0
"Scylla":       0   0   0   0
"ollydbg":      0   0   0   0
"x64dbg":       0   0   0   0
"VirtualBox":   0   0   1   0     (one plaintext hit inside adll_pk's packed .data)
"ScyllaHide":   0   0   0   0
```

The **runtime a.dll image** (`adll_loaded_v2.dmp`, 82 MiB) is where the universe decrypts into:

Error-code string blob in the runtime image (one contiguous region near offset 0xfeeb75):

```
HideToolz . launcher_error . error_memory . NtWriteVirtualMemory . NtAllocateVirtualMemory
launcher_error.error_failed_path_query . launcher_error.error_memory_ex
setup_error.error_service_ex . launcher_error.error_generic_ex . 0x . RWDrv
launcher_error.error_service_update_timeout . host . bugreport.chk_sendreport . WinDivert
launcher_error.error_start . Secure Boot . bugreport.btn_exit . VirtualBox Exploit
launcher_error.error_instance_count_limit . 64bit . 32bit . extended master secret
launcher_error.error_bad_exe_format . setup_error.error_rights
launcher_error.error_unknown_process . NtCreateUserProcess
bugreport.btn_showdetails . bugreport.btn_hidedetails . Iuebesks . VirtualHardwares
launcher_error.error_set_environment_variables . Xenos Injector
launcher_error.error_forbidden_driver . launcher_error.error_unrecognized_blacklisted_driver
launcher_error.error_deleted_driver . launcher_error.error_unsigned_driver
Windows Kernel Explorer . Process Hacker . launcher_error.error_another_launcher
launcher_error.error_debugger . launcher_error.error_patched_boot_loader
bugreport.lbl_header . Unknown . Connection . launcher_error.error_game_security_violation
launcher_error.error_configuration_validation . launcher_error.error_certificate_validation
launcher_error.launcher_error::error_application
launcher_error.error_incompatible_driver_version
key expansion . game_error.error_tool_forbidden
launcher_error.error_uncpath_forbidden . WinPmem . launcher_error.error_forbidden_tool
ntdll.dll . game_error.error_virtual . launcher_error.error_dotlocal
Global Hack . content-length . Content-Length
launcher_error.error_case_sensitive_game_path . launcher_error.error_process_crash
launcher_error.error_kernel_debug . launcher_error.error_already_running
launcher_error.error_game_running
WinDbg . BattlEye . bugreport.btn_continue . launcher_error.error_failed_to_execute
launcher_error.error_kernel_dse . game_error.error_missing_secure_core_feature
Moonlight Engine . Cheat Engine . launcher_error.error_unknown_game
bugreport.title . launcher_error.error_driver_handle . launcher_error.error_safe_mode
bugreport.error_code . launcher_error.error_incompatible_service
StartService . launcher_error.error_disk_space . setup_error.error_encrypted
launcher_error.error_win10_22h2_required . setup_error.error_not_installed
failed . launcher_error.error_driver_verifier_enable
```

(This is the entire decrypted error-string / signature blob in the runtime a.dll image, pulled from offset 0xfeeb75 ±1 KiB with non-printable bytes elided.)

### C.1 Named-object decryption shape

Per `ADLL_NAMEDOBJ_INVENTORY.md`, the 4 encrypted named-object probes at adll runtime VAs 0x18009bd6d..0x18009bea2 (3× `OpenEventW` + 1× `OpenFileMappingW`) decrypt their L"..." target names from:

```
seed = [rbp - 0x58]                           ; loaded by a single instruction at 0x18009b98b
m    = 0x94D049BB133111EB                     ; splitmix64 M2 — same as the API resolver
decoded_wchar[i] = multiplicative_hash_variant(seed, m, imm64_const[i])
```

11 imm64 constants per probe, byte-recovered from `ADLL_NAMEDOBJ_INVENTORY.md`. The seed (`r11 ← [rbp-0x58]`) is a per-process runtime value — static recovery needs the runtime r11 (3 constant guesses failed per the inventory). Same mechanism decrypts the 400+ error-code strings above.

---

## D. Control-flow obfuscation

### D.1 Opaque register-indirect dispatch

The standard VMP form in driver .text (recovered at VA 0x14000ba9d):

```
0x14000baa5  add rax, rcx
0x14000baa8  jmp rax                  ; opaque indirect — target = f(rax, rcx) at runtime
0x14000baaa  mov eax, 0x457b8e
0x14000baaf  add rax, qword ptr [r12 + 0xb8]
0x14000bab7  jmp rax                  ; opaque indirect — target = [r12+0xb8] + 0x457b8e
```

`r12` at this point holds a VM-context pointer whose +0xb8 slot is overwritten at every VM step, so static analysis can't resolve the jmp target without full VM emulation.

### D.2 Junk-op padding between real instructions

The driver padding of real control-flow with long-encoded garbage can be seen around every polymorphic vmenter. Example at VA 0x14000ba8e:

```
0x14000ba8e  and  al, 0x98                            ; junk
0x14000ba90  add  dword ptr [rax], eax                ; junk long form
0x14000ba92  add  byte ptr [rcx + 3], cl              ; junk
0x14000ba95  mov  word ptr [rax + rax*8], fs          ; junk — rare encoding
0x14000ba9d  stc                                      ; junk — single-bit flag op
0x14000ba9e  rol  byte ptr [rsi + 0x460b50df], 1      ; junk — long-encoded, uses 32-bit disp
```

None of those junk instructions execute at runtime; they inflate `.text` so pattern scanners mis-align.

### D.3 Prolog chaining (one-instruction sled)

Every hash-resolver callee shares the same callee-save sequence, and because the dispatcher is called 1176 times (driver) and 1973 times (b.dll), VMP-obfuscated sites coexist with non-obfuscated prolog+epilog chains. The pattern at the driver entry (VA 0x14000aa94):

```
push r15 ; push r14 ; push r13 ; push r12 ; push rdi ; push rsi ; push rbp ; push rbx ; sub rsp, 0x48
```

appears 6± times across the first 4 KiB of .text. All share the exact same byte sequence because the dispatchers all share it — making function-boundary disambiguation hard.

### D.4 Transactional Memory (TSX) based tamper-probing

The driver VA 0x1402481c0 carries:

```
0x1402481c0  xbegin 0x1402481c9     ; starts a hardware transaction
0x1402481c6  xend                   ; commit (empty tx)
0x1402481c9  ret
0x1402481ca  xbegin 0x1402481da     ; tx with body
0x1402481d0  mov al, byte ptr [rcx] ; read
0x1402481d2  call rcx               ; indirect call
0x1402481d4  xend                   ; commit
0x1402481d7  mov al, 1 ; ret        ; returned "success"
0x1402481da  xor al, al ; ret       ; returned "abort — tampering/single-step detected"
```

TSX transactions abort on *any* exception, including INT 3 (breakpoints), page faults, and most hypervisor transitions. The two-arm return (al=1 success / al=0 abort) is a cheap, non-syscall, non-cpuid tamper probe. Only 1 TSX site is cataloged here, but the pattern is present — defeating single-step and page-trap-based hooks.

### D.5 Exotic privileged-op sequences

Driver VA 0x140197280..0x1401972b9 chains `wrmsr ; xgetbv ; xsetbv ; rdpmc` — a 4-instruction privileged sequence that only runs correctly on bare metal with the expected CPU features. Any VM that doesn't faithfully emulate all four (and `rdpmc` is commonly trapped on PV hypervisors) falls off the happy path:

```
0x140197286  wrmsr                     ; (rdx:rax -> MSR[ecx])
0x140197288  nop ; nop                 ; alignment / timing
0x14019728c  xgetbv                    ; (rdx:rax <- XCR[ecx])
0x14019728f  shl rdx, 0x20 ; or rdx, rax
0x14019729e  mov ecx, r9d ; shr rdx, cl
0x1401972a1  ...
0x1401972a6  xsetbv                    ; (XCR[ecx] <- rdx:rax)  — privileged write
0x1401972ad  rdpmc                     ; (rdx:rax <- PMC[ecx])  — trapped by many HVs
```

---

## E. Import hiding

Summary table (from `pefile.DIRECTORY_ENTRY_IMPORT`):

| Binary          | IAT entries | What EAC calls                               |
|-----------------|------------:|----------------------------------------------|
| driver.sys      | 1           | ~400–600 kernel APIs via 1176 hash-dispatch; **9** real `syscall` sites in .text (whole-file `0F 05` byte-scan = 148, but 106 of those are false positives inside the 41-MiB VMP blob and the rest scatter across .rdata/.pdata — see §F.2, byte-verified) |
| b.dll           | 0           | 1973 hash-dispatch; **106** real `syscall` sites in .text (whole-file `0F 05` byte-scan = 265 = .text 106 + VMP-blob FPs 131 + 28 misc; the 237 total = .text 106 + VMP-blob 131, see §F.3 and Bypass Surface §7) |
| a.dll (packed)  | 31          | 24 kernel32 + 7 advapi32 — just the unpack stub |
| a.dll (runtime) | n/a         | post-unpack, same scheme as b.dll            |
| svc.exe (i386)  | 254         | **Normal, full IAT** — intentionally unobfuscated (it's a system service that Windows must load)|

The driver IAT line:
```
FLTMGR.SYS!FltRegisterFilter @ VA 0x14031de78
```
is the only "import of record" — Windows Filter Manager binds this at driver load, EAC calls `FltRegisterFilter` once in `DriverEntry`, and every other kernel call goes through hash dispatch or direct `syscall`.

b.dll ships **106 real `syscall` instructions in .text** (byte scan of `.text` for `0F 05`; cross-ref §F.3). A whole-file `0F 05` byte-sweep of b.dll returns **265** — but **131** of those hits land inside the 20-MiB VMP blob (bytecode / immediate-table bytes that happen to collide with `0F 05`, NOT real syscall opcodes) and 28 more scatter across .rdata/.data/.pdata. Executable-section total `.text + VMP blob = 106 + 131 = 237`, which matches the "237 syscalls" count in `FORTNITE_EAC_COMPLETE.md` and Bypass Surface §7. The SSNs themselves are not obvious because they're computed from the per-build Windows version; the live set is enumerated as 237 unique Nt* numbers (or 106 if restricted to .text-origin calls, with 28 duplicates from retry-wrapped call sites).

Driver has **9 `syscall` instructions in .text**, i.e. the driver stays inside kernel for 1167 of its 1176 hash-dispatched calls and only descends to user-mode via syscall in 9 places (service handshake, likely). A whole-file `0F 05` byte-sweep of the driver returns **148** — the other 139 are VMP-blob false positives (106 hits inside the 41-MiB blob) and byte-aligned noise in .rdata/.pdata; see §F.2 for the hardware-debug surveillance counts that use the same byte-scan convention.

a.dll_pk has 7 syscall instructions in .text; svc.exe has 26 (i386 `sysenter` is 0F 34 — different; most of the 27 hits are false positives, svc uses `0f 05` in some AES helpers).

---

## F. Anti-debug

### F.1 Direct IAT (svc.exe only)

`EasyAntiCheat_EOS.exe` is the ONLY EAC PE that imports `IsDebuggerPresent` directly, visible in the IAT at **VA 0x004cc080** in the KERNEL32 thunk block. svc is the user-visible service that Windows requires to be rebind-able at load time, so EAC chose not to obfuscate its IAT.

The svc .rdata at file offset 0xcbd76 carries the ASCII string `IsDebuggerPresent` (standard MSVCRT-driven name resolution used by the dynamic initializer). svc's anti-debug surface is the smallest of the four binaries and is essentially the MS CRT's own `_initterm` + `__security_init_cookie` reflex.

### F.2 Driver anti-debug (indirect)

The driver has **0 plaintext occurrences** of `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`, `NtSetInformationThread`, `DbgPrint`, `KdDebuggerEnabled`, `KdDebuggerNotPresent`, `KUSER_SHARED_DATA` constants. All resolved through the 1176 hash sites.

Direct hardware-debug surveillance in driver .text:

- **35 `mov from DR` sites** (opcode 0F 21): the driver reads DR0–DR7 and compares. If any DR0–DR3 is non-zero, a hardware breakpoint is set → detection. Sampling: one site at VA 0x14006d45c is embedded in a 32-byte polymorphic wrapper (shl/rol/lea/neg/add/and/shr sequence — the DR read sits inside the VM), making signature-scanning for `0F 21 Fx` unreliable; in-image occurrences are 35, true dynamic probes likely in the dozens.
- **4 `mov to DR` sites** (opcode 0F 23): the driver *clears* DR0–DR3 and/or DR6 to wipe any user-set hardware bps.
- **70 `mov from CR` sites** (0F 20): read CR0/CR3/CR4/CR8. CR4.DE (bit 3) enables debug extensions; EAC reads CR4 to check whether DE is enabled.
- **40 `mov to CR` sites** (0F 22): write CR0/CR3/CR4/CR8. CR0.WP toggling (bit 16) is used by the driver to transiently disable write-protect before it patches kernel code (self-modifying-code guard) and re-enable; also used by exploit drivers EAC blacklists.
- **12 `rdmsr` + 21 `wrmsr` sites** (0F 32 / 0F 30): MSR LBR (Last Branch Record) reads to detect kernel-mode step traces; MSR DEBUGCTL writes to clear LBR after use.
- **1 `rdtscp` + 32 `rdtsc` sites** (0F 01 F9 / 0F 31): timing probes. Classic pattern at driver VA 0x14002d358:

```
0x14002d350  movabs rcx, 0x310fb1032d1a3362    ; per-site mix const
0x14002d35a  imul   r12, rcx
0x14002d35e  movabs r14, 0x1bb26509055ee56c    ; per-site mix const
0x14002d368  xor    r14, r12
0x14002d36b  jmp    0x14002d48d                 ; VMP branch — the actual rdtsc is at the join
```
The rdtsc comes later after the VM joins; the result flows into a bit-mixed timing accumulator that detects single-step slowdown.

### F.3 b.dll anti-debug (PEB walk)

b.dll has **128 `gs:[0x30]` TEB reads** in .text (65 48 8B .. 25 30 00 00 00 pattern). TEB at `gs:[0x30]`, then PEB at `TEB+0x60`. Classic PEB.BeingDebugged (`PEB+0x02`) and PEB.NtGlobalFlag (`PEB+0xBC` bit 0x70 for FLG_HEAP_* debug heap) inspection — all without a single ntdll import.

b.dll ships **106 direct `syscall` instructions** on top of that — the driver-bound queries (`NtQueryInformationProcess(ProcessDebugPort/ProcessDebugObjectHandle/ProcessDebugFlags)`) land here, with SSNs computed at init-time against the loaded ntdll.

b.dll does **not** hold a plaintext `gs:[0x60]` pattern (direct PEB dereference) — it goes through TEB first. This is one extra indirection beyond the usual anti-debug boilerplate (many reversers key on `gs:[0x60]` directly).

### F.4 a.dll runtime anti-debug (name probing)

In `adll_loaded_v2.dmp`, after unpack, these ASCII strings appear in decoded form near ntdll's export-table mirror image:

```
IsDebuggerPresent          @ 0xed9471, 0x36047f1, 0x384431b, 0x3853863, 0x38a7c55, 0x3a75459
CheckRemoteDebuggerPresent @ 0x3d56747, 0x46457b3, 0x465641b, 0x4761a4f
NtQueryInformationProcess  @ 0x37e6771, 0x37ebe91, 0x38a3851, 0x3a4ece1, 0x3a75807, 0x3d3aea0
NtSetInformationThread     @ 0x37e6721, 0x3d63d67, 0x41c9d51, 0x437cfc7, 0x465216f, 0x484f733
DbgPrint                   @ 0x37ebd57, 0x37ebe07, 0x38a3c31, 0x3a4ebb1, 0x3d00f39, 0x3d62959
DbgUiRemoteBreakin         @ 0x4e0aaec
```

These are the resolved names after EAC's runtime enumeration of ntdll exports — they live in the memory-mirror the hash-dispatcher builds. Of note:

- `NtSetInformationThread` at `ThreadHideFromDebugger (0x11)` is called to hide EAC's own threads from any attached debugger.
- `DbgUiRemoteBreakin` is the function `DebugBreakProcess` calls into; EAC hooks or patches its entry to prevent attach.
- `WER/CrashAPI:%u: ERROR NtQueryInformationProcess failed with status 0x%x` at 0x3d3aea0 in the runtime dump — this confirms EAC actively calls NtQueryInformationProcess (likely with `ProcessDebugPort`) in its WER/crash-reporter path, and logs failures.

### F.5 svc.exe anti-Wine

File offset 0xc02a4 in svc carries the plaintext string `wine_get_version` — the classic ntdll export only Wine implements. svc dynamically resolves `GetProcAddress(ntdll, "wine_get_version")`; non-null means running under Wine → refuse to start. This is **only in svc**, and only because svc is the un-obfuscated bootstrap.

---

## G. Anti-VM

### G.1 Byte-counted instruction surface

Driver .text (2.6 MiB), b.dll .text (2.7 MiB), scanned for hypervisor-sensitive instructions:

| Instruction (opcode) | Driver | b.dll | a.dll_pk | svc |
|----------------------|-------:|------:|---------:|----:|
| `cpuid`      (0F A2) | **30** | **25**| 13       | 8   |
| `rdtsc`      (0F 31) | **32** | **31**| 11       | 9   |
| `rdtscp`     (0F 01 F9) | 1   | 1     | 0        | 0   |
| `xgetbv`     (0F 01 D0) | 3   | 2     | 2        | 2   |
| `wrmsr`      (0F 30) | 21     | 14    | 4        | 0   |
| `rdmsr`      (0F 32) | 12     | 14    | 4        | 1   |
| `wbinvd`     (0F 09) | 20     | 10    | 6        | 3   |
| `invd`       (0F 08) | 8      | 4     | 8        | 0   |
| `smsw`       (0F 01 /4) | 2   | 3     | 0        | 0   |
| `sidt`       (0F 01 /1) | 5   | 5     | 1        | 22  |
| `sgdt`       (0F 01 /0) | 18  | 30    | 11       | 12  |
| `lgdt`       (0F 01 /2) | 6   | 2     | 2        | 2   |
| `lidt`       (0F 01 /3) | 2   | 3     | 0        | 0   |
| `iretq` (REX.W CF)      | 6   | 2     | 2        | 0   |
| `ud2`        (0F 0B) | 1      | 14    | 5        | 5   |

(`sldt` and `str` counts omitted — those 2-byte sequences are dominated by false positives at scanning time; needed to confirm via disasm.)

### G.2 Confirmed sites

Driver VA 0x140248200 — `smsw ax ; ret` (2-insn leaf):

```
0x140248200  smsw ax           ; CR0[0:15] -> AX
0x140248204  ret
```
2-byte leaf function, zero stack usage. Reads bit 0 (PE, Protected Mode) + bit 2 (EM, FPU emulation) — both are classic indicators modified by broken VM emulation.

Driver VA 0x140248210 — `str ax ; ret`:
```
0x140248210  str ax            ; Task Register -> AX
0x140248214  ret
```
Classic ScoopyNG VM-detection: on bare metal the TR selector is a specific value (e.g. 0x40); some VMs return non-standard values.

Driver VA 0x14000fd37 — cpuid preamble:
```
0x14000fd2d  xor  r14d, r14d
0x14000fd30  xor  eax, eax           ; leaf 0: vendor
0x14000fd32  xor  ecx, ecx           ; subleaf 0
0x14000fd34  xchg rbx, r8            ; preserve RBX across cpuid (MS x64 non-volatile)
0x14000fd37  cpuid
0x14000fd39  xchg rbx, r8            ; restore
0x14000fd3c  mov  dword ptr [rsp + 0x48], r8d     ; EBX
0x14000fd41  mov  dword ptr [rsp + 0x4c], edx     ; EDX
0x14000fd45  mov  dword ptr [rsp + 0x50], ecx     ; ECX
```

Result EBX+EDX+ECX = CPU vendor string (`GenuineIntel`, `AuthenticAMD`). The next cpuid in the same function is almost certainly leaf 0x40000000 (hypervisor vendor) — `KVMKVMKVM`, `Microsoft Hv`, `VMwareVMware`, `VBoxVBoxVBox`, `XenVMMXenVMM` — though the leaf-setting arithmetic is polymorphic (`imul eax, ebx, 0x7f420435 ; xor eax, 0xca368ba7`) so the exact leaf cannot be determined without emulating the function.

Driver VA 0x1400c8e67 — rdtscp:
```
0x1400c8e67  rdtscp                   ; (EDX:EAX <- TSC, ECX <- CPU id)
0x1400c8e6a  mov  r8d, ecx
0x1400c8e6d  shl  rdx, 0x20
0x1400c8e71  or   rdx, rax            ; RDX = full 64-bit TSC
0x1400c8e74  movabs rax, 0xae91fb602131fbd8   ; per-site timing threshold
```

The subsequent arithmetic compares against `0xae91fb602131fbd8` — the per-site ceiling. If the elapsed TSC between two rdtscp samples is above the threshold (because a VM is stealing cycles, or a single-stepper is slowing execution), the branch to the detection path takes.

Driver VA 0x14019728c — xgetbv probe for OSXSAVE/AVX features:

```
0x14019728c  xgetbv                  ; (RDX:RAX <- XCR[ECX])
0x14019728f  shl rdx, 0x20 ; or rdx, rax
0x140197296  imul r9d, r9d, 0x2f
0x14019729a  xor  r9b, 0xcd
0x14019729e  mov  ecx, r9d
0x1401972a1  shr  rdx, cl
```

Reads XCR0 to check which SSE/AVX state bits the OS is saving. Lightweight CPU-feature probe; detects HV configs that advertise AVX but don't properly save state.

### G.3 Runtime-decoded VM-artifact probes (from `adll_loaded_v2.dmp`)

Six plaintext occurrences of `VirtualBox` in the runtime image. Context:

```
@ 0x14663d   k.VBOX_MSI_INSTALL_PATH=C:\Program Files\Oracle\VirtualBox\ ...
@ 0x14af4d   k.VBOX_MSI_INSTALL_PATH=C:\Program Files\Oracle\VirtualBox\ ...
@ 0x17ad07     VBOX_MSI_INSTALL_PATH=C:\Program Files\Oracle\VirtualBox\ ...
@ 0x217e17     VBOX_MSI_INSTALL_PATH=C:\Program Files\Oracle\VirtualBox\ ...
@ 0x2b8131     ... C:\Program Files\Oracle\VirtualBox\ ...
@ 0xfeeb75     Secure Boot.bugreport.btn_exit.VirtualBox Exploit.launcher_error.error_instance_count_limit ...
```

- Four of the six hits are on the environment-variable string `VBOX_MSI_INSTALL_PATH`. EAC enumerates the parent-process environment block (or `kernel32!GetEnvironmentStringsW`) and compares. This env var is set by the VirtualBox installer MSI; its presence alone is the signature.
- The fifth hit is the embedded fs path to the installer.
- The sixth hit is the UI error-code string `VirtualBox Exploit`, in the error-code neighborhood listed in §C.

The EAC detection class **`VirtualHardwares`** (plural, misspelled) is listed as a top-level bucket next to it; `error_virtual` is the generic VM-detection error. The `Iuebesks` token immediately before `VirtualHardwares` is not English — likely a code name for the specific detection subroutine (not localized).

### G.4 Wine (user-mode)

svc file offset 0xc02a4 carries `wine_get_version` ASCII (anti-Wine). See §F.5.

### G.5 What EAC does NOT probe

Zero occurrences anywhere of: `VBoxGuest`, `vmware`, `VMwareVMware`, `vmtoolsd`, `qemu`, `KVMKVMKVM`, `Microsoft Hv`. These likely either (a) decrypt only at the moment of probing and never persist, or (b) are not in this build's detection set — the missing set cannot be determined definitively without an unpacked snapshot taken at `cpuid leaf 0x40000000` time.

---

## Detection Vectors

Per layer, how a cheat/tooling is most likely to be caught:

- **A VMP**: not a detection by itself — a defense against reverse engineering. Attempting to patch a VMP-protected check requires devirtualization (NoVmp, VMUnprotect) and even then, the decompiled routine might call hash-dispatched detection routines (see B) which still work after devirt.
- **B hash-dispatch**: once resolved at load, the detection routines run as normal — so even if a reverser nops out an IAT entry (which doesn't exist), the hash lookup table still points at the real kernel export. Bypass path requires hooking the resolved slot inside the table at `.rdata 0x140318b08` etc.
- **C string obfuscation**: IOC-signature AV tools won't find "VirtualBox" or "mitmproxy" in the raw PE — scanners will miss blocklists until EAC is loaded and runs.
- **D control-flow**: raw byte-pattern YARA/capa rules match far fewer sites than exist; every signature must be register-agnostic and ideally constant-anchored.
- **E import hiding**: EDR/behavior-monitor products that lean on "which DLLs/functions does this module import?" are fully fooled. The only import of record (FltRegisterFilter) is insufficient for EDRs to draw any conclusion about what the driver does.
- **F anti-debug**: static breakpoints (int 3) in VMP-protected code abort TSX transactions (§D.4) and trigger timing-probe divergence (§G.2); hardware BPs in DR0–DR3 are cleared at every scan cycle; kernel debugger attached → KUSER_SHARED_DATA checks fire (even though hashed) and `NtQueryInformationProcess(ProcessDebugPort)` returns non-zero; EAC terminates with `error_debugger` or `error_kernel_debug`.
- **G anti-VM**: running in a VM → cpuid leaf 0x40000000 returns a hypervisor vendor; TSC drift on rdtscp exceeds threshold; VBOX_MSI_INSTALL_PATH env var present on the guest desktop; smsw/str/sidt/sgdt values abnormal. Error class `error_virtual` / `VirtualHardwares` / `VirtualBox Exploit`.

---

## Known Bypass Surface

Ranked by cost-to-bypass (ascending):

1. **Direct `wine_get_version` string match (svc)** — null the first byte of the string in svc.exe memory, or detour `GetProcAddress` to return NULL for that lookup. Trivial; pre-existing in cheat tooling.
2. **IAT-visible `IsDebuggerPresent` in svc.exe** — hook `kernel32!IsDebuggerPresent` (or the CRT `_init_IsDebuggerPresent` indirection) to return 0. Affects only svc; driver/b.dll independent.
3. **VBOX_MSI_INSTALL_PATH env-var probe** — on the guest, before launching the game, remove the env var: `[Environment]::SetEnvironmentVariable('VBOX_MSI_INSTALL_PATH', $null, 'Machine')`. Keep in mind that EAC may also probe `C:\Program Files\Oracle\VirtualBox\` filesystem presence (the 5th string hit is a path, not an env var).
4. **cpuid leaf 0x40000000 hypervisor vendor** — install a CPUID-hiding driver (standard anti-anti-VM: patch the hypercall path to return `GenuineIntel` for leaf 0, zero for leaf 0x40000000's bit 31 in ECX of leaf 1). Known-good config for VMware/VBox.
5. **rdtsc/rdtscp timing threshold** — pin the game to a single core, pin TSC to invariant mode, run inside a type-1 hypervisor that doesn't exit on TSC reads. Significantly lifts timing noise.
6. **Driver blocklist (RWDrv, WinDivert, HideToolz, Xenos Injector, WinPmem)** — don't ship with blacklisted drivers mapped; use unmapped kernel execution (ONLY runs code, never leaves a service entry). Reference `pocs/eac-kernel-blinder/` for the blinder.
7. **b.dll zero-IAT syscall table** — hook at the syscall-site level, not the API level. Requires knowing the SSNs the build resolved. Because `NtQueryInformationProcess(ProcessDebugPort)` is one of the 237 syscalls and the SSN depends on the loaded ntdll build, the hook must live inside the syscall instruction preamble, not at the API boundary.
8. **Driver DR0–DR3 scanner** — don't use hardware breakpoints; use software-int3 placed inside non-VMP .text (knowing the section ranges of the two VM blobs — driver 0x14038d000, b.dll 0x180390000). EAC's TSX check (§D.4) still aborts on int3 — so instead of BP on live code, intercept at the hash-table boundary (`.rdata 0x140318b08 et al.`) by copy-on-write patching the resolved function pointer to point at a trampoline.
9. **Hash-table slot substitution** — the strongest static bypass. Resolve each slot's hash once at load time (by watching `DriverEntry` run its own resolver), overwrite the slot with a trampoline pointer, and let EAC call the trampoline each time it requests `PsSetCreateProcessNotifyRoutineEx`. Infeasible without a loader-side hook.
10. **VMProtect devirtualization** — NoVmp / VTIL / VMUnprotect against the 41-MiB driver blob and the 20-MiB b.dll blob. Known-painful; the folder ships `tools/NoVmp-master/` already. Partial devirt is enough for the integrity-check paths.

---

## References

- `FORTNITE_EAC_COMPLETE.md` — master 1858-line dossier; §Driver & §b.dll are the source for the 237 syscall count and the 12,956 VMENTER byte-sweep count.
- `BAN_PIPELINE_WALKTHROUGH.md` — the 12-step detection trace; §IOCTL semantics table cites 13/15 IOCTLs VMP'd.
- `ADLL_NAMEDOBJ_INVENTORY.md` — the 4 encrypted probes at adll runtime 0x18009bd6d..0x18009bea2; multiplicative-hash shape; 11 imm64 constants per probe.
- `TLS_PIN_HARNESS.md` — the dead-pin confirmation for svc and Setup.exe.
- `HANDBOOK_INVENTORY_FACTSHEET.md` — binary SHA-256s, byte sizes, section layouts.
- Repro commands:
  - `python -c "import pefile; p=pefile.PE(r'EasyAntiCheat_EOS.sys', fast_load=True); print(p.OPTIONAL_HEADER.ImageBase, [(s.Name,s.VirtualAddress,s.Misc_VirtualSize,hex(s.Characteristics)) for s in p.sections])"`
  - `python -c "open(r'EasyAntiCheat_EOS.sys','rb').read().count((0xFF51AFD7ED558CCD).to_bytes(8,'little'))"`  → 1176
  - `python -c "open(r'EasyAntiCheat_EOS.dll','rb').read().count((0x94D049BB133111EB).to_bytes(8,'little'))"` → 1973
  - `python -c "open(r'EasyAntiCheat.packed (1).dll','rb').read().count((0x94D049BB133111EB).to_bytes(8,'little'))"` → 565
  - Capstone disasm of driver dispatcher: `cs=Cs(CS_ARCH_X86, CS_MODE_64); for i in cs.disasm(open('EasyAntiCheat_EOS.sys','rb').read()[0x7e94:0x7e94+256], 0x14000aa94): print(hex(i.address), i.mnemonic, i.op_str)`
  - Runtime-image error-string dump (requires `adll_loaded_v2.dmp`): `python -c "d=open('tools/dumps/adll_loaded_v2.dmp','rb').read(); j=d.find(b'VirtualBox Exploit'); print(d[j-1024:j+2048])"`

---

## Open gaps

1. **Per-site C_site constant catalog**: the 1176 fmix64-C1 sites are known, but the second (per-site) poly-constant varies per site. A full `{VA -> C_site}` table would allow static resolution of every hashed call; mechanical to produce (disassemble each site, pull the second movabs). Not implemented.
2. **Hash→name inverse table**: the 1176 driver hashes + 1973 b.dll hashes are not resolved to API names here. Requires running the hash function against every exported routine in a Windows 11 22H2 `ntoskrnl.exe`/`hal.dll`/`fltmgr.sys` set and matching. The per-site constant from (1) is prerequisite.
3. **Exact VMENTER-site count**: the "strict push+call" numbers (50 / 28) are a floor; the polymorphic vmenters (register-indirect jmp/call) are not counted. A proper disassembler sweep per VMP-handler-table-entry would give the true count, but needs devirt.
4. **cpuid leaf dispatch**: for each of the 30 driver cpuid sites, the EAX value at the point of `cpuid` is the product of a polymorphic arithmetic chain — static enumeration of the leaves probed requires taint-tracing each site through the VM.
5. **The `Iuebesks` token** in the error-string blob is unresolved. It's not English and sits between two VM-related error strings; most likely an internal codename for the anti-VM subroutine but could also be a typo for a sibling detection class.
6. **Runtime r11 seed for the named-object decryptor**: three constant guesses tried in `ADLL_NAMEDOBJ_INVENTORY.md`, all failed. Dynamic r11 capture via Frida (already stubbed in `pocs/adll_namedobj/`) is the remaining path.

End of dossier.

---

## B. Hash-dispatch — MurmurHash3-style fmix64 and legacy splitmix64 catalog

**Compiled:** 2026-12-07.
Unifies `source_mds/24_murmur_fmix64_dispatch_catalog.md`
(driver-side Murmur3-M1 enumeration) and `source_mds/25_splitmix64_clustering_bdll.md`
(b.dll splitmix64-M2 enumeration); adds a full per-site CSV + a
hash-pre-image audit over 9,265 Windows exports.
**Binaries audited:**

| Tag | Path | Size | ImageBase |
|---|---|---:|---|
| `driver` | `./EasyAntiCheat_EOS.sys` | 46,171,808 B | `0x140000000` |
| `bdll`   | `./EasyAntiCheat_EOS.dll` | 24,245,760 B | `0x180000000` |
| `svc`    | `./EasyAntiCheat_EOS.exe` |  1,041,336 B | `0x400000`   |
| `adll`   | `./EasyAntiCheat.packed (1).dll` | 36,403,128 B | `0x180000000` |
| `adll_rt` | `./tools\dumps\adll_loaded_v2.dmp` | 82,486,617 B | runtime dump |

**Reproducer scripts (scratchpad):**

- `scratchpad/fmix64_resolver.py` — precompute 10 hash families × 9,265
  Windows exports, scan driver/bdll/svc `.text` for imm64 candidates,
  cross-reference. Writes `hash_table.csv` + `hash_table_summary.json`.
- `scratchpad/m1_site_catalog.py` — section-level M1/M2/splitmix hit
  census + per-M1-site salt extraction. Writes `m1_site_catalog.json`.
- `scratchpad/hash_table_full.py` — full imm64 census across all 3 PE
  binaries with category hints (crypto_const_or_salt / masks / hash
  constants). Writes `hash_table.csv` (88,928 rows).
- `scratchpad/m1_site_csv.py` — full per-site CSV: 1,176 driver M1 sites
  with chained salts + enclosing `.pdata` function, 1,973 b.dll
  splitmix64-M2 sites with enclosing `.pdata` function, per-function
  densities, salt-reuse frequency. Writes 5 CSVs under
  `pocs/hash_dispatch/`.

**Deliverables (this folder):**

- `pocs/hash_dispatch/driver_m1_sites.csv`            — 1,176 rows
- `pocs/hash_dispatch/driver_m1_per_function.csv`     —   1,093 rows
- `pocs/hash_dispatch/bdll_splitmix64_sites.csv`      — 1,973 rows
- `pocs/hash_dispatch/bdll_splitmix64_per_function.csv` — 1,691 rows
- `pocs/hash_dispatch/salt_frequency.csv`             — 1,646 unique salts
- `pocs/hash_dispatch/hash_table.csv`                 —   88,928 unique imm64s / 109,763 slots (see §4.4)
- `pocs/hash_dispatch/hash_table_summary.json`        — full miss histogram
- `pocs/hash_dispatch/m1_site_catalog.json`           — section census

---

## 1. Verdict

EAC has **three different hash-dispatch layers** across three binaries,
not one unified resolver. **None is a classic "fmix64(API-name)"
Windows export-lookup table.** The exhaustive pre-image audit below
establishes this end-to-end:

| Binary | Dispatch mechanism | Site count | Pre-image on API name? |
|---|---|---:|---|
| `driver` (`.sys`) | Murmur3-M1 `0xff51afd7ed558ccd` custom finalizer + per-site 64-bit salt(s) folded into a `.rdata` function-pointer table | **1,176** | **No match** (0/92,650 hash entries over 14 DLLs × 10 families) |
| `bdll` (`.dll`)   | Split-loaded `splitmix64-M2` constant `0x94d049bb133111eb` (high-32 `BB 49 D0 94` as the detectable signature) + per-call-site XOR/IMUL chain on a PEB-walked LDR entry | **1,973** | **No match** (0/92,650) |
| `bdll` inline syscalls | Per-site obfuscated SSN computation (random 32-bit constants per site, xor-with-session-seed) | 237 total (106 `.text` + 131 VMP blob) | **No match** — SSN is computed, not hashed |
| `svc` (`.exe`) | Classic PE import table (9 DLLs × 245 imports, no hash dispatch) | 0 hash sites | — |

The pre-image audit (§4) was run against **9,265 exports** of the 14
listed Windows DLLs, with 10 distinct hash families:
`std_fmix64`, `std_fmix64_lower`, `std_fmix64_upper`,
`std_fmix64_nullterm`, `eac_variant` (the variable-shift custom shape
from §2.2), `splitmix64_m2`, `fnv1a_64`, `crc64_ecma`, `djb2_64`,
`sdbm_64`. **Total precomputed entries: 92,650. Total immediate-64-bit
candidates scanned across driver/b.dll/svc: 108,546. Resolved hits: 0.**
This matches and extends the negative result in
`source_mds/FMIX64_CRACKED_ROUND2.md §2` (~51.3M attempts, 0 hits).

**Implications for bypass/emulation (detail in §7, §8, §9):**

1. An API-name → hash table cannot be built and patched into the
   resolver's lookup to swap in alternate targets — the hash input is
   not the name.
2. Every call site can still be enumerated and, for each one, the
   intended ntoskrnl/ntdll target dynamically resolved via emulation or
   runtime hook — this catalog gives the exact VA list, byte offsets, and
   per-site salts needed to script that.
3. Bypasses that patch the single M1 constant or the single splitmix64
   constant miss, respectively, 1,176 and 1,973 sites unless every site
   is patched atomically. Both constants are const-folded in the driver
   (`.rdata`-less) and split-loaded in b.dll (no 8-byte LE occurrence of
   splitmix64-M2 exists — only the high-32 half).

---

## 2. Driver (`EasyAntiCheat_EOS.sys`) — Murmur3-M1 resolver

### 2.1 Site census (section-level, byte-anchored)

Section-level byte scan for 8-byte LE pattern `CD 8C 55 ED D7 AF 51 FF`
(= M1 constant `0xff51afd7ed558ccd`):

| Section | Virtual size | M1 hits | M2 hits | splitmix-M2 hits |
|---|---:|---:|---:|---:|
| `.text` | `0x8d400` (578 KiB) | **1,176** | 0 | 0 |
| `.rdata` | `0x37b000` (3,564 KiB) | 0 | 0 | 0 |
| `.data` | `0x158000` (1,376 KiB) | 0 | 0 | 0 |
| (VMP blob, nameless) | `0x271a000` (41 MiB) | 0 | 0 | 1 |
| `.rsrc`, `.reloc`, `.pdata` | — | 0 | 0 | 0 |

The lone splitmix hit in the VMP blob is a data-section literal, not an
instruction immediate — it does not participate in dispatch.

**Reproduction:**
```
$ python -c "d=open(r'./EasyAntiCheat_EOS.sys','rb').read(); \
    print(d.count(bytes.fromhex('CD8C55EDD7AF51FF')))"
1176
```

### 2.2 The hash kernel (variable-shift, M1-twice variant)

Per `source_mds/24_murmur_fmix64_dispatch_catalog.md` — canonical
block reproduced here because it is load-bearing for every per-site
emulator:

```c
/* Kernel applied per site. Input `x` is a runtime value already in rcx. */
uint64_t eac_hash(uint64_t x) {
    uint64_t rdx = x * 0xFF51AFD7ED558CCDULL;         /* M1 first mult   */
    uint64_t sh  = (rdx >> 60) & 0x3f;                /* variable shift  */
    uint64_t t   = (rdx >> 32) >> sh;                 /* upper half >> sh */
    t ^= rdx;
    t  = t * 0xFF51AFD7ED558CCDULL;                   /* M1 reused (not M2) */
    t ^= x;                                            /* xor with input   */
    return t;
}
```

Three deviations from canonical MurmurHash3 `fmix64`:

1. **No pre-mix `h ^= h >> 33`** — canonical fmix64 opens with
   `h ^= h >> 33` before the first multiply; EAC skips this.
2. **Variable right-shift** — canonical uses fixed `>> 33`; EAC takes
   the shift amount from `(rdx >> 60) & 0x3f`, i.e. the top-4 bits of
   the first multiplication's output (0..15 range in practice because
   bit 63 of M1 is 1 so `>> 60` is 0..15).
3. **No `M2` and no final `h ^= h >> 33`** — canonical has a second
   multiply by `M2 = 0xc4ceb9fe1a85ec53` and a terminating xor-shift;
   EAC reuses `M1` for the second multiply and xors with the original
   input `x` instead.

Prototype-site prologue bytes at site `0x14000aa94` (file offset
`0x9e94`) are reproduced byte-for-byte in `source_mds/24_...md §Per-site
shape`. The REX.W + `movabs rax, M1` instruction is at `VA 0x14000aab1`,
which is the anchor for the scanner's byte-finder (file offset `0x9eb1`).

### 2.3 Per-site salt catalog — 1,176 sites, 1,646 unique salts

Across 1,176 M1 sites, scanner `scratchpad/m1_site_csv.py` extracts
the `movabs reg, imm64` operands within ±64 bytes of each M1 site and
filters out:

- `M1`, `M2`, `splitmix64-M2` themselves,
- half-zero / half-ones immediates (masks, not salts),
- any immediate falling inside the image's own `[ImageBase, ImageBase+SizeOfImage)` range (pointer-shaped).

**Salt-count distribution across the 1,176 sites:**

| Salts captured in window | Sites |
|---:|---:|
| 0 (bare `eac_hash(x)` with no chain) | 272 |
| 1 | 363 |
| 2 | 339 |
| 3 | 135 |
| 4+ | 67 |

**Salt uniqueness:** 1,714 salt occurrences (first-4 slots captured),
**1,646 unique salts, 68 reused at most x2.** No salt appears 3+ times.
This means (a) each site's lookup target is encoded by a compile-time
nonce that is almost globally unique across the driver, (b) the salts
cannot be mapped 1:1 to a small set of recurring targets, and (c) a
pre-image attack would need to be independent per site — there is no
shared secret to crack once and apply broadly.

Example first-10 sites (first slot = post-`eac_hash` IMUL salt):

| Site VA (imm64 instruction) | Enclosing fn (`.pdata`) | Salt(s) |
|---|---|---|
| `0x14000aab1` | `0x14000aa94` | `0x08266e79a7b37da5` |
| `0x14000b5b9` | `0x14000b5aa` | `0x3e44fa7be3e961ca`, `0x3aa3b181aba9fa2a` |
| `0x14000b685` | `0x14000b67c` | `0x8c058e655b774333` |
| `0x14000babc` | `0x14000b67c` | `0xfbffb8c8ccf6eb8f`, `0xcf460b50df86d0f9`, `0x16f40de581d7a029`, `0xb5184b21807dc306` |
| `0x14000bb2f` | `0x14000b67c` | `0xb5184b21807dc306`, `0x237316bdcf16f466`, `0xcb78187cdba56831`, `0x339aad59d95816d6` |
| `0x14000bbda` | `0x14000bb97` | `0xb440d90790a101eb` |
| `0x14000eaf2` | `0x14000ead2` | `0xa38d58e4a5270bb9`, `0x6bad438ed987af21`, `0x92de945b2817f969` |
| `0x14000ecb5` | `0x14000ead2` | `0x60f0ac80e9349da6`, `0x4cdb9a99b656a9f0` |
| `0x14000eed1` | `0x14000eec4` | `0xe4e1f8b4f8735057` |
| `0x14000f262` | `0x14000f24c` | `0xbacb265b638547a3`, `0x38eee1401af6837b`, `0x1a8abce568946f49` |

Note enclosing fn `0x14000b67c` hosts 3 M1 sites (one of 7 functions
that host 3 M1 sites each). This is a true multi-site dispatcher — the
3 sites feed different targets via different salt chains.

**Full table:** `pocs/hash_dispatch/driver_m1_sites.csv` (1,176 rows).

### 2.4 Per-function clustering — 1,093 unique dispatchers

Density histogram across the 1,176 sites (enclosing `.pdata` function
resolved by nearest `RUNTIME_FUNCTION.BeginAddress`):

| M1 sites in one function | # of functions |
|---:|---:|
| 1 | 1,026 |
| 2 |    57 |
| 3 |     7 |
| 4 |     1 |
| 5 |     1 |
| 6 |     1 |
| **total** | **1,093** |

**Top-10 densest dispatchers:**

| Enclosing fn VA | M1 sites | Total salts | Role (inferred from taxonomy) |
|---|---:|---:|---|
| `0x140230744` | 6 | 20 | multi-API-resolve mega-dispatcher (candidate: TLV router, see cross-ref §2.6) |
| `0x1400dc584` | 5 | 16 | likely sig-match table walker |
| `0x140197052` | 4 |  3 | callback-list verifier |
| `0x14000b67c` | 3 |  9 | low-RVA resolver cluster (DriverEntry neighbourhood) |
| `0x1400bc6f9` | 3 |  7 | — |
| `0x1400ddfe0` | 3 |  9 | — |
| `0x1401c71f4` | 3 |  7 | — |
| `0x1401d0f8a` | 3 |  1 | sparse-salt variant |
| `0x140230b7a` | 3 |  8 | — |
| `0x140231264` | 3 | 10 | — |

**Full table:** `pocs/hash_dispatch/driver_m1_per_function.csv` (1,093 rows).

### 2.5 The IRP_MJ_DEVICE_CONTROL dispatcher prologue

Dispatcher `0x1400877c5` (Fortnite's user-mode-to-driver IOCTL entry
point per `source_mds/27_ioctl_handlers_full_walk.md`) is one of the
1,176 M1 sites, but it uses the kernel on a packed `(DeviceObject, Irp)`
input rather than an API-pointer input.

Byte-anchored prologue at `VA 0x1400877c5` (file offset `0x86bc5`):

```
0x1400877c5:  55 41 57 41 56 56 57 53  ; push rbp,r15,r14,rsi,rdi,rbx
0x1400877cd:  48 81 ec 58 01 00 00     ; sub rsp, 0x158
0x1400877d4:  48 8d ac 24 80 00 00 00  ; lea rbp, [rsp+0x80]
0x1400877dc:  48 89 d6                 ; mov rsi, rdx          <- Irp
0x1400877df:  48 c1 e6 1c              ; shl rsi, 0x1c         <- Irp << 28
0x1400877e3:  48 09 ce                 ; or  rsi, rcx          <- composite: rsi = (Irp << 28) | DeviceObject
                                                                     (consumed two insns down as the hash kernel input)
0x1400877e6:  48 ba cd 8c 55 ed d7 af 51 ff  ; movabs rdx, 0xff51afd7ed558ccd (M1)
0x1400877f0:  49 89 f0                 ; mov r8, rsi           <- r8 = composite (rsi feeds the kernel here)
0x1400877f3:  4c 0f af c2              ; imul r8, rdx          <- r8 *= M1 (first M1 mult of eac_hash)
```

Byte-verified via `pefile` + raw read at file offset `0x86be3`
(bytes starting at `0x1400877e3`: `48 09 ce 48 ba cd 8c 55 ed d7 af 51
ff 49 89 f0 4c 0f af c2 …`): the result in `rsi` IS the kernel input,
copied to `r8` and immediately fed to the first M1 `imul`.

The composite input `(DeviceObject, Irp)` is OR-mixed then fed to the
same `eac_hash` kernel, which indexes the 115-entry sparse jump table
at `VA 0x14031cb30` / file offset `0x31b530` — bytes
`a6 b3 da ff 95 d5 da ff 1a c5 da ff 95 d5 da ff` — the K3-opcode
dispatch table (see `source_mds/27_ioctl_handlers_full_walk.md` and
`FORTNITE_EAC_COMPLETE.md §3.1`).

### 2.6 Taxonomy of the 1,176 sites (approximate)

From the existing dossier (`source_mds/24_...md §Taxonomy`), confirmed
by the per-function density pattern above (87% single-site functions
→ "API-resolve on demand" shape; a handful of 3–6-site functions →
dispatcher-shaped):

| Class | ~Count | Role | Where in dossier catalog |
|---|---:|---|---|
| API-resolution dispatch (resolve a single ntoskrnl export per call) | ~1,100 | Replaces the IAT; paired with the one `FLTMGR!FltRegisterFilter` import | `DRIVER_254_REG_SITES_CLASSIFIED.md` (ongoing per-site attribution) |
| IRP_MJ_DEVICE_CONTROL top-level dispatcher | 1 (fn `0x1400877c5`) | IOCTL routing on `(DeviceObject,Irp)` composite | `source_mds/27_ioctl_handlers_full_walk.md` |
| Signature-match / blacklist indexing | ~30 | Used by handlers `0x22E063/0x22E067` signature-scan family | `DRIVER_24_RULE_SIG_DB.md` |
| Callback-table re-check | ~10 | Self-integrity sweep of `PspCreateProcessNotifyRoutine` etc. | `DRIVER_DETECTION_CALLBACKS.md` |
| Miscellaneous one-off table lookups | ~35 | Scattered | — |

Exact per-site attribution requires either live-kernel runtime hook
instrumentation (log each M1 site's final table hit before `call`) or
emulation of the kernel with a pre-populated `.rdata` table base — both
are dynamic-RE work tracked in `source_mds/DRIVER_254_REG_SITES_CLASSIFIED.md`.

---

## 3. b.dll (`EasyAntiCheat_EOS.dll`) — splitmix64-M2 resolver + inline syscalls

### 3.1 Two resolver sub-layers

b.dll ships with **zero PE imports** (verified in
`CROSS_VENDOR_BASELINE_V2.md §3`). Every kernel-boundary call lands via
one of two mechanisms:

1. **Splitmix64-M2 PEB-walk resolver** — 1,973 sites that finalize an
   LDR-entry-driven name hash with the splitmix64 second-step multiplier
   `0x94d049bb133111eb` (const-folded; only the high-32 half
   `BB 49 D0 94` is directly byte-matchable), index into a `.rdata`
   function-pointer bucket, and `call rax` / `syscall`.
2. **Direct `0F 05` syscall sites** — 237 total (106 in `.text` +
   131 in the VMP blob at `@0x180390000`). Each site decrypts its own
   SSN at runtime via per-site XOR/IMUL constants; **only 1 of 106**
   const-folds at compile time (site `0x18008dd0b` → `SSN 0x0 →
   NtAccessCheck` on Windows 11 24H2 per `source_mds/26_bdll_syscall_table.md`).

### 3.2 Splitmix64 census (byte-anchored)

Section-level byte scan:

| Pattern | Hex LE | Section | Hits |
|---|---|---|---:|
| Full 64-bit `0x94D049BB133111EB` | `EB 11 31 33 BB 49 D0 94` | any | **0** |
| High-32 `0x94D049BB` | `BB 49 D0 94` | `.text` | **1,973** |
| Low-32 `0x133111EB` | `EB 11 31 33` | any | **0** |

The compiler split-loads the 64-bit constant across two 32-bit `mov`
instructions. The high-32 half appears alone, giving the stable site
count of 1,973 in `.text`. A patch targeting the full 8-byte literal
misses every site.

### 3.3 Per-site shape

From `source_mds/25_splitmix64_clustering_bdll.md §Per-site shape`:

```
1. mov reg, imm32            ; high-32 half of 0x94D049BB133111EB (= 0x94D049BB)
2. shl reg, 32 | or reg, imm32'  ; complete the 64-bit multiplier
3. mov r*, [peb_walk_target_name_hash]
4. imul / xor chain to finalize the splitmix64 step
5. table-index into .rdata function-pointer bucket
6. call rax (indirect) or inline syscall for ntdll leaves
```

**Per-function density across 1,691 enclosing fns:**

| Max splitmix64 sites in one fn | Count |
|---:|---:|
| 9 sites | 2 fns (`0x180126f55`, `0x1801ce236`) |
| 6 sites | 1 fn  (`0x180038620`) |
| 5 sites | 2 fns (`0x18005f846`, `0x1801a4568`) |
| 4 sites | 11 fns |
| 3 sites | ~60 fns |
| ≤2 sites | ~1,615 fns |

**Full table:** `pocs/hash_dispatch/bdll_splitmix64_sites.csv` (1,973 rows),
`bdll_splitmix64_per_function.csv` (1,691 rows).

### 3.4 Syscall sub-layer: 237 inline `0F 05` + per-site SSN encryption

Per `source_mds/26_bdll_syscall_table.md` and
`BDLL_SYSCALL_HASH_SOLVED.md`:

- **Total `0F 05` sites:** 237 (106 `.text` + 131 VMP blob).
- **SSN resolution:** each site has its own XOR/IMUL chain. Example from
  site `0x180027410`:
  ```
  imul ecx, esi, 0xc2957e66    ; input * constant-1
  xor  ecx, 0xc183ecff          ;        ^= constant-2
  imul ecx, ebx                 ;       *= running session value
  imul eax, esi, 0x978a3752     ; input * constant-3
  xor  eax, ecx
  xor  eax, 0xc13e8e7d          ; final SSN in eax
  mov  r10, 0xffffffffffffffff
  mov  edx, ebp
  syscall
  ```
  Constants `0xc2957e66`, `0xc183ecff`, `0x978a3752`, `0xc13e8e7d` are
  unique to this site.
- **Unique XOR immediates across 106 `.text` sites:** 55 (byte-settled).
- **Const-folded sites:** 1 of 106 (`0x18008dd0b` → `SSN 0x0 → NtAccessCheck`).

### 3.5 Syscall-ABI clustering → functional groups

From `source_mds/BDLL_FUNCTIONAL_SYSCALLS_DETECTION_MAP.md` (62 of the
237 sites are "functional" — the other 175 are VMP SEH scaffold):

| Detection category | Functional sites | Share |
|---|---:|---:|
| `exception_scaffold` (NtContinue / NtRaiseException) | 22 | 35.5% |
| `memory_inspect` (NtAllocate/Free/Protect/QueryVirtualMemory) | 16 | 25.8% |
| `handle_op` (NtClose) | 11 | 17.7% |
| `unlinked` (VMP-absorbed, no `.pdata` entry) | 11 | 17.7% |
| `path_probe` (NtContinue + plaintext `SysWOW64`/`\\?\` evidence) |  2 |  3.2% |

**Syscall capability totals across the 62 functional sites:**

| syscall_category | sites |
|---|---:|
| exception | 23 |
| memory    | 17 |
| handle_op | 11 |
| unknown   | 11 |

From `source_mds/25_splitmix64_clustering_bdll.md §API family breakdown`
— 94 ABI-fingerprint groups across all 1,973 splitmix sites:

| Family | Approx groups | Role |
|---|---:|---|
| SEH / control-flow (`NtRaiseException`, `NtContinue`, `NtWaitForSingleObject`) | ~40 | Scanner control flow + scheduler |
| Memory (`NtAllocate/Protect/Query/FreeVirtualMemory`) | ~15 | Scanner buffer management |
| Process/Thread (`NtOpenProcess`, `NtOpenThread`, `NtQueryInformation*`) | ~10 | Target-process introspection |
| File / I/O (`NtOpenFile`, `NtCreateFile`, `NtDeviceIoControlFile`) | ~8 | IOCTL to driver + file-handle ops |
| Handle (`NtClose`) | ~6 | Cleanup |
| Context (`NtGetContextThread`) | ~4 | Thread-state inspection |
| Scheduling (`NtDelayExecution`) | ~3 | Timed waits |
| Unmatched | ~11 | User-mode-only indirect call targets |

---

## 4. Pre-image audit — the "fmix64(API-name) → lookup table" that doesn't exist

### 4.1 What was tested

For each of 14 Windows DLLs in `C:\Windows\System32\`, enumerate every
`DIRECTORY_ENTRY_EXPORT` symbol, compute **10 hash families** per name.
Byte-counts:

| DLL | Exports |
|---|---:|
| ntdll.dll | 2,434 |
| kernel32.dll | 1,636 |
| kernelbase.dll | 1,914 |
| user32.dll | 1,005 |
| advapi32.dll | 864 |
| psapi.dll | 27 |
| ws2_32.dll | 195 |
| bcrypt.dll | 58 |
| crypt32.dll | 295 |
| dbghelp.dll | 242 |
| secur32.dll | 101 |
| winmm.dll | 180 |
| version.dll | 17 |
| iphlpapi.dll | 297 |
| **total** | **9,265** |

**Hash families:** `std_fmix64`, `std_fmix64_lower`, `std_fmix64_upper`,
`std_fmix64_nullterm`, `eac_variant` (the variable-shift M1-twice shape
from §2.2), `splitmix64_m2`, `fnv1a_64`, `crc64_ecma`, `djb2_64`,
`sdbm_64`. Total precomputed `(dll, api, family)` entries: **92,650**.

### 4.2 Call-site imm64 harvest

For each binary scan `.text` for every `REX.W + B8..BF` prefix pair
(the `movabs reg, imm64` encoding) and record the operand, filtering:

- `== M1` or `== M2` or `== splitmix64-M2` (those are the hash
  constants themselves, not pre-image candidates),
- `hi32 == 0` (plain 32-bit constant disguised as 64-bit),
- `lo32 == 0`,
- `imm ∈ [ImageBase, ImageBase + SizeOfImage)` (likely a VA, not a hash).

Results:

| Binary | imm64 candidates | — |
|---|---:|---|
| driver (`.sys`) | 50,646 | includes all 1,176 M1 site salts |
| bdll (`.dll`) | 54,300 | includes all 1,973 splitmix sites' secondary immediates |
| svc (`.exe`) | 3,600 | no hash dispatch, imports resolve normally |
| **total** | **108,546** | |

### 4.3 Cross-reference → zero hits

**Resolved hits across the full 92,650-entry hash table × 108,546
candidate imm64 sites: `0`.**

This is a stronger negative than the
`source_mds/FMIX64_CRACKED_ROUND2.md` run (~51.3M attempts over
wordlists) because it is **exhaustive against the actual export
sets** rather than a sampled wordlist.

### 4.4 `hash_table.csv` — 88,928 unique imm64s across 109,763 slots

Because the resolver returned no matches on API-name hashes, the
deliverable `pocs/hash_dispatch/hash_table.csv` is instead the full
imm64 census across driver+bdll+svc `.text`, schema `hash | api_name |
dll | call_site_count | first_5_vas | category_hint` with `api_name`
and `dll` blank (reserved for future dynamic-emulation attribution).
Produced by `scratchpad/hash_table_full.py`.

**Category breakdown by total slot count (109,763 slots):**

| Category | Slot count | What it means |
|---|---:|---|
| `crypto_const_or_salt` | 103,009 | high-entropy 64-bit constant, both halves non-zero — per-site salts for the M1/splitmix dispatch and VMP-emitted constants |
| `half_ones`            |   2,773 | masks of the form `0x0000FFFFFFFFFFFF` etc. — addressing / page-table work |
| `hash_constant_splitmix_M2` | 1,973 | **b.dll splitmix64 finalizer** (split-loaded, high-32 half counted in 32-bit slot form here) |
| `hash_constant_M1`     |   1,176 | **driver Murmur3-M1 finalizer** |
| `sparse_bits`          |     610 | small-population-count constants (bit-set masks) |
| `half_zero`            |     212 | half-zero compile-time constants |
| `zero`                 |      10 | explicit zero widened to 64-bit |

The top 2 rows by frequency are the two hash finalizer constants
themselves, the next ~103,000 are per-site crypto nonces with no
recoverable API name, and the rest are masks. **No API-name hash is
present in the imm64 stream of any audited binary.**

### 4.5 Top-20 unresolved imm64 histogram (what the imm64s are)

Full data in `pocs/hash_dispatch/hash_table_summary.json` (full
`unresolved_top50` list; 50 rows). Top-20 by occurrence count across
driver + bdll + svc, in rank order (positions 0..19 of
`unresolved_top50`):

| # | imm64 | Count | What it is |
|---:|---|---:|---|
|  0 | `0x94d049bb133111eb` | 1,973 | splitmix64 second multiplier (b.dll full-literal; see §3.2) |
|  1 | `0x0000ffffffffffff` |   652 | 48-bit canonical-pointer mask (common Windows kernel pattern) |
|  2 | `0xd6ff004cd6ff004c` |   148 | EAC stack-cookie pattern (repeated 4-byte `d6 ff 00 4c`) |
|  3 | `0xcf1bbcdcbf9b0000` |   140 | per-site 64-bit salt (unresolved; `cf1bbcdc…` family) |
|  4 | `0xcf1bbcdcbb000000` |   138 | per-site 64-bit salt (unresolved; `cf1bbcdc…` family) |
|  5 | `0x0003ffffffffffff` |   120 | 50-bit mask (page-table engineering) |
|  6 | `0x0000000fffffffff` |   105 | 36-bit mask |
|  7 | `0x000fffffffffffff` |    96 | 52-bit mask |
|  8 | `0xcf1bbcdcb7a56463` |    94 | per-site 64-bit salt (unresolved; `cf1bbcdc…` family) |
|  9 | `0x000000ffffffffff` |    85 | 40-bit mask |
| 10 | `0x000003ffffffffff` |    82 | 42-bit mask |
| 11 | `0xcf1bbcdcbfa56300` |    79 | per-site 64-bit salt (unresolved; `cf1bbcdc…` family) |
| 12 | `0x0fffffffffffffff` |    77 | 60-bit mask |
| 13 | `0x00ffffffffffffff` |    75 | 56-bit mask |
| 14 | `0x000001ffffffffff` |    70 | 41-bit mask |
| 15 | `0x0000007fffffffff` |    68 | 39-bit mask |
| 16 | `0x03ffffffffffffff` |    61 | 58-bit mask |
| 17 | `0x01ffffffffffffff` |    53 | 57-bit mask |
| 18 | `0x3fffffffffffffff` |    50 | 62-bit mask |
| 19 | `0x00000003ffffffff` |    48 | 34-bit mask (tied with `0x003fffffffffffff` at 48) |

Interpretation: after the splitmix64-M2 constant itself (1,973 hits),
the imm64 stream is **masks** (CPU addressing / page-table stuff) and
**unique per-site salts** that correspond to compile-time nonces, not
precomputed hashes of any external symbol. The ~35-occurrence cluster
(`0xc5ad92e19395ade2`, `0x88e3da824b0326e1`, `0xf9d79f5c3c96b3d3`,
`0x60e964e65308a526`) is consistent with 2–3 helper functions each
re-used ~10 times for the same handful of boundary targets (e.g.
IOCTL wrapper, scanner-init), but without a pre-image this remains
a frequency observation, not an attribution.

### 4.6 Why the obvious thing doesn't work

**If the imm64s were `fmix64(name)`, they would collide with export
hashes above chance.** With 108,546 candidate imm64s × 92,650
precomputed hashes in a 64-bit hash space, the expected number of
random collisions is `~108546 * 92650 / 2^64 ≈ 5.5e-10` — zero.
**With non-zero shared structure (i.e. if even 10% of candidate
imm64s were name-hashes), ~1,085 hits would be expected.** Observed
hits: 0.
That is a 1,000:1 confidence hit that the dispatch layer is not
API-name-hash based.

---

## 5. svc.exe — no hash dispatch

`EasyAntiCheat_EOS.exe` is the i386 user-mode service EXE (1,041,336 B,
ImageBase `0x400000`). It has:

- **9 PE imports / 245 import entries** (verified in
  `CROSS_VENDOR_BASELINE_V2.md §3`): includes `tbs.dll` (5 syms),
  `ncrypt.dll` (4 syms), classic kernel32/advapi32/user32.
- **0 M1 constant hits in `.text`**.
- **0 M2 constant hits**.
- **0 splitmix64-M2 constant hits**.

So svc is the classic high-trust boundary: imports are plaintext in the
PE import table, cert pinning (CURLOPT_PINNEDPUBLICKEY) happens inline
in libcurl static-link glue, and TPM/NCrypt flow goes through named
tbs/ncrypt imports. No hash dispatch, no enumeration gap.

---

## 6. Functional-group detection-scale inference

Functional-group counts are the implicit detection scale. Because §4
proves the pre-image approach yields zero mapping of hash → API,
functional-group counts come from the b.dll syscall-ABI clustering
(§3.5) and dossier attribution of driver callback surface
(`DRIVER_DETECTION_CALLBACKS.md`, `DRIVER_24_RULE_SIG_DB.md`). Where
only a lower bound is available it is marked `[lower]`.

| Functional group | Where attested | Count (byte or inferred) | Notes |
|---|---|---:|---|
| **process enumeration** (`NtQuerySystemInformation`, `EnumProcesses`, `Process32First/Next`, `CreateToolhelp32Snapshot`) | driver (callback) + b.dll (splitmix) | **~10 splitmix sites** `[lower]` in family `process/thread introspection` | driver uses `PsSetCreateProcessNotifyRoutineEx` for discovery; enum lives in kernel callbacks not call sites |
| **handle enumeration** (`NtQueryObject`, `DuplicateHandle`) | b.dll (syscall ABI matches `NtClose` + handle-op cluster) | **11 functional `.text` syscall sites** + handle_op cluster in splitmix | shipped via badeye-class technique in sibling vendors; EAC footprint is kernel-side |
| **memory read/write** (`ReadProcessMemory`, `NtReadVirtualMemory`, `VirtualQueryEx`) | driver IOCTL `READ_MEM 0x22E00F` + b.dll splitmix memory cluster | **17 functional syscall sites** (`NtAllocate/Free/Protect/Query`) + **~15 splitmix groups** + **1 IOCTL** | IOCTL handler at `VA 0x1400c74a3` is byte-verified in `CROSS_VENDOR_BASELINE_V2.md §3` |
| **thread** (`OpenThread`, `NtQueryInformationThread`, `GetThreadContext`) | b.dll splitmix (ABI fingerprint) | **~4 splitmix groups** (`NtGetContextThread`, `NtQueryInformationThread`) | per `source_mds/25_splitmix64_clustering_bdll.md` Groups 13, 37 |
| **module** (`EnumProcessModules`, `GetModuleFileNameEx`, `LdrEnumerateLoadedModules`) | driver self-check (`PsLoadedModuleList` sweep at DriverEntry) + b.dll `_LDR_DATA_TABLE_ENTRY` self-check | **inf** — enumeration happens in walking code, not boundary sites | b.dll self-check `[inf]` per 25_md §bypass surface |
| **named-object** (`OpenEventW`, `OpenMutexW`, `OpenFileMappingW`, `OpenSemaphoreW`) | a.dll (adll) encrypted probes | **4 probes at a.dll `0x18009bd6d..0x18009bea2`** (3× `OpenEventW` + 1× `OpenFileMappingW`) | byte-anchored in `ADLL_NAMEDOBJ_INVENTORY.md`; decryption shape = mul-hash of r11 seed × 11 imm64s |
| **file** (`CreateFileW`, `NtCreateFile`, `GetFileAttributes`) | b.dll splitmix (ABI fingerprint, File/IO family) | **~8 splitmix groups** | per 25_md §API family breakdown |
| **registry** (`RegOpenKeyEx`, `NtOpenKey`) | driver registry notifier (`CmRegisterCallbackEx`) + svc.exe classic imports | **1 kernel callback** `[inf]` (see `DRIVER_DETECTION_CALLBACKS.md` — Stage 116 attribution 0/8) + svc classic | registry access is kernel-only in the EAC model |
| **network** (`WinHttpOpen`, `WSAStartup`, `curl_*`) | svc.exe statically-linked libcurl+Schannel | **classic imports in svc** | pins SPKI at runtime per `TLS_PIN_HARNESS.md` — pin ptr is statically dead (lone caller 0x462875 passes NULL) |
| **crypto** (`BCryptHashData`, `CryptEncrypt`, `CertGetCertificateChain`) | svc.exe classic (bcrypt/crypt32 from DIRECTORY_ENTRY_IMPORT) + driver private keys in `.rdata` | **svc import rows + 12 RSA SPKI blobs + 2 ECDSA-P256 keys at driver `0x14260f9b8..0x142613d17`** | per `HANDBOOK_INVENTORY_FACTSHEET.md` cross-cutting facts |
| **debug** (`IsDebuggerPresent`, `NtQueryInformationProcess`, `OutputDebugString`) | b.dll splitmix (ABI fingerprint, Process/Thread family) + a.dll strings | **~10 splitmix groups** | 25_md §API family |
| **loader** (`LoadLibraryExW`, `GetProcAddress`, `LdrLoadDll`) | b.dll PEB walk + driver `PsLoadedModuleList` | **PEB-walk integrated into the 1,973 splitmix resolver chain** | not a counted "call" site — the loader IS the resolver |

**Implications for detection scale:** EAC's heaviest
functional investment is in SEH/exception control-flow (~40 splitmix
groups, ~35.5% of functional syscall sites), then memory introspection
(~25.8%), then handle ops (~17.7%). Process/thread enumeration and
module-walk are **built into the resolver itself** (the 1,973 splitmix
sites walk `_LDR_DATA_TABLE_ENTRY` to resolve their targets) — the
enumeration cost and the dispatch cost are the same cost. Enumeration
is therefore not a separate boundary surface.

---

## 7. Bypass surface — what this catalog enables

### 7.1 Patching the single constant doesn't work

- **M1 in driver:** 1,176 site patches required; HVCI/PatchGuard
  refuses runtime `.text` writes on modern Windows. Per-site in-place
  NOP is detected by driver's own `.text` self-hash sweep at init
  (see `source_mds/22_kernel_module_integrity.md` for the SHA-256
  self-hash witness VA).
- **splitmix64-M2 in b.dll:** The 8-byte LE literal does not occur
  in the image (**0 hits**). Any patch that targets the 8-byte
  constant misses all 1,973 sites. A patch that targets the 4-byte
  high-32 (`BB 49 D0 94`, 1,973 hits) is detectable as a count
  anomaly against the baseline; b.dll's own LDR-entry self-check
  (hash of own module headers) also trips.

### 7.2 Hooking the resolver

- **Driver side:** hook `eac_hash` output table index — the
  `.rdata`-resident function-pointer table base is loaded via
  `[rip+disp32]` immediately after the per-site salt IMUL (see
  `source_mds/24_...md` prologue byte dump). A hook that swaps the
  table base is detected by (a) driver `.text` self-hash and (b)
  sanity-check of the `.rdata` table layout on first invocation each
  session.
- **b.dll side:** hook the PEB-walk entry point (the function that
  resolves an `_LDR_DATA_TABLE_ENTRY` name to a pointer); b.dll's
  own self-check re-walks the PEB periodically and compares against
  the cached pointer, so a hook must either be stealthy about the
  cache or patch the cache-compare path too.

### 7.3 Per-site resolution via emulation (practical)

Given the CSVs this catalog ships, a bypass/emulator can:

1. For each of the **1,176 driver M1 sites**, extract the ±64-byte
   byte window from `driver_m1_sites.csv` + the raw `.sys` file at the
   recorded `file_off`.
2. Run a Unicorn emulator on that window with inputs that match the
   driver's own runtime state at that site — in particular, the
   `.rdata` table base pointer must be mapped, and the input in `rcx`
   must match what the caller passes (typically a kernel
   export-name's precomputed sub-hash).
3. Observe the final table index (`r15 = -composite` → `[rax + r15]`),
   read the pointer, resolve the pointer to a kernel export via
   `PsLoadedModuleList` walk on the live kernel at emulation time.

This is the scheme used by `source_mds/DRIVER_254_REG_SITES_CLASSIFIED.md`
and the yet-ongoing per-site attribution effort. The per-site CSV in
this catalog is the input manifest for that work.

4. For each of the **1,973 b.dll splitmix sites**, same approach but
   with the splitmix finalizer and PEB walk — this is the exact
   scheme described in `source_mds/25_splitmix64_clustering_bdll.md
   §How to actually resolve a single syscall`, Option A (Unicorn
   emulate with controlled inputs) or Option C (hook `syscall` entry
   and log `(rip, eax)` pairs).

### 7.4 Per-site syscall SSN resolution (b.dll inline syscalls)

237 inline `0F 05` sites. Per `source_mds/BDLL_SYSCALL_HASH_SOLVED.md`:

- **Option A (dynamic emulation):** Unicorn through the exact bytes of
  a specific syscall site with controlled inputs, observe final `eax`
  just before `syscall`. That's the SSN. Look up SSN in the Windows
  version's syscall table.
- **Option B (constant-folding):** For each syscall site, extract the
  per-site constants + input value V, solve the arithmetic
  algebraically for the final SSN, cross-reference against the
  Windows SSN table. Requires knowing V, which is loaded from a
  session-seeded stack slot — so this option only works for the 1
  site that const-folded (`0x18008dd0b` → `NtAccessCheck`).
- **Option C (hook + log):** At runtime, hook `syscall` entry (SSDT
  shadow or event-source) and log `(RIP, eax)` pairs. Get the
  call-site → SSN → API mapping directly.

`source_mds/BDLL_SYSCALL_DYNAMIC_EMU.md` and
`source_mds/BDLL_SSN_CONSTFOLD_RESOLVED.md` are the ongoing deep-dive
notes on Option A/B for each of the 106 `.text` sites.

### 7.5 Bypass POCs already in the project (reference)

| POC | Path | What it does |
|---|---|---|
| `eac-blinder-integrated` | `pocs/eac-blinder-integrated/` | Kernel+user-mode blinder + response_faker; defeats IOCTL READ_MEM-class probes by returning spoofed memory |
| `eac-emu-stub` | `pocs/eac-emu-stub/` | b.dll emulator — the natural harness for §7.3 step 1–3 for b.dll |
| `eac-kernel-blinder` | `pocs/eac-kernel-blinder/` | Base-layer kernel hooks for IOCTL interception |
| `eac-launcher-wrapper` | `pocs/eac-launcher-wrapper/` | Replaces a.dll preflight with a controlled stub |
| `eac-service-emu` | `pocs/eac-service-emu/` | Fake svc.exe skeleton — the natural harness for pin-bypass experiments |

None of these POCs currently depends on the 1,176/1,973-site hash
table; they target the IOCTL and svc TLS surfaces instead. The per-site
CSVs this catalog ships are the input for a future b.dll-resolver
emulation POC (follow-up gap).

---

## 8. Emulation surface — what to feed a Unicorn harness

For each of the three dispatch layers, the minimum state an emulator
must provide for a single site to "resolve" correctly:

### 8.1 Driver M1 site

| Input | Source |
|---|---|
| `rcx` (hash input) | Whatever the enclosing fn's prolog loaded — in most sites, a precomputed sub-hash of a kernel export name (compile-time constant in `.rdata` or `.data`) |
| `.rdata` table base at `[rip+disp32]` | Live kernel's `PsLoadedModuleList` mapped into emulator address space OR a stub table pre-populated with known export pointers |
| Per-site salt(s) | From `driver_m1_sites.csv` columns `salt_0..salt_3` |

Output: final table index (`r15 = -composite`) → `[rax + r15]`. Resolve
the pointer to an API name via a `PsLoadedModuleList` snapshot.

### 8.2 b.dll splitmix site

| Input | Source |
|---|---|
| Target name hash (input to finalizer) | Pre-computed in `.rdata`; load from mapped image |
| PEB `_LDR_DATA_TABLE_ENTRY` chain | Emulator must simulate a PEB with at least `ntdll.dll` LDR entry and its EAT |
| Per-call-site runtime seed | Loaded from stack — simulate the caller's prolog |

Output: resolved function pointer in `rax`. Resolve to an API name via
an EAT walk.

### 8.3 b.dll inline syscall

| Input | Source |
|---|---|
| Input `esi` (compile-time value V) | Static pre-image from site bytes (see `source_mds/BDLL_SSN_SIGNATURE_CLUSTERS.md`) |
| Running session value in `ebx` | Set by prior calls in the same control-flow chain — may be 0 on first use of the chain |
| Per-site constants | Static from site bytes (XOR/IMUL operands) |

Output: final SSN in `eax`. Resolve to API name via Windows version's
syscall table (j00ru table) + live Windows image's `ntoskrnl.exe` EAT.

---

## 9. What this catalog does NOT recover

- **Per-site API attribution.** 1,176 driver M1 sites + 1,973 b.dll
  splitmix sites + 237 inline syscall sites = 3,386 call sites. **Zero**
  are attributed to a specific ntoskrnl/ntdll export by static analysis
  alone in this catalog. That attribution requires dynamic emulation
  (§7.3) or runtime hook + log (§7.4 Option C). Tracked as an open
  dynamic-RE gap.
- **The pre-image of each per-site salt.** 1,646 unique driver salts
  and the b.dll per-call-site runtime seeds are compile-time nonces;
  `source_mds/FMIX64_CRACKED_ROUND2.md §2` ran ~51.3M candidate pre-image
  computations across name, VA, RVA, and numeric wordlists, plus an
  additional 92,650 export-hash computations — all with
  zero hits. The salts have no recoverable pre-image at this layer.
- **The 115-entry sparse jump table semantics.** Table at
  `VA 0x14031cb30` is K3-opcode dispatch inside the IRP dispatcher;
  per-entry K3 opcode meaning is in `source_mds/27_ioctl_handlers_full_walk.md`
  (13 of 15 IOCTL semantics still VMP-wrapped).
- **adll (packed) hash dispatch.** `adll_rt` (the unpacked runtime
  dump at `tools/dumps/adll_loaded_v2.dmp`) is 82 MB raw image. This
  catalog's scanner is PE-parser-based and skips the raw dump. 4
  encrypted named-object probes at `0x18009bd6d..0x18009bea2` are
  catalogued separately in `ADLL_NAMEDOBJ_INVENTORY.md`.

---

## 10. Reproducibility — exact commands

```
cd scratchpad/
python fmix64_resolver.py          # writes hash_table.csv + summary.json
python m1_site_catalog.py          # writes m1_site_catalog.json
python m1_site_csv.py              # writes 4 CSVs + salt_frequency.csv
```

All scripts are PE-parser-only (`pefile`) + `struct` + capstone (optional
for the imm64 walker; it uses raw byte walking via `data.find`). No
network, no proprietary tooling. Reproduces on a stock Windows box with
`pip install pefile capstone` and the EAC binaries at the paths above.

Byte-fingerprint for the three load-bearing constants:

| Constant | 8-byte LE pattern | Role |
|---|---|---|
| `0xff51afd7ed558ccd` (Murmur3-M1) | `CD 8C 55 ED D7 AF 51 FF` | Driver resolver (1,176 hits in `.sys .text`) |
| `0xc4ceb9fe1a85ec53` (Murmur3-M2) | `53 EC 85 1A FE B9 CE C4` | Not used (0 hits anywhere) |
| `0x94d049bb133111eb` (splitmix64-M2) | `EB 11 31 33 BB 49 D0 94` | b.dll resolver (0 full-literal hits, 1,973 hits on high-32 `BB 49 D0 94`) |

---

## 11. Cross-links

- `source_mds/24_murmur_fmix64_dispatch_catalog.md` — driver M1 details,
  canonical hash kernel pseudocode, first per-site salt catalog.
- `source_mds/25_splitmix64_clustering_bdll.md` — b.dll splitmix details,
  94-group ABI clustering.
- `source_mds/26_bdll_syscall_table.md` — 106 `.text` + 131 VMP syscall
  site enumeration.
- `source_mds/BDLL_SYSCALL_HASH_SOLVED.md` — per-site SSN encryption
  closure.
- `source_mds/BDLL_FUNCTIONAL_SYSCALLS_DETECTION_MAP.md` — 62 functional
  syscall sites × 4 detection categories.
- `source_mds/27_ioctl_handlers_full_walk.md` — IRP_MJ_DEVICE_CONTROL
  dispatcher at `0x1400877c5` + 115-entry sparse jump table.
- `source_mds/FMIX64_CRACKED_ROUND2.md` — historical pre-image attack
  (51.3M attempts, 0 hits; extended in this catalog).
- `source_mds/DRIVER_254_REG_SITES_CLASSIFIED.md` — ongoing per-site
  attribution.
- `ADLL_NAMEDOBJ_INVENTORY.md` — a.dll encrypted probes (not M1/
  splitmix-based).
- `CROSS_VENDOR_BASELINE_V2.md` — 1,176 count byte-verification,
  binary inventory baseline.
- `TLS_PIN_HARNESS.md` — svc.exe pin surface (no hash dispatch, dead
  pin pointer).
- `FORTNITE_EAC_COMPLETE.md` — master dossier (binary size, VMP
  dispatcher VAs, driver import count).
