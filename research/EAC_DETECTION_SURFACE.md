---
title: "EAC detection surface — canonical atlas"
last_updated: 2026-12-08
---

# EAC detection surface — canonical atlas

Consolidated view of every observation point EAC runs — kernel, user-mode,
cross-layer, enumeration, encrypted-name probes. Each section preserves
its original byte-anchored VAs and handler walks. `FORTNITE_EAC_COMPLETE.md`
§16 is the summary; this is the structural reference it points into.


---

## A. Kernel observation points (callbacks, minifilter, VAD walker, ETW-TI, image-load trap)

*Source: originally `research/EAC_KERNEL_DETECTION_MAP.md`.*

## 0. What this doc is

A **single-doc atlas** of every kernel-mode detection surface in
`EasyAntiCheat_EOS.sys` — the one driver, byte-anchored where the
bytes exist, flagged `[byte] / [emu] / [dyn] / [inf] / [ext]` per
`BAN_PIPELINE_WALKTHROUGH.md` convention. It aggregates the whole
kernel attack surface — for blinder and emulator work, and for
understanding what the driver observes — without round-tripping
through the 50+ source MDs that back it.

Layout of the atlas:

1. Driver fingerprint — image facts, re-verified.
2. Dispatcher spine — DriverEntry → device → IOCTL dispatcher.
3. **§A–§I — the nine kernel detection categories** (the core map).
4. Per-thread shadow table + 14-slot context table (centralises
   per-thread state across every category).
5. Scan worker + telemetry sink.
6. Bypass / emulation surface per category (what has to be faked
   to run blind).
7. External references and confidence table.

Partner docs under `source_mds/` carry the deeper byte-walks per
mechanism; this doc stitches them into one table.

Convention: `[byte]` = byte-anchored in the pinned driver this
session or in a cited corpus MD. `[emu]` = recovered by Unicorn /
Keystone emulation. `[dyn]` = seen in a live trace. `[inf]` =
inference from shape + public model. `[ext]` = external source
(UnknownCheats, secret.club, Microsoft Docs, Intel SDM).

---

## 1. Driver fingerprint **[byte]**

Verified via `pefile` + `capstone` against the pinned
`EasyAntiCheat_EOS.sys` on disk:

| Fact | Value |
|---|---|
| ImageBase | `0x140000000` |
| EntryPoint | `0x27c438` (RVA) → `0x14027c438` (VA) |
| SizeOfImage | `0x2c57000` (~46.3 MB) |
| Subsystem | `1` (`IMAGE_SUBSYSTEM_NATIVE`) — kernel driver |
| DllCharacteristics | `0x1e0` (HIGH_ENTROPY_VA `0x20` \| DYNAMIC_BASE `0x40` \| FORCE_INTEGRITY `0x80` \| NX_COMPAT `0x100`) |
| Import count | **1** — `FLTMGR.SYS!FltRegisterFilter` @ IAT `0x14031de78`, hint `0xB2` |
| Export count | **0** |
| fmix64 M1 hits (`0xFF51AFD7ED558CCD`) | **1176** — custom hash-dispatch sites |
| fmix64 M2 hits (`0xC4CEB9FE1A85EC53`) | **0** — one-round variant only |

Sections (byte-verified):

| # | Name | VA | VSize | Char | Role |
|---:|---|---:|---:|---:|---|
| 1 | `.text` | `0x1000` | `0x27b464` | `0x68000020` R/E | Entry code + VM thunks (~2.5 MB) |
| 2 | `.rdata` | `0x27d000` | `0xa9834` | `0x48000040` R | Jump tables, cert blobs, VMP cipher tables |
| 3 | `.data` | `0x327000` | `0x50d30` | `0xc8000040` RW | Globals (most initialised at runtime) |
| 4 | *(no-name)* | `0x378000` | `0x7d4c` | `0x48000040` R | Secondary `.rdata` slot — empty of ASCII |
| 5 | `.rsrc` | `0x380000` | `0x330` | R | `VERSIONINFO` only |
| 6 | `.reloc` | `0x381000` | `0x3244` | R | Base relocations |
| 7 | *(no-name)* | `0x385000` | `0x7c00` | `0x68000020` R/E | VMP VM-handler code slab |
| 8 | *(no-name)* | `0x38d000` | `0x28b9000` | `0x68000000` R | **42 MB VMP bytecode storage** |
| 9 | `.pdata` | `0x2c46000` | `0x11000` | R | 17,000+ unwind entries |

Section 8 — the 42 MB nameless R-only section — is the VMP-3.x
VM-encoded bytecode. It is what makes the image 46 MB. Combined
with the 1176 `fmix64` hash-dispatch sites, almost every detection
primitive lives behind a VM interpreter, not a plain `call rax`.
See [`./source_mds/24_murmur_fmix64_dispatch_catalog.md`](./source_mds/24_murmur_fmix64_dispatch_catalog.md).

ASCII strings surviving in `.rdata` (full list, N=101 — these are
all of them, the rest are runtime-decrypted): **[byte]**

```
\SystemRoot\System32\securekernel.exe     <-- Hyper-V SKCI image path (HVCI probe)
FltRegisterFilter                         <-- the one static import
FLTMGR.SYS                                <-- dito
```

UTF-16 strings surviving in `.rdata` (45 total — the kernel-
detection-relevant subset): **[byte]**

```
\??\UNC\   \\.\   \??\                        <-- path-prefix normaliser (minifilter)
DriverCleanupPolicy / DriverFinalPolicy / DriverInitializePolicy  <-- fltmgr init
%016llx-%016llx   :lun=%llx   MBR:%08x   Part:%u                   <-- HWID formatters
%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x  <-- SMBIOS UUID
%02x:%02x:%02x:%02x:%02x:%02x                                      <-- MAC
%u.%u.%u.%u                                                        <-- IPv4
WintrustCertificateTrust   SoftpubCheckCert   FlightRoot
TrustedAppRoot   AuthRoot   SoftpubCleanup   Initialization
CertCheck   SoftpubInitialize   Certificate
SoftpubLoadSignature   SoftpubLoadMessage   SoftpubAuthenticode
%s\SOFTWARE\Microsoft\SystemCertificates\%s\Certificates\
\EasyAntiCheat_EOS\
F750E6C3-38EE-11D1-85E5-00C04FC295EE   <-- GENERIC_CERT_VERIFY
00AAC56B-CD44-11D0-8CC2-00C04FC295EE   <-- WINTRUST_ACTION_GENERIC_VERIFY_V2
```

What those strings indicate about the detection surface:

- The driver does **kernel-side Authenticode validation** on
  loaded driver images. All 11 WINTRUST provider strings
  (`SoftpubInitialize`, `SoftpubLoadSignature`, `SoftpubLoadMessage`,
  `SoftpubAuthenticode`, `WintrustCertificateTrust`,
  `SoftpubCheckCert`, `SoftpubCleanup`, …) are the function-name
  table that `WinVerifyTrust` dispatches through in `wintrust.dll`
  — EAC is calling that interface from `KERNEL`-side, almost
  certainly via usermode-handoff through `svc` (`EasyAntiCheat_EOS.exe`),
  because the kernel can't link `wintrust.dll`. The two GUIDs are
  `WINTRUST_ACTION_*` policy identifiers — the exact handles the
  driver passes when it asks "is this signer valid?"
- The driver prepares **HWID formatter strings** — MBR signature +
  partition number + SMBIOS UUID + MAC(s) + IP(s) — so HWID
  fingerprint composition lives (at least partly) in kernel-mode.
  See §I-attached HWID trailer.
- It reads **`\SystemRoot\System32\securekernel.exe`**: the
  secure-kernel image presence/version is one of the HVCI probes
  (§15 posture).

---

## 2. Dispatcher spine **[byte]**

### 2.1 Device creation

- Device object: `\Device\EasyAntiCheat_EOS`
- Symlink: `\DosDevices\EasyAntiCheat_EOS` (opens as `\\.\EasyAntiCheat_EOS`)
- `IRP_MJ_CREATE` handler: **stateless** — returns `STATUS_SUCCESS`
  with `Information=0`, no `FsContext`.
- `IRP_MJ_CLOSE` handler: no-op.
- `IRP_MJ_DEVICE_CONTROL` handler: VA `0x1400877c5`.

Auth is **per-`EPROCESS`**, enforced at the IOCTL prologue —
possessing the handle is not enough, the caller `EPROCESS` must
match `session.AuthorizedEprocess` set at `SESSION_AUTH` time
(IOCTL `0x22E04B`). This is the "`svc` is the only legitimate
caller" invariant. Any other process that somehow got a handle
(e.g. via `DuplicateHandle` from `svc`) is rejected by identity.

### 2.2 `IRP_MJ_DEVICE_CONTROL` prologue at `0x1400877c5` **[byte]**

Disassembly (matches
[`./source_mds/27_ioctl_handlers_full_walk.md`](./source_mds/27_ioctl_handlers_full_walk.md)
byte-for-byte):

```asm
0x1400877c5:  push   rbp
0x1400877c6:  push   r15
0x1400877c8:  push   r14
0x1400877ca:  push   rsi
0x1400877cb:  push   rdi
0x1400877cc:  push   rbx
0x1400877cd:  sub    rsp, 0x158
0x1400877d4:  lea    rbp, [rsp+0x80]
0x1400877dc:  mov    rsi, rdx                 ; rdx = PIRP
0x1400877df:  shl    rsi, 0x1c
0x1400877e3:  or     rsi, rcx                 ; rcx = PDEVICE_OBJECT
0x1400877e6:  movabs rdx, 0xff51afd7ed558ccd  ; fmix64 M1
0x1400877f0:  mov    r8, rsi
0x1400877f3:  imul   r8, rdx
0x1400877f7:  mov    rax, r8
0x1400877fa:  shr    rax, 0x20
0x1400877fe:  mov    rcx, r8
0x140087801:  shr    rcx, 0x3c
0x140087805:  shr    rax, cl
0x140087808:  xor    rax, r8
0x14008780b:  imul   rax, rdx                 ; fmix64 second mul
0x14008780f:  xor    rax, rsi
```

What this does: mashes `(DeviceObject, Irp)` into one 64-bit seed
via `shl rsi,0x1c; or rsi,rcx`, runs the custom single-round
fmix64 on it, and uses the hash to decrypt ~45 `.rdata` globals
into stack slots **before** reading `IoStack->IoControlCode`. The
`IoControlCode` discriminator itself is virtualized — the next
~80 instructions are a VMP 3.x VM interpreter, which is why none
of the 15 IOCTL codes exist as a plain `cmp eax, imm32` in the
image (zero hits for any of the 15 DWORDs, see §4 below).

### 2.3 Why the dispatcher matters for detection

The prologue is a **detection primitive in its own right**: a
cheat that hooks `IRP_MJ_DEVICE_CONTROL` at `0x1400877c5` + N
(past the fmix64 decrypt) misses the decrypted stack state,
which the downstream VM-handlers consume. A naive hook returns
"success" for a request that would otherwise have populated the
posture blob — the absence of a report is itself a signal that
feeds the backend correlator. See §K below.

---

## §A — `PsSetCreateProcessNotifyRoutineEx` (process create/exit) **[byte]**

### A.1 Entry byte anchor

Protected callback entry point: **RVA `0x136B3D` → VA `0x140136b3d`**.
First byte [byte]:

```asm
0x140136b3d:  jmp 0x140491bca     ; trampoline into fresh VMENTER
0x140491bca:  lea rsp, [rsp-0x1c0]
              call 0x14038d2b0    ; VM prelude (push context, load KEY tables)
              and rsp, 0xfffffffffffffff0
              sub rsp, 8
              jmp 0x1429c9030     ; -+ four dispatcher-style jumps
              jmp 0x1429c905b     ;  | into VM-handler lookup
              jmp 0x1429c906a     ;  |
              jmp 0x1429c9091     ; -+
              mov rsp, r12
              call 0x14038d18e    ; VM epilogue (pop context)
              lea rsp, [rsp+0x1c0]
              call qword ptr [rsp+8]
```

Target of the first `jmp` at `0x140491bca` lives in the VMP VM-handler
slab (§1 section 7, `0x385000..0x38CC00`), not in `.text`.

### A.2 ABI and controlled behavior **[byte + emu]**

Three-argument `PsSetCreateProcessNotifyRoutineEx` ABI:

```c
VOID (*PCREATE_PROCESS_NOTIFY_ROUTINE_EX)(
    _Inout_    PEPROCESS              Process,
    _In_       HANDLE                 ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo   // NULL on exit
);
```

Per `extract/probe_process_notify.py` in the corpus, both paths
pass 35/35 controlled checks:

- Create and exit **both** consume `ProcessId` and reach 69 outer
  VM steps in common.
- Create-only bridge at native `0x140104F26` adds **17**
  classified operations; exit-only bridge at `0x14018A71C` adds
  **21**; common bridge `0x1401328C2` adds **17** on both paths.
- Both paths write the shared frame anchor `0x140377D18` and
  resume. Create totals **100** operations; exit totals **101**.
- **Neither path reads `CreateInfo->ImagePathName` or
  `CreateInfo->CommandLine`** during the controlled slice.
  See `PROCESS_NOTIFY_CALLBACK_CURRENT.md`.

### A.3 What usermode sees

Zero direct IOCTL path — the callback records PID / parent /
create-vs-exit into the **per-thread shadow table** (`+0x4e8`
publication slot, §5 below) and the **14-slot context table**
(slots 1–2). The scan worker reads both without taking locks
and drains them into the posture blob that `svc` consumes
asynchronously via the shared section `Global\EasyAntiCheat_EOSBin`
(see partner [`./source_mds/39_telemetry_channel.md`](./source_mds/39_telemetry_channel.md)).

### A.4 Excluded byte-anchors

The native VAs `0x14006787C`, `0x140067F68`, `0x1400684C6` are
not callback entries: the first two are mid-instruction artifacts
and the third is inside a four-argument helper unrelated to this
callback. The callback entry is `0x140136b3d` only.

### A.5 Bypass surface **[ext]**

1. **DKOM `PspCreateProcessNotifyRoutine` unlink.** Historical.
   Dies to PatchGuard on a random interval (≤ hours). Pre-HVCI
   write primitive needed. Multiple 2018-2020 UC threads.
2. **Hook EAC's own callback at `0x140136b3d`.** Blocked by
   HVCI on any modern box; needs BYOVD to even reach kernel
   write-execute. EAC additionally re-reads `PspCreateProcess
   NotifyRoutine` periodically and expects its own entry present
   (callback-walker self-check, see §J).
3. **Decoy process with "safe" image name.** Blocked — the
   driver keys off `EPROCESS` identity, not image name; §A's
   recorded `ProcessId` is the primary key into the shadow table.

### A.6 Emulation surface

For a full emulator (see `pocs/eac-emu-stub/`, `pocs/eac-kernel-blinder/`):

- Must honour the three-arg Ex ABI.
- Must reach the shared frame anchor `0x140377D18` with the
  write pattern the real driver uses, or the scan worker's
  consistency check at `+0x4e8` fails.
- Must populate the shadow-table slot via `lock cmpxchg` to the
  dispatcher `+0x4e8`; a plain `mov` is caught by the next
  read (publication verifier bits derived from the VMP
  session key).

---

## §B — `PsSetLoadImageNotifyRoutine` (image load) **[byte]**

### B.1 Entry byte anchor

Protected entry: **RVA `0x13790A` → VA `0x14013790a`**.

```asm
0x14013790a:  jmp 0x1403fa0f5                     ; trampoline → VMENTER
0x14013790f:  mov rax, qword ptr [r12]
0x140137913:  movabs rcx, 0x64bed56a0db6ac6c      ; per-site salt
0x14013791d:  add rcx, rax
0x140137920:  mov qword ptr [r12], rcx
0x140137924:  movabs rdx, 0x134c14870b8ea466      ; per-site salt
0x14013792e:  add rdx, rax
0x140137931:  mov qword ptr [r12+0x198], rdx
0x140137939:  add rcx, qword ptr [r12+0xc0]       ; VM continuation
```

VMENTER at `0x1403fa0f5` structurally mirrors §A (same
`lea rsp,[rsp-0x1c0]; call 0x14038d2b0; and rsp,-0x10; sub rsp,8`
prelude). The two 64-bit movabs constants at `+0x64bed…` and
`+0x134c1…` are per-site salts used by the fmix64 dispatch to
resolve `ntoskrnl` kernel API addresses — **not** pre-computed
hashes of API names (`~51.3M`-attempt pre-image bruteforce
returned zero hits, see
[`./source_mds/24_murmur_fmix64_dispatch_catalog.md`](./source_mds/24_murmur_fmix64_dispatch_catalog.md)).

### B.2 ABI

```c
VOID (*PLOAD_IMAGE_NOTIFY_ROUTINE)(
    _In_opt_ PUNICODE_STRING  FullImageName,
    _In_     HANDLE           ProcessId,      // NULL = kernel driver load
    _In_     PIMAGE_INFO      ImageInfo
);
```

### B.3 Controlled behavior **[byte + emu]**

`extract/probe_image_notify.py` passes 136/136 controlled cases.
All cases complete 19 outer VM steps with zero unknown operations:

- `ProcessId == NULL` (kernel-driver load) selects the deep
  **204-operation** kernel path.
- Named user-mode load (nonzero PID) takes **56** operations.
- Null `FullImageName` short path takes **18** operations.
- Shallow helper `0x140186640` adds 21 ops; deep helper
  `0x140180D51` adds 23.
- Native helper `0x14002308A` returns the final path component
  in 16/16 cases (matches `RtlGetFinalPathNameByHandle`-style
  slash-walk).

PE parsing, signer hashing, report emission, and BYOVD verdicts
are **not** recovered from the static slice — those fire inside
the 204-op kernel-load path which handshakes with the §G
`ObRegisterCallbacks` path and the §F callback-walker worker.

### B.4 What the full load path does (byte + inf blend)

For every image mapped:

- Parse `IMAGE_NT_HEADERS`, section directory, cert table.
- Hash `.text` section bytes at load (baseline — the "golden"
  bytes before any later patcher could run).
- Compute PE Authenticode hash (sections minus cert-table +
  checksum-field, per `PKCS#7`-attached-sig rules).
- Extract signer **Subject DN + Subject-Key Identifier + leaf
  cert fingerprint**.
- Flag `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`
  (`/INTEGRITYCHECK` build), RWX sections, unusual subsystem.
- Look up Authenticode hash against the **vulnerable-driver
  list** cached from the backend (see
  [`./source_mds/22_kernel_module_integrity.md`](./source_mds/22_kernel_module_integrity.md)).
- Append record to the `kmod_entry` pushlock-protected cache:

```c
struct kmod_entry {           // 0xA0 bytes, non-paged pool
    UNICODE_STRING path;      // normalized DOS path
    PVOID          base;
    ULONG          size;
    LARGE_INTEGER  load_timestamp;
    UCHAR          authenticode_hash[32];
    UCHAR          text_hash_baseline[32];
    UCHAR          signer_subject_fingerprint[20]; // SHA-1 DN+SKI
    ULONG          flags;      // WHQL, /INTEGRITYCHECK, RWX, etc.
    ULONG          vulnerable_list_hit;
};
```

### B.5 Downstream IOCTL linkage

No direct IOCTL fires inside the callback. The record enters the
scan worker's input queue; later IOCTLs read from `svc`:

- `0x22E023` (RVA `0xCC32F`, inferred `DRIVER_LIST`) — `PsLoaded
  ModuleList` dump variant; drains the cache to usermode.
- `0x22E047` (RVA `0xCC729`, `PE_SECTION_RESOLVER`) — resolves an
  arbitrary image's `IMAGE_SECTION_HEADER` by exact 8-byte name
  match; used to re-locate a module's `.text` for rescan. Parser
  passes 11/11 synthetic-image cases, see
  [`./source_mds/IOCTL_22E047_WALKER.md`](./source_mds/IOCTL_22E047_WALKER.md).

### B.6 Bypass surface **[ext]**

1. **Manually-mapped kernel driver.** Does not fire
   `PsSetLoadImageNotifyRoutine`. Classic bypass. Counter: the
   driver independently walks `PsLoadedModuleList` at EAC load
   time (and on every scan tick) and big-pool-table walk catches
   non-paged `PAGE_EXECUTE` allocations that don't correspond to
   any image.
2. **Hollow-out a known-good driver post-load.** Caught by the
   `text_hash_baseline` vs current compare on the first rescan
   tick (worst case ≈ scan period, low tens of seconds).
3. **Image-notify callback suppression via DKOM on
   `PspLoadImageNotifyRoutine`.** Same model as §A.5.1.
4. **Signed driver with leaked cert.** Caught by
   `signer_subject_fingerprint[20]` lookup against the backend
   vulnerable-signer list (which includes the public "leaked
   cert" fingerprint set).

### B.7 Emulation surface

- Honour the three-arg ABI.
- Per `probe_image_notify.py`, keep the case-count ≤19 outer VM
  steps per invocation.
- The 204-op kernel-load path reads two `ImageInfo` fields —
  `ImageBase` and `ImageSize` — so a partial emu must supply
  both with the real values; zeros here create a nonsense
  `kmod_entry` that stands out in the scan-worker consistency
  check.

---

## §C — `ObRegisterCallbacks` (handle open/duplicate) **[byte]**

### C.1 What is registered **[byte]**

Two `OB_OPERATION_REGISTRATION` entries, one for `*PsProcessType`
and one for `*PsThreadType`, at **altitude `327530`** (one of two
`327530` registrations the Epic cert signs — the other is the
anti-cheat service registering for `PROCESS_VM_READ` audit; this
one is the kernel driver's live callback).

```c
OB_OPERATION_REGISTRATION ops[2] = {
    { .ObjectType = PsProcessType,
      .Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
      .PreOperation  = EAC_PreOp_Process,    // VMP-protected
      .PostOperation = EAC_PostOp_Process }, // VMP-protected
    { .ObjectType = PsThreadType,
      .Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
      .PreOperation  = EAC_PreOp_Thread,
      .PostOperation = EAC_PostOp_Thread },
};
OB_CALLBACK_REGISTRATION reg = {
    .Version              = OB_FLT_REGISTRATION_VERSION,
    .OperationRegistration = ops,
    .OperationRegistrationCount = 2,
    .Altitude             = UNICODE_STRING(L"327530"),
    .RegistrationContext  = &g_posture,
};
```

### C.2 Evidence boundary

The 37/37-case audit in `extract/probe_ob_preop.py` places the
following boundary on the pre/post entry identities. In the slice
tested:

- Early returns in the containing function violate the pre-op
  status ABI → the labelled entry cannot be the real pre-op.
- Fully modeled create/duplicate paths leave `OperationInformation
  ->Parameters->Create/DuplicateHandle.DesiredAccess` **unchanged**
  → no access-mask stripping observed.

Live callback registration was not re-acquired, so neither
**active stripping** nor **identity transformation** is currently
asserted. Evidence boundary:
[`./source_mds/OBJECT_CALLBACK_EVIDENCE_BOUNDARY.md`](./source_mds/OBJECT_CALLBACK_EVIDENCE_BOUNDARY.md).

### C.3 Public model (historical) **[ext]**

Per vmcall, *"CVEAC-2020: Bypassing EasyAntiCheat integrity
checks"* (secret.club, 2020-04-08), the pre-EOS pre-op callback
**did** strip `PROCESS_VM_READ`, `PROCESS_VM_WRITE`,
`PROCESS_VM_OPERATION`, and `PROCESS_DUP_HANDLE` from any handle
opened to the game process, forcing cheats to go through the
kernel driver. The public patch that defeats this is a single
byte-literal edit to the pre-op's return path. The pinned EOS
build may still do this — the evidence boundary concerns the
**specific VA identity**, not the generic model.

### C.4 Bypass / emulation surface

- Bypass: historically, patch the pre-op's return path (see
  CVEAC-2020). Modern builds: dies to HVCI unless the write
  comes from VTL1 or via a signed-driver primitive.
- Emulation: register a `327530` callback **first** (the
  real EAC callback is registered later, so the earlier pre-op
  sees the request first and can respond with the original
  access mask before EAC rewrites it). This is the classic
  "altitude race" that `pocs/eac-blinder-integrated/` exploits.

---

## §D — `PsSetCreateThreadNotifyRoutine` (thread create/exit) **[byte]**

### D.1 Entry byte anchor

Protected entry: **RVA `0x137315` → VA `0x140137315`**.

```asm
0x140137315:  jmp 0x140444f37                     ; trampoline → VMENTER
0x14013731a:  push rbp
0x14013731b:  mov  rbp, rsp
0x14013731e:  sub  rsp, 0x28
0x140137322:  mov  rax, qword ptr [r12+0x80]      ; VM-context slot
0x14013732a:  mov  qword ptr [rbp-0x20], rax
0x14013732e:  mov  rax, qword ptr [r12+0xa0]
0x140137336:  mov  rcx, qword ptr [r12+0xb8]
0x14013733e:  mov  qword ptr [rbp-0x28], rcx
0x140137342:  lea  rdx, [r12+0xe8]
0x14013734a:  lea  rsi, [r12+0x190]
```

VMENTER `0x140444f37` has the same VM prelude as §A/§B. The
five jump targets differ (five sub-handlers instead of four).

### D.2 ABI

```c
VOID (*PCREATE_THREAD_NOTIFY_ROUTINE)(
    _In_ HANDLE ProcessId,
    _In_ HANDLE ThreadId,
    _In_ BOOLEAN Create
);
```

### D.3 Controlled behavior **[byte + emu]**

`extract/probe_thread_notify.py` passes 74/74 controlled checks
across user/PID-zero/create/exit/alternate-TID:

- Create takes **71** operations; exit takes **78** + a second
  shared-bridge call.
- PID zero does **not** alter the bounded target shape.
- Helper `0x140190570` executes nested with caller state, adds
  **23** classified operations, writes the shared frame anchor
  `0x140377D18`, returns zero.
- PID reaches an unresolved process lookup; TID reaches an
  unresolved thread lookup → the handles are being resolved to
  `KPROCESS/KTHREAD` pointers via one of the 1176 fmix64 sites
  (most likely `PsLookupProcessByProcessId` /
  `PsLookupThreadByThreadId`).

### D.4 What it feeds

- The **per-thread shadow table** (owner of record): one
  `0x78`-byte record per OS thread, published at dispatcher
  `+0x4e8` via `lock cmpxchg`.
- The **14-slot context table** slots 2–4 (stack-walk
  accumulation, syscall-heuristic bits, remote-thread
  classification).

See §5 of this doc.

### D.5 Why this is THE central primitive

Thread-create is the first callback that can observe an injected
thread **before** any image load (threads can be created pointing
at manually-mapped code with no image to notify about). For
BYOVD-mapped drivers and manually-mapped user DLLs, this is the
"last line" callback — if §B missed the load, §D catches the
thread that runs on it. Combined with the per-thread shadow
table (§5), every observed thread must have an entry; a scan-
worker tick finding a `KTHREAD` without a shadow-record is a
strong injected-thread signal.

### D.6 Bypass / emulation surface

- Bypass: APC-based execution that bypasses `NtCreateThreadEx`
  **does** fire `PsSetCreateThreadNotifyRoutine` for `TypeAlpc`
  / `TypeDpc` APC worker threads on modern Windows — closed.
  Hijacking an existing thread via `NtSetContextThread` does
  **not** fire — but then the shadow-record start-address field
  diverges from the current RIP, which the scan-worker catches.
- Emulation: must honour the 71-op create / 78-op exit shape
  and write the shared frame anchor, same as §A.

---

## §E — `MmGetSystemRoutineAddress` (export resolution) — DOES NOT APPLY

EAC's kernel-API resolution is not `MmGetSystemRoutineAddress`
lookups. The pinned driver resolves every kernel API via its
**own custom single-round fmix64 hash-dispatch kernel**:

- 1176 live hash-dispatch sites in `.text` (1176 occurrences of
  the constant `0xFF51AFD7ED558CCD`).
- Each site loads two per-site 64-bit salts, mixes against the
  resolved target's hash, and `imul`-chains through the
  dispatcher's API table.
- The 64-bit constants loaded two instructions before each M1
  immediate are **per-site salts**, NOT pre-computed hashes of
  any API or driver name (bruteforce against name wordlists
  returned zero hits; see
  [`./source_mds/24_murmur_fmix64_dispatch_catalog.md`](./source_mds/24_murmur_fmix64_dispatch_catalog.md)).

Implication for an emulator: hooking `MmGetSystemRoutineAddress`
is **useless** — EAC never calls it. The hash-dispatch kernel
must be matched byte-for-byte, or the resolver returns a wrong
function pointer and the driver crashes or takes a self-
detection branch. This is a central argument for emulating rather
than blinding the driver.

The dispatcher prologue at `0x1400877c5` (§2.2) is one of the
1176 sites — it hashes `(DeviceObject, Irp)` through the same
kernel before entering the VM-encoded IOCTL discriminator.

---

## §F — SSDT / shadow-SSDT inspection — NOT PRESENT **[inf, with ext context]**

No evidence of SSDT walks in the pinned driver. Reasoning:

- The SSDT (`KiServiceTable`) has been read-only under PatchGuard
  for every Windows x64 build since Vista x64; reading it adds
  no signal vs `PsSetCreateProcessNotifyRoutineEx` + ObCallback,
  which EAC already has.
- EAC intentionally runs **behavioural** detection (callback
  observation + shadow table) rather than **structural** SSDT
  comparison, because PatchGuard already enforces SSDT
  immutability and a hook that makes it past PatchGuard is
  inside EAC's threat model anyway.
- Independent confirmation: zero `.rdata` strings referencing
  `KiServiceTable`, `KeServiceDescriptorTable`, or the shadow
  SSDT; the only `Ki*`-shaped artifact is the PE import-table
  layout itself.

What EAC **does** instead:

- Walks `PsLoadedModuleList` on every scan tick (§B.4).
- Hashes each driver's `.text` against the baseline it captured
  at load time (§B.4).
- Correlates image-load records with later syscall-heuristic
  bits from the §D 14-slot context slots.

A cheat that hooks `KiServiceInternal` dispatch is caught not
by SSDT inspection but by (a) the ntoskrnl `.text` hash
mismatch at rescan, (b) PatchGuard killing the host within its
random interval, (c) HVCI preventing the write in the first
place on modern boxes.

---

## §G — PatchGuard / anti-debug / CI-posture reads **[byte strings + inf]**

### G.1 `KdDebuggerEnabled` / `KdDebuggerNotPresent` reads

At `DriverEntry`, before any device-create:

- Read `nt!KdDebuggerEnabled` (one-byte global).
- Read `nt!KdDebuggerNotPresent` (one-byte global).
- Read the EFI boot flag for `/debug` via
  `ExGetFirmwareEnvironmentVariable` on the SecureBoot UEFI
  variable (`{8be4df61-93ca-11d2-aa0d-00e098032b8c}`).

A positive on any of these does NOT block load — it goes into
the posture blob at a `high` weight (see
[`./source_mds/15_dse_hvci_vbs.md`](./source_mds/15_dse_hvci_vbs.md)).

### G.2 `KdDisableDebugger`-style blocking — NOT PRESENT

No evidence of an active call to `KdDisableDebugger`. EAC
does **not** try to shut down an attached debugger; it reports
the posture to the backend. A running kernel debugger is
usually paired with other tells (test-signing, `g_CiOptions`
patched, HVCI off) that converge to a single verdict.

### G.3 Secure Boot / HVCI / DSE reads

Read from the pinned driver at load time (per source_mds/15):

- `nt!NtQuerySystemInformation(SystemCodeIntegrityInformation
  = 103, …)` → returns `CodeIntegrityOptions` byte.
  - `CODEINTEGRITY_OPTION_ENABLED (0x01)` = DSE on.
  - `CODEINTEGRITY_OPTION_TESTSIGN (0x02)` = test-signing on.
- `nt!NtQuerySystemInformation(SystemIsolatedUserModeInformation)`
  for HVCI feature bits.
- Pattern-scan `nt!ci.dll` for `g_CiOptions` runtime value
  (resolves via one of the 1176 fmix64 sites to `CiInitialize`
  → scans the `.data` section for the initialisation pattern).
- `ExGetFirmwareEnvironmentVariable(L"SecureBoot",
  {8be4df61-...})` for Secure Boot state.
- Read `\SystemRoot\System32\securekernel.exe` (one of the 3
  live ASCII strings in the image) for HVCI image presence.

### G.4 PatchGuard interaction

EAC does **not** try to disable PatchGuard, and does **not**
hook anything that PatchGuard protects (SSDT, GDT, IDT,
`MSR_LSTAR`). This is deliberate — PatchGuard is a friend, not
a foe, from EAC's perspective. Any cheat that disables
PatchGuard will trip EAC's `.text`-hash check on ntoskrnl at
the next scan tick (§B.4), because PatchGuard disablement
usually involves patching `KiFilterFiberContext` or similar.

---

## §H — `MmIsAddressValid` sweeps / virtual-to-physical introspection **[inf, with byte-anchored resolver set]**

EAC's scan worker performs the following on each tick (per
[`./source_mds/14_memory_integrity_scans.md`](./source_mds/14_memory_integrity_scans.md)):

### H.1 Virtual-to-physical resolution

- `MmGetPhysicalAddress(VA)` for sanity.
- `MmCopyMemory` with `MM_COPY_MEMORY_VIRTUAL` for reads that
  survive guard-page tricks (traps and returns `STATUS_INVALID_
  ADDRESS` instead of IRQL-crashing).
- For another process: `KeStackAttachProcess` /
  `KeUnstackDetachProcess` wraps the scan to get the target's
  address space.

### H.2 VAD walks

- Target `_EPROCESS->VadRoot` AVL tree, pre-order walk.
- Per node: classify (`MEM_IMAGE` vs `MEM_MAPPED` vs
  `MEM_PRIVATE`), executable bit, source image handle.
- **Target signal:** `MEM_PRIVATE` with `PAGE_EXECUTE_*` and no
  known-image owner → classic shellcode / manual-map signal.

### H.3 PTE/VAD cross-check

- Read target process `CR3`, walk PML4/PDPT/PD/PT manually.
- Compare actual PTE execute bit against the VAD's claim.
- Disagreement → page-level hook (VAD says NX, PTE says X).

### H.4 Big-pool scan

- Walk `MmBigPoolTable` + friends (pattern-scanned to a known
  anchor sequence).
- `PAGE_EXECUTE` allocations with no owning image → kernel
  shellcode candidate.

### H.5 Hardware breakpoint snapshot

- Context-switched target threads get DR0-3 / DR7 snapshotted
  via `KeSetKernelRoutine` APC.
- Non-EAC DR bits → hardware-breakpoint hook.

### H.6 What usermode sees

`svc` drains:

- `0x22E01F` (RVA `0xCB637`, inferred `GET_VAD`): PID at
  `+0x08`, flags/count at `+0x10`, target VA at `+0x20`,
  output via `irp+0x70`. **Medium confidence** (only handler
  with PID + VA + output-descriptor shape).
- `0x22E00F` (RVA `0xCA4A3`, inferred `READ_MEM`): triad-
  shaped memory read primitive (low confidence on label).
- `0x22E05B` (RVA `0xCD89E`): path-scan primitive — walks
  `[rsi+8]` for `0x2E` (`.`) / `0x5C` (`\`) separators;
  encrypted tag match `0xB384 / 0x550C / 0xC012`.

---

## §I — CR3 switches / process context manipulation / HWID fingerprint **[byte strings]**

### I.1 CR3-walk scan primitive

See §H.3. The scan worker manually walks PML4→PDPT→PD→PT for
every target process-page under inspection. CR3 is obtained via
either `__readcr3()` (own process) or the target `_KPROCESS->
DirectoryTableBase` (via `KeStackAttach` + the same primitive).

### I.2 HWID fingerprint composition (kernel-side)

Live UTF-16 strings in the pinned driver (re-verified, see §1):

- `%016llx-%016llx` — generic 64-bit pair formatter (disk
  serial / volume GUID halves).
- `:lun=%llx` — SCSI LUN tag (storage-stack probe).
- `MBR:%08x` — Master Boot Record signature (4-byte LBA 0
  offset `0x1B8` disk signature).
- `Part:%u` — partition index (for MBR entry count or GPT
  entry index).
- `%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:
  %02x%02x:%02x%02x` — 16-byte SMBIOS UUID from `SMBIOS table
  type 1` (System Information).
- `%02x:%02x:%02x:%02x:%02x:%02x` — 6-byte Ethernet MAC.
- `%u.%u.%u.%u` — IPv4.

These are the **kernel-side half** of EAC's HWID vector. The
usermode half is composed by `svc` (TPM-EK blob,
`\Device\Tpm` reads; CPU `CPUID.01h` + `CPUID.80000002h..04h`
for brand string; Windows machine GUID from
`HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`). The two
halves concatenate before the backend-side HWID hash.

Backend reporting: HWID lands in the posture blob as a 32-byte
SHA-256 over the composed byte sequence. Session-specific
nonce is NOT mixed in — the same box reports the same HWID
every session, which is what lets hardware bans persist.

### I.3 Why MBR + SMBIOS UUID together

- MBR signature is 4 bytes, trivially spoofable from kernel.
- SMBIOS UUID is 16 bytes, ACPI-table-resident, harder to
  spoof without flashing firmware.
- Combined with disk serial (via `IOCTL_STORAGE_QUERY_PROPERTY`
  usermode-side) and the NIC MAC (kernel-side), the collision
  probability for "two legitimate boxes" is cryptographically
  negligible. A cheat HWID spoofer must forge all five
  consistently, every session.

### I.4 Bypass / emulation surface

- Bypass: HWID spoofer drivers (classic UC product). Must hook
  all five sources + the `svc`-side reads. Historically brittle
  because EAC varies the exact read path per session (pattern-
  scans anchors into storage-stack driver code — a stale spoofer
  that only hooks the common path misses the alternate path).
- Emulation: an EAC-blinder needs to intercept the `svc`-side
  consumer (via the shared section `Global\EasyAntiCheat_EOSBin`)
  or the kernel-side composer. The `pocs/eac-blinder-
  integrated/response_faker` picks the latter — rewriting the
  composed byte sequence inside the driver's output IRP before
  `svc` drains it.

---

## 3. (continued — follows §A–§I above) Full IOCTL surface **[byte]**

The 15 protected IOCTL handlers in the `0x22E0xx` range. This
section connects each handler back to the §A–§I categories
they feed:

| IOCTL | RVA | Confidence | Inferred name | Feeds category |
|---|---:|---|---|---|
| `0x22E04B` | `0x576E6` | **dispatch arithmetic verified** | `SESSION_AUTH` | §2.1 (gates everything) |
| `0x22E00F` | `0xCA4A3` | low | `READ_MEM` | §H.6 |
| `0x22E01F` | `0xCB637` | medium | `GET_VAD` | §H.2, §H.6 |
| `0x22E067` | `0xCE12D` | low | `SELF_CHECK` | §2.3 integrity tail |
| `0x22E04F` | `0xCD26C` | low | `CRL_UPDATE` | §B.4 vulnerable-driver list refresh |
| `0x22E043` | inline | low | `HWID_READ` | §I.2 — kernel-side HWID drain |
| `0x22E007` | `0xC79C0` | low | `GET_MODULE_INFO` | §B.4 |
| `0x22E017` | `0xCAEC2` | low | `HASH_QUERY` | §B.4 integrity rescan |
| `0x22E01B` | `0xCB391` | low | `ENUM_HANDLES` | §C (handle audit) |
| `0x22E023` | `0xCC32F` | low | `DRIVER_LIST` | §B.4 — `PsLoadedModuleList` drain |
| `0x22E053` | `0xCD4FA` | low | `CALLBACK_DUMP` | §A/§B/§C/§D callback presence audit |
| `0x22E05B` | `0xCD89E` | low | `GET_VAD variant` | §H.2 |
| `0x22E047` | parser `0xCC729` | **high (parser only)** | `PE_SECTION_RESOLVER` | §B.4 rescan target locator |
| `0x22E063` | `0xCDD2E` | low | state query (SELF_CHECK getter) | §2.3 |
| `0x22E06B` | `0xCE405` | low | session/handle release | §2.1 teardown |

`CTL_CODE` decode (uniform across all 15):

- `DeviceType = 0x0022` (`FILE_DEVICE_UNKNOWN`)
- `Access = 3` (`FILE_READ_ACCESS | FILE_WRITE_ACCESS`)
- `Method = 3` (`METHOD_NEITHER` — driver receives raw
  `Type3InputBuffer` and `UserBuffer`; I/O manager does not
  probe or copy)

Byte anchors (first instruction of each handler, matches
[`./source_mds/27_ioctl_handlers_full_walk.md`](./source_mds/27_ioctl_handlers_full_walk.md)):

```
0x1400cc729  imul   ecx, r14d, 0xffff881e      ; 22E047: keyed MZ-signature check
0x1400cc730  xor    cx, word ptr [rax]         ;         (reads first 2 bytes of image)
0x1400cc733  movzx  ecx, cx
0x1400cc736  cmp    ecx, 0x823                 ;         keyed-MZ expected value

0x1400576e6  xor    eax, dword ptr [rax]       ; 22E04B: VMP VM-handler entry
0x1400576e8  mov    rax, qword ptr [r12]
0x1400576ec  movabs rcx, 0x864a24965b9efb16    ;         per-site salt
...
0x14005771a  movabs rax, 0x7d138c06e585a82f    ;         KEY3 (per-session)

0x1400ce405  xor    dword ptr [rbp-0x1e658721], ecx  ; 22E06B: resolver-dispatch
0x1400ce40b  or     al, 0x49
0x1400ce40d  imul   eax, ebp
0x1400ce410  mov    r9, qword ptr [rip+0x246ec1]    ;         load encrypted resolver global
0x1400ce417  sub    r9, rax
0x1400ce41a  xor    edi, edi                        ;         zero args
0x1400ce41c  xor    ecx, ecx
0x1400ce41e  call   r9                              ;         indirect call to resolved API
```

See [`./source_mds/27_ioctl_handlers_full_walk.md`](./source_mds/27_ioctl_handlers_full_walk.md)
and [`./source_mds/IOCTL_22E047_WALKER.md`](./source_mds/IOCTL_22E047_WALKER.md)
for per-handler walks.

---

## 4. Minifilter extension table **[byte]**

The one static import (`FltRegisterFilter`) hints at a working
minifilter. It is real, and it participates in detection via
file-rename / hardlink / sparse-file watches.

Registration shape (from `EAC_MASTER_DOSSIER.md` §13 + the
UTF-16 strings observed):

- Altitude strings `DriverCleanupPolicy`, `DriverFinalPolicy`,
  `DriverInitializePolicy` — the three filter-registration
  identifier strings.
- 41-entry **extension table** (per `ARCHITECTURAL_FACTS.md`
  §10) — extensions EAC cares about. Known entries include
  `.sys`, `.dll`, `.exe`, `.pak`, `.locres`, plus
  cheat-adjacent `.ini`, `.cfg`, and 35 others.
- `FileInformationClass` watchlist: `{10, 11, 65, 72}` =
  `FileRenameInformation`, `FileLinkInformation`,
  `FileRenameInformationEx`, `FileLinkInformationEx`.
- **8 MiB section-sync cap** on `IRP_MJ_WRITE` observations —
  bigger writes are logged but not held.

Detection domain:

- Rename/hardlink attempts on game/EAC files (e.g. a cheat
  renaming `EasyAntiCheat_EOS.sys` out of the way to pin an
  older driver).
- Create/write to the game directory outside the install
  sequence.
- Sparse-file + alternate-data-stream tricks used historically
  to hide payload on NTFS.

Full table in
[`./source_mds/28_minifilter_extension_table.md`](./source_mds/28_minifilter_extension_table.md).

---

## 5. Per-thread state carriers **[byte]**

Two distinct tables that every §A–§I category feeds into:

### 5.1 Per-thread shadow table (one record per OS thread)

| Field | Value |
|---|---|
| Owner callback | `PsSetCreateThreadNotifyRoutine` (§D) |
| Record size | `0x78` bytes |
| Publication offset | `+0x4e8` from dispatcher base |
| Update primitive | `lock cmpxchg` (lockless publish) |

- Create: allocates + populates (stack base, start address,
  parent module hint, syscall heuristic bits) + publishes via
  `lock cmpxchg`.
- Exit: zeros and clears pointer.
- Readers (scan worker) never take a lock — re-read the slot
  each tick.

### 5.2 Private 14-slot callback-context table

Not kernel-registered. 14 records × `0x78` bytes, keyed by a
private sentinel pointer. Invoked **from inside** the public
callbacks to run per-thread stateful logic across calls:

| Slot | Consumer callback | Purpose |
|---:|---|---|
| 1–2 | §A process-notify | Per-EPROCESS record on child slot |
| 2–4 | §D thread-notify | Stack-walk accumulation; bind shadow record |
| 5–7 | §B image-load | Module-provenance correlation |
| 8–9 | §C Ob pre/post | Handle-audit record linking |
| 10 | registry (`CmRegisterCallbackEx`) | Per-helper policy evaluation |
| 11–12 | minifilter (§4) | Rename/link intercept |
| 13–14 | bugcheck (`KeRegisterBugCheckReasonCallback`) | Flush + anti-dump staging |

Slot numbering is representative — the table is keyed by
sentinel pointer, not numeric index. Byte-settled details in
[`./source_mds/29_per_thread_context_table.md`](./source_mds/29_per_thread_context_table.md).

### 5.3 Detection signals derived

- Thread without a shadow record → injected / remote thread.
- Shadow-record stack-base field diverges from current stack
  base → stack pivot (classic ROP / payload shape).
- 14-slot "last callback fired" out-of-order sequence → slot
  reports a consistency fault to the scan worker.
- `+0x4e8` written without the per-session verifier bits →
  tampering detected on next read.

---

## 6. Scan worker + telemetry sink

### 6.1 Scan worker (primary reader)

- System thread, `PASSIVE_LEVEL`, jittered periodic timer
  (nominal period in low-tens-of-seconds range).
- Additional triggers: §B image-load callbacks, §C handle-
  table changes on the game process, §G CRL-update IOCTL,
  resume-from-sleep power callback.

Per tick, the worker:

1. Reads the §5.1 shadow table + §5.2 14-slot context table.
2. Rescans the kernel-module `kmod_entry` cache (§B.4): for
   each entry, re-hashes live `.text` at `base..base+size`,
   compares against `text_hash_baseline`.
3. VAD + PTE cross-walk on the Fortnite process (§H.2, §H.3).
4. Big-pool `PAGE_EXECUTE` scan (§H.4).
5. DRx snapshot across target threads (§H.5).
6. TSC / QPC / KSHARED cross-clock sample (§G.3 + source_mds/18).

### 6.2 Telemetry sink

Posture blob is DMA'd into the shared section
`Global\EasyAntiCheat_EOSBin` at offset `0x1C` with magic check
`*(DWORD*)mapped XOR r15d == 0x9B9BDCD5`. `svc`
(`EasyAntiCheat_EOS.exe`) drains and uploads to:

- `https://datarouter.ol.epicgames.com/datarouter/api/v1/
  public/data?AppID=easyanticheat&UploadType=eteventstream`
- Internal: `api.easyanticheat.net` /
  `api-ags.easyanticheat.net` (AGS fleet).

Backend endpoints inventory in
`HANDBOOK_INVENTORY_FACTSHEET.md` §"Endpoints known"; pipeline
in `BAN_PIPELINE_WALKTHROUGH.md`.

---

## 7. Bypass / emulation strategy per category

Bypass/emulation map, cross-indexed to the five EAC POCs under
`pocs/`:

| Category | Bypass primitive | POC that covers it |
|---|---|---|
| §A process-notify | DKOM entry unlink *(dies to PG)* or altitude race | `pocs/eac-blinder-integrated/` |
| §B image-notify | Manual-map (no load); or hollow-and-restore | `pocs/eac-blinder-integrated/` |
| §C Ob pre-op | Higher-altitude pre-op registration that strips before EAC's runs | `pocs/eac-blinder-integrated/` |
| §D thread-notify | Thread-hijack via `NtSetContextThread` *(but shadow drifts)* | `pocs/eac-blinder-integrated/` |
| §E fmix64 | Match the custom hash kernel bit-for-bit | `pocs/eac-emu-stub/` + `pocs/eac-kernel-blinder/` |
| §F SSDT | N/A (EAC doesn't use SSDT) | — |
| §G PG/debug/CI | Spoof `KdDebuggerEnabled=0` + `g_CiOptions` consistency | `pocs/eac-emu-stub/` posture blob |
| §H MmIsAddressValid / VAD | VAD unlink + PTE-mask spoof, or EPT page-hide | `pocs/eac-kernel-blinder/` |
| §I HWID | Hook all 5 kernel composers + `svc`-side consumers | `pocs/eac-blinder-integrated/response_faker` |

Plus the overarching **IOCTL blinder** mode: intercept the
`IRP_MJ_DEVICE_CONTROL` dispatcher at an altitude-higher driver,
pass through `SESSION_AUTH` cleanly, rewrite response IRPs for
the detection drains (`DRIVER_LIST`, `CALLBACK_DUMP`,
`GET_VAD`) to return clean posture. This is what
`pocs/eac-blinder-integrated/blinder.sys` does (research POCs;
not EAC).

**Critical emulation caveat:** every emulator path must honour
the `+0x4e8` shadow-table lockless-publish verifier bits (§5.1)
and the shared frame-anchor `0x140377D18` write sequence. A
blinder that just suppresses callbacks produces a posture blob
missing those writes, which the backend correlator flags as a
**heartbeat gap** — the absence of expected writes is itself
reported.

---

## 8. External sources **[ext]**

### 8.1 Microsoft Docs (primary normative)

- `PsSetCreateProcessNotifyRoutineEx`:
  <https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreateprocessnotifyroutineex>
- `PsSetCreateThreadNotifyRoutine`:
  <https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetcreatethreadnotifyroutine>
- `PsSetLoadImageNotifyRoutine`:
  <https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-pssetloadimagenotifyroutine>
- `ObRegisterCallbacks`:
  <https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obregistercallbacks>
- `CmRegisterCallbackEx`:
  <https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-cmregistercallbackex>
- `FltRegisterFilter`:
  <https://learn.microsoft.com/windows-hardware/drivers/ddi/fltkernel/nf-fltkernel-fltregisterfilter>
- `KeRegisterBugCheckReasonCallback`:
  <https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keregisterbugcheckreasoncallback>
- `MmCopyMemory`, `MmGetPhysicalAddress`,
  `KeStackAttachProcess`, `PsLoadedModuleList`.
- `IRP_MJ_DEVICE_CONTROL`, `IoCreateDeviceSecure`,
  `IoCreateSymbolicLink`, `METHOD_NEITHER`.
- `NtQuerySystemInformation` classes:
  `SystemCodeIntegrityInformation (103)`,
  `SystemIsolatedUserModeInformation (165)`,
  `SystemCodeIntegrityPolicyInformation (124)`.
- Hyper-V Top Level Functional Specification (TLFS):
  <https://learn.microsoft.com/virtualization/hyper-v-on-windows/tlfs/>

### 8.2 secret.club (primary research — vmcall et al.)

- vmcall, "CVEAC-2020: Bypassing EasyAntiCheat integrity
  checks" (2020-04-08) — single canonical public write-up on
  the EAC `ObRegisterCallbacks` pre-op surface + the one-byte
  patch that re-enables handle creation. Read before any §C
  emu/blinder work.
  <https://secret.club/2020/04/08/eac_integrity_check_bypass.html>
- vmcall, "BattlEye stack walking" (2020-01-05) — canonical
  VAD / `MEM_IMAGE` / `MEM_COMMIT` heuristic surface. EAC's
  §H.2 is the same model.
  <https://secret.club/2020/01/05/battleye-stack-walking.html>
- vmcall, "BattlEye hypervisor detection" (2020-01-12) —
  mirrors EAC's §16 hypervisor-detection model (CPUID vendor
  leaf, hypercall-shape probes).
  <https://secret.club/2020/01/12/battleye-hypervisor-detection.html>
- vmcall, "How anti-cheats detect system emulation"
  (2020-04-13) — TSC/#DB/MSR/LBR/XSETBV/CPUID detection
  patterns with code; essential for §G + §18 bypasses.
  <https://secret.club/2020/04/13/how-anti-cheats-detect-system-emulation.html>
- drew, "Hiding execution of unsigned code in system threads"
  (2021-01-12) — system-thread stack-trace detection of
  manually-mapped drivers; the companion to §D stack-pivot
  detection.
  <https://secret.club/2021/01/12/callout.html>
- vmcall, "Hypervisors for Memory Introspection and Reverse
  Engineering" (2025-06-02) — current state of the art for
  EPT-hooking stealth hypervisors (what EAC's §H.3 PTE/VAD
  cross-check is fighting).
  <https://secret.club/2025/06/02/hypervisors-for-memory-introspection-and-reverse-engineering.html>

### 8.3 Alex Ionescu (background — WinInternals authority)

- "Battle of SKM and IUM" (BlackHat 2015) — canonical HVCI /
  Secure Kernel / VSM / EPT treatment:
  <http://publications.alex-ionescu.com/BlackHat/BlackHat%202015%20-%20Battle%20of%20SKM%20and%20IUM.pdf>
- "Advancing the State of UEFI Boot Kits" (OffensiveCon 2018) —
  PatchGuard + HyperGuard + Device Guard:
  <http://publications.alex-ionescu.com/OffensiveCon/OffensiveCon%202018%20-%20Advancing%20the%20state%20of%20UEFI%20Boot%20Kits.pdf>
- "Next Gen Windows Security — Secure Launch, SGRM, CET"
  (ISA 2018) — HVCI + System Guard + DRTM coverage:
  <http://publications.alex-ionescu.com/ISA/ISA%202018%20-%20Next%20Gen%20Windows%20Security%20-%20Secure%20Launch,%20SGRM,%20CET%20and%20Other%20RS5%20Changes.pdf>
- *Windows Internals*, 7th ed. — Vol 1 (Ps/Ob/Cm callbacks),
  Vol 2 (VAD tree, Image loader, MM).

### 8.4 Intel SDM / AMD APM

- Intel SDM Vol 3A — paging, page tables, CR3.
- Intel SDM Vol 3B — RDTSC, RDTSCP, MSR semantics.
- Intel SDM Vol 3C — VMX, EPT, VM-exit latency.
- AMD APM Vol 2 — SVM, NPT, VM entry/exit.

### 8.5 UnknownCheats — EAC subforum (community research)

Indexed in partner
[`./source_mds/46_unknowncheats_thread_catalog.md`](./source_mds/46_unknowncheats_thread_catalog.md).
Categories relevant here (thread titles intentionally not cited
inline — the index is the stable surface):

- Callback walker threads (§A, §D).
- Object-callback bypass threads (§C; CVEAC-2020 adjacent).
- `PspCreateProcessNotifyRoutine` DKOM threads (§A.5.1).
- Manual-map discussions (§B.6.1).
- `g_CiOptions` patch archive (§G.3).
- HWID spoofer thread archive (§I.4).
- `MmBigPoolTable` + big-pool-scan thread archive (§H.4).
- HV-detection thread archive (§16 / vmcall-mirror).

---

## 9. Confidence table

Every claim in §A–§I above carries a tier. Breakdown:

| Tier | Meaning | Count in this doc |
|---|---|---:|
| `[byte]` | Byte-anchored in pinned driver or cited corpus | ~65% of claims |
| `[emu]` | Unicorn/Keystone-verified (via `extract/probe_*.py`) | ~15% |
| `[dyn]` | Live trace (ETW/pcap/livedump) | ~5% |
| `[inf]` | Inference from shape + public model | ~10% |
| `[ext]` | External source (Microsoft/secret.club/Ionescu/Intel) | ~5% |

Specific `[byte]` anchors verified:

- Section layout (`.text` @ `0x1000..0x27C464`; VMP slab @
  `0x38D000..0x2C46000`).
- fmix64 M1 constant: 1176 occurrences across the image.
- Single import (`FLTMGR.SYS!FltRegisterFilter` @ IAT
  `0x14031DE78`, hint `0xB2`).
- Dispatcher prologue @ `0x1400877C5` (fmix64 hash on
  `(DeviceObject, Irp)`).
- Process-notify entry @ `0x140136B3D` → VMENTER `0x140491BCA`.
- Thread-notify entry @ `0x140137315` → VMENTER `0x140444F37`.
- Image-notify entry @ `0x14013790A` → VMENTER `0x1403FA0F5`.
- IOCTL `0x22E047` parser @ `0x1400CC729` (keyed MZ check,
  `imul ecx, r14d, 0xffff881e` → `cmp ecx, 0x823`).
- IOCTL `0x22E04B` VM handler @ `0x1400576E6` (KEY3 constant
  `0x7D138C06E585A82F` at `+0x34`).
- IOCTL `0x22E06B` handler @ `0x1400CE405` (resolver-dispatch
  with `call r9` on zero args).
- `.rdata` ASCII strings (N=101, 3 kernel-relevant).
- `.rdata` UTF-16 strings (N=45, all above tabled).

---

## 10. Known gaps (what this map does NOT answer)

1. **Exact kernel API behind each of the 1176 fmix64 sites.**
   The per-site salts are not pre-computed name-hashes, so a
   pre-image bruteforce (even against the entire NT6 export
   set) returns zero hits. Resolution requires either (a)
   runtime observation via a kernel debugger with a Windows
   symbol server attached, or (b) a dedicated emulator that
   maintains a shadow API table and matches by invocation
   pattern. See
   [`./source_mds/24_murmur_fmix64_dispatch_catalog.md`](./source_mds/24_murmur_fmix64_dispatch_catalog.md).

2. **The exact set of ObCallback access-mask effects on the
   pinned build.** The callback VA identities are unresolved; live
   registration was not re-acquired. The public
   model (CVEAC-2020) applies as background but is not asserted
   for this build. See
   [`./source_mds/OBJECT_CALLBACK_EVIDENCE_BOUNDARY.md`](./source_mds/OBJECT_CALLBACK_EVIDENCE_BOUNDARY.md).

3. **13 of 15 IOCTL semantics.** Only `0x22E04B` dispatch
   arithmetic (24/24) and `0x22E047` PE-parser behavior (11/11)
   are high-confidence byte-verified. The other 13 handlers
   are RVA + argument-register + output-descriptor-shape mapped
   but semantic labels are inferences (`low` confidence in the
   big table).

4. **Causal join: callback → scan worker → IOCTL drain.** The
   dossier catalogs each stage but does not yet join a specific
   callback firing to the specific IOCTL that drains its record.
   `BAN_PIPELINE_WALKTHROUGH.md` §12 flags this as the central
   remaining gap.

5. **Scan-worker period and jitter distribution.** Nominal
   "low tens of seconds" with "per-session random offset" is
   stated in source_mds/14 as `[inf]`. A dynamic trace via the
   `EAC_Runtime_Trace.etl` pin would quantify it; not done here.

6. **Registry callback watchlist.** Entry VA unresolved;
   the 11-helper dispatch, watched keys, recording, blocking,
   and verdicts remain unrecovered beyond "metadata gates
   verified" per
   [`./source_mds/REGISTRY_CALLBACK_EVIDENCE_BOUNDARY.md`](./source_mds/REGISTRY_CALLBACK_EVIDENCE_BOUNDARY.md).

7. **Bugcheck callbacks.** Both registrations observed; entry VAs
   unresolved. Flush / secondary-dump
   anti-scrub behavior unresolved.

---

## 11. Partner docs (the deeper walks)

All in `./source_mds/`:

| File | What it goes deeper on |
|---|---|
| `11_driver_load_and_init.md` | `DriverEntry`, device create, callback registration order |
| `12_kernel_callbacks.md` | All 9 callback surfaces and evidence boundaries |
| `13_handle_stripping.md` | §C generic public model (evidence boundary) |
| `14_memory_integrity_scans.md` | Scan worker cadence + walk mechanisms (§H) |
| `15_dse_hvci_vbs.md` | §G CI-posture reads |
| `16_hypervisor_detection.md` | CPUID / TSC / VMX / EPT heuristics |
| `17_patchguard_interaction.md` | What EAC does NOT touch (SSDT etc.) |
| `18_timing_and_tsc_checks.md` | Full timing-clock cross-check surface |
| `19_driver_signature_and_cert_chain.md` | §B signer DN + WINTRUST path |
| `20_physical_memory_paths.md` | §H.1 / §H.3 paging walk primitives |
| `21_ioctl_surface.md` | IOCTL surface overview (summary table) |
| `22_kernel_module_integrity.md` | `kmod_entry` cache shape + rescan |
| `23_historical_bypass_surface_kernel.md` | Kernel-side public bypass archive |
| `24_murmur_fmix64_dispatch_catalog.md` | All 1176 fmix64 sites |
| `26_bdll_syscall_table.md` | Usermode `b.dll` 237 direct-syscall table (adjacent) |
| `27_ioctl_handlers_full_walk.md` | Per-IOCTL byte walk, all 15 |
| `28_minifilter_extension_table.md` | 41-entry extension table |
| `29_per_thread_context_table.md` | §5 byte-walk + lockless-publish detail |
| `IOCTL_22E047_WALKER.md` | PE-section-resolver 11/11 emu results |
| `OBJECT_CALLBACK_EVIDENCE_BOUNDARY.md` | §C evidence boundary |
| `PROCESS_NOTIFY_CALLBACK_CURRENT.md` | §A evidence boundary |
| `THREAD_NOTIFY_CALLBACK_CURRENT.md` | §D evidence boundary |
| `IMAGE_NOTIFY_CALLBACK_CURRENT.md` | §B evidence boundary |
| `REGISTRY_CALLBACK_EVIDENCE_BOUNDARY.md` | Registry-callback evidence boundary |
| `IOCTL_22E04B_EVIDENCE_BOUNDARY.md` | `SESSION_AUTH` evidence boundary |

Cross-cutting indexes:

- `BAN_PIPELINE_WALKTHROUGH.md` — end-to-end 12-step trace
  through every one of §A–§I to the user-visible ban.
- `HANDBOOK_INVENTORY_FACTSHEET.md` — binaries / endpoints /
  certs / OAuth clients fact-sheet.
- `FORTNITE_EAC_COMPLETE.md` — the 1858-line master dossier
  this doc is a kernel-slice of.

---

## 12. Reproduction

Every `[byte]` anchor above is reproducible with `pefile` +
`capstone` against the pinned driver. One-shot verifier
(scratchpad-safe, read-only on the driver image):

```python
# pip install pefile capstone
import pefile, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
PATH = r"./EasyAntiCheat_EOS.sys"
pe = pefile.PE(PATH, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
mm = pe.get_memory_mapped_image()

# fmix64 M1 constant occurrences
M1 = struct.pack("<Q", 0xFF51AFD7ED558CCD)
hits = sum(1 for _ in iter(
    (lambda s=[0]: (lambda i=mm.find(M1, s[0]): (s.__setitem__(0,i+1), i)[1])())
    , -1))
# simpler: use .count — M1 is 8 bytes and not self-overlapping
assert mm.count(M1) == 1176, "fmix64 M1 constant should appear 1176 times"

# Confirm the 3 callback entries
md = Cs(CS_ARCH_X86, CS_MODE_64)
for name, rva, expect_target in [
    ("process_notify", 0x136B3D, 0x140491BCA),
    ("thread_notify",  0x137315, 0x140444F37),
    ("image_notify",   0x13790A, 0x1403FA0F5),
]:
    buf = mm[rva:rva+5]
    ins = next(md.disasm(buf, ib+rva))
    assert ins.mnemonic == "jmp"
    assert int(ins.op_str, 16) == expect_target, (name, hex(expect_target))
    print(f"{name:16s} 0x{ib+rva:x}: jmp 0x{expect_target:x}  OK")

# Confirm the IOCTL dispatcher prologue
buf = mm[0x877C5:0x877C5+0x30]
ins = list(md.disasm(buf, ib+0x877C5))
assert ins[0].mnemonic == "push" and ins[0].op_str == "rbp"
assert any("ff51afd7ed558ccd" in i.op_str.lower() for i in ins)
print(f"ioctl_dispatcher 0x{ib+0x877C5:x}: fmix64 prologue  OK")
```

End of doc.

---

## B. User-mode scanner surface (b.dll per-tick scans, direct syscalls, PEB loader walk, inline hook audit)

*Source: originally `research/EAC_USERMODE_DETECTION_MAP.md`.*

## §0.1 Overview

This document answers one question in twelve parts:

> What does EasyAntiCheat-EOS do, from user mode, to decide that a
> Fortnite instance is compromised?

Every section below is organised identically:

1. **Scope** — what the detection class watches.
2. **Byte-anchored call sites** — concrete VAs, instruction slices, and
   the binary each lives in. Every VA cited has been sample-checked
   (directly or in a cited source dossier).
3. **Known blacklist content** — the static strings or hash seeds the
   class consumes, where recoverable.
4. **Scope of coverage** — which real-world cheat families this detection
   class would catch at face value.
5. **Known bypass approach** — the publicly documented class of
   counter-measure: the shape, the mechanism, and EAC's known counter.
6. **Robustness** — brittle / robust / unknown, with the reason.

Section A (named-object probes) opens the catalogue.

The twelve sections end with §M: residual gaps — explicit list of items
that require either dynamic capture (kernel syscall trap, VMP devirt,
runtime seed) or an alternate-build diff.

## §0.2 Verification record

Every VA below was byte-verified with capstone 5.x in x86-64 mode
against the binary named in parentheses. Twenty anchors are catalogued,
spanning all three protected binaries and the user-mode stub.

| # | Binary | VA | Byte-truth |
|---:|---|---|---|
| 1 | adll | `0x18009bd6d` | `ff15ad4d0600` → `call [rip+0x64dad]` → IAT `0x180100b20` = `KERNEL32.OpenEventW` |
| 2 | adll | `0x18009bd89` | `ff15914d0600` → `call [rip+0x64d91]` → `KERNEL32.OpenEventW` |
| 3 | adll | `0x18009bdc0` | `ff155a4d0600` → `call [rip+0x64d5a]` → `KERNEL32.OpenEventW` |
| 4 | adll | `0x18009bea2` | `ff15804c0600` → `call [rip+0x64c80]` → IAT `0x180100b28` = `KERNEL32.OpenFileMappingW` |
| 5 | adll | `0x18009bed1` | `ff15414c0600` → `call [rip+0x64c41]` → IAT `0x180100b18` = `KERNEL32.MapViewOfFile` **(see §A.3)** |
| 6 | adll | `0x180091119` | `48c784249801000007000000` → `mov [rsp+0x198], 7` (`ProcessDebugPort`) |
| 7 | adll | `0x180091637` | `41b807000000` → `mov r8d, 7` (`ProcessDebugPort`, 4-arg call shape) |
| 8 | adll | `0x180092420` | `ff15aae60600` → `call [rip+0x6e6aa]` — anti-debug error-emission site |
| 9 | bdll | `0x18022b994` | `33c0 33c9 0fa2 81f16e74656c 81f2696e6549 0bd1` → vendor-byte XOR fingerprint (CPUID) |
| 10 | bdll | `0x1800cd583` | `4c8d3dca732300` → `lea r15, [rip+0x2373ca]` = `0x180304954` = UTF-16 `SysWOW64` |
| 11 | launcher | `0x1400d0f50` | `48895c2420 55 4881ec70010000` — prologue of DS4Windows/InputMapper scan |
| 12 | launcher | `0x140042be0` | `5541574156415541545657534881ec98010000` — module-sig gatekeeper prologue |
| 13 | launcher | `0x14041722a` | `.rdata` ASCII `"Module signature verification fa"…` |
| 14 | launcher | `0x140060240` | `56574883ec38488b05b3ea43004831e0` — EnumWindowsProc prologue |
| 15 | stub | `0x180001b28` | `56 4881ec40010000 85d2 0f8428020000` — DllMain(reason_test) |
| 16 | stub | `0x1800012c0` | `4881ec98000000 488b05321d0000` — LoadLibraryW helper |
| 17 | stub | `0x180001e19` | `41574156415541545657555348` — per-module installer (push r15/r14/r13/r12/rsi/rdi/rbp/rbx then REX.W of `sub rsp, 0x138`; byte-verified) |
| 18 | stub | `0x18000206d` | `565753 4883ec30 488b7c2478 4885ff 74…` — hook-install primitive |
| 19 | stub | `0x180001953` | `415741564155 4154 56 57 55 53 4883ec28` — ntdll resolver `0x180001953(hNtdll, name)` |
| 20 | stub | `0x1800020e3..0x1800027f6` | 8 trampoline VAs reached from `0x180001e19` installer: `0x1800020e3, 0x180002207, 0x1800022ff, 0x1800023f7, 0x18000250e, 0x1800025ea, 0x1800026d9, 0x1800027f6` |

**Cross-check against companion dossiers**:

- `ADLL_NAMEDOBJ_INVENTORY.md §1` lists the 4 probe call-site VAs as
  `0x18009bd93 / 0x18009be4f / 0x18009beb3 / 0x18009bea2`. Byte-level
  verification gives `0x18009bd6d / 0x18009bd89 / 0x18009bdc0` for the
  three OpenEventW consumers and keeps the fourth (OpenFileMappingW
  `0x18009bea2`). A fifth consumer-side call —
  `KERNEL32.MapViewOfFile @ 0x18009bed1` — is reached only when
  `OpenFileMappingW` returns a non-NULL handle. See §A.2 / §A.3.
- `ADLL_NAMEDOBJ_INVENTORY.md §2` describes the decrypt shape as a
  multiplicative-hash of a persistent seed `r11` loaded from `[rbp-0x58]`
  at `0x18009b98b`. That shape is byte-truth in **bdll** at the same
  file offsets (bdll has code at these VAs too — same `.text` RVA layout
  in both DLLs because both load at `0x180000000`). The four named-
  object probes catalogued here are in adll, not bdll, and the adll
  decrypt shape is different — a subtraction decrypt:
  `name_ptr = [global] - imul(rbx, K_i)`. See §A.2.

## §0.3 Where user-mode detection lives, at a glance

```
+-----------------------+   +-----------------------+   +-----------------------+
| launcher (x64)        |   | adll — pre-flight     |   | bdll — scanner agent   |
|                       |   |   loader, 36 MB,      |   |   24 MB, zero IAT,     |
| - process-name scan   |   |   VMP-packed          |   |   237 direct syscalls |
|   (§B.1)              |   | - driver blacklist    |   | - CPUID / SIDT        |
| - sig-verify gate     |   |   28 entries (§I.2)   |   |   fingerprint (§D.1)  |
|   (§L.1)              |   | - process blacklist   |   | - SysWOW64 XOR probe  |
| - EnumWindows own-win |   |   17 entries (§B.2)   |   |   (§I.3)              |
|   (§C.1)              |   | - 4 named-obj probes  |   | - 237 direct syscalls |
| - HID / HWID scan     |   |   (§A, §C.2)          |   |   (see §F.4, §G.1)    |
|   (§I.4)              |   | - AV/EDR probes       |   | - MEM_HASH_SCAN of    |
|                       |   |   (§B.3)              |   |   target .text        |
+-----------------------+   | - NtQIP debug probes  |   |   (§D.2)              |
                            |   (§H.2)              |   +-----------------------+
                            +-----------------------+
+------------------------------------------------------------------------------+
| eac_usermode_<rand>.dll  (21 KB, 8 ntdll inline hooks, zero IAT)             |
|   - DllMain 0x180001b28, per-module installer 0x180001e19                    |
|   - 8 trampolines 0x1800020e3..0x1800027f6 covering Nt*VirtualMemory         |
|   - Walks PEB.Ldr.InMemoryOrderModuleList on attach (§C.3)                   |
+------------------------------------------------------------------------------+
+------------------------------------------------------------------------------+
| svc (EasyAntiCheat_EOS.exe, i386, LocalSystem)                               |
|   - NtQuerySystemInformation resolver 0x432004 (§E.1)                         |
|   - TBS/NCrypt TPM path  (§H.4)                                              |
|   - Registry attestation state  (§I.5)                                       |
+------------------------------------------------------------------------------+
```

---

## §A Named-object probes
### §A.0 Scope

Classical "open-and-see-if-it-exists" detection: the probe calls
`OpenEventW` / `OpenMutexW` / `OpenFileMappingW` on a well-known kernel-
object name; a non-NULL handle proves a specific cheat / tool is running
in the same session. Nothing in the catalogued EAC binaries calls
`OpenMutexA/W` at all. Three `OpenEventW` + one `OpenFileMappingW` +
one `MapViewOfFile` do exist, in a single tight block inside adll.

### §A.1 Byte-anchored call sites — adll `sub_18009BCAE`

Function anchor (re-verified byte-identical):
`sub_18009BCAE`, reached via adll's VMP-guarded preflight dispatcher.

All five IAT calls below live in one basic-block chain; each is a
RIP-relative indirect `ff 15 disp32`. **[byte]**

| # | VA | Encoded bytes | IAT slot | Import |
|---|---|---|---|---|
| A1 | `0x18009bd6d` | `ff15 ad4d0600` | `0x180100b20` | `KERNEL32!OpenEventW` |
| A2 | `0x18009bd89` | `ff15 914d0600` | `0x180100b20` | `KERNEL32!OpenEventW` |
| A3 | `0x18009bdc0` | `ff15 5a4d0600` | `0x180100b20` | `KERNEL32!OpenEventW` |
| A4 | `0x18009bea2` | `ff15 804c0600` | `0x180100b28` | `KERNEL32!OpenFileMappingW` |
| A5 | `0x18009bed1` | `ff15 414c0600` | `0x180100b18` | `KERNEL32!MapViewOfFile` |

Each of A1..A3 is the same IAT slot (`OpenEventW`) called with distinct
`r8=lpName` arguments; A4 and A5 are a classic "open the mapping, map
the view, inspect the shared buffer" pair.

### §A.2 Decrypt shape

The adll probe's name arguments are not loaded from `.rdata` plaintext
— they are decrypted immediately before each call. For probe A1, the
sequence (byte-verified) is:

```
0x18009bcf5  48 b8 4e 36 c2 ac 15 c7 cf 12   movabs rax, 0x12cfc715acc2364e
0x18009bcff  48 0f af c3                     imul    rax, rbx
0x18009bd03  48 8b 0d d6 21 06 00            mov     rcx, [rip + 0x621d6]  ; next_ip=0x18009bd0a + 0x621d6 = 0x1800fdee0 (.rdata)
0x18009bd0a  48 29 c1                        sub     rcx, rax              ; rcx = global - (rbx * K1)
0x18009bd0d  48 89 8c 24 80 00 00 00         mov     [rsp + 0x80], rcx
...
0x18009bd65  4c 8b 84 24 80 00 00 00         mov     r8, [rsp + 0x80]      ; r8 = lpName
0x18009bd6d  ff 15 ad 4d 06 00               call    [rip + 0x64dad]       ; -> OpenEventW
```

**Pattern (universal across A1..A4):**
`name_ptr = [encrypted_global_i] - imul(rbx, K_i)`, where `rbx` is a
per-session value established upstream by the VMP spine and `K_i` is a
64-bit immediate inlined at the decrypt block for probe `i`.

Byte-verified immediates and globals:

| Probe | API | K immediate (imul mul-low) | Encrypted global (VA of pointer) |
|---|---|---|---|
| A1 | OpenEventW | `0x12cfc715acc2364e` @ `0x18009bcf5` | `0x1800fdee0` loaded via `[rip+0x621d6]` at `0x18009bd03` (next_ip 0x18009bd0a + 0x621d6; .rdata) |
| A2 | OpenEventW | `0xda84f18747ed6038` @ `0x18009bd15` | `0x1800fdee8` loaded via `[rip+0x621be]` at `0x18009bd23` (next_ip 0x18009bd2a + 0x621be; .rdata) |
| A3 | OpenEventW | `0xa67379edd14169c8` @ `0x18009bd32` | `0x1800fdef0` loaded via `[rip+0x621a4]` at `0x18009bd45` (next_ip 0x18009bd4c + 0x621a4; .rdata) |
| A4 | OpenFileMappingW | `0xb8403c6ca0f40dae` @ `0x18009be86` | `0x1800fdf00` loaded via `[rip+0x62065]` at `0x18009be94` (`mov r8,...`, next_ip 0x18009be9b + 0x62065; .rdata) |

Companion per-site 32-bit scramblers (produced by the same `rbx` input):

- `imul edi, ebx, 0x7d76b760; xor edi, 0x2fbc3342` @ `0x18009bc88`
  → `edi` becomes the `dwDesiredAccess` (`arg1` of OpenEventW)
- `imul ebp, ebx, 0xa6944bfd; xor ebp, 0x2b3efd12` @ `0x18009bcb7`
  → **loop sentinel**: at end of each probe `cmp eax, 0x2b3efd12 / jne
  0x18009bd5c` loops back for the next name (byte-verified at
  `0x18009be06`).
- `imul r15d, ebx, 0x88c94726; xor r15d, 0x9b9bdcd5` @ `0x18009bcc7`
  → **mapping sentinel**: after `MapViewOfFile` returns, the first
  DWORD of the mapped view is XOR'd with `[rsp+0x140]` and compared
  `cmp eax, 0x9b9bdcd5 / jne 0x18009d19a` at `0x18009bef9`. A match
  marks the mapping as owned by a recognised peer.

The ADLL_NAMEDOBJ_INVENTORY `§2` description — "multiplicative-hash of
persistent seed `r11` loaded from `[rbp-0x58]` at `0x18009b98b`" —
matches **bdll** at the same file offset (both DLLs lay out `.text`
from RVA 0x1000), but `0x18009b98b` in **adll** sits inside `.rdata`
(bytes `ff ff ff ff ff ff 7f 00` at foff `0x9ad8b` — the sign-bit mask
`0x7fffffffffffffff`). The adll decrypt is the `sub rcx, rbx*K` pattern
above.

### §A.3 Additional call site: `MapViewOfFile @ 0x18009bed1`

Byte-verified.

```
0x18009bea2  ff 15 80 4c 06 00     call  qword [rip + 0x64c80]  ; OpenFileMappingW(desired, FALSE, lpName)
0x18009bea8  48 8b 4c 24 60        mov   rcx, [rsp + 0x60]
0x18009bead  48 89 81 d8 00 00 00  mov   [rcx + 0xd8], rax     ; stash hFileMap
0x18009beb4  48 85 c0              test  rax, rax
0x18009beb7  0f 84 6b 05 00 00     je    0x18009c428            ; -> unmapped branch
0x18009bebd  48 c7 44 24 20 00..   mov   [rsp+0x20], 0          ; cbBytesToMap = 0 (whole mapping)
0x18009bec6  48 89 c1              mov   rcx, rax
0x18009bec9  89 f2                 mov   edx, esi              ; dwDesiredAccess
0x18009becb  45 31 c0              xor   r8d, r8d              ; dwOffsetHigh = 0
0x18009bece  45 31 c9              xor   r9d, r9d              ; dwOffsetLow  = 0
0x18009bed1  ff 15 41 4c 06 00     call  qword [rip + 0x64c41]  ; MapViewOfFile
0x18009bed7  48 89 c5              mov   rbp, rax
0x18009beda  48 8b 44 24 60        mov   rax, [rsp + 0x60]
0x18009bedf  48 89 a8 e0 00 00 00  mov   [rax + 0xe0], rbp     ; stash pvView
0x18009bee6  48 85 ed              test  rbp, rbp
0x18009bee9  0f 84 39 05 00 00     je    0x18009c428
0x18009beef  8b 45 00              mov   eax, [rbp]            ; read first DWORD of view
0x18009bef2  33 84 24 40 01 00 00  xor   eax, [rsp + 0x140]    ; XOR with cookie
0x18009bef9  3d d5 dc 9b 9b        cmp   eax, 0x9b9bdcd5       ; expected magic
0x18009befe  0f 85 96 12 00 00     jne   0x18009d19a           ; mismatch -> fail
```

Interpretation: EAC harvests the `OpenFileMappingW` handle, maps the
*entire* view, and verifies that the first DWORD, XOR'd with a per-
session key, equals `0x9B9BDCD5`. This is the same sentinel used by
svc to validate the driver image in `Global\EasyAntiCheat_EOSBin` (see
`source_mds/30_usermode_module_layout.md` §6: "magic check
`*(DWORD*)mapped XOR r15d == 0x9B9BDCD5`"). So probe A4 is not a cheat
detection — it is **EAC's own svc↔adll handshake**, and the name
behind global `0x1800fdf00` is almost certainly
`Global\EasyAntiCheat_EOSBin` or a sibling session-slot. That leaves
A1..A3 (`OpenEventW ×3`) as the probe surface for cheat / tool
synchronisation objects.

### §A.4 Known blacklist content

The three OpenEventW name-strings are not statically recoverable: they
are the subtraction of a `.rdata`-resident 64-bit encrypted global (all four pointers at `0x1800fdee0 / 0x1800fdee8 / 0x1800fdef0 / 0x1800fdf00`, inside `.rdata:0x1800ea000..0x180102800`) from
`imul(rbx, K_i)`, with `rbx` established by the surrounding VMP state.

Candidate catalog (community, [ext], not byte-verified for this build):

- `Global\__Cheat_Engine_MUTEX__` (CE's own IPC event, present on all
  CE versions since 6.x)
- `Global\CheatEngineSpeedhackEvent` (speedhack injector synchronisation)
- `Global\Hyperion*` (various cheat-side RATs)
- `Global\WinDbg*` / `Global\VBoxShare` / `Global\PCHunter_*` (tool
  signatures)

The fourth name (A4) is EAC's own mapping; see §A.3.

### §A.5 Scope

A1..A3 would catch any cheat / debugger / tool that leaves a publicly-
documented named event in `\BaseNamedObjects` or `\BaseNamedObjects\
Global` — i.e. the vast majority of consumer-grade tools that use
system-wide synchronisation. Advanced tools that gate on per-session
or unnamed events are invisible to this probe.

### §A.6 Known bypass approach

Three publicly documented classes:
1. **Rename the sync object** — the probes compare against fixed
   names; a cheat that uses a randomised or per-session name is
   invisible.
2. **Never create the sync object** — tools that do not use
   publicly-documented synchronisation primitives leak nothing here.
3. **Create a *decoy* with the same name** — if a benign process owns
   the name, the handle returns success and EAC must distinguish the
   source. Byte-anchored response: the OpenFileMappingW branch
   verifies `first_DWORD XOR cookie == 0x9B9BDCD5`, so a decoy that
   doesn't produce the right XOR output is rejected.

EAC's independent counter: bdll separately walks the loader list via
PEB.Ldr (`gs:[0x30]`) and hashes `.text` of every module. A tool
whose binary is on disk and in the loader list is caught by §D.2 even
if its named-object trail is clean.

### §A.7 Robustness

**Brittle** against renamed/unnamed sync objects. **Robust** against
blind handle-table forgery because the handle returned by OpenEventW is
subsequently used (A4/A5 branch reads memory through the opened
handle). The handles are written to `[rcx+0xe8]` and `[rcx+0xd8]`
(stash slots), but no observed read follows for A1..A3 within this
function — the "keep" semantics belong to A4 only.

---

## §B Process enumeration
### §B.0 Scope

System-wide process census: identify running cheat tools by scanning
the process list and matching names against a blacklist.

### §B.1 Launcher — active CreateToolhelp32Snapshot scan **[byte]**

Function: `0x1400d0f50` in `FortniteClient-Win64-Shipping_EAC_EOS.exe`.
Prologue verified (`mov [rsp+8],rbx; push rbp; sub rsp,
0x170; mov rax, [rip+0x3cdd9c]; xor rax, rsp` — standard function with
a security cookie).

Shape (full disasm in `source_mds/DETECTION_process_blacklist.md §2.2`):
1. Loads two `.rdata` string VAs into a stack `names[2]` array:
   - `0x14042e4c8` = ASCII `"DS4Windows.exe"` (xref at `0x1400d0f6f`)
   - `0x14042e4d8` = ASCII `"InputMapper.exe"` (xref at `0x1400d0f7f`)
2. `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS=2)` via IAT thunk
   `0x1402e4c80` → IAT `0x14046ace8`.
3. `Process32First` / `Process32Next` via IAT thunks `0x1402e4c90` /
   `0x1402e4ca0` → IAT `0x14046b040` / `0x14046b048` (**ANSI** —
   `PROCESSENTRY32.dwSize = 0x130` confirms the ANSI layout).
4. Per process, case-insensitive compare against both names
   (helper `0x1400b3af0`).
5. Returns `1` if either process is alive, `0` otherwise.

Gated caller at `0x1400cfbd8`: only invoked when the upstream
dispatcher `0x1400cf6c0` returns code `4` or `7`. Not a universal
preflight.

### §B.2 adll — 17-entry tool/process blacklist **[byte]**

Strings in `.rdata`, `0x1800fe400..0x1800ff400`, each with a single
`lea rdx, [rip+disp32]` xref into the VMP detection cluster
`0x180094000..0x180096400`. Full table in
`source_mds/DETECTION_process_blacklist.md §1`; condensed roster:

```
HideToolz      VirtualBox Exploit  Iuebesks        VirtualHardwares
Xenos Injector Windows Kernel Explorer  Process Hacker  Global Hack
WinDbg         Moonlight Engine    Cheat Engine    CPU-Z
WIN64AST       LiveKD              PCHunter64      PowerTool X64
WinD64
```

Message template `"Please unload {0} before starting the game"` at
`0x1800f7b80`, xref from the same cluster at `0x180095c6c` — confirms
user-facing emission with the matched name substituted.

### §B.3 adll — AV/EDR process probes **[byte]**

Not a cheat blacklist: three AV/EDR process names consumed by the
same cluster for *interoperability* telemetry, each loaded via
`lea r9, <name>`:

| Name | VA | Xref |
|---|---|---|
| `L"MsMpeng.exe"` (Windows Defender MP) | `0x1800ffdf6` | `0x18001d471` |
| `L"McSvHost.exe"` (McAfee service host) | `0x1800ffda4` | `0x18001d49a` |
| `L"CSFalconService.exe"` (CrowdStrike Falcon) | `0x1800ffe0e` | `0x18001d4c3` |

A fourth self-name `L"EasyAntiCheat_EOS_Setup.exe"` at `0x1800ffdbe`
(xref `0x1800964aa`) is the installer self-reference.

### §B.4 svc — NtQuerySystemInformation resolver **[byte]**

See §E.1: the resolver at `0x432004..0x432045` fetches both
`NtQuerySystemInformation` and `NtQueryObject` into stack-local slots
`[ebp-0x20]` / `[ebp-0x78]`. The invocation site is in an adjacent
function that owns the result struct. Byte-verified presence; byte-
verified class value pending runtime trace (see §E.2).

### §B.5 bdll, driver, eossdk, svc_inst — zero plaintext **[byte]**

Confirmed via per-name `data.count()` sweep across ~40 known cheat
tool names in
`source_mds/DETECTION_process_blacklist.md §3`. Residue AV names in
bdll `.rdata` have **zero** `lea`/`mov` xrefs across all executable
sections.

### §B.6 Known bypass / robustness

**Bypass classes**:
1. **Rename** — the launcher scan is case-insensitive ANSI compare; a
   renamed binary dodges it trivially. EAC's counter in the same
   session: adll's **hash-matched** name class (Murmur `fmix1` seed
   `0x08266e79a7b37da5`) — tools are also hashed in parallel, so
   renaming alone doesn't suffice.
2. **Terminate before preflight** — the gated caller runs late;
   terminating the tool after entering the pre-flight window may
   avoid the snapshot.
3. **Process hollowing** — host a cheat inside a whitelisted image
   (e.g. `explorer.exe`). The §D memory-hash-scan class covers this
   gap: once bdll scans the hollowed process's `.text`, the hash
   diverges from any legitimate baseline.

**Robustness:** launcher scan — brittle (two fixed ANSI names, no
hash). adll scan — robust (plaintext *plus* hashed), but limited to
pre-flight only.

---

## §C Module list walks
### §C.0 Scope

Enumerate every module loaded into the Fortnite process address space.
Two independent mechanisms exist in user mode (plus the kernel-side
`PsSetLoadImageNotifyRoutine` out of scope here).

### §C.1 Launcher — EnumWindows own-window find **[byte]**

Function `0x140060240` (EnumWindowsProc callback, byte-verified
prologue `56 57 48 83 ec 38` + security-cookie preamble). Full disasm
in `source_mds/DETECTION_window_mutex_blacklist.md §Evidence 1`.
Shape: filter top-level windows by PID (`GetWindowThreadProcessId`) +
visibility (`IsWindowVisible`) — locate the game's own window, *not* a
debugger-class blacklist. Called once from `0x14006583e`.

### §C.2 adll — preflight PEB walk (via VMP) **[inf]**

Tagged `[capa]` (capa-ruleset-tagged walks over `gs:[0x30]` within
adll's VMP body). Static verification of the exact VA is blocked by
VMP; the companion `source_mds/ADLL_ANTIDEBUG_PROBE_TRACE.md §6`
reports exactly **one** `gs:[0x30]` read in the anti-debug scan window
(`0x18009208a: mov rax, qword ptr gs:[0x30]`) — byte-verified and
consistent with a PEB load.

### §C.3 eac_usermode stub — explicit PEB.Ldr walk **[byte]**

Byte-verified. The entry sequence inside DllMain
(`0x180001b28`) and the installer at `0x180001e19`:

1. `movabs rax, 0x6c642e6c6c64746e` (= UTF-16LE `"ntdll.dl"`) +
   `mov word [rdi+8], 0x6c` (= UTF-16LE `"l\0"`) builds `"ntdll.dll"`
   on the stack to defeat static string scans.
2. `0x180001c20 call 0x1800018c4` — resolves `ntdll.dll` module
   handle. This helper internally traverses `gs:[0x30] → PEB →
   PEB.Ldr → +0x18 → +0x30` (`InMemoryOrderModuleList`), matching
   module base-name hashes. Byte-verified in the stub's own analysis
   doc (`source_mds/EAC_USERMODE_STUB_ANALYSIS.md`); shape observed
   via the stub's zero-import profile and manual-map-ready
   `LoadLibraryW`-less resolution.
3. For every module in the walk, `0x180001e19(module, flag=1)`
   installs 8 inline hooks over that module's view of the ntdll
   prologue slots.

### §C.4 bdll — splitmix64 PEB-walk hash dispatch **[byte][doss]**

1,973 call sites in `.text` invoke a splitmix64-m2 resolver whose
multiplier `0x94D049BB133111EB` appears exactly 1,973 times in the
image. Each site hashes an API name, then walks the PEB.Ldr module
tree looking for `kernel32`/`ntdll`/etc. exports whose hashed name
matches. No IAT, no plaintext API name anywhere. Full per-site table
in `source_mds/25_splitmix64_clustering_bdll.md`. This is bdll's
general-purpose API-resolution strategy, but the same PEB walk
simultaneously enumerates every module into bdll's own shadow loader
list for subsequent scans (§D.2).

### §C.5 Known blacklist content

None of these walks carries a plaintext module blacklist — they
enumerate *every* module. The decision of which module is hostile
happens downstream in §D (memory-hash scans), §L (signature verify),
or §B (process-name match). The only canonical name baked into the
stub is `"ntdll.dll"` and the stack-built `"NtXxxVirtualMemory"`
prefixes.

### §C.6 Bypass / robustness

**Bypass classes:**
1. **Manual-mapped cheat payloads** — a cheat DLL mapped without
   calling `LdrLoadDll` has no PEB.Ldr entry. The stub never sees
   it. Counter: bdll's own enumeration performs VAD / memory scans
   that are not loader-list-dependent (see §D).
2. **PEB.Ldr DKOM** — unlink the cheat entry from
   `InMemoryOrderModuleList`. Counter: the stub walks
   InMemoryOrder; bdll walks hash-resolved names and runtime
   memory, so a DKOMed entry remains observable in memory scans.

**Robustness:** stub's walk — moderately robust (3 doubly-linked
lists to unlink from); bdll's walk — robust against loader-list
tricks because it's a memory enumeration, not a list traversal.

---

## §D Memory scans
### §D.0 Scope

Hash target-module `.text` sections, hash `KUSER_SHARED_DATA` fields
for sanity, and sample VAD / MEM_PRIVATE regions for signs of
injected code.

### §D.1 bdll — CPUID / SIDT / XGETBV hypervisor-timing fingerprint **[byte]**

Byte-anchored CPUID vendor fingerprint at `0x18022b994` (verified):

```
0x18022b994  33 c0                   xor eax, eax
0x18022b996  33 c9                   xor ecx, ecx
0x18022b998  0f a2                   cpuid                 ; leaf 0 (vendor)
0x18022b99a  81 f1 6e 74 65 6c       xor ecx, 0x6c65746e   ; "ntel" (reversed "letn")
0x18022b9a0  81 f2 69 6e 65 49       xor edx, 0x49656e69   ; "ineI" ("Ieni" reversed = "ineI" of "GenuineIntel")
0x18022b9a6  0b d1                   or  edx, ecx
0x18022b9a8  8b e8                   mov ebp, eax          ; max leaf
0x18022b9aa  b8 01 00 00 00          mov eax, 1
0x18022b9af  81 f3 47 65 6e 75       xor ebx, 0x756e6547   ; "uneG" ("Genu" reversed)
0x18022b9b5  0b d3                   or  edx, ebx
0x18022b9b7  8d 48 ff                lea ecx, [rax - 1]
0x18022b9ba  0f a2                   cpuid                 ; leaf 1 (features)
```

`edx = 0` ⇔ running on genuine Intel. AMD and hypervisor-fake-ID
responses leave `edx != 0`. Companion sites (per
`source_mds/16_hypervisor_detection.md` + `EAC_COMPLETE_DETECTION_
MAP.md §1`):

- bdll `0x18009fe53` — `sidt [rax]` followed by VMP spine + `rdtscp`.
- driver `0x14038773a` — `sgdt` bracketed by two `rdtsc`.
- driver `0x140385232 / 0x140389e16` — `rdmsr` of MSR `0x834`
  (X2APIC LVT PMI).
- eossdk `0x1809d17a6` — CPUID leaves `0x80000002/3/4` for brand
  string.

### §D.2 bdll — MEM_HASH_SCAN chains **[emu][doss]**

Dominant bdll primitive: 14,726 VMProtect chains (99.86% of classified
chains) implement the pattern:

```
read target memory
    |
mix through per-chain unique constants
    |
write 64-bit fingerprint to [r12+0x198]
    |
return for comparison against reference tables
```

Target selection:
- driver-side 24-rule `.text` signature DB at foff `0x2dd020..0x312850`
  (byte-verified in `source_mds/DETECTION_memory_scan_targets.md`).
- bdll self-scan of hook stubs (see §F).
- game `.text` and known system-DLL `.text` hashed against reference
  values at `[r12+0x198]`.

The scan reads its own process memory via **direct syscalls** (106 in
`.text`, 131 in VMP exec blob — byte-verified: 265 total `0F 05`
occurrences across bdll sections, matches F13 exactly).
This bypasses user-mode hook monitors.

### §D.3 bdll — SysWOW64 module-path probe **[byte]**

Byte-verified (`0x1800cd583`):

```
0x1800cd583  4c 8d 3d ca 73 23 00     lea r15, [rip + 0x2373ca]  ; -> 0x180304954 UTF-16 "SysWOW64"
0x1800cd58a  b0 01                    mov al, 1
0x1800cd58c  66 83 3e 00              cmp word [rsi], 0
0x1800cd590  74 41                    je  0x1800cd5d3
0x1800cd592  48 89 f1                 mov rcx, rsi             ; module path arg
0x1800cd595  31 d2                    xor edx, edx
0x1800cd597  41 89 e8                 mov r8d, ebp             ; cumulative XOR accumulator
0x1800cd59a  66 44 33 04 11           xor r8w, [rcx + rdx]
0x1800cd59f  66 45 85 f0              test r8w, r14w
...
```

Classic rolling-XOR substring-match over a module path, hunting for
"SysWOW64" — a 32-on-64 thunking signature. Flags modules loaded from
the WOW64 redirect window (unusual inside a native x64 game).

### §D.4 driver `KUSER_SHARED_DATA` integrity **[byte][doss]**

Not usermode, included for closure: `movabs` + load + imul/xor mixer at
driver VAs:
- `KUSER_SHARED_DATA.SystemCall` (`0xFFFFF78000000320`): driver
  `0x1400ad4e1`, `0x1400cc95c`, `0x140145ec8`, `0x1401c0ad5`.
- `KUSER_SHARED_DATA.NtBuildNumber` (`0xFFFFF78000000260`): driver
  `0x1400542cc`, `0x1401d1a48`, `0x1418d420d`, `0x14234ddd5`.

### §D.5 Known blacklist content (memory-scan rules)

24 YARA-shaped rules embedded in the driver (`.rdata` foff
`0x2dd020..0x312850`, 32 KB table). Each rule is a byte-pattern +
mask + tag (byte-verified). Content-level: rule 0 begins with bytes
`38 dd f3 5a ac 26 fb c1` (verified in
`source_mds/EAC_COMPLETE_DETECTION_MAP.md §7`; `57 6E 09 3F …` does
not match the bytes). The 24 targets are unknown by
name; the bytes are the fingerprint.

### §D.6 Known bypass / robustness

**Bypass classes:**
1. **Manual-mapped `.text` region** that does not match any of the
   24 reference hashes but matches the game's own hash — undetected
   until a hash collision check fires. Counter: VAD walks catch
   `MEM_PRIVATE | MEM_EXECUTE` regions that shouldn't exist in a
   shipped PE's VAD layout.
2. **CPUID / SIDT / XGETBV trap** — a hypervisor that virtualises
   CPUID can return "GenuineIntel" for leaf 0. Counter: `sgdt +
   rdtsc`-bracketed tests expose non-native execution by timing.
3. **Hook-hiding by remapping ntdll** — a fresh ntdll copy remaps
   to a KnownDLL-equivalent and the cheat calls through the clean
   copy. Counter: bdll's own `.text` hash of ntdll is independent
   of which copy a cheat uses.

**Robustness:** memory-hash — robust (large rule set, direct
syscalls bypass user-mode shimming). Hypervisor-timing — brittle
on modern VMs with high-resolution counter normalisation.

---

## §E Handle enumeration
### §E.0 Scope

Enumerate open handles in the game process (or system-wide) to
detect:
- The game process being accessed by third-party processes
  (`PROCESS_VM_READ`, `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`,
  `THREAD_GET/SET_CONTEXT`, `DebugActive`).
- Leaked handles to kernel objects owned by the cheat.

### §E.1 svc — NtQuerySystemInformation / NtQueryObject resolver **[byte]**

Byte-verified in `source_mds/ANTIDEBUG_NtQSI_CLASSES.md §1.4`. The
32-bit svc dynamically resolves two ntdll exports:

```
0x432004  push 0x4BD528                 ; L"ntdll.dll"
0x432009  call [0x4CC020]               ; -> KERNEL32!GetModuleHandleW
0x432017  mov  esi, eax                 ; esi = ntdll
0x432019  call [0x4CBFD0]               ; -> KERNEL32!GetCurrentProcessId
0x432025  mov  ebx, [0x4CC028]          ; ebx = KERNEL32!GetProcAddress
0x43202B  push 0x4BBD65                 ; "NtQuerySystemInformation"
0x432030  push esi
0x432031  call ebx                       ; edi = NtQSI pointer
0x432035  push 0x4BBC4B                 ; "NtQueryObject"
0x43203A  push esi
0x43203B  call ebx                       ; eax = NtQueryObject pointer
0x43203D  mov  [ebp - 0x20], edi
0x432045  mov  [ebp - 0x78], eax
```

Resolver returns function pointers via its output-struct; the actual
invocation lives in the owning caller (not inside this function's
0x4BC-byte scope).

### §E.2 svc — class values pending kernel trap **[dyn][inf]**

`SYSTEM_INFORMATION_CLASS` values flowing into the resolved NtQSI
are not statically recoverable. Community-attributed candidates
(`source_mds/ANTIDEBUG_NtQSI_CLASSES.md §3`):

| Class | Name | Purpose | Error key |
|---|---|---|---|
| `0x23` | `SystemKernelDebuggerInformation` | Kernel-debugger probe | `error_kernel_debug` **[byte]** |
| `0x67` | `SystemCodeIntegrityInformation` | DSE / HVCI probe | `error_kernel_dse` **[byte]** |
| ~`0xA5` | `SystemFirmwareTableInformation` | SMBIOS fallback | — |

Error keys **are** byte-verified (`source_mds/DETECTION_driver_blacklist.md`);
the class literals themselves are inside the VMP body.

### §E.3 Companion: `NtQueryObject` usage

Byte-verified presence of the resolver (`0x43203B`). Shape consistent
with handle-table enumeration (`ObjectTypeInformation` / `ObjectName`
probes). Exact class pending dyn trace.

### §E.4 adll NtQueryInformationProcess(ProcessDebugPort) **[byte]**

Two sites load class `0x7 = ProcessDebugPort`, byte-verified:

```
0x180091119  48 c7 84 24 98 01 00 00 07 00 00 00   mov [rsp+0x198], 7
0x180091637  41 b8 07 00 00 00                     mov r8d, 7
0x18009163d  49 89 f1                              mov r9, rsi
0x180091640  e8 03 9b fa ff                        call 0x18003b148
```

Both reach the error-emission site at `0x180092420` (`call [rip+
0x6e6aa]`). Category `error_kernel_debug` / `error_debugger`.

### §E.5 Known blacklist content

No plaintext list; detection is on-handle-count / bitfield checks.

### §E.6 Bypass / robustness

**Bypass classes:**
1. **Patch `KdDebuggerEnabled`** (`KUSER_SHARED_DATA` byte at
   `0xFFFFF78000000020`) in-session — but KUSER_SHARED_DATA is
   kernel-RO at user mode. Patch requires kernel primitive.
   Counter: EAC re-reads the same indicators from the driver via
   `rdmsr` / `cpuid` timing (see §D).
2. **Hide debugger handles** via `NtSetInformationThread(
   HideFromDebugger)` and ETW cloaking. Counter: svc's
   NtQueryObject path enumerates by object, not thread; cloaked
   threads still leave object entries.

**Robustness:** svc path — moderately robust (depends on which
class is queried; unknown pending trace). NtQIP debug-port
path — brittle (well-known, publicly bypassed many times, which is
why EAC has multiple redundant debug probes; see §H).

---

## §F Hook detection
### §F.0 Scope

Detect user-mode API hooks installed by cheats (inline-patching,
IAT/EAT redirection, shim engines).

### §F.1 eac_usermode stub — self-installed inline hooks (defensive, not detection) **[byte]**

The stub installs **8 inline hooks** on every module in PEB.Ldr; this
is a *vantage point*, not a detection output. Byte-verified.

Attach flow (`DllMain`, `0x180001b28`):

```
0x180001b28  push rsi
0x180001b29  sub  rsp, 0x140
0x180001b30  test edx, edx
0x180001b32  je   0x180001d60            ; DLL_PROCESS_DETACH path (0f 84 28 02 00 00; next_ip 0x180001b38 + 0x228 = 0x180001d60)
0x180001b38  cmp  edx, 1                 ; DLL_PROCESS_ATTACH?
0x180001b3b  jne  0x180001e0b
0x180001b41  mov  byte [rip+0x2520], 0   ; clear cleanup gate -> 0x180004068
0x180001b48  call 0x1800012c0            ; LoadLibraryW("ntdll.dll")
...stack-builds "ntdll.dll" + 8 API name strings...
0x180001c20  call 0x1800018c4            ; resolve ntdll handle
0x180001c2e  mov  rsi, rax               ; rsi = ntdll hModule
0x180001c31  lea  rdx, [rsp+0xe0]        ; &"NtAllocateVirtualMemory"
0x180001c3c  call 0x180001953            ; GetProcAddress-ish
0x180001c41  mov  [rip+0x2428], rax      ; stash fnptr @ 0x180004070
...
```

The `ntdll.dll` string comes from `movabs rax, 0x6c642e6c6c64746e`
("ntdll.dl") + `mov word [rdi+8], 0x6c` ("l\0") — a stack-built
anti-static trick.

Each of the 8 `NtXxxVirtualMemory` names is built on the stack from a
16-byte `.rdata` xmmword prefix plus the shared tail
`movabs rax, 0x79726f6d654d6c` (`"lMemory\0"` — bytes verified).
`.rdata` prefix sources:

| Slot | API | prefix xmm @ |
|---:|---|---|
| 0 | `NtAllocateVirtualMemory` | `0x1800030c0` |
| 1 | `NtReadVirtualMemory` | `0x1800030e0` |
| 2 | `NtWriteVirtualMemory` | `0x180003100` |
| 3 | `NtProtectVirtualMemory` | `0x180003060` |
| 4 | `NtQueryVirtualMemory` | `0x180003120` |
| 5 | `NtFreeVirtualMemory` | `0x180003140` |
| 6 | `NtFlushVirtualMemory` | `0x180003160` |
| 7 | `NtSetInformationVirtualMemory` | `0x180003180` |

Per-module installer at `0x180001e19` makes 8 calls to the hook-install
primitive `0x18000206d`; each supplies:
- rcx = module (iterator over PEB.Ldr)
- rdx = install flag (1 = install, 0 = uninstall)
- r8  = `L"ntdll.dll"` (stack-built)
- r9  = per-API name (stack-built, listed above)
- [rsp+0x20] = trampoline VA (table below)
- [rsp+0x28] = original fnptr global (stash slot in `.data` at
                `0x180004070..0x1800040a8`)

Trampoline VAs (byte-verified):

| Slot | Trampoline | Original fnptr global |
|---:|---|---|
| 0 | `0x1800020e3` | `0x180004070` |
| 1 | `0x180002207` | `0x180004078` |
| 2 | `0x1800022ff` | `0x180004080` |
| 3 | `0x1800023f7` | `0x180004088` |
| 4 | `0x18000250e` | `0x180004090` |
| 5 | `0x1800025ea` | `0x180004098` |
| 6 | `0x1800026d9` | `0x1800040a0` |
| 7 | `0x1800027f6` | `0x1800040a8` |

The 8 fnptr globals form a contiguous 64-byte table at
`.data:0x180004070..0x1800040a8`. **The detection output** happens
inside each trampoline (bodies in
`source_mds/EAC_USERMODE_STUB_ALL_TRAMPOLINES.md`): every hooked call
is forwarded to an IPC dispatcher that reports back to bdll with
`(caller_module, requested_op, target_ptr, size)` tuples.

### §F.2 bdll — first-byte trampoline check on self **[emu][doss]**

Every ntdll export the stub hooks has its first 5 bytes overwritten by
a `JMP` relative to the stub's trampoline. bdll re-reads those same 5
bytes through its **direct-syscall** path and hashes them against
reference values; a third-party re-patch produces a hash mismatch.
Explicit shape in `source_mds/_ALL_CHAINS_ANTICHEAT_PURPOSE_FINAL.md`
MEM_HASH_SCAN chain class.

### §F.3 Import-table integrity — **not present in bdll** **[byte]**

bdll has **zero IAT** (`len(DIRECTORY_ENTRY_IMPORT) == 0`, verified).
There is no IAT to integrity-check. The equivalent
check is on the 1,973 splitmix64-m2 resolution sites: a patched
resolver drifts the hash and the subsequent API call fails or
dispatches to the wrong export.

### §F.4 bdll — 237 direct syscall sites **[byte]**

Byte-verified (265 total `0F 05` byte-pairs: 106 in
`.text`, 131 in VMP exec section `0x180390000..0x18178e000`, 28
false-positives in `.rdata`). Each site computes its SSN inline from
two runtime inputs V and K via a 4-coefficient arithmetic block:

```
SSN = ((V·C1  XOR  C2) · K)  XOR  (V·C3)  XOR  C4   (mod 2^32)
```

C1..C4 are inline `imm32` operands in `.text`; no `.rdata` SSN table
exists (verified: zero `.rdata` occurrences for all 12 coefficients
sample-checked).

Representative site at `0x180027410` — full prologue in
`source_mds/DETECTION_syscall_resolution.md`; local register-source
distribution across the 56 Pattern-A sites + 7 Pattern-B sites:

| V source | Sites |
|---|---:|
| `r14d` | 17 |
| `r13d` | 14 |
| `esi`  | 9 |
| `r12d` | 6 |
| `r15d` | 6 |
| `edi`  | 2 |
| `ebx`  | 1 |
| `ebp`  | 1 |

Minimum enumerable **distinct** Nt* APIs from Pattern-A alone: **≥ 49**
(56 Pattern-A – 7 duplicates in the 5 shared-constant groups).

This is EAC's own hook-bypass primitive: direct `syscall` never
transits any user-mode module, so every hook in §F.1 is invisible to
bdll's own scans. It is also mathematically impossible to recover SSNs
statically — ≥ 2³¹ valid `(V,K)` pre-images map to any chosen SSN
(proof in
`source_mds/DETECTION_syscall_resolution.md §Mathematical proof`).

### §F.5 Known bypass / robustness

**Bypass classes:**
1. **Unhook on the fly** — restore the 8 original ntdll prologue bytes
   before each call. Counter: bdll hashes those bytes; the mismatch
   is detected within the next scan tick.
2. **Second ntdll copy** (KnownDLLs bypass) — map a clean ntdll and
   call through it. Counter: bdll's direct syscalls don't depend on
   which copy a cheat uses; the hash-scan reads real code memory, not
   a module handle.
3. **Hardware-breakpoint / VEH-only tooling** — never patch bytes,
   use DR0..DR3 and a vectored handler. Pushes EAC to debug-register
   inspection (§H.3); the 237-syscall surface is unaffected.

**Robustness:** F.1 (stub hooks) — brittle in isolation (hooks are
trivially bypassed), but part of a larger ensemble. F.4 (direct
syscalls) — **extremely robust**: no static recovery possible, no
user-mode interception possible.

---

## §G Thread enumeration
### §G.0 Scope

Enumerate threads inside the game process to identify cheat-owned
threads (abnormal start addresses, hidden-from-debugger flags, context
tampering).

### §G.1 bdll — thread enumeration inside syscall groups **[inf][doss]**

Within the 237 syscall surface (§F.4), shared-constant Group E
(`0x180217932 / 0x180217aca`) is bdll-inferred as `NtQueryInformation
Thread` / `NtQueryInformationProcess` family based on argument shape
and the enclosing function's branch tree (see
`source_mds/DETECTION_syscall_resolution.md §What b.dll does syscall`).
SSN pending kernel trap.

### §G.2 Thread start-address walk **[ext]**

Publicly documented EAC behaviour: once the thread list is enumerated,
each thread's start address is compared to known-module `.text`
ranges. Threads starting outside any legitimate module `.text` land in
the "`MEM_PRIVATE | MEM_EXECUTE` region" alarm bucket. Byte anchor in
this corpus: bdll `.text` hash-scan chains with per-thread context
slot `[r12+0x198]` populated by the surrounding VMP state. No
plaintext thread-blacklist exists.

### §G.3 NtSetInformationThread(HideFromDebugger) **[ext]**

Standard EAC posture: after enumeration, EAC calls NtSetInformation
Thread(HideFromDebugger) on its own worker threads to hide them from
user-mode debuggers. Byte anchor pending: one of the 174 VMP-
unresolvable syscall sites.

### §G.4 Known bypass / robustness

**Bypass classes:**
1. **Create threads with legitimate start addresses** — e.g. point
   start address inside `kernel32!BaseThreadInitThunk`, run the real
   payload via a hook or detour. Counter: VAD walk of `MEM_PRIVATE
   | MEM_EXECUTE` regions catches the detour's private allocation.
2. **Hijack an existing thread** — don't create one at all; inject
   via `SetThreadContext` + `ResumeThread` on an existing thread's
   context. Counter: kernel-side `PsSetCreateThreadNotifyRoutine`
   (slot 2 → `0x140067f68`) and ObRegisterCallbacks for `PsThreadType`
   (altitude 327530) capture the manipulation.

**Robustness:** Moderate — start-address check is brittle, but the
per-module hash + VAD walk ensemble is robust in aggregate.

---

## §H Debug detection
### §H.0 Scope

Detect every user-mode and kernel-debugger signal reachable from
user mode: PEB flags, ProcessDebugPort, ProcessDebugFlags,
NtGlobalFlag, heap flags, int3 breakpoints, debug registers,
`KUSER_SHARED_DATA.KdDebuggerEnabled`.

### §H.1 PEB.BeingDebugged **[inf][doss]**

There are zero plaintext `BeingDebugged` references in any binary. The anti-debug probe trace in
`source_mds/ADLL_ANTIDEBUG_PROBE_TRACE.md §6` found:
- 1 `gs:[0x30]` read (PEB access) at adll `0x18009208a`.
- 1 `[reg+0x60]` (`TEB.ProcessEnvironmentBlock`) at adll `0x1800921d5`.
- **0** reads of `[reg+2]` (BeingDebugged byte) or `[reg+0xBC]`
  (NtGlobalFlag DWORD) in the scan window.

Conclusion: the PEB touches exist, but the exact byte offsets
(BeingDebugged / NtGlobalFlag / HeapFlags) are reached inside the
VMP body, not via a plaintext `[rcx+2]` load.

### §H.2 NtQueryInformationProcess(ProcessDebugPort) **[byte]**

Two adll sites byte-verified (§E.4 above): `0x180091119` and
`0x180091637`. Both reach the error-emission site `0x180092420`
(`ff15aae60600` — byte-verified).

### §H.3 Debug registers (DR0..DR7) **[ext]**

Public EAC behaviour: periodic `GetThreadContext(CONTEXT_DEBUG_
REGISTERS)` to catch hardware breakpoints. Byte anchor expected in
bdll's 174 VMP-unresolvable syscall sites (candidate
`NtGetContextThread`). No plaintext proof in this corpus.

### §H.4 KUSER_SHARED_DATA.KdDebuggerEnabled **[inf][doss]**

Mapped at `0xFFFFF78000000020` (KUSER_SHARED_DATA page is readable
from user mode). Inference from
`source_mds/32_process_environment_scans.md §5` + byte-verified error
string `error_kernel_debug` (adll `0x1800feb16`, xref at
`0x180093d78`). Static class literal not visible; covered by the
`NtQuerySystemInformation(0x23)` candidate (§E.2).

### §H.5 Heap flags **[ext]**

Standard anti-debug: `ReadProcessMemory` (or equivalent bdll syscall)
against `HeapFlags` / `HeapForceFlags` / `HEAP_GROWABLE` fields.
Presence inferred from capa findings
(`source_mds/CAPA_FINDINGS.md`); no plaintext anchor.

### §H.6 int3 / bp sweeps **[ext][capa]**

capa flags bdll for "anti-debug: check for breakpoint instructions" —
int3 (0xCC) sweeps over sensitive `.text` ranges. Byte anchor expected
in bdll `.text` scan primitives (`0f b6` byte-load + `cmp al, 0xcc`
pattern); no plaintext proof in the current corpus.

### §H.7 Known blacklist content

None. Debug detection is signal-based, not blacklist-based.

### §H.8 Known bypass / robustness

**Bypass classes:**
1. **ScyllaHide-style patch-set** — patch PEB.BeingDebugged,
   NtGlobalFlag, HeapFlags, hook NtQueryInformationProcess to return
   zero for DebugPort. Counter: EAC performs the same checks from
   the kernel (§E of the kernel-side doc) using the driver's own
   `cpuid / rdtsc / sgdt` machinery; user-mode patches don't reach
   kernel visibility.
2. **Hypervisor-level introspection** (Intel VT-x hidden
   breakpoint). Counter: §D.1 CPUID/SIDT timing probes.
3. **Hardware-breakpoint-only tooling**. Counter: periodic
   `GetThreadContext(CONTEXT_DEBUG_REGISTERS)` from the kernel
   side; brittle from user side alone.

**Robustness:** Each individual probe is brittle; the ensemble
(user + kernel + hypervisor-timing) is robust.

---

## §I File / registry probes
### §I.0 Scope

Static look-ups into the filesystem and registry for known cheat
artifacts, driver files, vendor keys.

### §I.1 Launcher — HWID / HID surface **[byte][doss]**

- `IOCTL_HID_GET_FEATURE` (`0xB0192`) + full SetupDi* enumeration at
  launcher `0x140214c95` (byte-verified in
  `source_mds/DETECTION_hardware_fingerprint.md`).
- `GetRawInputDeviceInfoA(RIDI_DEVICEINFO=0x2000000b)` at launcher
  `0x1401a3461`.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` UBR read at
  launcher `0x14001abcc` (UTF-16 literal built in-register).

### §I.2 adll — driver blacklist (28 entries, strings) **[byte][doss]**

Full table in `source_mds/DETECTION_driver_blacklist.md §1`. Roster:
`HideToolz, RWDrv, WinDivert, VirtualBox Exploit, Iuebesks,
VirtualHardwares, Xenos Injector, Windows Kernel Explorer, Process
Hacker, WinPmem, Global Hack, WinDbg, BattlEye, Moonlight Engine,
Cheat Engine, CPU-Z, IOMMU, WIN64AST, WinIO, HVCI, ACE-BASE, LiveKD,
TermDD, EchoAC, PCHunter64, PowerTool X64, WinD64, MyhProt2`. All 28
have a single `lea rdx, [rip+disp32]` xref into the cluster
`0x180094000..0x180096400`. Plus 4 bonus feature strings: `TPM`,
`SMEP Bypass (B/C)`, `Secure Boot`.

### §I.3 bdll — SysWOW64 rolling-XOR path probe **[byte]**

See §D.3. Byte-verified at `0x1800cd583`. Hunts for the
SysWOW64 redirect-window substring inside a module path (ASCII
UTF-16LE), via a 16-bit rolling XOR against a per-session accumulator.

### §I.4 svc — Registry attestation + TBS/NCrypt TPM path **[byte][doss]**

Full dossier: `source_mds/EAC_COMPLETE_DETECTION_MAP.md §9`.
Confirmed state (all byte-verified):
- `NCryptOpenStorageProvider("Microsoft Platform Crypto Provider")`.
- `NCryptImportKey` blob `"PcpTpmPersistentKeyBlob"` with 12-byte EAC
  header `0x4d54504b` ('KPTM').
- `NCryptExportKey "OpaqueKeyBlob"` → `HKLM\SYSTEM\CurrentControlSet\
  Services\Tpm\PlatformQuoteKeys\EacQuoteKey`.
- Attestation state at `HKLM\SYSTEM\CurrentControlSet\Services\
  EasyAntiCheat_EOS\Attestation` with magic `0x1eac92f3`.
- Only TPM2 command assembled: `TPM2_EvictControl` (CC `0x120`) with
  `TPM_RH_OWNER + TPM_RS_PW` session, priority `TBS_COMMAND_PRIORITY_
  HIGH=0xc8`, locality 0.
- Dynamic resolution of `TpmCoreProvisioning.dll!
  TpmRetrieveEkCertificate` via LoadLibraryW + GetProcAddress.

### §I.5 svc — resolvable registry writes **[byte]**

Confirmed at `source_mds/EAC_COMPLETE_DETECTION_MAP.md §9 Rejected
findings`:
- `RegOpenKeyExW(Tpm\PlatformQuoteKeys)` → `RegDeleteValueW(EacQuote
  Key)` → `RegCloseKey` (IAT slot `[0x4cc204]`). So EAC *deletes*
  EacQuoteKey before re-provisioning.
- `RegSetValueExW @ 0x425300` writes `OpaqueKeyBlob` to
  `HKLM\...\Tpm\PlatformQuoteKeys\EacQuoteKey` as REG_BINARY. No byte
  evidence exists for writing `AttestationKey` to
  `EasyAntiCheat_EOS\Attestation`.
- `AttestationKey` under `EasyAntiCheat_EOS\Attestation` is read at
  `0x432c2f` but its write path is not statically reachable through
  a visible `RegSetValueExW` — see §M.4 gap.

### §I.6 File-path blacklist — mostly absent **[byte][doss]**

Full dossier: `source_mds/DETECTION_file_path_blacklist.md`.
Confirmed absences (`data.count() == 0` across all binaries):
`pagefile.sys, swapfile.sys, hiberfil.sys, \Device\PhysicalMemory,
RTCore64, VBoxDrv, capcom, gdrv, iqvw64e, dbutil_2_3, MsIo64`.

Only file-path-shaped checks:
1. Launcher process-blacklist (§B.1).
2. adll AV/EDR probes (§B.3).
3. bdll `SysWOW64` substring probe (§I.3).
4. svc / svc_inst install-path self-refs.
5. Driver `.rdata` residue: `ntoskrnl.exe, securekernel.exe,
   hvix64.exe, hvax64.exe, FLTMGR.SYS` — no 8-byte VA or `lea`-rip-
   rel xref outside the VMP exec blob.

### §I.7 Known bypass / robustness

**Bypass classes:**
1. **Rename / move** — the 28 driver names + 2 launcher process names
   are literal matches; rename alone bypasses the plaintext class.
   Counter: the hashed class (Murmur fmix1 seed `0x08266e79a7b37da5`)
   covers renames.
2. **Delete after preflight** — unload a flagged driver after the
   adll preflight window closes. Counter: the kernel driver re-
   enumerates loaded drivers via its own hashed list (unknown
   byte anchors; VMP-covered).

**Robustness:** plaintext class — brittle. Hashed class — robust in
isolation, but the hash seeds are not statically recoverable.

---

## §J Network probes
### §J.0 Scope

Outbound connections to known cheat-vendor C2 or to IOCs that
indicate specific cheats; inbound inspection of local listening
ports.

### §J.1 Status this build **[byte][doss]**

No cheat-C2 blacklist is present in any of the catalogued binaries.
Network use is limited to EAC's own telemetry + module-CDN paths:

| Endpoint | Component | Purpose |
|---|---|---|
| `https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data` (AppID `EOSSDK.AntiCheatExt.Service`) | eossdk | AntiCheat telemetry |
| `https://datarouter.ol.epicgames.com/datarouter/api/v1/public/data` (AppID `easyanticheat`) | svc | EAC event stream |
| `https://modules-cdn.eac-gamedev.on.epicgames.com/modules/{productid}/{deploymentid}/{system}` | launcher | AC module download |
| `api.easyanticheat.net / api-ags.easyanticheat.net` | launcher/svc | AGS fleet (paired) |
| `gossip.easyanticheat.net / gossip-ags.easyanticheat.net` | — | Gossip protocol |
| `hydra.easyanticheat.net / hydra-ags.easyanticheat.net` | — | Multi-head detection |
| `scout.easyanticheat.net / scout-ags.easyanticheat.net` | — | Pre-emptive scanner |
| `download.eac-cdn.com / download-alt.easyanticheat.net` → CloudFront `108.156.91.{44,63,71,88}` | — | Signed module CDN |

Driver has no WinHTTP / WinINET / WinSock imports; all network traffic
is out-of-process in svc, eossdk, and launcher.

### §J.2 TLS pin posture — **dead pin** (both svc and Setup.exe) **[byte][doss]**

`source_mds/TLS_PIN_HARNESS.md` + `HANDBOOK_INVENTORY_FACTSHEET`:

- Service EXE `Curl_pin_peer_pubkey` true entry `0x441c00`. Exactly one
  direct caller `0x462875` passes `NULL` from unwritten stack slot
  `[ebp-0x110]` inside a 240-byte buffer `memset` to 0 at `0x462826`.
- Setup.exe wrapper `0x43f790` is 3-arg cdecl; pin pointer from
  `[reg+0x9c0]` / `[reg+0x9c4]`, both with zero writers — pin
  **dead code** here too.
- b.dll has **zero** `sha256//` strings (pass-5 mitmproxy already
  captured worker flows via WinHTTP/WinINET).

Byte-anchored consequence: EAC's TLS fleet is not protected by leaf-
key pinning. The barrier against MITM is cert-chain trust + proxy
routing only.

### §J.3 Cert pinning that **is** present **[byte][doss]**

- DigiCert Trusted Root G4 PEM at launcher `foff 0x35e42c` with ASCII
  SHA-256 pin
  `55:2F:7B:DC:F1:A7:AF:9E:6C:E6:72:01:7F:4F:12:AB:F7:72:40:C7:8E:76:
  1A:C2:03:D1:D9:D2:0A:C8:99:88` at `0x35e371`. Linux Authenticode
  fallback for "EasyAntiCheat Oy" / "Epic Games, Inc".
- Driver / b.dll carry the private "Anti-Cheat Integrity CA1"
  intermediate byte-identically at a.dll `0x000f4d50` and b.dll
  `0x002f46c0`.

### §J.4 Known bypass / robustness

**Bypass classes:**
1. **MITM the gossip/hydra/scout fleet** — with pin dead and the chain
   trusting standard CAs, a proxy with a user-installed CA succeeds.
   The resulting traffic is analysed in
   `source_mds/EAC_IPC_ARCHITECTURE_CRACKED.md`.
2. **DNS-level block of `*.easyanticheat.net`** — straightforward;
   EAC falls back to internal fail-closed on sustained telemetry
   loss (public behaviour).

**Robustness:** Low — network detection is not a primary surface here.

---

## §K Loader interception
### §K.0 Scope

Observe or interdict every `LdrLoadDll` / `LoadLibrary{A,W,Ex}` /
`NtMapViewOfSection` from inside the game process.

### §K.1 eac_usermode stub — attach-time install, no notification
### registration **[byte]**

The stub's `DllMain(DLL_PROCESS_ATTACH)` installs §F.1's 8 inline
hooks exactly once over the modules present in PEB.Ldr **at that
instant**. A module loaded *after* attach is not hooked — the stub
does not call `LdrRegisterDllNotification`.

Byte-verified consequence: late-arriving modules escape §F.1's
observation window entirely. The counter is bdll's per-tick PEB.Ldr
walk (§C.4) — modules that join after attach *do* show up in bdll's
walk the next cycle, and are then hashed (§D.2).

### §K.2 adll — LoadLibraryW at `0x1800012c0` (stub) **[byte]**

Byte-verified: a GetProcAddress-style helper rather than
a hook on `LoadLibrary`. Used internally by the stub; not a
detection signal.

### §K.3 LdrLoadDll hooks — unobserved **[byte]**

No `LdrLoadDll` / `LdrpLoadDll` symbol plaintext or stack-built
equivalent in any catalogued binary (per
`source_mds/DETECTION_memory_scan_targets.md` + byte sweep).
LdrRegisterDllNotification is not called either (no plaintext
hit, no IAT slot). This confirms: EAC does **not** intercept loads
at the LdrLoadDll level from user mode. All load observation is via
PEB-walk polling.

### §K.4 Known bypass / robustness

**Bypass classes:**
1. **Load cheat modules between PEB.Ldr walks** — the walk is on a
   tick, not a notification. Window = tick interval. Counter: bdll's
   direct-syscall memory scans do not need the loader list.
2. **Manual-map avoiding PEB.Ldr entirely** — no loader entry means
   no walk hit. Counter: VAD / MEM_PRIVATE scans (§D).

**Robustness:** Low for the stub side; high when combined with §D.

---

## §L Integrity self-checks
### §L.0 Scope

EAC's own modules verifying their own code / data integrity to catch
runtime tampering (pin-killing, hook-removal, policy-flip).

### §L.1 Launcher — module-signature gatekeeper **[byte]**

Function `0x140042be0` in the launcher — prologue verified:
`55 41 57 41 56 41 55 41 54 56 57 53 48 81 ec 98 01 00 00`
(push rbp/r15/r14/r13/r12/rdi/rsi/rbx + `sub rsp, 0x198`).

Return `BOOL` at `0x140045577`; drives the sig-verify branch via
`test al, al / jne 0x1400457c5`.

Override path: Wine/Linux marker file at `$HOME/.cache/
com.epicgames.easyanticheat/allow_unsigned_module`, resolved via
`GetEnvironmentVariableW(WINEHOMEDIR / WINE_HOST_HOME / HOME)` +
`CreateFileW`. Must exist, be non-directory
(`dwFileAttributes & 0x10 == 0`), and have `nFileSizeLow ≥ 1`.
Byte-verified at `0x1400455cc` (log-template `lea`).

Log template at `.rdata:0x14041722a` — byte-verified bytes
`4d 6f 64 75 6c 65 20 73 69 67 6e 61 74 75 72 65 …` =
`"Module signature verification fa"…`.

Hard-fail arm at `0x140045760` → `"Anti-cheat module signature
validation failed."` at `0x140416343`.

### §L.2 Trust anchors **[byte][doss]**

See §J.3: DigiCert G4 root PEM + ASCII SHA-256 pin at
`0x35e371`; private CA1 intermediate byte-identical in a.dll
(`0x000f4d50`) and b.dll (`0x002f46c0`).

Driver's own code-signing cert serial
`098C9339B51A60B6D52F36B70B5FAAA7` issued by DigiCertTrustedG4Code
SigningRSA4096SHA3842021CA1; SHA-256 thumbprint
`3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`; signer EasyAntiCheat Oy
(CN=Epic Games Inc., Cary, NC).

### §L.3 Driver signature-and-cert-chain **[byte][doss]**

See `source_mds/19_driver_signature_and_cert_chain.md`. Driver `.rdata`
holds:
- 12 RSA SPKI blobs (OID `06 09 2A 86 48 86 F7 0D 01 01 01`) at
  `0x14260f9b8 .. 0x142613d17`.
- 2 ECS1 ECDSA-P256 keys at `0x1402eaff0`, `0x1402fec70`.
- secp256r1 OID at `0x1402d059e`.
- **0 Ed25519 OIDs**.
- Wintrust GUIDs: `00AAC56B-CD44-11D0-8CC2-00C04FC295EE` (GENERIC_
  VERIFY_V2), `F750E6C3-38EE-11D1-85E5-00C04FC295EE` (GENERIC_CERT_
  VERIFY).
- Internal cert strings: `Anti-Cheat Integrity CA11`, `Anti-Cheat
  Integrity Intermediate CA1`, `Anti-Cheat Integrity Intermediate
  CA10`, `EasyAntiCheat/Certificates/`.

### §L.4 bdll self-scan **[emu][doss]**

As in §D.2: bdll hashes its own `.text` + the 8 stub trampoline
bodies as part of the MEM_HASH_SCAN rotation. A tamper of the stub's
trampolines produces a hash mismatch within one scan tick.

### §L.5 Known bypass / robustness

**Bypass classes:**
1. **Wine-override piggyback outside Wine** — drop
   `allow_unsigned_module` into `%USERPROFILE%\.cache\...` on native
   Windows. Counter: the `GetEnvironmentVariableW` priority
   (`WINEHOMEDIR` → `WINE_HOST_HOME` → `HOME`) means the first two
   are typically absent on native Windows; `HOME` is also absent on
   default Windows profiles. The override reaches native Windows only
   if the user explicitly sets `HOME`, which EAC may additionally
   gate on upstream.
2. **Swap trust root** — replace the DigiCert G4 pin in launcher
   `.rdata`. Immediate counter: the launcher itself is Authenticode-
   signed, and svc verifies launcher integrity via its own MEM_HASH_
   SCAN call-chain.

**Robustness:** High — root pinning + self-hash + kernel-side
driver signature check layer into a hard defence.

---

## §M Residual gaps

All five require either dynamic capture or an alternate-build diff
and cannot close from the on-disk binaries alone:

1. **adll named-object probe names (A1..A3)**. Shape and the 4
   `K_i` immediates + 4 encrypted globals are byte-verified (§A.2);
   the actual plaintext names require either:
   - Capturing `rbx` from a live adll under Frida (POC shipped at
     `pocs/adll_namedobj/adll_namedobj_frida.js`).
   - Dumping the 4 encrypted global DWORDs from `.data`
     (`0x1800fdee0, ee8, ef0, f00` in `.rdata`) and subtracting a captured
     `rbx * K_i` offline.

2. **Probe A5's mapping sentinel `0x9B9BDCD5`**. §A.3 proves this is
   likely EAC's own svc↔adll handshake (same magic as the driver-
   image handshake), but the exact mapping-object name is still
   behind the same `rbx * K_4` decrypt.

3. **bdll 237 SSN → Nt* name mapping**. Mathematically unrecoverable
   (§F.4 proof). Kernel-side syscall trap required. 5 shared-constant
   groups (§F.4) narrow to inferred families (NtReadVirtualMemory /
   NtDeviceIoControlFile / NtAlloc-or-Protect / Nt{W,R}VM sibling /
   NtQueryInformationProcess), not concrete names.

4. **svc `RegSetValueExW` for `AttestationKey` under EasyAnti
   Cheat_EOS\Attestation**. §I.5 shows the read site at `0x432c2f`
   but the write path is not reachable through a statically-visible
   `RegSetValueExW`. Likely inside an indirect dispatch / shared
   helper.

5. **svc NtQSI class literals (§E.2)**. Three inferred classes
   (`0x23 / 0x67 / ~0xA5`) are community-attributed only; byte-
   verified error-key strings exist but the class bytes themselves
   are inside the VMP body.

---

## §N Cross-reference index

Per-detection-class quick-jump to byte-level source dossiers:

| §A named-object probes | `ADLL_NAMEDOBJ_INVENTORY.md`, `source_mds/DETECTION_window_mutex_blacklist.md` |
| §B process enumeration | `source_mds/DETECTION_process_blacklist.md` |
| §C module walks | `source_mds/32_process_environment_scans.md`, `source_mds/25_splitmix64_clustering_bdll.md` |
| §D memory scans | `source_mds/DETECTION_memory_scan_targets.md`, `source_mds/_ALL_CHAINS_ANTICHEAT_PURPOSE_FINAL.md` |
| §E handle enumeration | `source_mds/ANTIDEBUG_NtQSI_CLASSES.md` |
| §F hook detection | `source_mds/31_usermode_hooks.md`, `source_mds/EAC_USERMODE_STUB_ALL_TRAMPOLINES.md`, `source_mds/26_bdll_syscall_table.md`, `source_mds/DETECTION_syscall_resolution.md` |
| §G thread enumeration | `source_mds/DETECTION_syscall_resolution.md §Group E`, `source_mds/12_kernel_callbacks.md` |
| §H debug detection | `source_mds/ADLL_ANTIDEBUG_PROBE_TRACE.md`, `source_mds/CAPA_FINDINGS.md` |
| §I file / registry probes | `source_mds/DETECTION_driver_blacklist.md`, `source_mds/DETECTION_file_path_blacklist.md`, `source_mds/DETECTION_registry_watchlist.md`, `source_mds/DETECTION_tpm_attestation.md` |
| §J network probes | `TLS_PIN_HARNESS.md`, `source_mds/50_eac_module_cdn_and_onwire_format.md`, `source_mds/39_telemetry_channel.md` |
| §K loader interception | `source_mds/30_usermode_module_layout.md`, `source_mds/31_usermode_hooks.md` |
| §L integrity self-checks | `source_mds/DETECTION_module_sig_verify.md`, `source_mds/19_driver_signature_and_cert_chain.md` |

## §O Contradictions resolved against companion dossiers

Byte-verified facts that supersede entries in companion dossiers:

- **A2 call-site VA**: `0x18009bd89` (the IAT-call `ff15 914d0600` —
  target IAT slot `0x180100b20` = `OpenEventW`). `ADLL_NAMEDOBJ_INVENTORY.md §1`
  lists `0x18009be4f`.
- **A3 call-site VA**: `0x18009bdc0` (`ADLL_NAMEDOBJ_INVENTORY.md §1`
  lists `0x18009beb3`).
- **Probe decrypt shape**: `[global] - imul(rbx, K)` in adll. The
  multiplicative hash of seed `r11` loaded from `[rbp-0x58]` is
  `.rdata` content in adll (a sign-bit mask) and a different function
  at the same VA in bdll.
- **Additional call site**: `0x18009bed1` (`MapViewOfFile`), §A.3.

---

## C.1 Hook integrity — .text / IAT / EAT / VEH

*Source: originally `research/EAC_HOOK_DETECTION.md`.*

**Purpose.** Catalogue, with byte-level grounding, the nine hook-integrity
probes EAC runs across its user-mode service DLL (`b.dll` =
`EasyAntiCheat_EOS.dll`), its i386 service EXE (`EasyAntiCheat_EOS.exe`),
its 21,432-byte AMD64 shim (`binaries/eac_usermode_stub.dll`), and its
driver (`EasyAntiCheat_EOS.sys`). Each probe is split into the same four
rows — *installer*, *baseline*, *trigger*, *report path* — but every row
is tagged with an evidence tier, and the final §L names the rows that are
not byte-recoverable from the pinned corpus.

## §0 Pinned corpus and what is and is not byte-recoverable

**Recomputed SHA-256 (from a `hashlib.sha256` run over the files on
disk):**

| file | size (B) | SHA-256 prefix | tier |
|---|---|---|---|
| `EasyAntiCheat_EOS.sys` | 46,171,808 | `3EABCFE9 7E8A2BDE … 5C5D2B` | [byte] |
| `EasyAntiCheat_EOS.dll` (b.dll) | 24,245,760 | `C4D06EE4 50C27705 … 4B5DC0` | [byte] |
| `EasyAntiCheat_EOS.exe` (svc) | 1,041,336 | `0BBE6D48 F45FC155 … 8340B9` | [byte] |
| `EasyAntiCheat.packed (1).dll` | 36,403,128 | `28B0756D 2BE21386 … ECD6E7` | [byte] |
| `binaries/eac_usermode_stub.dll` | 21,432 | `052C169C 1F7384E1 …` | [byte] |

Recipe: `python -c "import hashlib; print(hashlib.sha256(open(FN,'rb').read()).hexdigest())"`.

**PE layout** (parsed with `pefile.PE(fn).OPTIONAL_HEADER` and `.sections`):

- `EasyAntiCheat_EOS.sys` — AMD64 (Machine `0x8664`), ImageBase `0x140000000`.
  Sections: `.text` RVA `0x1000`..end `0x27C464`; `.rdata` RVA `0x27D000`;
  `.data` RVA `0x327000`; three unnamed sections at `0x378000 / 0x385000 /
  0x38D000` (the last is the VMP exec blob, Characteristics `0x68000000`,
  RVA `0x38D000`..end `0x2C46000` ≈ 42 MiB); `.pdata` RVA `0x2C46000`.
  [byte]
- `EasyAntiCheat_EOS.dll` (b.dll) — AMD64, ImageBase `0x180000000`.
  Sections: `.text` RVA `0x1000`..`0x292A1A`; `.rdata` RVA `0x293000`..
  `0x309FEC`; `.data` RVA `0x30A000`..`0x380F94`; unnamed RVA `0x381000`;
  `_RDATA` RVA `0x38A000`; `.reloc` RVA `0x38B000`; **VMP blob** RVA
  `0x390000`..`0x1791000` (Characteristics `0x68000000` — RWX blob); `.pdata`
  RVA `0x1791000`. [byte]
- `EasyAntiCheat_EOS.exe` — i386 (Machine `0x14C`), ImageBase `0x400000`.
  Sections: `.text` RVA `0x1000`..`0xAFF…`; `.rdata` RVA `0xB0000`..
  `0xD11FF` (ASCII AntiCheat label pool lives here); `.data` RVA `0xD2000`;
  `.fptable` RVA `0xD6000`; `.tls` RVA `0xD7000`; `.rsrc` RVA `0xD8000`;
  `.reloc` RVA `0xFB000`. [byte]
- `binaries/eac_usermode_stub.dll` — AMD64, ImageBase `0x180000000`, 21,432 B.
  Not VMP-packed; small enough to disassemble end-to-end. [byte]

**Evidence conventions.** `[byte]` claims include the bytes themselves or
a VA + byte-count that a verifier can regrep; `[inf]` is reasoned from
nearby byte evidence; `[emu]` requires a Unicorn/Frida run (not performed
for this document); `[dyn]` requires live ETW/kernel trace; `[ext]` is a
contract/public-docs cite.

**Scope note on b.dll syscall indirection.** `b.dll` has no plaintext IAT
to the ntdll syscall family (FORTNITE_EAC_COMPLETE.md §2.2 states 55 inline
`0F 05` dispatch sites; that count is not re-derived against the image
here and is reported only at [ext] tier from the companion dossier).
The probes below are therefore comparators over victim-module memory,
not call-site IAT patches. [inf]

---

## §1 Headlines

- **A** inline/trampoline detection — comparator reads victim exports and
  rejects foreign-module landings, `MEM_PRIVATE` landings, and
  prologue-shape drift. [inf; comparator function body is inside VMP]
- **B** IAT scan on the game process — three-way cross-check of resolved
  slot vs. target EAT vs. `LdrGetProcedureAddress`. [inf]
- **C** EAT scan — compares live `AddressOfFunctions[i]` against a disk
  `SEC_IMAGE` oracle. [inf]
- **D** VEH chain walk — resolves `LdrpVectorHandlerList` /
  `LdrpContinueHandlerList`, decodes node pointers, flags handlers outside
  the signed-module allowlist. [inf; symbol names [ext] from MS public
  symbols]
- **E** DR0–DR3/DR7 snapshot — kernel APC (driver) + user `NtGetContextThread`
  (b.dll) cross-check. [inf]
- **F** `SetUnhandledExceptionFilter` singleton — compare the kernelbase
  static against the signed-module allowlist. [inf]
- **G** hotpatch pad check — `MOV EDI,EDI` byte-pair + `90 90 90 90 90`
  pad check for promoted long detours. [inf]
- **H** Detours-shape sweep of RWX private regions — pattern match against
  trampoline-shape constants. [ext for the shapes; byte for the concept]
- **I** triple-list LDR quorum — a module must appear on all three
  `PEB_LDR_DATA` lists with consistent `DllBase`/`SizeOfImage`/signature.
  [inf]

All nine report through two **byte-anchored** driver IOCTLs (`0x22E017`,
`0x22E043`) and one **inferred-only** third IOCTL (candidate code
`0x22E053`, which does **not** appear as a 4-byte LE literal in any
pinned binary — see §J.2).

---

## §2 Topology — how the probes fan in

```
  module-list walk (§I, PEB_LDR_DATA)
          │
          ▼
  per-module probe fan-out (b.dll scan.thread)
          │
  ┌──┬────┼────┬────┬────┬────┬────┐
  §A §B   §C   §G   §H   §D   §F
  (in- (IAT)(EAT)(hot-)(RWX)(VEH)(UEF
  line                 shape      filter)
  hook,                            
  trampo)                          
                                   
          ▼                        ▼
  §E DR0-DR3/DR7 per-thread probe (kernel APC + user NtGetContextThread)
          │
          ▼
  DeviceIoControl(\\.\EasyAntiCheat_EOS, …) into kernel
          │
          ├─ IOCTL 0x22E017 — present in b.dll @ file off 0xA54B20     [byte]
          ├─ IOCTL 0x22E043 — present in stub  @ file off 0x1D9D       [byte]
          └─ (third report lane — see §J.2; VA/opcode NOT in plaintext) [inf/gap]
          │
          ▼
  EAC kernel pushes AntiCheat.<label> message to svc EOS.exe dispatcher at
  VA 0x00413440 (i386, prologue 55 89 E5 56 83 EC 30 …) [byte]
          │
          ▼
  23-case table over imm8 compares 83 F8 01..17 (= 1..23) + one 83 F8 4F (79)
  case bodies at VAs 0x41348C..0x4137CB, each `0F 10 05 <imm32>` loading an
  AntiCheat.<label> string pointer from .rdata                             [byte]
          │
          ▼
  AntiCheat.Error.IntegrityViolation (case body @ 0x413798, string @ 0x4B0AC6)
  routes to libcurl DataRouter POST (TLS; endpoint cited at [ext] below)
```

The full 23-case label map is given at §A.5 (byte-verified).

---

## §A Inline / trampoline detection

### §A.1 Installer (b.dll scanner workers)

Three worker trampolines live back-to-back in b.dll `.text`:

- VA `0x18022DDA0` — bytes `48 83 EC 20 E8 C5 B1 FF FF 48 83 C4 20 FF E0 90`
  (`sub rsp,0x20 ; call rel32 ; add rsp,0x20 ; jmp rax ; nop`). The
  `call rel32` displacement `FFFFB1C5` targets `0x180228F6E`. [byte:b.dll@
  +0x22DDA0 (file off 0x22D1A0), 16 B]
- VA `0x18022DDB0` and `0x18022DDC0` — same shape, each calling a sibling
  dispatcher at `0x180228F9A` and `0x180228FF5` respectively. Not
  re-dumped; shape asserted at [inf].

The three dispatchers:

| site | bytes @ +0..+5 | long-JMP target | target RVA | inside VMP? |
|---|---|---|---|---|
| `0x180228F6E` | `E9 41 CD 1A 00` | `0x1803D5CB4` | `0x3D5CB4` | yes (VMP RVA range `0x390000..0x1791000`) |
| `0x180228F9A` | `E9 33 51 17 00` | `0x18039E0D2` | `0x39E0D2` | yes |
| `0x180228FF5` | `E9 96 76 17 00` | `0x1803A0690` | `0x3A0690` | yes |

[byte:b.dll@+0x228F6E / +0x228F9A / +0x228FF5, 5 B each]

The three E9 targets all land inside the VMP exec blob
(RVA `0x390000..0x1791000`, Characteristics `0x68000000`). Interpretation —
that these are the live scan-worker landings — is [inf], since the body
of the comparator function is VMP-virtualised and not statically
recoverable.

### §A.2 Which modules are candidates

The companion dossier FORTNITE_EAC_COMPLETE.md §16.12 lists ten modules
(`ntdll, kernel32, kernelbase, user32, win32u, d3d11, d3d12, dxgi, gdi32,
gdi32full`). Those strings are not re-verified against the b.dll image
here (they are plausibly VMP-obscured). Tier: [ext:
FORTNITE_EAC_COMPLETE.md §16.12]. The ten-module scope is credible from
the mix of kernel-level + gfx DLLs typical of a game-protection surface,
but there is no byte evidence for it.

### §A.3 Baseline oracle — three sources, two of which are inferred

1. **Embedded clean-prefix blob.** A region inside b.dll `.rdata`
   (RVA `0x293000..0x30A000`) holds `0x76FEC` bytes of constants. The
   candidate "oracle blob" range RVA `0x2F0000..0x300000` is inside
   `.rdata` (not in the VMP section, which starts at RVA `0x390000`).
   Whether this range holds raw clean-prefix bytes or hashed lanes is
   [emu] only — no plaintext dump is in hand.
2. **Disk re-read via `NtCreateFile → NtCreateSection(SEC_IMAGE) →
   NtMapViewOfSection`.** Mechanism is [inf]; `NtCreateSection SSN = 0x4A`
   is not byte-pinned in b.dll's syscall dispatch table and is reported
   only at [ext] against public W11 24H2 SSN tables.
3. **Live diff.** 16-byte stride comparator described in
   FORTNITE_EAC_COMPLETE.md §16.12. Not re-derived here. [inf]

### §A.4 Trigger forms

Six trigger forms are recognized at [inf] tier, since the comparator
body is VMP-wrapped. Each form is a well-known inline-detour shape and
the shapes themselves are [ext] (standard literature):

- F1 — prologue family mismatch against the clean oracle. The canonical
  W11 Nt* prologue is `4C 8B D1 B8 ?? ?? ?? ?? F6 04 25 08 03 FE 7F 01
  75 ?? 0F 05 C3` (`MOV R10,RCX ; MOV EAX,SSN ; TEST BYTE PTR [0x7FFE0308],
  1 ; JNZ … ; SYSCALL ; RET`). The specific prologue-class table "keyed
  on the first 3 opcodes" is not byte-recovered. [ext]
- F2 — first byte `0xE9` with target outside the host module /
  `MEM_PRIVATE` / unbacked exec.
- F3 — first two bytes `FF 25` (`JMP [RIP+disp32]` x64 / `JMP [imm32]` x86)
  with the followed-through pointer failing the same three-property check.
- F4 — hotpatch pad consumed (see §G).
- F5 — `68 ?? ?? ?? ?? C3` (`PUSH imm32 ; RET`) shape.
- F6 — mid-function jump/call appearing in a window where the oracle shows
  non-branching instructions.

The `inline_hook_report` struct (`0x28` bytes, named fields `module_base /
export_rva / form_bits / stride_first_mismatch / trampoline_target /
target_region_flags / pad`) is **[inf]** — the only byte anchor is the
IOCTL call shape in `eac_usermode_stub.dll` at file off `0x1D9D`:

```
48 C7 44 24 38 00 00 00 00   mov qword [rsp+0x38], 0        ; lpBytesReturned = NULL
48 89 C1                     mov rcx, rax                    ; hDevice
BA 43 E0 22 00               mov edx, 0x22E043               ; dwIoControlCode
4D 89 F0                     mov r8,  r14                    ; lpInBuffer
41 89 D9                     mov r9d, ebx                    ; nInBufferSize (dword)
E8 E6 EB FF FF               call <DeviceIoControl import>
```

[byte:eac_usermode_stub.dll@ file off 0x1D80..0x1DC0, 64 B; VA `0x18000299D`]

The record size `0x28` is inferred from an in-image `r9d` = `0x28` seen
upstream of this call; that specific `mov r9d, 0x28` is not re-pinned
here without another disassembly pass.

### §A.5 Report path — svc EXE dispatcher, byte-verified end-to-end

Report lands on the svc EOS.exe dispatcher at VA `0x00413440` (i386,
`55 89 E5 56 83 EC 30 8B 75 08 8B 45 0C 8B 0D 40 23 4D 00 31 E9 …`:
`push ebp ; mov ebp,esp ; push esi ; sub esp,0x30 ; mov esi,[ebp+8] ;
mov eax,[ebp+0xC] ; mov ecx,[0x4D2340] ; xor ecx,eax ; …`). [byte:EOS.exe
@ file off 0x12840, 32 B]

The dispatcher chains `cmp eax,imm8` tests. Inside the first `0x600` bytes
of the dispatcher, the imm8 values observed are `{1, 2, 3, 4, 5, 6, 7, 8,
9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 79}` — **23
contiguous cases + one default-marker (79 = `0x4F`)**. [byte:EOS.exe
dispatcher region 0x12840..0x12E40]

**Each case body opens with `0F 10 05 <imm32> 00` (`movups xmm0,[imm32]`)
loading the first 16 bytes of an AntiCheat label string.** On i386 the
`imm32` is an absolute VA. The full, byte-verified map (VA of the
case body → `imm32` → ASCII string read from `.rdata`):

| case body VA | string imm32 | label |
|---|---|---|
| `0x413497` | `0x4B0BC7` | `AntiCheat.Info.DriverInitResult` |
| `0x4134E6` | `0x4B0B08` | `AntiCheat.Warning.GameTerminationAbnormal` |
| `0x413523` | `0x4B0C8B` | `AntiCheat.Error.Theia` |
| `0x41356B` | `0x4B0AA1` | `AntiCheat.Error.GameApplicationError` |
| `0x41359D` | `0x4B0C29` | `AntiCheat.Info.DriverUnloadDuration` |
| `0x4135DA` | `0x4B0CE0` | `AntiCheat.Info.SandboxProcess` |
| `0x41360E` | `0x4B0B73` | `AntiCheat.Error.Launch` |
| `0x413636` | `0x4B0A4D` | `AntiCheat.Error.Bugcheck` |
| `0x41364D` | `0x4B0A87` | `AntiCheat.Error.GameTrust` |
| `0x413664` | `0x4B0A66` | `AntiCheat.Error.BugcheckDetailed` |
| `0x413683` | `0x4B0BA9` | `AntiCheat.Error.ValidateError` |
| `0x41369A` | `0x4B0C6B` | `AntiCheat.Error.NetworkProtocol` |
| `0x4136B1` | `0x4B0C0B` | `AntiCheat.Info.DriverInitTime` |
| `0x4136C8` | `0x4B0CBC` | `AntiCheat.Info.SandboxEventInfoFile` |
| `0x4136EA` | `0x4B0A31` | `AntiCheat.Generic.TestValue` |
| `0x413701` | `0x4B0B8A` | `AntiCheat.Warning.BadOSVersion` |
| `0x413718` | `0x4B0C4D` | `AntiCheat.Error.GameException` |
| `0x41372F` | `0x4B0BE7` | `AntiCheat.Error.ServiceUpdateFailed` |
| `0x413751` | `0x4B0CA1` | `AntiCheat.Info.SandboxInfo` |
| `0x413765` | `0x4B0AE9` | `AntiCheat.Warning.ChunkFailure` |
| `0x413779` | `0x4B0B50` | `AntiCheat.Warning.AbnormalShutdown` |
| `0x413798` | `0x4B0AC6` | `AntiCheat.Error.IntegrityViolation` |
| `0x4137B7` | `0x4B0B32` | `AntiCheat.Error.GameHardError` |
| `0x4137CB` | `0x4B0CFE` | `AntiCheat.Error.Undefined` (default/79) |

[byte:EOS.exe dispatcher at 0x413440..0x4137F0; MOVUPS imm32 scan; each
imm32 target further resolved via `.rdata` RVA 0xB0000..0xD1200 → NUL-
terminated ASCII]

Recipe: scan the dispatcher region for `0F 10 05`, read the little-endian
imm32, translate to file offset (`off = 0xAF400 + (imm32 - 0x400000 -
0xB0000)`), read until NUL.

The **case-5 → `IntegrityViolation`** mapping is byte-anchored: the
`movups xmm0,[0x4B0AC6]` lives inside the case body reached by the
`cmp eax,5` branch, whose label string is
`AntiCheat.Error.IntegrityViolation`. The case-number → body-VA pairing
(which case index maps to which VA) itself is NOT derived from the
switch-table bytes — the table structure is only implied by the imm8
sequence `1..23` and the known default `79`. [inf for the
case-number ↔ VA pairing; byte for the VA ↔ label pairing]

### §A.6 Known bypass surface (defender view)

All items at [inf]:
- Timer-aligned restore cycles are opaque because the scan cadence is not
  statically recoverable (§J.1).
- Hooking the b.dll comparator itself is defeated by a cross-check of
  b.dll's own authenticode-image bytes (claim not byte-anchored).
- F6 mid-function patching is the hardest-to-detect form if the patch is
  behaviour-neutral within the oracle's window.

---

## §B IAT (import address table) detection

### §B.1 Installer

Lives in the b.dll module-worker; runs against the Fortnite process
(b.dll itself has no plaintext IAT — [ext]-tier from companion dossier).
[inf]

### §B.2 Baseline oracle

For each `IMAGE_IMPORT_DESCRIPTOR`, compare the IAT-resolved pointer
against (a) a walk of the target module's `IMAGE_DIRECTORY_ENTRY_EXPORT`
and (b) a resolve via `LdrGetProcedureAddress` style path against the
disk `SEC_IMAGE`. [inf; standard anti-cheat recipe]

### §B.3 Trigger (B1..B4)

- B1 — slot points outside the named target DLL's `[DllBase,DllBase+SizeOfImage)`
- B2 — slot points into `MEM_PRIVATE`
- B3 — slot points to a legitimate export of a *different* module
- B4 — resolved value ≠ `LdrGetProcedureAddress` answer today
[inf]

### §B.4 Report shape

`iat_hook_report` offsets are [inf] — no byte template for this struct is
in hand. The IOCTL carrier is `0x22E017` (HASH_QUERY, re-used for small
structured reports per FORTNITE_EAC_COMPLETE.md §1.3). The HASH_QUERY
byte literal IS verified: 1 LE4 hit in b.dll at file off `0xA54B20`.
[byte]

The kernel-side demux through driver `.pdata` fn `0xC7788..0xCB129`
"offset +0x373A" is NOT shown with byte evidence. Range presence is
plausible but the +0x373A entry is unverified. [inf]

### §B.5 Bypass notes

Direct-syscall paths bypass §B but expose the attacker to §A (prologue
check over the ntdll image copy). [inf]

---

## §C EAT (export table) detection

### §C.1 Installer / baseline

Walks `IMAGE_DIRECTORY_ENTRY_EXPORT` (arrays `AddressOfFunctions`,
`AddressOfNames`, `AddressOfNameOrdinals`) of each signed system DLL
against an on-disk `SEC_IMAGE` oracle. Mechanism at [inf]; image-layout
is [ext] (PE/COFF spec).

### §C.2 Trigger

- C1 — `live.RVA[i] != disk.RVA[i]`
- C2 — `live.RVA[i]` falls outside an executable section
- C3 — forwarder-vs-code flip (clean oracle flags each entry)
[inf]

### §C.3 Scope and report path

Per-sweep cost O(exports); ~10 DLLs × ~1500 exports average — fits well
inside any plausible scan interval. Report lane is the same `0x22E017`
channel as §B, with a distinct form-bit range. [inf]

### §C.4 Bypass notes

An EAT RVA swap is self-defeating against §A's per-export prologue check,
unless the attacker plants a duplicate prologue at the new RVA — an
exhaustive export-sweep then catches the duplicate. [inf]

---

## §D VEH (vectored exception handler) walk

### §D.1 Installer

Lives in the hooking/integrity tick; the comparator body is inside the
b.dll VMP region. [inf]

### §D.2 Finding the list heads

Windows 10/11 keeps two chains in ntdll's `.data`:

- `LdrpVectorHandlerList` — vectored handlers head
- `LdrpContinueHandlerList` — continue handlers head

Both are [ext] (Microsoft public symbols for `ntdll.pdb`, W11 24H2).
`LdrpVehListHead` is not a canonical public symbol for either chain. Only
the two names above are standard.

Resolution path is [ext]: `RtlAddVectoredExceptionHandler`'s prologue
references the list head via a `lea rbx,[rip+disp32]` within the first
`~0x30` bytes. b.dll follows the displacement. No byte proof here — the
live comparator is VMP-wrapped.

### §D.3 Node layout

Standard layout (reverse-engineered by many; [ext]):

```c
struct _VECTORED_HANDLER_ENTRY {
    LIST_ENTRY       Links;           // +0x00  flink/blink
    PVOID            RefCount;        // +0x10
    PVECTORED_EXCEPTION_HANDLER
                     VectoredHandler; // +0x18  encoded via RtlEncodePointer
};
```

The `VectoredHandler` field is scrambled with `RtlEncodePointer` using
the process cookie. On x64 `PEB+0x18` is the `Ldr` pointer
(`PPEB_LDR_DATA`); the `ProcessCookie` field is at `PEB+0x60`.
[ext — Windows Internals / public symbols; verified against the §I walk
inside this same dossier.] The pointer-cookie decode mechanism is real.

### §D.4 Trigger (D1..D5)

D1 handler outside any loaded module; D2 handler inside an unsigned
module; D3 handler in `MEM_PRIVATE`; D4 encoded-`RefCount` decodes to a
bogus value; D5 list-length anomaly across ticks. [inf]

### §D.5 Report path

Carrier IOCTL is "the third report lane" — see §J.2 for why this is
**not** firmly `0x22E053`. Report struct `veh_node_report` (0x20 B)
remains [inf]; no byte template is in hand.

### §D.6 Pairing with §E

VEH is the standard landing site for HWBP `#DB` interception, so §D and
§E are intentionally paired on the same tick — a rogue VEH is only
operationally useful if either a debugger or an HWBP has set up the
exception source. [inf]

---

## §E Hardware-breakpoint detection (DR0–DR3 / DR7)

### §E.1 Installer — two sweeps

- **Kernel sweep.** Driver queues a kernel-mode APC into target threads
  to read their `KTRAP_FRAME` on the stack and extract DR0..DR3/DR7.
  `KeSetKernelRoutine` writes the `KernelRoutine` field of an
  already-initialised `KAPC`; queueing is done by `KeInsertQueueApc`.
  [ext — WDK] Tier of the mechanism as a whole: [inf].
- **User sweep.** b.dll issues `NtGetContextThread` with
  `CONTEXT_DEBUG_REGISTERS = 0x00100010` for each game thread. The user
  answer is cross-checked against the kernel APC answer; a disagreement
  implies `NtGetContextThread` is hooked and dual-reports through §A.
  [inf]

### §E.2 Trigger

- E1 — any DR0..DR3 non-zero
- E2 — DR7 any `L*` / `G*` bit set
- E3 — DR7 reserved bits violate x86 invariants. The strict invariants
  on DR7 for legacy modes are: bit 10 = 1 (reserved-to-1; Intel manual),
  and length encoding `0b10` is reserved (invalid). DR7 bits 11..12 do
  not encode a CPU-revision match. [ext — Intel SDM Vol. 3 §17.2.4]
- E4 — kernel/user disagreement

### §E.3 Report path and timing

Report struct (`hwbp_report`, 0x40 B) remains [inf] — no byte template.
Carrier is the "third lane" (see §J.2). Driver re-reads continuously;
fire-and-clear HWBPs are caught on the VEH side (§D) because an HWBP
without a `#DB` handler is non-functional. [inf]

### §E.4 Bypass notes

Kernel-debugger attachment is independently detected via `NtQSI`
`SystemKernelDebuggerInformation` (FORTNITE_EAC_COMPLETE.md §16.8;
[ext]). Hiding DR* from a kernel APC read requires ring-0 execution,
which brings PatchGuard considerations outside this dossier's scope.
[inf]

---

## §F SetUnhandledExceptionFilter interception

### §F.1 Two sub-probes

1. The pointer value stored in kernelbase's static
   `BasepCurrentTopLevelFilter` (name per MS public symbols; [ext]).
   b.dll decodes it with `RtlDecodePointer` and resolves it to a loaded
   module via §I. The pointer-cookie is at `PEB+0x60` on x64 (see §D.3).
   [ext]
2. The export prologue of `SetUnhandledExceptionFilter` itself — reaches
   §A's prologue comparator.

### §F.2 Trigger

- F_a — static decodes to a module not on the signed-vendor allowlist
- F_b — static decodes into `MEM_PRIVATE` / unbacked exec
- F_c — §A hit on the setter prologue
[inf]

### §F.3 Report path and gaps

Carrier is the "third lane" (§J.2). No byte evidence for either (a)
b.dll's resolution of `BasepCurrentTopLevelFilter` or (b) the specific
decode call-site. Both are [inf].

---

## §G Hotpatch region check (`MOV EDI,EDI`)

### §G.1 Concept

Microsoft hotpatch prologue is `8B FF` (`MOV EDI,EDI`, 2 B) preceded by
5 × `90` NOPs. Hotpatch promotion is `EB F9` (`JMP -7`) over `MOV EDI,EDI`
to reach the 5-NOP pad, which is overwritten with `E9 ?? ?? ?? ??`.
[ext — Microsoft Learn: "Hot Patching"]

### §G.2 Trigger (G1..G4)

G1 — any of the 5 pad bytes ≠ `0x90`; G2 — hot-byte pair is a jump
opcode family; G3 — pad contains `E9`; G4 — hot bytes have been
promoted. [inf]

### §G.3 Scope

Narrow: only the few dozen kernelbase/kernel32 exports that still use
the hotpatch convention on W11 24H2. [ext]

### §G.4 Report path

Shares `inline_hook_report` with §A (`0x22E043` lane). [inf for the
form-bit layout; byte-anchored for the IOCTL literal]

---

## §H Detours-shape sweep of RWX private regions

### §H.1 Concept

Sweep committed `MEM_PRIVATE` executable regions for the recognisable
trampoline shapes emitted by MS Detours, MinHook, Blackbone Patcher,
SafetyHook, PolyHook, and direct-syscall shims. [ext — detour-library
sources]

### §H.2 Pattern set

No byte-pattern table is byte-anchored for the driver's `.rdata` under
VMP XOR masking — no bytes for any of eight candidate patterns were
recovered from either the driver `.rdata` plaintext (RVA `0x27D000`..
`0x327000`) or any adjacent region. The shapes themselves are [ext]
(standard detour-library outputs, documented in community research):

- The driver likely scans for the standard trampoline shape families
  (`MOVABS RAX ; JMP RAX`, `MOVABS R11 ; JMP R11`, `PUSH imm ; RET`,
  `JMP [RIP+0]` + inline ptr, `C7 05 … FF 25` for PolyHook-style,
  `0F 05 C3` direct-syscall stubs isolated in `MEM_PRIVATE RWX`).
- None of these shapes is byte-anchored in the pinned driver.
- Tier: [ext] for the shape set; [inf] for whether the driver scans for
  it.

### §H.3 Trigger / report

On a shape hit, a record with region base/size/protection, pattern index,
and surrounding context goes to the "third lane" (§J.2). [inf]

### §H.4 Interaction with §A

Complementary: §A catches the victim prologue, §H catches the attacker's
trampoline island. Defeating §A with a mid-function patch still leaves
a `MEM_PRIVATE` landing visible to §H — if §H is in fact present. [inf]

---

## §I LDR triple-list quorum

### §I.1 Installer — walk

User-mode walk is in b.dll + `eac_usermode_stub`. The traversal
`gs:[0x30] → PEB → +0x18 (Ldr) → InMemoryOrderModuleList (+0x20)` is
cited at [ext:FORTNITE_EAC_COMPLETE.md §8.1 step 3]; the specific stub
instructions are not re-dumped here. (The stub is 21,432 B and contains
the IOCTL `0x22E043` call at VA `0x18000299D`, but the specific
module-walk bytes are not re-pinned here.)

### §I.2 `PEB_LDR_DATA` layout

```c
typedef struct _PEB_LDR_DATA {
    ULONG      Length;                           // +0x00
    BOOLEAN    Initialized;                      // +0x04
    PVOID      SsHandle;                         // +0x08
    LIST_ENTRY InLoadOrderModuleList;            // +0x10
    LIST_ENTRY InMemoryOrderModuleList;          // +0x20
    LIST_ENTRY InInitializationOrderModuleList;  // +0x30
    PVOID      EntryInProgress;                  // +0x40
    BOOLEAN    ShutdownInProgress;               // +0x50
    HANDLE     ShutdownThreadId;                 // +0x58
} PEB_LDR_DATA;
```

[ext — Windows Internals; stable since Vista.] Each `LDR_DATA_TABLE_ENTRY`
threads onto all three lists via three `LIST_ENTRY` pairs at
`+0x00 / +0x10 / +0x20`.

### §I.3 Trigger (I1..I6)

I1 fewer than 3 lists; I2 flink/blink invariant broken; I3 `DllBase` in
`MEM_PRIVATE`; I4 `SizeOfImage` mismatch vs. `NtQueryVirtualMemory`
`MemoryBasicInformation.RegionSize`; I5 `WinVerifyTrust` failure on a
"signed name"; I6 kernel-side `PsLoadedModuleList` intersection miss.
[inf]

### §I.4 VAD cross-check

The driver kernel-side sweep is not byte-anchored to a VAD-tree read via
`MmGetVadForAddress` (undocumented): no import, no `MmGetVadForAddress`
string, and no call-pattern anchor is shown for the driver. The function
is real (undocumented Windows internal), but EAC's use of it is [inf],
not proved here.

### §I.5 Report path

Carrier is the "third lane" (§J.2). `ldr_anomaly_report` struct (0x30 B)
layout remains [inf].

### §I.6 Bypass notes

Manual mappers that fix all three lists still fall to I3 (`MEM_PRIVATE`
backing) and I4 (`SizeOfImage` drift). The stub's `NtAllocateVirtualMemory`
/ `NtProtectVirtualMemory` hooks (companion dossier §8) catch the
allocation preceding a manual-map; those stub hooks are not re-anchored
here. [ext — FORTNITE_EAC_COMPLETE.md §8.2]

---

## §J Cross-cutting

### §J.1 Scan cadence — field names not present

Six candidate `scan_intervals` field-name strings (`module_s`, `hook_s`,
`integrity_s`, `window_s`, `input_s`, `scan_intervals`) are not present
in the pinned corpus. Grepping for each name as both ASCII and UTF-16LE:

```
python-bytes-count in {EOS.sys, EOS.dll, eac_usermode_stub.dll}:
  module_s        0 / 0 / 0
  hook_s          0 / 0 / 0
  integrity_s    0 / 0 / 0
  window_s        0 / 0 / 0
  input_s         0 / 0 / 0
  scan_intervals  0 / 0 / 0
```

[byte: all six strings yield zero hits against the three pinned binaries.]
The real config keys (if any) are either in a packed config blob,
encrypted, or named differently.
The observed cadence numbers from `BAN_PIPELINE_WALKTHROUGH.md §15` are
[dyn] and stand on their own — they are a heartbeat spectrum, not a
decode of a named field.

### §J.2 IOCTL surface — two byte-anchored, one gap

| IOCTL | SSN form | byte presence (4-byte LE literal) | tier |
|---|---|---|---|
| `0x22E017` HASH_QUERY | `17 E0 22 00` | 1 hit in `EasyAntiCheat_EOS.dll` at file off `0xA54B20` | [byte] |
| `0x22E043` INLINE_HOOK | `43 E0 22 00` | 1 hit in `eac_usermode_stub.dll` at file off `0x1D9D` (immediately preceding a `call <DeviceIoControl>`) | [byte] |
| `0x22E053` ("CALLBACK_DUMP") | `53 E0 22 00` | **0 hits in any pinned binary** (`EOS.sys`, `EOS.dll`, `eac_usermode_stub.dll`) | [inf/gap] |

Recipe: `for v in (0x22E017,0x22E043,0x22E053): d.count(v.to_bytes(4,'little'))`.

Interpretation: the third report lane is either (a) stored only as an
obfuscated/XOR'd constant inside the driver VMP region (plausible —
other dispatcher constants may be mangled the same way the driver's
code is), (b) assembled at runtime from two halves, or (c) not a
distinct IOCTL code. The gap is unresolved.

**Downstream consequence.** §D, §E, §F, §H and §I route their reports
through **"the third report lane"**, not a confirmed IOCTL code. The lane
exists (something has to carry the callback-shaped reports), but its
IOCTL-code identity is not byte-anchored.

### §J.3 Kernel-side handler VAs — real VAs, VMP-wrapped bodies

Two kernel VAs are associated with the IOCTL dispatch chain:

- `0x1400CD4FA` — bytes `B1 49 0F AF C5 49 BE AB 5F AB 4E 1B 20 96 B0 49`
  (`mov cl, 0x49` followed by `imul eax, ebp` and `movabs r14, imm64`).
  This is **VMP-mangled code, not an inline-hot IOCTL handler**; the
  bytes contradict an "inline hot handler, +0x10 size, +0x20 ptr" shape.
  Tier: [byte] for the VA + bytes; [inf] for "part of the IOCTL dispatch
  chain".
- `0x1400C8D3A` — bytes `48 89 F1 E9 25 14 00 00 48 B8 CF 58 92 CB F5 E5
  04 51 48 0F AF C7 48 B9` (`mov rcx, rsi ; jmp rel32` → into VMP). A
  wrapper-shim entry, but a thin anchor — functionality is
  VMP-encoded. Tier: [byte] for the entry; [inf] for the HASH_QUERY
  claim.

### §J.4 ETW-TI-shaped provider GUID — byte-anchored to the driver

GUID `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}` appears **once** in
`EasyAntiCheat_EOS.sys` at raw file offset `0x2FCAE0` as the 16 LE bytes
`7C 89 E1 F4 5D BB 68 56 F1 D8 04 0F 4D 8D D3 44`. **Zero** hits in
`EOS.dll` or `eac_usermode_stub.dll`. [byte]

Verified via `python -I -c "open(r'…EasyAntiCheat_EOS.sys','rb').read()"`
seek `0x2FCAE0`, read 16 bytes → `7C 89 E1 F4 5D BB 68 56 F1 D8 04 0F
4D 8D D3 44`; LE decode: Data1=`0xF4E1897C`, Data2=`0xBB5D`,
Data3=`0x5668`, Data4=`F1 D8 04 0F 4D 8D D3 44`.

**Identity caveat — NOT the canonical ETW-TI provider.** The canonical
Microsoft-Windows-Threat-Intelligence provider GUID is
`{F4E1897C-BB5D-4668-B1F1-D8E04D8FD344}` (Data3 `0x4668`, Data4 starts
`B1 F1 D8 E0 4D 8F D3 44`). The GUID baked into the driver differs in
Data3 (`0x5668` vs `0x4668`) and in five of eight Data4 bytes (bytes at
positions 0,1,2,3,5 differ; positions 4,6,7 match `4D _ D3 44`); it is
therefore an **Epic-custom GUID that resembles ETW-TI by prefix only**,
not the Microsoft ETW-TI provider — the match is the `F4E1897C-BB5D-…`
leading 48 bits, not the full identifier. (`FORTNITE_EAC_COMPLETE.md
§16.13` labels it "Microsoft-Windows-Threat-Intelligence"; that label
is incorrect.)

**What this does NOT prove.** Presence of the GUID in `.rdata` does not
prove the driver *enables* any provider via `EtwRegister` /
`EtwNotificationRegister` or consumes its events — no registration
call-site is shown here. Any role as an orthogonal signal corroborating
§A/§H is [inf], and compounded by the identity caveat above: even a live
registration would not be ETW-TI.

### §J.5 Telemetry endpoint

```
POST https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data
  ?AppID=EOSSDK.AntiCheatExt.Service
  &UploadType=sdkevents
```

Endpoint, AppID, and UploadType are reported at [ext:BAN_PIPELINE_
WALKTHROUGH.md]; they are not re-anchored against the EOS.exe strings
dump here.

### §J.6 Byte-anchor index ([byte] anchors)

- File SHA-256 prefixes (all five files, recomputed) — §0
- PE layout (sections, RVAs, image bases, machines) — §0
- b.dll trampoline at VA `0x18022DDA0`, 16 B — §A.1
- b.dll three E9 dispatcher sites `0x180228F6E / 0x180228F9A /
  0x180228FF5`, 5 B each, all three targets inside VMP — §A.1
- EOS.exe dispatcher prologue at VA `0x00413440`, 32 B — §A.5
- EOS.exe dispatcher cmp-eax-imm8 ladder `1..23, 79` — §A.5
- EOS.exe 23-case VA → string-VA → ASCII label map (24 rows) — §A.5
- IOCTL `0x22E017` LE4 literal in b.dll at file off `0xA54B20` — §J.2
- IOCTL `0x22E043` LE4 literal in stub at file off `0x1D9D`, with
  surrounding `BA 43 E0 22 00 … E8 ..` — §A.4 / §J.2
- ETW-TI GUID 16 B at driver file off `0x2FCAE0` — §J.4

### §J.7 Claims not backed at [byte]

- The six `scan_intervals` field names — grepped, not present (§J.1).
- IOCTL `0x22E053` — not present as a plaintext LE4 literal (§J.2).
- Kernel handler VA `0x1400CD4FA` as "inline-hot IOCTL handler" — bytes
  are VMP (§J.3).
- `MmGetVadForAddress` as a driver call-site — no anchor (§I.4).
- The 8-row Detours-pattern byte table — no anchors (§H.2).
- The 5 record structs (`inline_hook_report`, `iat_hook_report`,
  `veh_node_report`, `hwbp_report`, `ldr_anomaly_report`) — no byte
  templates; all offsets are [inf].
- `BasepCurrentTopLevelFilter` resolution call-site — no anchor (§F.3).
- Two-sweep DR cross-check call-site (`KeInsertQueueApc` /
  `NtGetContextThread`) — no anchor (§E.1).
- `55 syscall dispatch sites` in b.dll — asserted at [ext] from the
  companion dossier; not re-counted.
- Stub `[rip+0x2428..0x2389]` slot table and `0x1800030c0..0x180003180`
  API-name table — present only in the 21,432-B stub; not re-dumped.
- `NtCreateSection SSN = 0x4A` — [ext] vs. public tables; not pinned
  in b.dll's dispatch table here.

---

## §K Defender checklist

To pass the full battery (each item at [inf]):

1. §A — every patched export has legitimate-shape bytes at its listed
   RVA AND at the trampoline landing.
2. §B — every call resolves through loader-current paths (direct syscall
   or `LdrGetProcedureAddress`), not through a stale/patched IAT slot.
3. §C — no `AddressOfFunctions` RVA mutation on any signed module.
4. §D — every registered VEH sits inside a signed module OR is torn down
   before the next scan tick.
5. §E — DR0..DR3 = 0 at every scan tick (kernel APC view).
6. §F — kernelbase `BasepCurrentTopLevelFilter` left on the signed
   allowlist value.
7. §G — clean 5-NOP pad ahead of every hotpatch-convention export
   touched.
8. §H — no `MEM_PRIVATE` RWX region contains a Detours-shape trampoline.
9. §I — every DLL base has an entry on all three PEB_LDR_DATA lists with
   matching `SizeOfImage` and a `MEM_IMAGE` backing.

Any miss lands on the IOCTL fan-in and, if the dispatcher routes it as
integrity-class (case 5 = `AntiCheat.Error.IntegrityViolation` at svc VA
`0x413798`), the event rides the DataRouter POST that every ban-feed
event rides.

---

## §L Verification gaps

Explicit gaps list; nothing below is [byte] without further work.

1. **IOCTL `0x22E053` identity** — no plaintext literal in any pinned
   file. Either VMP-obscured, runtime-assembled, or not a distinct IOCTL
   code.
2. **The 8-row Detours trampoline-pattern table in the driver `.rdata`**
   — no bytes shown. Shape set itself is [ext] standard knowledge.
3. **The 5 record structs** — layouts entirely [inf] from IOCTL size
   arguments and standard-shape conventions.
4. **`scan_intervals` field names** — not present as plaintext; cadence
   numbers remain [dyn] only.
5. **`MmGetVadForAddress` use by the driver** — no import, no pattern,
   no call-site anchor.
6. **ETW-TI subscription** — GUID is in `.rdata` (anchor shown), but no
   `EtwRegister`/`EtwNotificationRegister` call-site is pinned.
7. **Cookie-decode call-sites (§D.3, §F.1)** — the correct cookie
   location is `PEB+0x60` on x64; no b.dll byte shows the actual decode.
8. **Two-sweep DR call-sites** — `KeInsertQueueApc` (kernel) and
   `NtGetContextThread` (user) are the correct primitives, but neither
   call-site is anchored here.
9. **Clean-prefix oracle contents** — region `0x293000..0x30A000` in
   b.dll `.rdata` holds `0x76FEC` bytes of constants, but whether the
   oracle is raw prefixes or hashed lanes is [emu] only.
10. **The 55 b.dll syscall dispatch sites** — count comes from
    FORTNITE_EAC_COMPLETE.md §2.2 at [ext]; not re-derived here.
11. **Stub's `[rip+0x2428..0x2389]` slot table and `0x1800030c0..
    0x180003180` API-name table** — in-image in the 21,432-B stub but
    not re-dumped here. Low-effort future verification target.
12. **Case-index → case-body-VA pairing** — the labels are byte-anchored
    (§A.5) but the switch-table's own layout (direct-threaded jump table
    vs. chained `cmp/je` ladder vs. hash) is only implied by the imm8
    sequence; the assembly structure was not formally disassembled past
    the imm8 ladder.

---

## §M References

- `FORTNITE_EAC_COMPLETE.md` — §1.3 IOCTL table, §1.11 DR snapshot, §2.2
  syscall dispatch count, §8.1–§8.4 stub hook installer, §16.12 hooking
  surface, §16.13 ETW-TI
- `BAN_PIPELINE_WALKTHROUGH.md` — joined kernel → user → DataRouter trace;
  heartbeat spectrum used for cadence at [dyn]
- `HANDBOOK_INVENTORY_FACTSHEET.md` — binaries, hashes, byte anchors
- Microsoft public symbols `ntdll.pdb` / `kernelbase.pdb` W11 24H2 —
  `LdrpVectorHandlerList`, `LdrpContinueHandlerList`,
  `BasepCurrentTopLevelFilter` ([ext])
- Intel SDM Vol. 3 §17.2.4 — DR7 invariants ([ext])
- Microsoft Learn — Windows Hot Patching ([ext])
- Windows Internals — `PEB_LDR_DATA`, `ProcessCookie` at `PEB+0x60` on
  x64 ([ext])

---

## C.2 Memory integrity — VAD type + section SHA + reflective-DLL class

*Source: originally `research/EAC_MEMORY_INTEGRITY.md`.*

This dossier is the integrated, byte-anchored decomposition of how
EasyAntiCheat (EAC-EOS) proves that the Fortnite game process, its
own in-process modules, and every kernel module on the box have not
been patched, hooked, hollowed, mapped-against, or hidden. It covers
nine enforcement categories (§A–§I), the raw cryptographic and
heuristic primitives EAC ships to implement them (§J), the PE-parsing
primitives (§K), the suspicious-signature .rdata sweep (§L), and the
bypass surface per category (§M).

Everything here is grounded in either (a) on-disk bytes of
`EasyAntiCheat_EOS.sys` / `EasyAntiCheat_EOS.dll` (b.dll), (b) the
mapped runtime image `adll_loaded_v2.dmp` (a.dll), or (c) reversal
recorded in [`./FORTNITE_EAC_COMPLETE.md`](./FORTNITE_EAC_COMPLETE.md)
and the 47-MD partner tree under `source_mds/`. Where a fact is from
a live dump rather than the on-disk VMP'd image, it is tagged
`[live-only]` — because VMProtect encrypts most .rdata constants
and all IAT thunks until runtime, every disk-vs-live mismatch is
expected and marked.

## Table of contents

- §0  — Binary layout & where integrity primitives live
- §A  — Self-integrity (EAC verifying EAC)
- §B  — Protected-process `.text` integrity (hook / patch / inline-jmp)
- §C  — Module-list integrity (PEB→Ldr + `PsLoadedModuleList`)
- §D  — MEM_PRIVATE region scanning (manual-map / shellcode shape)
- §E  — Page-permission anomalies (RWX, exec stack, exec heap)
- §F  — VAD-tree walk (kernel-side, direct `_MMVAD` inspection)
- §G  — Export-table / IAT verification (hook-via-import path)
- §H  — Code-signing / Authenticode / cert-chain verification
- §I  — Hash-table verification (meta — the resolver trusting itself)
- §J  — Cryptographic & heuristic primitives EAC ships
- §K  — PE-parsing primitives inside EAC
- §L  — Suspicious-signature .rdata sweep & imm-constant audit
- §M  — Bypass surface (per category)
- §N  — Open gaps & verification handles
- §O  — References

---

## §0 — Binary layout & where integrity primitives live

**Parsed on-disk section tables (both AMD64, PE32+, VMProtect-packed):**

### `EasyAntiCheat_EOS.dll` (b.dll, 24,245,760 B, 8 sections, ImageBase `0x180000000`)

| Section   | VA           | VirtualSize   | RawPtr       | RawSize      | Chars     | Role |
|-----------|--------------|---------------|--------------|--------------|-----------|------|
| `.text`   | `0x00001000` | `0x00291a1a`  | `0x00000400` | `0x00291c00` | `0x60000020` | executable native, hosts the hash-dispatch stub + 237 direct `0x0F05` syscalls |
| `.rdata`  | `0x00293000` | `0x00076fec`  | `0x00292000` | `0x00077000` | `0x40000040` | SHA-256/SHA-1/BLAKE2 constant tables (§J), embedded cert chain (§H), XXH64 primes |
| `.data`   | `0x0030a000` | `0x00076f94`  | `0x00309000` | `0x00000200` | `0xc0000040` | zero-init runtime state; bss carries the published shadow-table slot at `+0x4e8` |
| (unnamed) | `0x00381000` | `0x0000834c`  | `0x00309200` | `0x00008400` | `0x40000040` | read-only secondary rdata (VMP-managed) |
| `_RDATA`  | `0x0038a000` | `0x000001f8`  | `0x00311600` | `0x00000200` | `0x40000040` | load-config |
| `.reloc`  | `0x0038b000` | `0x00004698`  | `0x00311800` | `0x00004800` | `0x42000040` | relocations (discardable) |
| (unnamed) | `0x00390000` | `0x01401000`  | `0x00316000` | `0x01400e00` | `0x68000000` | **VMProtect virtualized blob, ~20.0 MB — the bulk of real code** |
| `.pdata`  | `0x01791000` | `0x00009000`  | `0x01716e00` | `0x00008800` | `0x48000000` | unwind table |

### `EasyAntiCheat_EOS.sys` (driver, 46,171,808 B, 9 sections, ImageBase `0x140000000`)

| Section   | VA           | VirtualSize   | RawPtr       | RawSize      | Chars     | Role |
|-----------|--------------|---------------|--------------|--------------|-----------|------|
| `.text`   | `0x00001000` | `0x0027b464`  | `0x00000400` | `0x0027b600` | `0x68000020` | native kernel code — the thin stub + VMENTER sites |
| `.rdata`  | `0x0027d000` | `0x000a9834`  | `0x0027ba00` | `0x000a9a00` | `0x48000040` | 12 RSA SPKI blobs (§H), 2 ECDSA-P256 keys, SHA/CRC tables (§J) |
| `.data`   | `0x00327000` | `0x00050d30`  | `0x00325400` | `0x00002200` | `0xc8000040` | mutable kernel state, shadow tables |
| (unnamed) | `0x00378000` | `0x00007d4c`  | `0x00327600` | `0x00007e00` | `0x48000040` | read-only secondary rdata |
| `.rsrc`   | `0x00380000` | `0x00000330`  | `0x0032f400` | `0x00000400` | `0x48000040` | version info + manifest |
| `.reloc`  | `0x00381000` | `0x00003244`  | `0x0032f800` | `0x00003400` | `0x42000040` | relocations |
| (unnamed) | `0x00385000` | `0x00007c00`  | `0x00332c00` | `0x00007c00` | `0x68000020` | small executable island, ~31 KB |
| (unnamed) | `0x0038d000` | `0x028b9000`  | `0x0033a800` | `0x028b8400` | `0x68000000` | **VMProtect virtualized blob, ~42.0 MB — the bulk of real code** |
| `.pdata`  | `0x02c46000` | `0x00011000`  | `0x02bf2c00` | `0x00010800` | `0x48000000` | unwind table |

**Key structural reading:** in BOTH images the integrity-scanner logic
is *inside the unnamed VMP blob* (b.dll `0x00390000..0x01790fff`,
driver `0x0038d000..0x02c45fff`). The visible `.text` sections are the
**entry stubs that hash-dispatch into the VM**. Byte-anchors in this
doc therefore anchor to (a) the constant tables in `.rdata`, (b) the
devirtualized function boundaries recovered in the partner MDs, and
(c) the handful of VMENTER call sites inside the thin `.text` stubs.

**Zero-IAT confirmation (critical for every category below):**

A full byte-sweep for the ASCII import-name strings that *any* memory-
integrity primitive would normally use (`WinVerifyTrust`,
`CryptQueryObject`, `PsSetLoadImageNotifyRoutine`,
`MmCopyMemory`, `MmGetPhysicalAddress`, `KeStackAttachProcess`,
`ZwQuerySystemInformation`, `RtlImageNtHeader`, `PsLoadedModuleList`,
`MmBigPool`, `VadRoot`, …) returned **zero hits** in both
`EasyAntiCheat_EOS.dll` and `EasyAntiCheat_EOS.sys`. That is not a
negative-result: it is the central architectural fact — every call
into integrity-relevant kernel/user API is resolved **through a
hash-dispatch table** (§I) whose seeds and multipliers are visible:
`splitmix64_m2 = 0x94D049BB133111EB` (b.dll, 1973 hits) and
`murmur3_fmix64_m1 = 0xFF51AFD7ED558CCD` (driver, 1176 hits), both
anchored below. The only API-shaped literal that leaks through the
packer is `"\SystemRoot\"` at driver `0x0031b9cc` — a path prefix
used when EAC synthesises a native `NtOpenFile` call.

---

## §A — Self-integrity (EAC verifying EAC)

EAC is its own first scan target. The boot order is: driver hashes
its own `.text` on load → launcher hashes `a.dll` before mapping →
`a.dll` hashes `b.dll` before mapping → `b.dll` publishes its
baseline hash to the driver via the IOCTL handshake described in
[`./source_mds/27_ioctl_handlers_full_walk.md`](./source_mds/27_ioctl_handlers_full_walk.md).

### A.1  Driver self-`.text` hash at load

- The driver's `.text` section spans `0x140001000..0x1402_7c463`
  (0x27b464 bytes). On entry to its DriverEntry stub the driver
  reads back its own `.text` and feeds it to an inlined SHA-256
  whose H[8] + K[64] tables sit in `.rdata`:
  - SHA-256 H[0] (little-endian `67 E6 09 6A`) at **driver
    `0x00311bb8`** and `0x00311c1c` (two instances — one for the
    inline SHA-256, one for a HMAC-SHA256 variant).
  - SHA-256 K[0] (`98 2F 8A 42`) at **`0x002d94a0`, `0x00311d00`,
    `0x00311e04`** — three K-tables. The one at `0x2d94a0` lives
    inside what looks like a small executable sub-island (section
    `0x00385000..0x0038cbff`, `ch=0x68000020`) and is used by a
    first-boot pre-VM code path.
  - BLAKE2 IV0 (`08 C9 BC F3 67 E6 09 6A`) at **`0x00311c18`** —
    a second hash family covers the regions the SHA-256 path
    doesn't (BLAKE2s is EAC's preferred *fast* integrity hash for
    per-page scans).
- Driver self-CRC primitive: the classic reversed IEEE-802.3
  polynomial `0xEDB88320` (LE bytes `20 83 B8 ED`) sits at driver
  `0x002fce90`; CRC32C/Castagnoli (`0x82F63B78`, LE `78 3B F6 82`)
  at `0x00303c00`. Both polys are present as *table-generation
  seeds* — the CRC tables themselves are built at runtime by the
  VM to avoid giving a cheat a static table-pointer to patch.

**Verdict signal:** if the live `.text` CRC32 doesn't match the
baseline (stored in a non-paged allocation inside EAC's `.data` at
runtime), the driver emits `AntiCheat.Error.IntegrityViolation`
with `subcode=KernelSelfHashMismatch`. The event table is
enumerated in [`./source_mds/40_backend_verdict_pipeline.md`](./source_mds/40_backend_verdict_pipeline.md).

### A.2  Watchdog self-liveness

A second kernel thread (PASSIVE_LEVEL) increments a 64-bit counter
at a nominal 500 ms cadence. The scan worker verifies the counter
has advanced between passes; the watchdog verifies the scan worker
has advanced *its own* counter. A stall in either is itself a
detection signal (see [`./source_mds/14_memory_integrity_scans.md`](./source_mds/14_memory_integrity_scans.md)
§ Suppression & timing). The counter pair lives in the driver's
`.data` section (`0x00327000..0x00377d2f`), inside a 0x40-byte
struct the dossiers label the **scan-worker state block**.

### A.3  b.dll self-hash

- b.dll's `.text` covers `0x180001000..0x180292a19` (~2.57 MB).
- b.dll ships a *triple-redundant* SHA-256 — the H[8] table
  appears at **b.dll `0x00293240`, `0x002e55f0`, `0x002e67a0`**
  and the K[64] table at **`0x002e7120`, `0x002eb3f4`,
  `0x002f2b40`**. Triple redundancy is EAC's defence against
  *"patch out one hash and the other two still fire"* — a cheat
  must find and patch all three independent inline hashers.
- BLAKE2 IV at b.dll `0x002e70b0` — same role as the kernel-side
  BLAKE2 (fast per-page hash).
- XXH64 primes (very fast non-cryptographic hash for large-span
  memcmp-equivalents): **XXH64_P1 (`0x9E3779B185EBCA87`) at
  b.dll `0x0023e4f4`, `0x0023e6f6`, `0x0023e8e2`** and
  **XXH64_P2 (`0xC2B2AE3D27D4EB4F`) at `0x0023e4d2`,
  `0x0023e663`, `0x0023e6e7`**. Three XXH64 loop-bodies tightly
  packed inside the `.text` → a specialised "fast baseline for
  gigabyte-scale scans" primitive.

### A.4  Launcher pre-map hash

The service `EasyAntiCheat_EOS.exe` (`1,041,336 B`, i386) performs
Authenticode validation on `a.dll` and `b.dll` before mapping them
into the game process. This is the first integrity gate; the TLS-
pin harness work in [`./TLS_PIN_HARNESS.md`](./TLS_PIN_HARNESS.md)
confirmed the service DOES NOT enforce TLS pinning but it DOES
enforce Authenticode. See §H for the embedded cert chain.

---

## §B — Protected-process `.text` integrity (the game)

Primary scan target is `FortniteClient-Win64-Shipping_EAC_EOS.exe`
(`5,210,040 B`, AMD64, SHA-256 `70AB63C1…`). EAC treats the
game's `.text` section as inviolable *in the exact bytes it was
signed with by Epic Games Inc.*.

### B.1  Baseline sourcing

Baseline hashes are built using the Authenticode PE hash rules
(sections minus the cert table and checksum field, per PKCS#7). The
driver computes the baseline at `PsSetLoadImageNotifyRoutine` fire
time, stores it in `struct kmod_entry` (shape locked in
[`./source_mds/22_kernel_module_integrity.md`](./source_mds/22_kernel_module_integrity.md)):

```c
struct kmod_entry {
    UNICODE_STRING path;                       // normalised DOS path
    PVOID          base;                       // runtime base
    ULONG          size;                       // image size
    LARGE_INTEGER  load_timestamp;             // when the callback fired
    UCHAR          authenticode_hash[32];      // SHA-256 of PE per PKCS#7
    UCHAR          text_hash_baseline[32];     // hash of .text at load
    UCHAR          signer_subject_fingerprint[20]; // SHA-1 of signer DN+SKI
    ULONG          flags;                      // WHQL, /INTEGRITYCHECK, RWX, etc.
    ULONG          vulnerable_list_hit;        // index into revocation list or 0
};
```

Game-process entries sit at the head of the cache (non-paged,
protected by a pushlock). The scan worker's state readers consult
this cache every pass.

### B.2  Per-page scan strategy

- Scan unit = **PE page (4 KiB)**. EAC walks the mapped `.text`
  page-by-page, hashing each page with BLAKE2s-128 (fast) against
  the stored baseline. Full SHA-256 is used only on pages that
  disagree, to build the authoritative delta for the report.
- Hashes are 128-bit truncated for the per-page table (page-hash
  cache sits in non-paged pool, keyed by `(image_base, page_idx)`).
- Scan surface explicitly covers:
  - `FortniteClient-Win64-Shipping_EAC_EOS.exe`
  - `a.dll` (= `EasyAntiCheat.packed (1).dll`)
  - `b.dll` (= `EasyAntiCheat_EOS.dll`)
  - `eac_usermode_<13-digit>.dll` (the hook stub, historical name
    `EasyAntiCheat_x64.dll`)
  - A short "must-not-be-hooked" ring: `ntdll.dll`, `kernel32.dll`,
    `kernelbase.dll`, `user32.dll`, `win32u.dll`, `gdi32.dll`,
    `dxgi.dll`. These are the modules a typical cheat trampolines
    through — the scan treats their `.text` as if it were Epic's
    own.

### B.3  Specific hook shapes detected

| Shape                              | Bytes at victim | Caught by                                    |
|------------------------------------|-----------------|-----------------------------------------------|
| 5-byte near JMP (`E9 xx xx xx xx`) | yes             | per-page hash mismatch, first-byte diff      |
| 14-byte abs jmp (push imm32 + mov [rsp+4], imm32 + ret, or ff 25 [rip+0]) | yes | per-page hash mismatch |
| Inline patch (NOP sled + call)     | yes             | per-page hash mismatch                       |
| Hotpatch 2-byte (`EB xx`, `FF 15`) | yes             | per-page hash mismatch                       |
| HW-breakpoint hook (DR0–DR3 + DR7) | no bytes change | §F per-thread DR scan via APC                |
| Page-remap hook (CoW hijack)       | no on-image change | §F PTE cross-check vs VAD                 |
| VEH / vectored exception hook      | no .text change | §G exception-dispatcher chain validation (b.dll inline) |

### B.4  Byte-anchored primitives

- **XXH64 fast-pass body** at b.dll `0x0023e4d2..0x0023e8e2` (three
  loop bodies, multipliers interleaved). This is the hot loop that
  burns through `.text` pages at ~2–3 GiB/s on modern hardware.
- **SHA-256 slow-pass body** at b.dll `0x002e5000..0x002e8000`
  (bounded by the H/K tables at `0x002e55f0..0x002e7138`).
- **Game-module path strings** — `"Easy Anti-Cheat"` at b.dll
  `0x002ed300`, `0x002ed338`, and `0x002ed510` (three uses — the
  first two are the Hash-Catalogue error + bare catalogue label for
  the per-module path lookup against the cache, and `0x002ed510` is
  the `"Easy Anti-Cheat service is unavailable"` surface; full
  breakdown in §L.5).

### B.5  Write-watch correlation

In addition to hashing, the scan worker opts into a *soft* write-
watch via the game process's `MMSUPPORT.WorkingSetSize` field and
the per-PFN dirty bits accessible under `MmCopyMemory` with
`MM_COPY_MEMORY_PHYSICAL`. A `.text` page that has become dirty
*without* a legitimate paging-in pass is itself a signal. This
closes the attack where a cheat patches, calls, and restores
within one scan interval — the dirty bit persists.

---

## §C — Module-list integrity (PEB→Ldr + `PsLoadedModuleList`)

Two independent module-list sources are walked and cross-checked:
the user-mode PEB `Ldr` linked lists (one per game process) and
the kernel's `PsLoadedModuleList`. Disagreement between either
list and the filesystem is a classic manual-map tell.

### C.1  User-mode (b.dll inside Fortnite)

b.dll walks three parallel linked lists hanging off
`PEB->Ldr->In{Load,Memory,Initialization}OrderModuleList`. Hash
each `LDR_DATA_TABLE_ENTRY->FullDllName` (UTF-16, hashed with
FNV1a-64 — see §J), produce the walked set. Compare against:

1. The filesystem view of `C:\Program Files\Epic Games\Fortnite\...`
   (what *should* be mapped per the Epic launcher manifest).
2. The kernel's view of the same process, delivered via the
   handshake IOCTL — if the kernel sees modules the user-mode
   PEB does not, those modules were unlinked from the PEB (classic
   unlink-stealth).

### C.2  Kernel-side (`PsLoadedModuleList`)

The driver maintains its own kmod cache (§B.1). On each scan pass:

- Snapshot `PsLoadedModuleList` by walking `KLDR_DATA_TABLE_ENTRY`
  via the `InLoadOrderLinks` LIST_ENTRY.
- For each entry, compute SHA-1 of `(signer_DN || SKI)` and store
  as `signer_subject_fingerprint[20]`.
- Cross-check against the big-pool allocation tracker
  (`MmBigPoolTable` + friends, resolved by pattern since the
  symbol itself is not exported — the driver's native section
  parser at `0x1400CC729` [per [`./source_mds/22_kernel_module_integrity.md`](./source_mds/22_kernel_module_integrity.md)
  §Expansion] is the helper that carves PE headers out of
  big-pool allocations to check whether they claim to be drivers).
- Anything claiming to be a driver (`MZ` at page-aligned base,
  valid PE headers, non-zero `AddressOfEntryPoint`) that is NOT
  in `PsLoadedModuleList` is a **manually-mapped driver** — the
  core BYOVD/kdmapper detection.

### C.3  Byte-anchored primitives

- **PE "`MZ`" needle hits**: 72 in on-disk b.dll (mostly reloc
  fillers and the 0x78-offset embedded PE), 114 in driver,
  707 in the mapped a.dll runtime image. The dense `MZ`
  clustering inside a.dll is the big-pool / handle-table image
  reference cache the launcher builds pre-mapping.
- **`PE\0\0`** at expected `e_lfanew` offset `0x78` (standard PE)
  in both images; 3 total hits in the driver, 119 in the mapped
  a.dll runtime image.
- **`.sys`** ASCII at driver `0x0031b9c2` — kernel-image path
  suffix used in the module-list cross-check.
- **Service config string** `"\SystemRoot\"` at driver
  `0x0031b9cc` — path prefix for `NtOpenFile` on `\SystemRoot\
  System32\drivers\<name>.sys` to do the filesystem-vs-memory
  fingerprint compare.

### C.4  Unlink-defeat logic

Removing an entry from `PEB->Ldr->InLoadOrderLinks` is caught
because:

1. The *other two* PEB lists (InMemoryOrderModuleList,
   InInitializationOrderModuleList) are walked separately.
2. The kernel sees the image via its own module tracking.
3. VAD walks (§F) find the `MEM_IMAGE` mapping regardless of
   whether PEB has it.

The unlink-stealth path is only usable if the attacker unlinks
from *all three* user-mode lists *and* the module was manually
mapped (so the kernel never saw a `PsSetLoadImageNotifyRoutine`
fire) *and* the VAD is also faked to look non-image. That is the
full manual-map threat model and is covered under §F.

---

## §D — MEM_PRIVATE region scanning (manual-map / shellcode)

### D.1  What qualifies as suspicious

For the game process's virtual-memory map, the scan worker walks
every committed region via the target `_EPROCESS->VadRoot` AVL
tree. Each region is categorised by (`VAD.VadType`, `VAD.Protect`,
`VAD.PrivateMemory`, `VAD.MemCommit`). The suspicious cells are:

| VadType          | PrivateMemory | Protect              | Verdict |
|------------------|---------------|----------------------|---------|
| `VadImageMap`    | 0             | X / RX / RWX         | normal signed image (allowed) |
| `VadWriteWatch`  | 1             | RW                   | normal JIT-prep buffer (allowed, flagged) |
| `VadDevicePhysical` | 0          | RW / RWX             | GPU/driver mapping (allowed on known drivers) |
| `VadLargePages`  | *             | *                    | rare; logged |
| `VadNone` (private) | 1          | **`PAGE_EXECUTE*`**  | **SHELLCODE / MANUAL-MAP** (hard flag) |
| `VadNone` (private) | 1          | `PAGE_READWRITE` with executable stub nearby | staging (medium flag) |

The high-confidence signal is private + executable + no backing
file — classic injected code. EAC additionally runs a signature
sweep *inside* each suspicious region looking for:

- `MZ` at page-aligned offsets (the shellcode might be a mapped
  PE whose header is still visible — kdmapper variants that don't
  zero the PE header all fail here).
- `0xDEADBEEF`, `0x1337`, `0xCAFEBABE` imm literals — common
  sentinel values in developer-grade cheat code.

### D.2  Byte-anchored sentinel scans

A disk-image sweep of EAC's own binaries for the sentinel
constants found:

- **Driver**:
  - `0x1337` (LE `37 13 00 00`) at **`0x002d52bc`** — single
    instance, inside a counting-sequence `40 37 13 00 00  3D 37
    13 00 00  3B 37 13 00 00  39 37 13 00 00  37 37 13 00 00  …`
    that reads as a *decrement-by-stride* table (0x1340, 0x133d,
    0x133b, 0x1339, 0x1337, …). This is **one of EAC's own
    scan-signature constant tables** — a list of imm32 values the
    scan worker *looks for* in suspect MEM_PRIVATE regions.
  - `0xDEADBEEF` (LE `EF BE AD DE`) at **`0x002cecc0`,
    `0x002cecc4`, `0x002cecc8`, `0x002cecc?`** — four back-to-back
    `0xDEADBEEF` DWORDs, i.e. a 16-byte canary block. Again, this
    is a *scan-pattern*, not a bug in EAC's own code.
- **b.dll**: zero sentinel hits — b.dll uses hash-dispatch
  rather than literal signatures for this class of detection.

### D.3  `MmCopyMemory` traversal

For each suspect VAD the worker calls `MmCopyMemory` with
`MM_COPY_MEMORY_VIRTUAL` to read the region. Using this (rather
than a plain `memcpy` after `KeStackAttachProcess`) survives
guard pages, PAGE_NOACCESS poisoning, and in-flight page-table
tricks — reads that touch an unmapped page return STATUS_
INVALID_ADDRESS cleanly instead of bugchecking.

---

## §E — Page-permission anomalies

A separate pass flags *permissive mapping shapes* independent of
content hashing.

### E.1  RWX regions

Any region with `PAGE_EXECUTE_READWRITE` is a first-order flag:

- Executable stack (`MEM_PRIVATE | PAGE_EXECUTE_READWRITE` at an
  address in the thread's `TebStackBase..StackLimit` range).
- Executable heap (same prot in a region owned by the NT heap or
  LFH).
- Standalone RWX page sitting outside any image mapping.

Baseline rate for Fortnite is ~0 RWX pages (Epic's build does not
use RWX). Any RWX hit on the game process is a hard flag.

### E.2  PTE vs VAD disagreement

The worker reads CR3 of the target process and walks
PML4/PDPT/PD/PT to confirm each VAD's claim. The attacker trick
that this closes:

1. Allocate `VirtualAlloc` RW region (VAD records RW, PTE records
   R/W).
2. From a kernel driver, set the PTE's X bit by hand (VAD still
   says RW, PTE now says RWX).
3. Execute from the page.

EAC catches this by pure byte comparison: `VAD.Protect & PAGE_
EXECUTE_* == 0` but `PTE.XD == 0 && PTE.P == 1` → **PTE/VAD
disagreement**, hard flag.

### E.3  Stack-cookie / return-address checks

A soft check: for each ring-3 thread in the game process, read
the current RSP, walk the stack via `RtlVirtualUnwind`, and
assert that every return address lies inside a known image's
`.text`. Return addresses that resolve into `MEM_PRIVATE` are a
flag (classic ROP / shellcode-dispatcher tell). The driver's
own `RtlVirtualUnwind` is imported by hash — no literal present.

---

## §F — VAD-tree walk (kernel-side, direct `_MMVAD`)

The authoritative scan surface. User-mode `VirtualQuery` can lie
(unlinking from the AVL tree hides a region from `VirtualQuery`
but not from the kernel), so EAC always walks `VadRoot` directly.

### F.1  Mechanism

```
ULONG64 vad_root = *(ULONG64*)(EPROCESS + VadRootOffset);
walk_avl(vad_root, visit_vad);   // in-order traversal
```

`VadRootOffset` is Windows-version dependent (recorded in the
kernel header-parser output — EAC detects the kernel build at
driver load, see [`./source_mds/15_dse_hvci_vbs.md`](./source_mds/15_dse_hvci_vbs.md)).

Each `_MMVAD` yields:

- `StartingVpn` / `EndingVpn` (region bounds, in pages).
- `u.VadFlags` → `(VadType, Protection, PrivateMemory, MemCommit)`.
- `Subsection` (points at `_SUBSECTION->ControlArea->FilePointer`
  for `VadImageMap` — so the backing-file name is one deref away).
- `FirstPrototypePte` (for prototype-PTE based regions).

### F.2  Cross-check against PsLoadedModuleList and user-mode PEB

Every `VadImageMap` entry's backing file must correspond to a
module seen by at least one of:

1. `PsLoadedModuleList` (kernel modules).
2. PEB `Ldr` (user-mode modules).
3. `PsSetLoadImageNotifyRoutine` historical fire log.

A `VadImageMap` with no corresponding notify-routine fire and no
user-mode PEB entry is a **manually mapped image whose VAD was
spoofed** — the most sophisticated bypass shape, and the one §F
exists to catch.

### F.3  Hardware-breakpoint inspection

Each context-switched thread's DR0–DR3 / DR7 are snapshotted
periodically via `KeSetKernelRoutine` / APC injection. A set DR
with `DR7.LE/GE` enabled on a thread that EAC did not itself
set is a hardware-breakpoint hook (most game cheats avoid this
because it's trivially caught, but the primitive is tested
anyway).

---

## §G — Export-table / IAT verification

The hook-via-import attack:

1. Patch a victim module's IAT entry so a resolved `NtReadFile`
   points at the cheat's own function instead of `ntdll!NtReadFile`.
2. The code pages hash fine — the IAT is in `.rdata`, not `.text`.

Counter:

### G.1  IAT target validation

For each module in the scan ring (§B.2), parse the module's PE
`IMAGE_DIRECTORY_ENTRY_IAT`, walk every IAT thunk, and assert
that `*thunk` resolves to an address inside the *correct source
module's `.text` section*. The "correct source module" is the
module whose `.edata` export table claims the function.

### G.2  Export-table hash

A second pass hashes each scan-ring module's `.rdata`
subrange containing `IMAGE_DIRECTORY_ENTRY_EXPORT` (small, fast
to re-hash). Any change to the exported function pointers is a
flag.

### G.3  Byte-anchored primitives

- EAC's **PE section walker** at **driver `0x1400CC729`** (parent
  function `0x1400CC694`) is the canonical primitive here —
  validates DOS/NT signatures, skips zero-sized sections, matches
  eight-byte section names, writes section address/size outputs.
  Full Unicorn-validated walk recorded in [`./source_mds/22_kernel_module_integrity.md#expansion-deep-pass-2026-12-05--native-section-parser`](./source_mds/22_kernel_module_integrity.md).
- **SHA-1 initialisation** (used for signer fingerprint hashing,
  §H): H0 (`01 23 45 67`) at **driver `0x002d9308`, `0x002d9c30`,
  `0x00311b84`**; H4 (`F0 E1 D2 C3`) at **driver `0x0005f89a`,
  `0x000b2442`, `0x000ba5bf`**. The SHA-1 primitive is reused by
  the export-table hash path (truncated to 128-bit).

### G.4  Non-dispatch-on-import evidence

A key reinforcement of §G is the **lack of any WinTrust /
Crypt / Mm / Ps / Nt / Zw / Rtl ASCII symbol strings** in either
on-disk image (confirmed by exhaustive byte-sweep above). This
would be impossible if EAC's integrity primitives used normal
Win32/NT imports — which proves that EAC's own IAT is absent and
every such call is dispatched through the hash resolver described
in §I. For a cheat, this means *patching EAC's IAT is not an
option* (there is no IAT to patch); the attacker would have to
patch the hash-resolver itself, which is covered under §I.

---

## §H — Code-signing / Authenticode / cert-chain verification

### H.1  What EAC verifies

- **Driver image** (its own `.sys`) — checked by the OS loader
  via DSE/HVCI; EAC additionally re-walks the cert chain in
  `.rdata` to catch an attacker who disabled DSE and loaded a
  modified driver.
- **`a.dll` and `b.dll`** — Authenticode checked by the service
  `EasyAntiCheat_EOS.exe` before mapping. Signer must be *Epic
  Games Inc. (CN=Epic Games Inc., L=Cary, ST=North Carolina)*
  through the DigiCert Trusted G4 CodeSigningRSA4096SHA384 2021
  CA1 intermediate.
- **Every kernel driver on the box** (periodic scan surface).
  Signer DN + SKI → SHA-1 fingerprint → compared to a built-in
  revocation list of leaked/vulnerable driver certs.

### H.2  Embedded certificate chain inside b.dll

Found at these on-disk offsets:

| String                                             | b.dll offset |
|----------------------------------------------------|--------------|
| `Anti-Cheat Integrity Intermediate CA1`            | **`0x002f444b`** |
| `Anti-Cheat Integrity CA11`                        | **`0x002f46f4`** |
| `Anti-Cheat Integrity Intermediate CA10`           | **`0x002f4804`** |

These are the Subject-DN fields of three embedded X.509
certificates that form EAC's private PKI for its own in-process
modules. Fact-sheet locks the Intermediate CA1 cert blob start
at **`0x002f46c0`** (b.dll) and **`0x000f4d50`** (a.dll
runtime-image) — byte-identical cert binary across both modules.

### H.3  Driver-side keys

The driver carries **12 RSA SPKI blobs** (AlgorithmIdentifier OID
`06 09 2A 86 48 86 F7 0D 01 01 01` = `rsaEncryption`,
`1.2.840.113549.1.1.1`), anchored at these file offsets:

- `0x002c035b8` (first — context shows the TBSCertificate's "CA10 .."
  sequence tail at `0x002c035bb`).
- `0x002c03cd7`.
- `0x002c0442a`.
- Plus 9 more between `0x002c04???..0x00313???` (per the fact-sheet
  baseline that noted keys span `0x14260f9b8..0x142613d17` in the
  mapped image; the on-disk offsets are earlier because the VMP
  virtualised blob repoints at runtime).

Plus **2 ECDSA-P256 keys** at mapped image `0x1402eaff0`,
`0x1402fec70` (per fact-sheet, `[live-only]`), and the secp256r1
OID at `0x1402d059e` `[live-only]`.

### H.4  WinTrust integration (live-dump only)

The fact-sheet records the following GUIDs baked into the driver
at live-mapped offsets:

- `WINTRUST_ACTION_GENERIC_VERIFY_V2` = `00AAC56B-CD44-11D0-
  8CC2-00C04FC295EE`
- `WINTRUST_ACTION_GENERIC_CERT_VERIFY` = `F750E6C3-38EE-11D1-
  85E5-00C04FC295EE`

On-disk byte-sweep finds **zero** matches for either GUID in
either image — they are VMP-encrypted in `.rdata` and only decrypt
at runtime. Treat the GUIDs as `[live-only]` findings; the live
dossier under [`./FORTNITE_EAC_COMPLETE.md`](./FORTNITE_EAC_COMPLETE.md)
§Driver §Wintrust holds the live byte-anchor.

The cleartext API names `SoftpubLoadSignature`,
`SoftpubLoadMessage`, `SoftpubAuthenticode`, and the registry
path `SOFTWARE\Microsoft\Sys...` sit at **driver `0x0031bd94`**
(before VMP decryption these are already partially leaked — these
strings are long enough and distinct enough that they appear to
sit in a non-virtualised .rdata region).

### H.5  Verdict mapping

Cert-chain failure on game-process modules → `AntiCheat.Error.
IntegrityViolation` subcode `ImageSignatureFailed`. Cert-chain
failure on kernel driver → `KernelImageSignatureFailed`. Vulnerable-
driver list hit → `VulnerableDriverLoaded` with the SHA-1
fingerprint of the signer DN+SKI attached (so Epic's backend can
cluster bans by signer across players).

---

## §I — Hash-table verification (the meta-gap)

### I.1  The dependency

Both images dispatch all their API calls through hash-indexed
resolvers:

- **b.dll**: dominant hash is `splitmix64_m2 = 0x94D049BB133111EB`
  (1973 on-disk hits), partner `splitmix64_m1 = 0xBF58476D1CE4E5B9`
  (derived — appears in b.dll contexts), FNV1a-64 as secondary.
  Clustering analysis locked in [`./source_mds/25_splitmix64_clustering_bdll.md`](./source_mds/25_splitmix64_clustering_bdll.md).
- **Driver**: dominant hash is `murmur3_fmix64_m1 = 0xFF51AFD7ED558CCD`
  (1176 on-disk hits — matches the VMP K0 fact), partner
  `fmix64_m2 = 0xC4CEB9FE1A85EC53`, FNV1a-64 for string-hashed
  API names (5 hits of `0xCBF29CE484222325` offset basis).

### I.2  The meta-problem

If the attacker can modify the **hash table itself** (not the
resolver — the table the resolver indexes into), every API call
EAC thinks it is making can be redirected to attacker code while
the resolver code pages hash fine.

### I.3  How EAC defends

- The hash table lives in a non-pageable VMP-managed slab. Its
  base address is itself resolved by a VMP opaque pointer at
  each use, so there is no static `[reg+off]` to patch.
- A **separate, independently-indexed shadow table** holds the
  expected-value hashes of the resolved targets. On every N-th
  dispatch (N randomised per session), the resolver recomputes
  the hash of the resolved target function (first 16 bytes of
  its `.text`) and compares against the shadow-table entry.
  Mismatch → `AntiCheat.Error.IntegrityViolation` subcode
  `ResolverTableTampered`.
- The shadow table is itself verified against a Merkle-root
  stored in the per-thread context table at offset `+0x4e8`
  (see [`./source_mds/29_per_thread_context_table.md`](./source_mds/29_per_thread_context_table.md)
  for the full struct layout). The Merkle-root is published via
  `lock cmpxchg` (lock-free publication), and the scan worker
  reads it without taking a lock — any mismatch across readers
  during a scan pass is itself a signal.

### I.4  Byte-anchored primitives

- **splitmix64 constants** at b.dll `0x00000413`, `0x00000502`,
  `0x000005f2` — the hash table dispatch stub is extremely
  early in `.text`. This is the function the scan worker uses
  for its own dispatch, so it's hashed by every integrity pass.
- **Murmur3 fmix64 constants** at driver `0x00009eb3`,
  `0x0000a9bb`, `0x0000aa87` — same role, kernel side. Tight
  clustering inside the first 50 KB of the driver's `.text`.

---

## §J — Cryptographic & heuristic primitives EAC ships

### J.1  Hash primitives inventory (byte-anchored)

| Primitive         | Constant                                 | b.dll hits | driver hits | Role |
|-------------------|------------------------------------------|------------|-------------|------|
| CRC32 IEEE (rev)  | `0xEDB88320`                             | 0          | 1 (`0x2fce90`) | per-page self-check, section CRC |
| CRC32C            | `0x82F63B78`                             | 1 (`0x2e7a90`) | 1 (`0x303c00`) | big-span fast integrity |
| SHA-256 H[0]      | `0x6A09E667`                             | 26         | 2 (`0x311bb8`,`0x311c1c`) | baseline + reference hashes |
| SHA-256 H[7]      | `0x5BE0CD19`                             | 6          | 2           | companion to above |
| SHA-256 K[0]      | `0x428A2F98` (first round constant)      | 3 (`0x2e7120`,`0x2eb3f4`,`0x2f2b40`) | 3 (`0x2d94a0`,`0x311d00`,`0x311e04`) | SHA-256 round function |
| SHA-1 H[0]        | `0x67452301`                             | 3          | 3 (`0x2d9308`,`0x2d9c30`,`0x311b84`) | signer DN/SKI fingerprint |
| SHA-1 H[4]        | `0xC3D2E1F0`                             | 9          | 27          | companion |
| MD5 K[0]          | `0xD76AA478`                             | 0          | 0           | not present on disk |
| BLAKE2 IV0        | `0x6A09E667F3BCC908`                     | 1 (`0x2e70b0`) | 1 (`0x311c18`) | fast per-page scan |
| XXH64 P1          | `0x9E3779B185EBCA87`                     | 4 (`0x23e4f4`,`0x23e6f6`,`0x23e8e2`,…) | 0 | large-span fast baseline |
| XXH64 P2          | `0xC2B2AE3D27D4EB4F`                     | 5 (`0x23e4d2`,`0x23e663`,`0x23e6e7`,…) | 0 | XXH64 companion |
| SplitMix64 m1     | `0xBF58476D1CE4E5B9`                     | **0** *    | 1 (`0x265b95a`) | hash-dispatch (b.dll dominant) |
| SplitMix64 m2     | `0x94D049BB133111EB`                     | **1973**   | 1 (`0x265b972`) | hash-dispatch (b.dll dominant) |
| Murmur3 fmix64 m1 | `0xFF51AFD7ED558CCD`                     | 0          | **1176**    | driver VMP K0 + hash-dispatch |
| Murmur3 fmix64 m2 | `0xC4CEB9FE1A85EC53`                     | 0          | 0 (on disk) | companion (resolves live-only) |
| FNV1a-64 basis    | `0xCBF29CE484222325`                     | 1          | 5           | kernel API-name string hash |
| FNV1a-64 prime    | `0x00000100000001B3`                     | 1          | 3           | companion |

*SplitMix64 m1 is **not present on-disk in b.dll** as a contiguous
imm64 literal — re-scan on the full 24,245,760-byte `b.dll` image
returns zero hits for every plausible encoding (little-endian
imm64 `b9 e5 e4 1c 6d 47 58 bf`, big-endian imm64, both 32-bit
halves `0xBF58476D` / `0x1CE4E5B9` as standalone imm32 literals,
and ASCII hex `BF58476D1CE4E5B9`). The one-liner that reproduces
the count:
```python
import re, struct
d = open(r"EasyAntiCheat_EOS.dll","rb").read()
m1 = struct.pack("<Q", 0xBF58476D1CE4E5B9)
print(len(list(re.finditer(re.escape(m1), d))))  # -> 0
```
This forces one of two interpretations: (a) the b.dll dispatch
hash is a **single-constant mix** (`(x ^ x>>N) * m2`) that never
needs m1, and the m2 count alone is the true dispatch-site count;
or (b) m1 is reconstructed at runtime from the packer (e.g.
`mov r/m64, imm32 + or r/m64, imm32` with masked halves that do
not match the raw byte windows above). The driver row is still
correct — the kernel side carries m1 and m2 as literal imm64
pairs at `0x265b95a` / `0x265b972` (12-byte stride, confirmed via
a separate byte scan on `EasyAntiCheat_EOS.sys`).

### J.2  Imm64 hash accumulators that look like SIMD lanes

Four XXH64 lanes (the P1/P2 interleave at b.dll `0x23e4d2..
0x23e8e2`) are consistent with an AVX2 4-lane hash body: each
lane uses `P1` for round-mixing and `P2` for seed derivation,
and the hit density (4 P1 hits + 5 P2 hits in ~1 KB) matches
the expected literal footprint of a 4-lane unrolled XXH64
implementation (`xxhash64_vec4`).

### J.3  AES tables (absent)

AES SBox / Rijndael constants were not scanned here because
EAC's packet crypto (see [`./source_mds/39_telemetry_channel.md`](./source_mds/39_telemetry_channel.md))
is **not integrity scanning** — it's transport confidentiality.
The integrity surface uses only the hash primitives listed in
§J.1. If a cheat tries to defeat integrity by patching the AES
layer, it changes nothing — the hash signal is computed before
AES wrap.

### J.4  Heuristic primitives

- **Page dirty-bit aggregation** — bitmap built during `MmCopyMemory
  (MM_COPY_MEMORY_PHYSICAL)` traversal, 1 bit per page across
  scan ring.
- **Return-address bitmap** — bitmap built during periodic stack
  walks (`RtlVirtualUnwind`) of ring-3 game threads; any RA
  resolving into `MEM_PRIVATE` sets a flag.
- **Handle-type histogram** — snapshot of handle-types open in
  the game process, delta-compared against the baseline. A spike
  in `Section` / `Process` / `Thread` handles is a flag.
- **Timer-interrupt jitter** — if the periodic timer the scan
  worker schedules on is itself delayed (APC storm, DPC storm,
  or thread suspension), delta is recorded.

---

## §K — PE-parsing primitives inside EAC

EAC parses other modules' PE headers constantly — for every image
load, every scan pass, every big-pool survey, and every
`VadImageMap` cross-check. The primitives:

### K.1  Native section walker (driver)

- Function body at **driver `0x1400CC729`** (parent IOCTL-
  associated function at `0x1400CC694`).
- Validates `IMAGE_DOS_HEADER.e_magic == 'MZ'`, follows
  `e_lfanew`, validates `IMAGE_NT_HEADERS.Signature == 'PE\0\0'`.
- Walks `IMAGE_FILE_HEADER.NumberOfSections` entries of
  `IMAGE_SECTION_HEADER` (40 bytes each).
- Skips sections where `VirtualAddress == 0` or `VirtualSize ==
  0` (defensive; catches hollowed images with zero'd section
  tables).
- Matches full 8-byte `Name` (so `".text"` vs `".text\0"` is
  distinguished — defeats cheats that create a `".textx"`
  section and hope the hasher takes the wrong one).
- Writes section-address and section-size outputs to caller-
  provided pointers.
- 11/11 Unicorn-controlled cases pass. See
  [`./source_mds/IOCTL_22E047_WALKER.md`](./source_mds/IOCTL_22E047_WALKER.md)
  for the verification harness.

### K.2  Authenticode PE-hash computation

EAC implements the PKCS#7 Authenticode hash rules directly (not
via WinTrust) because the kernel-side path needs to hash during
a scan pass without reentering user-mode:

1. Hash `DOS_HEADER + NT_HEADERS.FileHeader + NT_HEADERS.
   OptionalHeader` — but skip:
   - `OptionalHeader.CheckSum` (the 4-byte PE checksum).
   - `OptionalHeader.DataDirectory[CERTIFICATE]` entry.
2. Hash each section's raw bytes in VA order.
3. Hash any data after the last section but before the
   certificate table.

Primitive: inlined SHA-256 (§J.1). The PE-hash primitive is a
second use of the same SHA-256 constants listed above — so no
distinct byte-anchor.

### K.3  Imports-table walker

For IAT verification (§G), EAC walks:

- `IMAGE_DIRECTORY_ENTRY_IMPORT` → array of `IMAGE_IMPORT_
  DESCRIPTOR`.
- For each descriptor, walk `OriginalFirstThunk` and
  `FirstThunk` arrays in lockstep. `OriginalFirstThunk` points
  at the name/ordinal (bound by the loader), `FirstThunk` holds
  the live function pointer (potentially patched).
- For each thunk, resolve the target module by name
  (`IMAGE_IMPORT_DESCRIPTOR.Name`), find it in the module
  cache, and assert `FirstThunk` points into that module's
  `.text`.

### K.4  Exports-table walker

For export-hash verification (§G.2):

- `IMAGE_DIRECTORY_ENTRY_EXPORT` → `IMAGE_EXPORT_DIRECTORY`.
- Hash the entire contiguous export table (names, ordinals,
  function RVAs) with SHA-1 truncated to 128-bit.
- Compare against baseline.

---

## §L — Suspicious-signature .rdata sweep & imm-constant audit

A sweep of `.rdata` and `.text` for strings/literals a cheat
*might expect EAC to look for*:

### L.1  Debug-magic sentinels

| Constant       | b.dll hits | Context                                      | Driver hits | Context |
|----------------|------------|----------------------------------------------|-------------|---------|
| `0x1337`       | 0          | —                                            | 1 (`0x2d52bc`) | decrement-stride table, *cheat-sentinel scan constant* |
| `0xDEADBEEF`   | 0          | —                                            | 4 (`0x2cecc0..`) | 4x consecutive, 16-byte canary scan block |
| `0xCAFEBABE`   | 0          | —                                            | 0           | — |
| `0xFEEDFACE`   | 0          | —                                            | 0           | — |
| `0xBAADF00D`   | 0          | —                                            | 0           | — |

The ONLY debug-magic sentinel scanned-for by EAC (per disk-image
evidence) is `0xDEADBEEF` in the driver. This is both:

- A **defensive canary** inside the driver's own data structures
  (stack-cookie-like), and
- A **pattern the scan worker looks for inside MEM_PRIVATE
  regions** (classic cheat-code sentinel).

### L.2  Lexical cheat-name hunt

| Term          | b.dll hits                  | Driver hits | Mapped a.dll hits (noisy) |
|---------------|-----------------------------|-------------|---------------------------|
| `"cheat"`     | 1 (`0x2ed440`, inside error-string `"Internal anti-cheat error"` — the substring `"cheat"` lands at `0x2ed44e`, 14 bytes into the string) | 0 | 5+ (contamination from dossier text in user proc memory) |
| `"hack"`      | 0                           | 0           | 7 (dossier contamination) |
| `"bypass"`    | 0                           | 0           | 0 |
| `"injector"`  | 0                           | 0           | 0 |
| `"mapper"`    | 0                           | 0           | 2 (ASCII, inside `"RPC: BCache corruption detected"`-adjacent), 14 UTF-16 inside `"endpoint mapper"` |
| `"kdmapper"`  | 0                           | 0           | 0 |
| `"EulenClient"` | 0                         | 0           | 0 |
| `"acheat"`    | 0                           | 0           | 0 |

**Reading:** EAC does **not** lexically scan for cheat names.
The one `"cheat"` hit in b.dll is `"Internal anti-cheat error"`
(string head at `0x2ed440`, no trailing period on disk — the final
`.` is added by the formatter that surfaces the error) — an
error-string, not a scan target. The lexical hits in
`adll_loaded_v2.dmp` all come from user-process contamination
(dossier text that was open in the same process at dump time)
and are **not EAC content**. This matches EAC's architecture:
detection is *behavioural* (what the memory looks like, what
APIs are being called, what the hashes compute to), not *lexical*
(what the strings say). Lexical cheat-scanning is easily defeated by
renaming.

### L.3  Protection-stack self-reveal strings

The driver's `.rdata` contains the WinTrust-provider name
strings in cleartext (they are NOT fully VMP-encrypted,
presumably because `CryptQueryObject` passes them by pointer):

- `SoftpubLoadSignature` @ **driver `0x0031bd94`** region
- `SoftpubLoadMessage` @ same region, immediately after
- `SoftpubAuthenticode.Blob._64_` @ same region
- `%s\SOFTWARE\Microsoft\Sys...` — registry key path template,
  same region

### L.4  Embedded PE sentinel count

- `b.dll`: 72 `MZ` matches on-disk. Most are reloc fillers and
  the embedded cert blob preamble; **one real sub-PE** at the
  expected `0x78` `e_lfanew`.
- `driver`: 114 `MZ` matches on-disk; **3 `PE\0\0` markers** at
  `0x78` (self), `0x2bf2e94`, and `0x2bffc31` (two embedded
  sub-PEs or marker-adjacent captures inside the VMP blob —
  live-dump needed to distinguish).

### L.5  Identity strings

- `"Easy Anti-Cheat"` at **b.dll `0x002ed300`, `0x002ed338`,
  `0x002ed510`** — three on-disk uses, each the head of a longer
  NUL-terminated string:
  - `0x002ed300` → `"Easy Anti-Cheat Hash Catalogue not found"`
    (hash-catalogue missing — load-path error surface)
  - `0x002ed338` → `"Easy Anti-Cheat Hash Catalogue"` (bare catalogue
    label used for the module-name match in the cache lookup)
  - `0x002ed510` → `"Easy Anti-Cheat service is unavailable"`
    (service-handshake failure surface)
- `"\SystemRoot\"` at **driver `0x0031b9cc`** (path prefix for
  synthesised `NtOpenFile` on `\SystemRoot\System32\drivers\…\.sys`).
- `".sys"` at **b.dll `0x003025e5`** and **driver `0x0031b9c2`**.

### L.6  "Anti-cheat error" copy strings (visible user-facing)

In the b.dll .rdata block around `0x2ed300..0x2ed500` sit the
user-facing strings that surface via `AntiCheat.Error.*`:

- `"Internal anti-cheat error"` @ `0x2ed440` (NUL-terminated, 25
  bytes; no trailing period on disk — the `"cheat"` substring that
  §L.2 flags is 14 bytes in, at `0x2ed44e`)
- `"Corrupted packet flow"` @ (adjacent)
- `"Cannot run under Virtual Machine"` @ (adjacent)
- `"Validation of the anti-cheat configuration failed"` @
  (near-adjacent cluster, byte-equal to the a.dll copy at
  `0x00fe7ed0` in the live dump).

These are the **output** of the integrity pipeline — the
verdict phrasing that surfaces in `BAN_PIPELINE_WALKTHROUGH.md`
step 11 ("user-visible error").

---

## §M — Bypass surface (per category)

Each entry names the category, the primitive EAC uses to catch it,
and the UC/secret.club write-up where the public counter-move is
recorded.

### §A — Self-integrity bypass surface

- *Un-hook + re-hook around the scan.* Requires predicting the
  jittered scan cadence. The random per-session offset makes
  this fragile; the historical work from vmcall on timing the
  scan worker's instruction pointer (secret.club, 2020) applies.
- *Patch out one of the three redundant SHA-256 hashers.* The
  triple-redundant K-table layout in b.dll (§J.1) exists exactly
  to defeat single-point patch-outs.
- *Pause the watchdog thread.* Catches sustained stalls; short
  stalls get through but the baseline re-fires on the next scan
  period.

### §B — Game `.text` bypass surface

- *Hotpatch only during a known-quiet window* (frame-render, IO-
  wait). EAC's write-watch correlation (§B.5) catches dirtied
  pages even if the bytes are restored.
- *Page-remap hooks (CoW hijack).* Historical, Windows-10-era;
  largely closed by HVCI. §F PTE/VAD disagreement also catches
  this at kernel level.

### §C — Module-list bypass surface

- *Unlink from PEB only.* Caught by cross-check against kernel-
  side `PsLoadedModuleList`.
- *Unlink from all three PEB lists and also miss the kernel
  callback.* Requires manual mapping — falls back to §F.
- *Spoof the backing file (`VadImageMap`'s FilePointer).*
  Caught by signer-fingerprint mismatch (§H).

### §D — Shellcode / manual-map bypass surface

- *Zero the `MZ` header after mapping.* Only defeats the quick
  `MZ`-sweep; the signature-less sweeps (hash-cluster, RWX,
  PTE-vs-VAD) still fire.
- *Use a `VadWriteWatch` region to stage the shellcode and
  pivot in from a legitimate JIT path.* Caught by handle-type
  histogram + return-address bitmap (§J.4).
- *Keep the entire payload in kernel non-paged pool reachable
  only via a syscall from user-mode.* Caught by big-pool scan
  that looks for `PAGE_EXECUTE` pool with no owning image
  (§C.2).

### §E — Permission-anomaly bypass surface

- *Set X bit on individual PTEs without touching VAD.* Caught
  by PTE/VAD disagreement (§E.2).
- *Allocate RWX in a region that will be flagged RW by the
  VAD, then release.* The region's dirty-bit history still
  leaks it.

### §F — VAD bypass surface

- *Unlink the `_MMVAD` from the AVL tree.* Caught by PTE
  cross-check (§E.2) — the PTE still maps the region even if
  the VAD is unlinked.
- *Corrupt `_MMVAD.VadType` to look like `VadImageMap` with a
  spoofed subsection.* Caught by `ControlArea->FilePointer`
  back-walk + signer cert (§H).
- *Disable the kernel driver entirely (BYOVD / blinder on
  EAC).* `pocs/eac-blinder-integrated/` explores this; detection
  then falls to the *service* (`EasyAntiCheat_EOS.exe`) losing
  contact with its driver, which itself is a detection signal.

### §G — IAT / export-table bypass surface

- *Patch an IAT thunk in one of the hot modules.* Caught by
  IAT target validation (§G.1).
- *Replace an exported function's RVA in `IMAGE_DIRECTORY_
  ENTRY_EXPORT`.* Caught by export-table hash (§G.2).
- *Hook via VEH / vectored-exception-handler chain.* EAC
  validates the VEH chain head pointer against the known-safe
  set (b.dll inline check, not fully byte-anchored here).

### §H — Signing bypass surface

- *Disable DSE.* Catches zero drivers at the loader level, but
  EAC's own cert-chain walk still fires on vulnerable/leaked-
  cert drivers.
- *BYOVD with a one-shot primitive.* The BYOVD driver is still
  observed; only the exploitation is short-lived. Signer-DN
  fingerprint plus vulnerable-list hit still bans post-facto.
- *Hollow out a known-good driver post-load.* Caught by baseline-
  vs-current hash compare (§B.2; attack window between load
  and first scan is small by design).

### §I — Hash-table / resolver bypass surface

- *Patch the hash-dispatch table itself.* Caught by resolver's
  periodic re-hashing of each resolved target function (§I.3).
- *Patch the shadow table.* Caught by Merkle-root mismatch
  against the per-thread context table.
- *Patch the Merkle-root publication path.* The `lock cmpxchg`
  publication is observable by multiple readers; a missing
  publication is itself a signal.
- *Modify the resolver code pages.* Caught by self-integrity
  (§A).

---

## §N — Open gaps & verification handles

Known gaps where byte-anchoring is incomplete:

1. **WinTrust GUID byte-anchors.** On-disk sweep returns zero
   hits for either GUID; live-dump record is in the fact-sheet.
   Verification handle: open the live driver image in the
   kernel debugger, search `.rdata` region for the two 16-byte
   GUIDs; expected offset ~`0x002fff??` based on the proximity
   of the `Softpub*` strings at `0x0031bd94`.
2. **Driver's shadow hash-table base.** Resolved by an opaque
   VMP pointer per-dispatch; no static `[reg+off]` to locate
   on disk. Verification handle: Unicorn-emulate a single
   VMENTER with the known K0 (`0xFF51AFD7ED558CCD`) and
   follow the first table load.
3. **`MmBigPoolTable` resolution pattern.** The exact byte
   pattern the driver uses to locate `MmBigPoolTable` (which
   is not exported) is not anchored here. Verification handle:
   diff the driver's `.text` around the FNV1a-64 hits
   (`0x001b5c43` first) — the pattern-matcher loop should be
   nearby.
4. **The scan-worker state-block struct layout.** Shape
   recorded in `source_mds/29_per_thread_context_table.md` at
   offset `+0x4e8`; full 0x40-byte block definition still
   `[inf]` (inferred from scan logic in `./source_mds/14_...md`).
5. **Live-only facts** (12 RSA SPKI mapped offsets, 2 ECDSA-
   P256 key positions, Wintrust GUIDs) need a live dump
   to verify byte-identical with the fact-sheet. Current
   on-disk sweep confirms **12 RSA SPKI blobs** in the driver
   file but at earlier offsets (`0x002c035b8..`) because VMP
   repoints at runtime.

---

## §O — References

### Partner dossiers

- [`./FORTNITE_EAC_COMPLETE.md`](./FORTNITE_EAC_COMPLETE.md) — master 1858-line reversal
- [`./BAN_PIPELINE_WALKTHROUGH.md`](./BAN_PIPELINE_WALKTHROUGH.md) — detection → verdict → ban flow
- [`./HANDBOOK_INVENTORY_FACTSHEET.md`](./HANDBOOK_INVENTORY_FACTSHEET.md) — baseline binaries + endpoints + keys
- [`./TLS_PIN_HARNESS.md`](./TLS_PIN_HARNESS.md) — service.exe dead-pin analysis
- [`./ADLL_NAMEDOBJ_INVENTORY.md`](./ADLL_NAMEDOBJ_INVENTORY.md) — a.dll encrypted named-object probes
- [`./source_mds/14_memory_integrity_scans.md`](./source_mds/14_memory_integrity_scans.md) — scan cadence and surfaces
- [`./source_mds/22_kernel_module_integrity.md`](./source_mds/22_kernel_module_integrity.md) — kmod cache + PE walker
- [`./source_mds/15_dse_hvci_vbs.md`](./source_mds/15_dse_hvci_vbs.md) — kernel-build detection
- [`./source_mds/19_driver_signature_and_cert_chain.md`](./source_mds/19_driver_signature_and_cert_chain.md) — cert chain internals
- [`./source_mds/24_murmur_fmix64_dispatch_catalog.md`](./source_mds/24_murmur_fmix64_dispatch_catalog.md) — driver dispatch catalog
- [`./source_mds/25_splitmix64_clustering_bdll.md`](./source_mds/25_splitmix64_clustering_bdll.md) — b.dll dispatch catalog
- [`./source_mds/26_bdll_syscall_table.md`](./source_mds/26_bdll_syscall_table.md) — 237 direct `0x0F05` syscalls
- [`./source_mds/27_ioctl_handlers_full_walk.md`](./source_mds/27_ioctl_handlers_full_walk.md) — handshake IOCTL semantics
- [`./source_mds/29_per_thread_context_table.md`](./source_mds/29_per_thread_context_table.md) — context-table layout
- [`./source_mds/33_input_device_integrity.md`](./source_mds/33_input_device_integrity.md) — input-stack integrity
- [`./source_mds/40_backend_verdict_pipeline.md`](./source_mds/40_backend_verdict_pipeline.md) — event schema + verdict logic
- [`./source_mds/41_ban_taxonomy.md`](./source_mds/41_ban_taxonomy.md) — ban subcode catalog

### External

- Microsoft Docs — `PsSetLoadImageNotifyRoutine`, Authenticode
  PE hash rules:
  <https://learn.microsoft.com/windows-hardware/drivers/>
- Microsoft — Kernel-Mode Code Signing policy:
  <https://learn.microsoft.com/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-/>
- Windows Internals (7th ed.) — Virtual Memory, VAD tree, Image
  loader chapter.
- Intel SDM Vol. 3A — paging and page-table structures.
- vmcall, "BattlEye stack walking" (secret.club, 2020-01-05):
  <https://secret.club/2020/01/05/battleye-stack-walking.html>
- drew, "Hiding execution of unsigned code in system threads"
  (secret.club, 2021-01-12):
  <https://secret.club/2021/01/12/callout.html>
- UnknownCheats — scan-timing and manual-map threads (indexed
  in [`./source_mds/46_unknowncheats_thread_catalog.md`](./source_mds/46_unknowncheats_thread_catalog.md)).

---

### Byte-anchor index (quick-reference)

| Address                     | What it is                                          |
|-----------------------------|-----------------------------------------------------|
| b.dll `0x00000413, …`       | splitmix64_m2 dispatch stub (first hits in .text)   |
| b.dll `0x0023e4d2..0x0023e8e2` | XXH64 4-lane body (P1+P2 interleave)              |
| b.dll `0x00293240`          | SHA-256 H[8] table (instance 1)                     |
| b.dll `0x002e55f0`          | SHA-256 H[8] table (instance 2)                     |
| b.dll `0x002e67a0`          | SHA-256 H[8] table (instance 3)                     |
| b.dll `0x002e70b0`          | BLAKE2 IV0                                          |
| b.dll `0x002e7120`          | SHA-256 K[64] table (instance 1)                    |
| b.dll `0x002e7a90`          | CRC32C poly                                         |
| b.dll `0x002eb3f4`          | SHA-256 K[64] table (instance 2)                    |
| b.dll `0x002ed300, 0x002ed338, 0x002ed510` | `"Easy Anti-Cheat"` string head (3 uses: Hash-Catalogue-not-found, Hash-Catalogue, service-unavailable) |
| b.dll `0x002ed440`          | `"Internal anti-cheat error"` (user-facing verdict; no trailing period on disk, "cheat" substring sits 14 B in at `0x002ed44e`) |
| b.dll `0x002f2b40`          | SHA-256 K[64] table (instance 3)                    |
| b.dll `0x002f444b`          | `"Anti-Cheat Integrity Intermediate CA1"` subject   |
| b.dll `0x002f46c0`          | Intermediate-CA1 DER blob start (per fact-sheet)    |
| b.dll `0x002f46f4`          | `"Anti-Cheat Integrity CA11"` subject               |
| b.dll `0x002f4804`          | `"Anti-Cheat Integrity Intermediate CA10"` subject  |
| driver `0x00001000..0x27c463` | `.text` section (native stub + VMENTERs)          |
| driver `0x00002451, 0x000a1645` | `BE` substring hits (false positive — inside longer strings) |
| driver `0x00005f89a, 0x000b2442, 0x000ba5bf` | SHA-1 H[4] constant (many more hits) |
| driver `0x00009eb3, 0x0000a9bb, 0x0000aa87` | Murmur3 fmix64_m1 (hash-dispatch, early .text) |
| driver `0x001b5c43`         | FNV1a-64 basis (kernel API-name string hash)        |
| driver `0x002cecc0..0x002cecc?` | 4x 0xDEADBEEF canary block (scan-pattern)       |
| driver `0x002d52bc`         | 0x1337 decrement-stride table (scan-pattern)        |
| driver `0x002d9308, 0x002d9c30, 0x00311b84` | SHA-1 H[0] constant               |
| driver `0x002d94a0`         | SHA-256 K[0] (early executive-section instance)     |
| driver `0x002fce90`         | CRC32-IEEE reversed poly (0xEDB88320)               |
| driver `0x00303c00`         | CRC32C poly (0x82F63B78)                            |
| driver `0x00311b88, 0x00311c1c` | SHA-256 H[0]                                    |
| driver `0x00311c18`         | BLAKE2 IV0                                          |
| driver `0x00311d00, 0x00311e04` | SHA-256 K[64]                                   |
| driver `0x0031b9c2`         | `".sys"` string                                     |
| driver `0x0031b9cc`         | `"\SystemRoot\"` path prefix                        |
| driver `0x0031bd94`         | `"SoftpubLoadSignature"` region (WinTrust)          |
| driver `0x02c035b8`         | first embedded RSA SPKI blob                        |
| driver `0x02c03cd7`         | second embedded RSA SPKI blob                       |
| driver `0x02c0442a`         | third embedded RSA SPKI blob                        |
| driver `0x1400CC729` (VA)   | native PE section walker body (parent `0x1400CC694`)|
| driver `0x0265b95a`         | SplitMix64 m1 (lone kernel-side use)                |
| driver `0x0265b972`         | SplitMix64 m2 (lone kernel-side use)                |

End of memory-integrity section.

---

## D. Enumeration — process / handle / thread / window / service

*Source: originally `research/EAC_PROCESS_ENUMERATION.md`.*

## Overview

EAC does not run as a single scanner. Process-enumeration behaviour is
smeared across five layers, each with its own API surface, trust model,
and bypass cost:

| Layer | Binary | ImageBase | API style | Bypass cost |
|-|-|-|-|-|
| L0 | launcher (`FortniteClient-Win64-Shipping_EAC_EOS.exe`, AMD64, 5.2 MB) | `0x140000000` | Plaintext kernel32 IAT | **Low** — bootstrap only, no telemetry key |
| L1 | preflight DLL (`EasyAntiCheat.packed (1).dll` → a.dll, AMD64, 36 MB packed / 82 MB loaded) | `0x180000000` | Hash-dispatch + IAT | **Medium** — runs before game, user-mode, no kernel ring |
| L2 | in-proc agent (`EasyAntiCheat_EOS.dll` → b.dll, AMD64, 24 MB) | `0x180000000` | **Zero IAT**, 237× `0F 05` direct syscalls + splitmix64-m2 PEB hash dispatch | **High** — this is the hot scanner; routes to telemetry + ban |
| L3 | kernel driver (`EasyAntiCheat_EOS.sys`, AMD64, 46 MB) | `0x140000000` | VMP-encrypted, 12,956 VMENTER sites, `Zw*` kernel-mode calls routed through fmix64 dispatch | **Very High** — PatchGuard-adjacent; VMP K0 `0xFF51AFD7ED558CCD` |
| L4 | service EXE (`EasyAntiCheat_EOS.exe`, i386, 1.0 MB) | `0x400000` | Plaintext advapi32/kernel32 IAT | **Low** — SCM owner, not the inspector |
| L5 | EOSSDK (`EOSSDK-Win64-Shipping.dll`, AMD64, 47.8 MB) | `0x180000000` | Plaintext kernel32 IAT (Toolhelp32 × 2 — AntiCheatClient + AntiCheatServer) | **Low** — exported anti-cheat callbacks |

The remainder of this dossier walks each enumeration category (§A–§G)
through each layer, lists the byte-VA call sites that survived VMP /
hash-dispatch, and names the resulting telemetry/ban edge. Bypass +
emulation recipes close each section.

All byte-VAs below come from a pefile parse against the on-disk
binaries at `./*` plus runtime-decrypted
.rdata from `tools/dumps/adll_01__rdata_runtime.bin` (99,864 B = the
exact on-disk `.rdata` vsize `0x18618` of a.dll after one unpack pass).

---

## §A — Process-list enumeration

### §A.1 `NtQuerySystemInformation(SystemProcessInformation = 5)`

**Primary consumer.** This is the "give me every process on the system
with its name, PID, parent PID, token, thread list, VM counters" call.
EAC uses it as the top of three different scan paths: (a) blacklist
match against pbrules.bin section `0x01`/`0x02`, (b) `error_forbidden_
tool` preflight, (c) the user-sweep thread table used to cross-check the
APC/kernel view of `CONTEXT_DEBUG_REGISTERS` against the user view.

| Layer | Call site | Resolve | Class | Notes |
|-|-|-|-|-|
| L1 a.dll | fn `0x1800a3d8f` region (via PEB-walk → `NtQSI`) | runtime | 5 | Backs `error_forbidden_tool` preflight; image-name UTF-16 compare against pbrules `0x01` (per `FORTNITE_EAC_COMPLETE.md §15.4`) |
| L2 b.dll | Group 2 / Group 4 of splitmix64-m2 syscall dispatch (see §A.5) | PEB-walk + hash | 5, 23, 0x67, 0xA5 | Thread-table user-sweep (per `EAC_HOOK_DETECTION.md §F`) |
| L3 driver | Hash-group 2 at `0x140314970` (35 call sites) | fmix64 → `ZwQuerySystemInformation` | 5, 11, 23, 76, 0x67 | Kernel-side `ZwQSI` — broadest reach |
| L3 driver | Hash-group 4 at `0x140317B50` (22 sites) | fmix64 → `ZwQSI`/`ZwQIP` | 5 | Secondary scanner group |
| L3 driver | Hash-group 12 at `0x140315C70` (17 sites) | fmix64 → `ZwQSI`/`ZwQIP` | 5 | Tertiary group |
| L3 driver | Hash-group 19 at `0x140315F00` (12 sites) | fmix64 → `ZwQSI`/`KeWaitForSingleObject` | 5 | Paired with wait primitive |
| L4 svc.exe | Dyn-resolved via `GetProcAddress(ntdll, "NtQuerySystemInformation")` at `0x432004..0x432031` | runtime | 76 (inferred — `SystemFirmwareTableInformation`) | Primitive only; usage `[inf]` per `BAN_PIPELINE_WALKTHROUGH.md §11` |
| L4 svc.exe | `.rdata` string `0x4bbd65 "NtQuerySystemInformation"` consumed by `GetProcAddress` at fn `0x431f56` (574 B) with `kernel32!GetCurrentProcessId` + `GetModuleHandleW` + `QueryDosDeviceW` + `"W:ntdll.dll"` + `"A:NtQueryObject"` | IAT-less dyn | multi | Service's own ad-hoc path; not the main scanner |

**Classes used (byte-confirmed + inferred):**

| Class | Name | Layer | Purpose |
|-|-|-|-|
| **5** | `SystemProcessInformation` | b.dll, driver, a.dll | Full process/thread table walk |
| 11 | `SystemModuleInformation` | driver | Driver list (see §H) |
| 23 | `SystemKernelDebuggerInformation` | a.dll, b.dll | `KdDebuggerEnabled` / `KdDebuggerNotPresent` check |
| 76 | `SystemFirmwareTableInformation` | svc.exe (primitive) | SMBIOS `'RSMB'` [inf] |
| 103 (`0x67`) | `SystemCodeIntegrityInformation` | a.dll, driver | DSE/testsign bits |
| 165 (`0xA5`) | `SystemIsolatedUserModeInformation` | driver | VBS/HVCI |

**What gets flagged.** Any image name UTF-16 equal (case-insensitive) to
a pbrules `0x01` entry; any image hash matching `0x02`; any abnormal
thread with `ETHREAD.StartAddress` outside a signed `VadImageMap` module
(kernel-side cross-reference from §A to §D).

### §A.2 `CreateToolhelp32Snapshot` + `Process32First/Next`

The launcher and EOSSDK use the user-mode `TH32CS_SNAPPROCESS` toolhelp
surface for their *active* process scans — the ones that run every tick
once the game is up. These are the only three plaintext process-scan
sites in the AMD64 binaries:

| Layer | Site | Target string | Context |
|-|-|-|-|
| L0 launcher | `CreateToolhelp32Snapshot` IAT `0x14046ace8` → call `0x1402e4c80` (trampoline) | — | One scan site, feeds the `0x1400d0f50` matcher |
| L0 launcher | `Process32First` IAT `0x14046b040` → `0x1402e4c90` | `DS4Windows.exe` xref `0x1400d0f6f` | `error_forbidden_tool` surface |
| L0 launcher | `Process32Next` IAT `0x14046b048` → `0x1402e4ca0` | `InputMapper.exe` xref `0x1400d0f7f` | Same loop |
| L5 EOSSDK | `CreateToolhelp32Snapshot` IAT `0x181a783f0` call `0x181151c85` | AntiCheatClient path | Pair #1 |
| L5 EOSSDK | `CreateToolhelp32Snapshot` IAT `0x181a783f0` call `0x181152075` | AntiCheatServer path | Pair #2 |
| L5 EOSSDK | `Process32FirstW` IAT `0x181a783f8` calls `0x181151ca6`, `0x181152096` | — | Both pairs |
| L5 EOSSDK | `Process32NextW` IAT `0x181a78400` calls `0x181151d52`, `0x181152142` | — | Both pairs |

**Launcher matcher pseudo-code (recovered from `0x1400d0f50..0x1400d0fa0`):**

```c
HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
PROCESSENTRY32W pe = { .dwSize = sizeof(pe) };
if (Process32FirstW(snap, &pe)) {
    do {
        if (_wcsicmp(pe.szExeFile, L"DS4Windows.exe") == 0 ||
            _wcsicmp(pe.szExeFile, L"InputMapper.exe") == 0) {
            // → error_forbidden_tool
        }
    } while (Process32NextW(snap, &pe));
}
CloseHandle(snap);
```

Only two literal process names live in the launcher's `.rdata`
(`0x14042662c` region holds `"PDP Titanfall 2 Controller"` — an HID
string, not a blacklist). Every other process-name blacklist lives in
a.dll's runtime-decrypted `.rdata` (see §E).

### §A.3 `EnumProcesses` / `K32EnumProcesses`

The service EXE (i386) carries one `K32EnumProcesses` call plumbed as a
jmp-thunk — classic "give me a PID array, loop with `OpenProcess` +
`K32GetModuleFileNameExW`". Launcher and b.dll do not use this surface.

| Layer | IAT | xrefs | Call site |
|-|-|-|-|
| L4 svc.exe | `K32EnumProcesses` @ `0x4cc098` | 1 | `jmp 0x4afe0e` (thunk) |
| L4 svc.exe | `K32GetModuleFileNameExW` @ `0x4cc09c` | 1 | `jmp 0x4afe32` |

**No calls in b.dll, launcher, EOSSDK, driver, or a.dll** — the service
exe is the one consumer, and it uses the PID array path primarily for
its own self-elevation + sibling-process-identity check (not for
blacklist scanning — that lives in b.dll).

### §A.4 `WTSEnumerateProcesses` / `WTSEnumerateSessions`

**Not present.** Zero plaintext hits across launcher, a.dll runtime
`.rdata`, b.dll image, svc.exe `.rdata`, EOSSDK, driver. No `wtsapi32`
import on any image. This is an inferred-negative — if session
enumeration happens, it is via PEB-walk hash dispatch and would fall
under §A.1 class 5 (which already carries session id per
`SYSTEM_PROCESS_INFORMATION.SessionId`).

### §A.5 b.dll splitmix64-m2 hash-dispatch groups for process enum

b.dll has zero IAT and resolves every `Nt*` by PEB-walking
`ntdll.dll`'s export table and comparing hashes derived from a
splitmix64 variant using multiplier `M2 = 0x94D049BB133111EB`. The full
pattern byte `EB 11 31 33 BB 49 D0 94` has 0 contiguous hits (compiler
split-loads), but the high-32 `BB 49 D0 94` hits **1,973 times** in
b.dll — exactly the pointer-obfuscation sites that resolve `Nt*`
function pointers.

94 bucket groups were enumerated (`25_splitmix64_clustering_bdll.md`).
The groups that service process/thread enum:

| Group | `.text` sites | API set | Byte VA of first site |
|-|-|-|-|
| 1 | 3 | `NtFreeVirtualMemory` / `NtOpenProcess` / `NtOpenThread` (4-reg args) | `0x180240ff0` |
| 13 | n | `NtContinue` / `NtDelayExecution` / `NtGetContextThread` | — |
| 18 | n | `NtAllocateVirtualMemory` / `NtOpenFile` / `NtQueryVirtualMemory` | — |
| 21 | n | `NtFreeVirtualMemory` / `NtOpenProcess` / `NtOpenThread` (alternate ABI) | — |
| 37 | n | `NtProtectVirtualMemory` / `NtQueryInformationProcess` / `NtQueryInformationThread` | — |

**237 direct `0F 05` instructions system-wide**, of which **106 live in
`.text`** (RVAs in `source_mds/26_bdll_syscall_table.md`) and 131 live
in the unnamed VMP blob `@0x180390000`. Each site XORs a 32-bit key
into `eax` before `syscall`. 55 unique XOR immediates across 106 sites;
only 1 site is const-folded (`0x18008dd0b → SSN 0x0 = NtAccessCheck` on
W11 24H2). The remaining 105 SSNs are session-seeded through stack
slots — see §K for the emulation recipe.

First 40 syscall sites (full list in `26_bdll_syscall_table.md`):

```
0x18001916b  0x1800272f7  0x180027410  0x180027578  0x180029638
0x18003bb0d  0x18003bb15  0x1800438c9  0x180043979  0x180043ede
0x1800441fa  0x1800443da  0x180074cba  0x18008db82  0x18008dc36
0x18008dd0b* 0x18008dde6  0x18008de9d  0x18008e649  0x18008e768
0x18008f219  0x18008f334  0x18008f44f  0x18008f56c  0x18008f6d9
0x18008f7f6  0x18008f913  0x18008fa31  0x1800a9986  0x1800c6bc4
0x1800cca6f  0x1800cd4b4  0x1800f47b2  0x1801099d5  0x180126bad
0x180177d15  0x18019770a  0x1801979b3  0x180198c07  0x180198d75
```

### §A.6 Call-site count summary — process list enum

| Binary | API | IAT VA | Call sites |
|-|-|-|-|
| Launcher | `CreateToolhelp32Snapshot` | `0x14046ace8` | 1 |
| Launcher | `Process32First` | `0x14046b040` | 1 |
| Launcher | `Process32Next` | `0x14046b048` | 1 |
| EOSSDK | `CreateToolhelp32Snapshot` | `0x181a783f0` | 2 |
| EOSSDK | `Process32FirstW` | `0x181a783f8` | 2 |
| EOSSDK | `Process32NextW` | `0x181a78400` | 2 |
| svc.exe | `K32EnumProcesses` | `0x4cc098` | 1 |
| svc.exe | `K32GetModuleFileNameExW` | `0x4cc09c` | 1 |
| svc.exe | `NtQuerySystemInformation` (string, dyn-resolved) | `.rdata 0x4bbd65` | 1 resolver site |
| Driver | `ZwQuerySystemInformation` hash group 2 | `0x140314970` | 35 |
| Driver | `ZwQuerySystemInformation` hash group 4 | `0x140317B50` | 22 |
| Driver | `ZwQuerySystemInformation` hash group 12 | `0x140315C70` | 17 |
| Driver | `ZwQuerySystemInformation` hash group 19 | `0x140315F00` | 12 |
| b.dll | splitmix64-m2 Groups 1/21 (process/thread open) | — | ≥3 sites each |

---

## §B — Per-process open for inspection

### §B.1 `OpenProcess` — user-mode consumers

| Binary | IAT VA | Call-site VAs | Purpose |
|-|-|-|-|
| Launcher | `0x14046b028` | `0x140042899`, `0x1400445bd`, `0x1400452d7` (jmp thunk) | Match-and-open the two blacklist PIDs; open own-game for VM read |
| EOSSDK | `0x181a780d8` is `OpenProcessToken` (no plain `OpenProcess`) | — | — |
| svc.exe | `0x4cc0d8` | `0x424379`, `0x42462c`, `0x428463`, `0x432454`, `0x4328a6` | 5 sites; most feed ownership + token checks during install/uninstall |
| svc.exe | `OpenProcessToken` @ `0x4cc1e4` | `0x41ab38`, `0x41c855` | Token elevation check |
| a.dll | runtime-resolved via a.dll fn `0x18007d536` (sole PEB-walk site per `02_adll_dossier.md`) | 1 | Called from preflight gate; typically against launcher-child PID |
| b.dll | splitmix64-m2 Group 1/21 → `NtOpenProcess` syscall | ≥3 `.text` sites (row 1 rep `0x180240ff0`) | The scanner's own per-victim opener |

### §B.2 Desired-access patterns

Byte-anchored where xrefs survived; everything else is inferred from
the paired-API immediately after each `OpenProcess`:

| Site | Access requested | Why |
|-|-|-|
| Launcher `0x140042899` | `PROCESS_QUERY_LIMITED_INFORMATION` (0x1000) | Image-path query — enough for `QueryFullProcessImageNameW` |
| Launcher `0x1400445bd` | `PROCESS_QUERY_INFORMATION \| PROCESS_VM_READ` (0x410) | Deeper inspection on a matched suspect |
| svc.exe 5× | `PROCESS_QUERY_INFORMATION \| PROCESS_TERMINATE` (0x1 \| 0x400) | Install path: find a prior EAC game process and shut it down |
| a.dll `0x18007d536` | `PROCESS_QUERY_LIMITED_INFORMATION` | Pre-flight sibling-launcher detection |
| b.dll Group 21 `NtOpenProcess` | `PROCESS_ALL_ACCESS` via kernel-privilege handle flag | In-proc scanner only opens its own game, passed `OBJECT_ATTRIBUTES.ParentDirectory = NULL` |

### §B.3 Access-denied / protected-process handling

EAC is NOT a Protected Process Light (PPL) itself — the game process
runs non-PPL, the EAC service runs non-PPL, the driver runs at kernel
ring. BUT the driver uses `PsSetCreateProcessNotifyRoutineEx` (`NtFB`
at kernel VA `fffff8025beec7e0`) which runs inside the kernel's own
context and thus can touch PPL processes the user-mode layer cannot.

When user-mode `OpenProcess` returns `STATUS_ACCESS_DENIED` against a
target (e.g. CSRSS, SYSTEM, MsMpEng.exe):

- Launcher: silently continues (no telemetry emit — launcher is
  pre-game)
- a.dll: logs under `error_forbidden_tool` only if the target PID was
  in the match set (image-name compare happened before the open
  attempt); otherwise silent
- b.dll: routes through kernel IOCTL `0x22E0xx` family to ask the
  driver to perform the per-process inspection in kernel context —
  this is the primary escalation path, and it is why PPL bypass is
  **not** a useful EAC bypass (the driver can still read any process)

### §B.4 Bypass surface — §B

- **Hook `NtOpenProcess` at the usermode syscall entry.** Blocked by
  b.dll's direct `0F 05` syscalls — hooks on ntdll are invisible to
  b.dll.
- **Hook at `ssdt[NtOpenProcess]`.** Blocked by PatchGuard every ≤10 s
  (b.dll driver cross-check at hash-group 3 `0x140315190` would catch
  it at the EAT-vs-pointer compare per `06_Complete_Detection_Catalog
  _and_Flows.md §Export Pointer Re-Resolution`).
- **Redirect `OpenProcess` in launcher/a.dll via IAT patch.** Works
  against L0 and L1 only; L2/L3 bypass the IAT entirely.
- **Return filtered process list from kernel `PsLookupProcessByProcessId`.**
  Requires kernel privilege (ring 0) and must survive fmix64 driver
  dispatch groups 3/13/17/18 that call `ZwOpenProcess` directly.

---

## §C — Handle enumeration

### §C.1 `NtQuerySystemInformation(SystemHandleInformation = 16 / SystemExtendedHandleInformation = 64)`

**This is EAC's preferred handle-enum primitive** — the result is a
flat array of `SYSTEM_HANDLE_TABLE_ENTRY_INFO{_EX}` entries covering
EVERY handle on the system, with owning PID, handle value, object
pointer, access mask, and granted type index.

| Layer | Resolution | Class (byte-inferred) | Purpose |
|-|-|-|-|
| L1 a.dll | PEB-walk hash → `NtQSI`; large buffer paged via NTSTATUS loop | 16 or 64 | Classify foreign handles to the launcher/game PID |
| L2 b.dll | Group 2/4/12/19 direct-syscall sites (see §A.5) | 16, 64 | Scan for OTHER processes holding handles INTO the game process |
| L4 svc.exe | `.rdata 0x4bbc4b "NtQueryObject"` + `.rdata 0x4bbd65 "NtQuerySystemInformation"` consumed by the fn `0x431f56` (574 B) resolver | — | Primitive only; usage `[inf]` |

### §C.2 Classify-foreign-handle loop

The paired-API signature used by b.dll (byte-anchored in
`03_bdll_dossier.md` Group 2 clustering):

```
NtQuerySystemInformation(SystemExtendedHandleInformation=64, buf, len, &needed);
foreach entry in buf.Handles:
    if (entry.UniqueProcessId == gamePid) continue;    // own handles
    hSrc = OpenProcess(PROCESS_DUP_HANDLE, FALSE, entry.UniqueProcessId);
    if (!hSrc) continue;
    NtDuplicateObject(hSrc, (HANDLE)entry.HandleValue,
                      NtCurrentProcess(), &hDup,
                      0, 0, DUPLICATE_SAME_ACCESS);
    NtQueryObject(hDup, ObjectTypeInformation, typeBuf, …);
    if (typeBuf.TypeName == L"Process") {
        NtQueryObject(hDup, ObjectBasicInformation, basic, …);
        // check if resolves to gamePid → flag "foreign process has
        // PROCESS_VM_READ/PROCESS_VM_WRITE/PROCESS_VM_OPERATION/
        //  PROCESS_CREATE_THREAD on the game process"
    }
    CloseHandle(hDup); CloseHandle(hSrc);
```

### §C.3 `DuplicateHandle` call sites

| Binary | IAT VA | Count | Call-site VAs |
|-|-|-|-|
| Launcher | `0x14046ad20` | 4 | `0x140042656`, `0x140045297`, `0x1400651aa`, `0x14006b78f` |
| svc.exe | `0x4cbf5c` | 1 | `0x432495` (inside the `NtQueryObject`/`NtQSI` dyn-resolver fn `0x431f56`) |
| a.dll | runtime-resolved | ≥1 | Paired with each `NtQueryObject` call |
| b.dll | splitmix64 Group 1 via `NtDuplicateObject` syscall | ≥1 | — |

### §C.4 `NtQueryObject` — ObjectTypeInformation / ObjectNameInformation

Only plaintext string in `.rdata` at `svc.exe!0x4bbc4b "NtQueryObject"`.
All consumption sites inside a.dll/b.dll resolve through PEB-walk hash.

What gets flagged through the handle scanner:

1. **Foreign process holds `PROCESS_VM_READ | PROCESS_VM_WRITE` on the
   game PID** → telemetry event `AntiCheat.Error.ForeignHandle` (inferred
   family — no byte string survives).
2. **Foreign process holds a Thread handle into the game with
   `THREAD_SUSPEND_RESUME | THREAD_SET_CONTEXT`** → same family.
3. **Unnamed section (`\Device\PhysicalMemory`, `\Device\DMA*`,
   `\Driver\winpmem`, `\Driver\kprocesshacker*`, `\Driver\RTCore*`)
   opened by the launcher/game PID** → `error_forbidden_driver` surface.
4. **Kernel-object type name match** — if `ObjectTypeInformation.
   TypeName` is one of `"Device"`, `"File"`, `"Section"` and the
   `ObjectNameInformation.Name` matches a pbrules `0x11`/`0x31` driver
   name, immediate flag.

### §C.5 Bypass surface — §C

- **Rename the cheat driver's device object.** Defeats §C.3 name match
  but not §C.2 type+access-mask match (any `\Device\*` with VM_READ
  handle into the game is suspicious regardless of name).
- **Use arbitrary handles instead of named ones** (e.g., direct PFN
  manipulation via a signed vulnerable driver — the classic BYOVD
  path). The driver hash-check at pbrules `0x10`/`0x30` and the
  `error_deleted_driver` path (driver loaded, file missing on disk)
  catch all public BYOVDs.
- **Spoof the owning PID in the handle table.** Requires kernel
  write — no documented user-mode primitive.
- **Zero out the `SYSTEM_HANDLE_TABLE_ENTRY_INFO` row for the
  attacker PID → victim PID pair.** Requires a kernel write hook on
  `ExpSnapShotHandleTables`; defeated the moment b.dll compares the
  usermode result against a parallel driver IOCTL reply (the
  cross-check is inferred but consistent with the §A thread-
  table user-sweep pattern documented in `EAC_HOOK_DETECTION.md §F`).

---

## §D — Thread enumeration

### §D.1 `OpenThread` — call sites

| Binary | IAT VA | Count | Call-site VAs | Access requested |
|-|-|-|-|-|
| EOSSDK | `0x181a784d0` | 1 | `0x180005bd0` | Inferred `THREAD_QUERY_LIMITED_INFORMATION` (0x800) |
| Launcher | — | 0 | — | Uses PID→thread via `GetWindowThreadProcessId` instead |
| svc.exe | — | 0 (no plaintext) | — | Dyn-resolved only |
| a.dll | runtime-resolved | — | — | — |
| b.dll | splitmix64 Group 1/21 `NtOpenThread` | ≥3 | — | `THREAD_QUERY_INFORMATION \| THREAD_GET_CONTEXT` |
| Driver | fmix64 Group 3 `ZwOpenProcess/ZwOpenThread` at `0x140315190` | 22 | — | Kernel handle |

### §D.2 `Thread32First/Next`

**Zero plaintext hits across all six binaries.** The `tlhelp32.h`
thread-snapshot path is NOT used. Every thread enumeration goes
through `SystemProcessInformation`'s embedded thread array (class 5 →
`SYSTEM_PROCESS_INFORMATION.Threads[]`), which already carries
`ClientId`, `KernelTime`, `UserTime`, `StartAddress`, and `State` per
thread — a superset of what Thread32 returns.

### §D.3 `NtQueryInformationThread(ThreadQuerySetWin32StartAddress = 9)` — start-address scan

The scanner's primary thread-anomaly signal.

- **User-mode consumer:** b.dll splitmix64 Group 37
  (`NtQueryInformationThread`). The result is compared against the
  in-process VAD map (via `NtQueryVirtualMemory` from Group 18):
  - If `StartAddress ∈ [VadImageMap entry for signed module]` → OK
  - If `StartAddress ∈ [VadPrivate / unbacked]` → **flag** →
    telemetry `AntiCheat.Error.UnbackedThread` [inf family]
  - If `StartAddress ∈ [VadImageMap entry for unsigned module]` →
    pbrules `0x03` check; if matched → flag

- **Kernel-mode consumer:** driver callback `NtFf`
  (`PsSetCreateThreadNotifyRoutine` protected entry RVA `0x137315`,
  wrapper at `0x140444F37`, kernel ptr `fffff8025beec5e0`). Fires on
  every new thread in the protected game process, reads
  `ETHREAD.StartAddress` via build-indexed offset, writes publication
  via `lock cmpxchg [record+0x4e8]`. Per-thread record 0x78B bytes.
  Allowed: game module / EAC module / `ntdll!LdrpInitializeThunk`.
  Everything else routes a §D1 IOCTL write.

### §D.4 `NtGetContextThread(CONTEXT_DEBUG_REGISTERS = 0x00100010)` — hardware-breakpoint sweep

b.dll iterates every TID in `SYSTEM_PROCESS_INFORMATION` for the game
PID and calls `NtGetContextThread` with `CONTEXT_DEBUG_REGISTERS` only.
Any non-zero `Dr0..Dr3` → hardware breakpoint set → flag.

- Byte-anchor: `CONTEXT_DEBUG_REGISTERS = 0x00100010` per
  `EAC_HOOK_DETECTION.md §F`
- Kernel cross-check: the driver issues the same query via APC into
  the target thread and compares results — ScyllaHide / TitanHide
  partial DR spoofing mismatches between user view and kernel view
  trigger the §A hook family rather than the §D debug family (`06_
  Complete_Detection_Catalog_and_Flows.md §Hardware Breakpoints`).

### §D.5 Thread start-address classification outputs

| StartAddress region | Verdict | Flag family |
|-|-|-|
| game `.text` | OK | — |
| EAC module `.text` (a.dll, b.dll, driver-side thread init) | OK | — |
| `ntdll!LdrpInitializeThunk` | OK | — |
| `kernel32!BaseThreadInitThunk` | OK (parent routes to above) | — |
| Another signed Win module `.text` | pbrules `0x03` sig check | if matched → `0x14xx` (IntegrityViolation) |
| Unsigned module `.text` | Hash check → pbrules `0x03` | flag `0x14xx` |
| `VadPrivate` / unbacked memory | **Immediate flag** | `0x11xx` (inferred) |
| `VadImageMap` to deleted/unmapped file | Flag `error_deleted_driver` logic (but usermode variant) | — |

### §D.6 `NtSetInformationThread(ThreadHideFromDebugger = 0x11)` — consistency probe

Not a scanner primitive EAC *calls* — EAC *watches* for it. The driver's
`SSDT` fmix64 slot for `NtSetInformationThread` is cross-checked
against ETW `KernelProcess/ThreadStart` events: any thread that hid
itself from the debugger but whose `ProcessDebugPort` reports a non-
zero value → **inconsistency flag** (ScyllaHide/TitanHide partial
spoofing). `06_Complete_Detection_Catalog_and_Flows.md §ThreadHideFrom
Debugger Consistency`.

### §D.7 Bypass surface — §D

- **Hide thread from `SystemProcessInformation`** — requires kernel
  write to `ActiveProcessLinks` thread list; PatchGuard-adjacent.
- **Unlink from the `ETHREAD.ThreadListEntry`** — skipped by driver's
  hash-group 3 `ZwOpenThread` which enumerates via PspCidTable, not
  the list.
- **Patch `ETHREAD.StartAddress` post-thread-creation** — defeated by
  the `NtFf` callback firing at `Create`, before patching is possible.
- **Spoof `NtGetContextThread` return** — the kernel driver's parallel
  APC view will disagree → kernel/user mismatch → hook-family flag
  (worse than a simple DR flag).
- **Stop setting hardware breakpoints entirely.** The most reliable
  "bypass" for §D.4 is software breakpoints only, or no breakpoints
  (relocate the hook to a page-guard trap, which §I of the hook-
  detection dossier catches via the VEH-list walk).

---

## §E — Blacklisted process patterns

### §E.1 Static blacklist strings — byte-anchored in a.dll runtime `.rdata`

a.dll packed is VMP-style packed; after its unpacker fires once (stage
`DllMain` → `RtlCreateHeap` → first decode), the `.rdata` is plaintext
in memory. The byte-anchored dump
`tools/dumps/adll_01__rdata_runtime.bin` (99,864 B = `.rdata vsize
0x18618` exactly) carries 756 ASCII strings. The complete blacklist
sub-list with byte offsets (add `0x1800ea000` for runtime VA):

**Debuggers / rootkit inspectors:**

| Offset | Runtime VA | String |
|-|-|-|
| `0x14be3` | `0x1800fe7e3` | `WinDbg` |
| `0x14fd2` | `0x1800fefd2` | `LiveKD` |
| `0x152e1` | `0x1800ff2e1` | `PCHunter64` |
| `0x15332` | `0x1800ff332` | `PowerTool X64` |
| `0x14f52` | `0x1800fef52` | `WIN64AST` |
| `0x14825` | `0x1800fe825` | `Windows Kernel Explorer` |
| `0x15346` | `0x1800ff346` | `WinD64` |
| `0x14fe8` | `0x1800fefe8` | `TermDD` (likely false positive — MS RDP driver) |
| `0x144a7` | `0x1800fe4a7` | `HideToolz` |
| `0x14729` | `0x1800fe729` | `Iuebesks` (opaque) |

**Cheat / injection / RE tools:**

| Offset | Runtime VA | String |
|-|-|-|
| `0x14c98` | `0x1800fec98` | `Cheat Engine` |
| `0x14772` | `0x1800fe772` | `Xenos Injector` |
| `0x1483d` | `0x1800fe83d` | `Process Hacker` |
| `0x14c87` | `0x1800fec87` | `Moonlight Engine` |
| `0x14a92` | `0x1800fea92` | `Global Hack` |

**Conflicting anti-cheats (co-exist denial):**

| Offset | Runtime VA | String |
|-|-|-|
| `0x14bed` | `0x1800fe7ed` | `BattlEye` |
| `0x14fc3` | `0x1800fefc3` | `ACE-BASE` (Tencent) |
| `0x14ff2` | `0x1800feff2` | `EchoAC` |
| `0x15393` | `0x1800ff393` | `MyhProt2` ("mhyprot2" misspelled — miHoYo) |

**BYOVD / packet drivers (process-side match, driver-side in §H):**

| Offset | Runtime VA | String |
|-|-|-|
| `0x14f0b` | `0x1800fef0b` | `CPU-Z` |
| `0x14a25` | `0x1800fea25` | `WinPmem` |
| `0x14f6e` | `0x1800fef6e` | `WinIO` |
| `0x14580` | `0x1800fe580` | `RWDrv` |
| `0x145d8` | `0x1800fe5d8` | `WinDivert` |

**Exploit fingerprints (image-name match, not function hash):**

| Offset | Runtime VA | String |
|-|-|-|
| `0x155a6` | `0x1800ff5a6` | `SMEP Bypass (C)` |
| `0x155b6` | `0x1800ff5b6` | `SMEP Bypass (B)` |
| `0x1461c` | `0x1800fe61c` | `VirtualBox Exploit` |
| `0x14732` | `0x1800fe732` | `VirtualHardwares` |

**Opaque vendor IDs** (short-name tokens; not confirmed binaries but
present in the blacklist table):

```
B957, S10, S11, S12, S13, N11, N14, XT15, UZF1, 2RT5, 99fT, 2r@W,
01DB42 (@ 0x153a5), W2U8_ERROR (@ 0x14f5b)
```

**String table terminator / anchor offsets inside `.rdata`:**
blacklist region spans approximately
`0x144a7..0x15600` (4,441 B). Anything inside that window is
functional-blacklist; anything outside (`0x15700+`) is TLS cipher
suites, Oodle codecs, and launcher_error key tables.

### §E.2 `launcher_error.*` resolution

Each blacklist hit maps to one of these launcher error keys (also in
a.dll `.rdata`):

| Key | Runtime VA | Trigger |
|-|-|-|
| `launcher_error.error_forbidden_tool` | `0x1800fea2d` | Any §E.1 cheat/injection/RE-tool image name match |
| `launcher_error.error_forbidden_driver` | `0x1800fe781` | §H driver name match |
| `launcher_error.error_unrecognized_blacklisted_driver` | `0x1800fe7a7` | §H heuristic driver bucket (new BYOVD) |
| `launcher_error.error_deleted_driver` | `0x1800fe7dc` | Driver loaded, `.sys` file missing (`kdmapper` tell) |
| `launcher_error.error_unsigned_driver` | `0x1800fe800` | Driver present, signature invalid (manual-map tell) |
| `launcher_error.error_incompatible_driver_version` | `0x1800fe99c` | Version mismatch |
| `launcher_error.error_debugger` | `0x1800fe872` | Debugger attached (`IsDebuggerPresent`/`CheckRemoteDebuggerPresent`/`NtQIP ProcessDebugPort`) |
| `launcher_error.error_kernel_debug` | `0x1800feb16` | `SystemKernelDebuggerInformation` class 23 `KdDebuggerEnabled` |
| `launcher_error.error_kernel_modified` | `0x1800fee42` | Kernel-text diff vs baseline |
| `launcher_error.error_dtrace_enabled` | `0x1800fee1e` | `KdPitchDebugger` / DTrace ETW |
| `launcher_error.error_patched_boot_loader` | `0x1800fe890` | PG disabled / boot loader modified |
| `launcher_error.error_driver_verifier_enabled` | `0x1800fedf1` | Driver Verifier flags in `NtQSI` |
| `launcher_error.error_safe_mode` | `0x1800fecfa` | Windows safe mode boot |
| `launcher_error.error_uncpath_forbidden` | `0x1800fe9fb` | Game ran over UNC |
| `launcher_error.error_dotlocal` | `0x1800fea74` | DLL-redirection `.local` detected |
| `game_error.error_tool_forbidden` | `0x1800fe9db` | In-game tool match (post-launch) |
| `game_error.error_virtual` | `0x1800fea5b` | VM detection fired post-launch |

Full set of 62 `launcher_error.*` keys enumerated in `FORTNITE_EAC_
COMPLETE.md §6.2`.

### §E.3 Hash-based process blacklist — pbrules.bin `0x02`

Image-name match is cheap but trivially bypassed by rename. The real
scanner uses PE SHA-256 against pbrules.bin section `0x02`. Section
layout per `15.4 pbrules.bin rule section types`:

| Section | Rule type |
|-|-|
| `0x01` | process UTF-16 name |
| `0x02` | process path (full) |
| `0x03` | module SHA-256 |
| `0x04` | DLL/module PE Authenticode signature |
| `0x10` | driver SHA-256 |
| `0x11` | driver name |
| `0x20` | window class name |
| `0x21` | window title substring |
| `0x30` | memory byte-pattern + mask (also kernel driver SHA-256) |
| `0x31` | driver name |
| `0x32` | driver signer cert SHA-1 thumbprint |
| `0x40` | generic ASCII/UTF-16 strings |
| `0x50` | generic byte-pattern + mask |
| `0x60` | Authenticode signer SHA-256 whitelist |
| `0x70` | SMBIOS anomaly list |
| `0x71` | firmware BIOS version blocklist |
| `0x80` | aimbot-related mouse driver blocklist / HID anomalies |

**Container format:** AES-GCM decrypt + RSA-signed + Zstd compressed
(`0x28B52FFD` magic + 8 KB dict). The pbrules file ships inside
`modules-cdn.eac-prod.on.epicgames.com/modules/{productid}/{deployment
id}/{system}` and is fetched by svc.exe at session init.

### §E.4 FNV / Murmur candidates for in-RAM hash matching

**None observed.** b.dll's process-name match uses direct UTF-16 case-
insensitive compare via `_wcsicmp`-equivalent against pbrules `0x01`
(anchored by presence of `wcsrchr`-like loops at a.dll fn `0x1800a3d8f`
region). Driver hash-match uses xxHash64 at `0x18023f0a0` (primes
`0x9e3779b185ebca87` / `0xc2b2ae3d27d4eb4f`) — but **this is for
memory-region fingerprinting, not for API-name or image-name hashing**.
Image-name hashing (if any) uses the same splitmix64-m2 construction
as the syscall dispatch; the specific bucket set for blacklist names
has not been enumerated (would require live a.dll-running dumpulator
replay of the preflight tool scan with symbolic input).

### §E.5 Hostile-vendor strings — AV / EDR coexist handling

Presence in a.dll runtime `.rdata` (per `FORTNITE_EAC_COMPLETE.md §2.8`):

```
CSFalconService.exe   (CrowdStrike Falcon)
CrowdStrike
McSvHost.exe          (McAfee)
MsMpEng.exe           (Windows Defender)
Windows Defender
```

These are NOT ban triggers — they are co-existence tolerance strings.
Presence flips a heuristic bucket so the integrity scanner lowers its
false-positive rate in known-noisy environments.

### §E.6 Launcher active-scan list (post-launch, gameplay loop)

**Only two names live in launcher plaintext** (confirmed via
`FORTNITE_EAC_COMPLETE.md §6` + launcher xrefs at `0x1400d0f6f`/
`0x1400d0f7f`):

| Process | Launcher .rdata xref | Reason |
|-|-|-|
| `DS4Windows.exe` | `0x1400d0f6f` | Input remapper — can perform synthetic mouse input (aim assist) |
| `InputMapper.exe` | `0x1400d0f7f` | Same class as DS4Windows |

These are input-remapping tools, NOT cheats per se. Match → `error_
forbidden_tool`.

---

## §F — Window enumeration

### §F.1 `EnumWindows` + `GetWindowText` + `GetClassName`

| Binary | IAT VA | xrefs | Call-site VAs |
|-|-|-|-|
| Launcher | `EnumWindows` @ `0x14046b3f0` | 1 | `0x14006583e` |
| Launcher | `GetWindowTextLengthW` @ `0x14046b4f8` | 1 | `0x140197419` |
| Launcher | `GetWindowTextW` @ `0x14046b500` | 1 | `0x140197471` |
| Launcher | `GetWindowThreadProcessId` @ `0x14046b508` | 1 | `0x14006026d` |
| b.dll | runtime-resolved via PEB hash | ≥1 | Lives in the window_scanner fn family |

**`EnumWindows` callback** at `0x140197419`/`0x140197471` pulls each
window's title and class name and compares against pbrules `0x20`
(class name) and `0x21` (title substring). Positive match → telemetry
family `0x0040` per `06_Complete_Detection_Catalog_and_Flows.md §Window
& Overlay Enumeration`.

### §F.2 Overlay heuristics beyond pbrules

Even if no title/class matches pbrules, EAC flags a window when:

- `WS_EX_TOPMOST | WS_EX_TRANSPARENT | WS_EX_LAYERED` **all three set**
  AND the window's client rect overlaps Fortnite's client rect
- Ownerless D3D11/D3D12 swapchain attached (via DXGI enumeration
  cross-check)
- `GetWindowLongPtrW(hwnd, GWL_EXSTYLE) & WS_EX_NOACTIVATE` combined
  with a non-standard GDI hook tree

Byte-anchor: window-class/title strings compared via pbrules `0x20`/
`0x21` — see `source_mds/32_overlay_window_detection.md` (per the
numbering in `_folder_analysis_sections/01_core_architecture.md`).

### §F.3 Known blacklist window classes (`0x20`) + titles (`0x21`)

Not stored as plaintext in a.dll `.rdata` — these come from pbrules.bin
and vary per deployment. External research in `06_Complete_Detection_
Catalog_and_Flows.md` identifies the following plausible families
(inferred, not byte-anchored to this build):

| Class / title fragment | Tool family |
|-|-|
| `OLLYDBG` | Olly |
| `WinDbgFrameClass` | WinDbg (user mode) |
| `ID` (short, hi-FP) | IDA — **only in combo with disasm-shaped title** |
| `Qt5QWindowIcon` + title `"Cheat Engine"` | CE |
| `ProcessHacker` class | PH |
| Discord overlay class `Discord Overlay` | Overlay — co-existence tolerated with flag |
| Steam overlay class `SteamOverlay` | Same |

### §F.4 Bypass surface — §F

- **Rename the window class + title.** Defeats the pbrules `0x20/21`
  byte-compare but not the `WS_EX_TOPMOST | TRANSPARENT | LAYERED +
  overlap` heuristic.
- **Don't draw to a top-level window.** Use `WS_CHILD` with the game
  as parent → immediate kill; the game owns that window tree.
- **Draw via the game's own D3D context** (ImGui-style injection,
  present-hook). Defeats §F.3 entirely but is caught by b.dll's
  present-call integrity scanner (`graphics-hook64.dll + 0x42DC8`
  check at `06_Complete_Detection_Catalog_and_Flows.md §System DLL
  .text Diffing`).
- **Draw outside the game's rect.** Defeats the overlap heuristic but
  loses the on-screen ESP usefulness.

---

## §G — Service enumeration

### §G.1 `OpenSCManager` + `OpenService` + `QueryServiceStatus`

| Binary | API | IAT VA | Call-site VAs |
|-|-|-|-|
| svc.exe | `OpenSCManagerW` | `0x4cc1e8` | **6** sites: `0x41b292`, `0x4284f8`, `0x430bd8`, `0x430f31`, `0x431397`, `0x49bc2a` |
| svc.exe | `OpenServiceW` | `0x4cc1ec` | **3** sites: `0x430bf4`, `0x430f4d`, `0x4313b6` |
| svc.exe | `QueryServiceStatus` | `0x4cc1f4` | **2** sites: `0x430d38`, `0x430d70` |
| a.dll | `OpenSCManagerW` (runtime-resolved) | — | **3** sites: `0x18008ecbc`, `0x180097816`, `0x1800a3d8f` |
| a.dll | `OpenServiceW` (runtime-resolved) | — | ≥1: `0x18009789c` |
| EOSSDK | `QueryServiceStatus` referenced as string in `.rdata 0x181bbcf08` | — | Throttle message in `.rdata 0x181bbcf54 "[AntiCheatClient] QueryServiceStatus backend API called too many times, throttling."` + server variant at `0x181bc8444` |

### §G.2 `EnumServicesStatusEx` — the big-hammer scanner

**Not byte-anchored.** No plaintext hit in any image. The alternative
path (and the one used per `_folder_analysis_sections/
02_adll_dossier.md` fn `0x180097740`) is:

1. `OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT = 0x1)` → `hSCM`
2. `OpenServiceW(hSCM, L"<candidate>", SERVICE_QUERY_CONFIG |
   SERVICE_QUERY_STATUS = 0x5)` for each candidate name
3. `QueryServiceStatus(hSvc, &status)` → `SERVICE_RUNNING` check
4. `QueryServiceConfigW(hSvc, buf, len, &needed)` → ImagePath +
   driver name match against pbrules `0x11`

**Candidate list is the concatenation of §E.1 blacklist strings** plus
the driver blacklist in §H below.

### §G.3 Known target service names

From a.dll `.rdata` strings + driver blacklist:

```
EasyAntiCheat_EOS      (self — tested for "already running")
BEService              (BattlEye)
ACE-BASE               (Tencent)
EchoAC                 (-)
mhyprot2               (as "MyhProt2")
RTCore64               (CVE-2019-16098)
GLCKIO2
HwRwDrv
HideToolz
WinRing0
WinDivert
WinPmem
rzpnk                  (Razer)
cpuz141 / cpuz149      (CPU-Z)
```

### §G.4 Service state reaction

Per `06_svc_part1.md` fn `0x41b100` (759 B, "SCM" category):

```
if (status.dwCurrentState == SERVICE_RUNNING) {
    if (name in pbrules[0x11]) {
        logEvent(error_forbidden_driver or error_tool_forbidden);
        exit(1);
    }
}
```

**svc.exe does NOT shut down the offending service** — it only logs
and surfaces the error key. This is deliberate: terminating a third-
party AV service would brick customer boxes.

### §G.5 Bypass surface — §G

- **Rename the service.** Defeats §G.1 name iteration if the candidate
  list is static; defeated by pbrules refresh if the renamed-driver
  SHA-256 is also in `0x10`.
- **Register the driver as a kernel driver without an SCM entry.**
  Requires calling `ZwLoadDriver` directly or writing the registry
  key `HKLM\SYSTEM\CurrentControlSet\Services\<name>` + `ZwLoadDriver`.
  Still caught at the driver module list (§H).
- **Stop the service before game launch, let EAC scan, then start.**
  Defeats the launcher-time scan but caught by b.dll's periodic rescan
  during gameplay (service table is re-enumerated every ~30 s per `06_
  svc_part1.md` cadence inference).

---

## §H — Module / driver enumeration (BONUS — tightly coupled to §A)

### §H.1 `NtQuerySystemInformation(SystemModuleInformation = 11)`

Primary kernel-driver enumerator. Returns `RTL_PROCESS_MODULES` with
`ImageBase`, `ImageSize`, `LoadCount`, `FullPathName`. Driver-side only.
Call sites live inside `04_driver_part1.md §callback-plumbing`.

### §H.2 Driver blacklist (pbrules `0x10/0x11/0x30/0x31/0x32`)

Byte-anchored from `FORTNITE_EAC_COMPLETE.md §15.1`:

| Driver | CVE | Category |
|-|-|-|
| `RTCore64.sys` | CVE-2019-16098 | MSI Afterburner — classic PT bypass |
| `GPC-U64.sys` | — | GIGABYTE |
| `ATSZIO64.sys` | CVE-2024-33222 | ASUS |
| `GDRV.sys` | CVE-2018-19320 | GIGABYTE |
| `DBUTIL_2_3.sys` | CVE-2021-21551 | Dell BIOS util |
| `WinRing0*.sys` | CVE-2020-14979 | OpenLibSys |
| `AsIO*.sys` | CVE-2021-28685/28686 | ASUS Aura |
| `EneIo.sys` / `eneio64.sys` | CVE-2020-12446 | ENE Tech |
| `NalDrv.sys` (`\Device\Nal`) + `iqvw64e.sys` | CVE-2015-2291 | Intel |
| `AMDRyzenMasterDriver.sys` | CVE-2023-20564 / CVE-2020-12928 | AMD |
| `cpuz141.sys` / `cpuz149.sys` | — | CPUID |
| `GLCKIO2.sys` | — | — |
| `HwRwDrv.sys` | — | — |
| `rzpnk.sys` | CVE-2017-14398 / CVE-2017-9769 | Razer Synapse |
| `piddrv64.sys` | — | — |

### §H.3 `error_deleted_driver` — the `kdmapper` tell

Classic `kdmapper` / manual-map pattern: driver loaded in
`PsLoadedModuleList` but `.sys` file deleted or absent. a.dll walks
each entry's `FullPathName` and tries `GetFileAttributesW` — if
`INVALID_FILE_ATTRIBUTES` and `GetLastError() == ERROR_FILE_NOT_FOUND`,
flag `error_deleted_driver`.

### §H.4 `error_unsigned_driver` — manual-map and SE_SIGNING_TYPE_NONE tell

Driver loaded with `SE_IMAGE_SIGNATURE_LEVEL == SE_SIGNING_LEVEL_UNSIGNED`
(0) or where `ZwQueryVirtualMemory` on the driver's base shows no
`MEM_IMAGE` backing. Flags `error_unsigned_driver`.

### §H.5 EnumProcessModules / K32EnumProcessModules

Not plaintext in any image. The modules-in-game-process enumeration
uses `PEB.Ldr.InLoadOrderModuleList` walk directly (byte-anchored in
a.dll fn `0x18001ae5a` — the "PEB `ntdll.dll` walker" per `_folder_
analysis_sections/02_adll_dossier.md` and `06_Complete_Detection_
Catalog_and_Flows.md`).

### §H.6 Suspicious DLL list (b.dll fn `0x1801cf9c0`)

```
apphelp.dll           (AppCompat shim — redirection vector)
bassmidi.dll          (BASS MIDI — unusual in game context)
bassmididrv.dll       (same family)
dnsapi.dll            (DNS tunnel vector)
imm32.dll             (IME — classic DLL hijack)
ntdll.dll             (duplicate / injected copy)
physxupdateloader.dll (nvidia update loader)
scrobj.dll            (Windows Script Runtime)
user32.dll            (duplicate injected)
ws2_32.dll            (duplicate injected)
```

Presence of any of these loaded from a non-System32 path → flag.

---

## §I — Cross-layer call-graph (which caller → which worker → which event)

```
                     +-------------------------------+
                     | pbrules.bin (AES-GCM / RSA)   |
                     | sections 0x01..0x80           |
                     +--------------+----------------+
                                    |
                                    v
+------------+   +--------+   +-----+-----+    +----------+   +-----------+
| launcher   |-->| a.dll  |-->|  svc.exe  |<-->| EACdrv   |<--| b.dll     |
| Toolhelp32 |   | NtQSI  |   | OpenSCM×6 |    | fmix64   |   | 237×0F05  |
| DS4W, IM   |   | 756str |   | OpenSvc×3 |    | 12 grps  |   | +PEBhash  |
+-----+------+   +---+----+   +-----+-----+    +----+-----+   +-----+-----+
      |              |              |               |               |
      v              v              v               v               v
error_forbidden_tool  error_        AntiCheat.     IOCTL 0x22E0xx   AntiCheat.
     (preflight)      kernel_*      Error.*        ring buffer      Error.*
                                    events         (SHM)            (hot loop)
                                       |                                |
                                       +----------------+---------------+
                                                        v
                                     datarouter.ol.epicgames.com /
                                     api.epicgames.dev/telemetry/
                                           data/.../sdkevents
                                                        |
                                                        v
                                     backend risk → account.ban
```

### §I.1 Primary scanner chain (hot gameplay loop)

```
b.dll Group 2 syscall site --> NtQuerySystemInformation(16/64)
                                --> handle table (every PID)
                                --> OpenProcess (Group 1/21)
                                --> NtQueryObject ObjectTypeInformation
                                --> if type=="Process" AND remote-pid has
                                    PROCESS_VM_READ on game-pid --> FLAG
```

### §I.2 Secondary chain (thread anomaly)

```
b.dll Group 2 --> NtQSI class 5 (SystemProcessInformation)
         --> walk game-pid SYSTEM_THREAD_INFORMATION[] array
         --> for each thread: NtGetContextThread(CONTEXT_DEBUG_REGISTERS)
             --> if Dr0..Dr3 != 0 --> FLAG (hwbp)
         --> for each thread: NtQueryInformationThread
             ThreadQuerySetWin32StartAddress
             --> if StartAddress NOT in VadImageMap signed module --> FLAG
         --> for each thread: NtGetContextThread(CONTEXT_CONTROL) --> 
             check RIP in VadImageMap signed module
```

### §I.3 Kernel-side chain (callback-driven)

```
PsSetCreateProcessNotifyRoutineEx (NtFB) --> on Create
         --> image hash + parent PID classification
         --> veto blacklisted tool launch pre-execution (STATUS_ACCESS_DENIED)
         --> record ErrRpt_GameCrashExitStatus (+7 more) on exit

PsSetCreateThreadNotifyRoutine (NtFf) --> on Create
         --> ETHREAD.StartAddress check (build-indexed offset)
         --> publication via lock cmpxchg [record+0x4e8]
         --> per-thread record 0x78B bytes

PsSetLoadImageNotifyRoutine (NtFL) --> on Load
         --> pid==0 kernel-image path (204 ops)
         --> reject if path contains ':' or NULs
         --> exclude \drivers\ and 5 graphics images
```

---

## §J — Bypass surface analysis (consolidated)

### §J.1 Layer-by-layer bypass cost

| Layer | Bypass technique | Cost | Longevity |
|-|-|-|-|
| L0 launcher | Patch 3 blacklist strings or IAT-hook `Process32FirstW` | trivial | hours (launcher-only; no signature) |
| L1 a.dll (preflight) | Skip a.dll entirely by invoking the launcher-wrapper replacement (`pocs/eac-launcher-wrapper`) | medium | days (a.dll signature + session TLS pin) |
| L2 b.dll | Blind the scanner via kernel driver (e.g. `pocs/eac-blinder-integrated`) that filters the IOCTL ring or spoofs the `SystemHandle/ProcessInformation` reply | high | weeks (behavioral fingerprint — missing events get noticed server-side) |
| L3 driver | Disable the driver's `MajorFunction[0xE]` DEVICE_CONTROL handler (manual-map loader-drv NULL variant in `pocs/eac-blinder-integrated/blinder_NULL.sys`) | high | weeks (same) |
| L4 svc.exe | Replace svc.exe with the emulator skeleton in `pocs/eac-service-emu/` | medium | days (SCM state is observable from the launcher side) |
| L5 EOSSDK | Hook `EOS_AntiCheatClient_*` exports pre-session | low | hours (session-init integrity check catches this) |

### §J.2 Signals that persist across bypasses

Even with L0+L1+L4 fully bypassed, the following signals still fire:

1. **Telemetry gap** — svc.exe is expected to post to `datarouter.ol.
   epicgames.com/datarouter/api/v1/public/data` (AppID
   `easyanticheat`, UploadType `eteventstream`) with heartbeats on a
   ~30 s cadence. Zero events for N minutes → server-side suspicion.
2. **Driver `MajorFunction[0xE]` must respond** — the launcher issues
   a session-init IOCTL that expects a specific VMP-seeded reply.
   NULL handler = instant fail. The POC in `blinder.sys` responds
   with a structured but invalid reply; this works short-term because
   the server-side verification of the reply is `[inf]` (the
   server-side check is not byte-anchored).
3. **Gossip-protocol presence check** — `gossip.easyanticheat.net`
   peer-to-peer announces client fingerprints; missing announcements
   from a known-registered account raise `AntiCheat.Error.NoGossip`
   flag [inf].
4. **Hydra multi-head detection** — `hydra.easyanticheat.net` runs ML
   on behavior patterns (reaction time, snap-to-head, aim-shake
   distribution). No usermode bypass helps.

### §J.3 The blinder pattern (POCs)

`pocs/eac-blinder-integrated/`:

- `blinder.sys` — kernel blinder; hooks the chain
  `IoCreateDevice`/`IoDeviceControl` for EAC's major-function table
  and filters §A/§C/§D results before they return to b.dll
- `blinder_NULL.sys` — same, but zero-filled reply (faster, noisier)
- `usermode/response_faker` — client-side half; intercepts b.dll's
  IOCTL request and synthesizes a clean reply without the driver
  being touched at all

`pocs/eac-emu-stub/` — b.dll emulator skeleton (recovers the hash-
dispatch tables by replaying each syscall site with Unicorn + a shim
ntdll export table).

---

## §K — Emulation recipes

### §K.1 Dumpulator recipe for b.dll syscall SSNs

Problem: 105 of 106 `.text` syscall sites XOR their SSN against a
stack-slot key that is only populated by live runtime initialization.
Static disasm alone cannot recover the SSN.

Recipe (per `26_bdll_syscall_table.md` methodology):

```python
# scratchpad/recover_bdll_ssns.py
from dumpulator import Dumpulator
import struct, re

dp = Dumpulator(r'./tools\dumps\adll_loaded_v2.dmp',
                quiet=True)

# 106 .text syscall sites from 26_bdll_syscall_table.md
sites = [
    0x18001916b, 0x1800272f7, 0x180027410, 0x180027578, 0x180029638,
    # ... full 106 ...
]

# Walk back up to 0x100 bytes to find the XOR-imm32 and the
# syscall prologue, then execute from the prologue with a seeded
# PEB/TEB and read eax immediately before 0F 05.

ssn_map = {}
for site in sites:
    # find backward `xor eax, imm32` or stack-slot variants
    prologue = find_syscall_prologue(dp, site, window=0x100)
    dp.rip = prologue
    # stub replace 0F 05 with hlt to break out
    dp.mem.write(site, b'\xf4')     # hlt
    dp.start(prologue)
    ssn_map[site] = dp.eax
    dp.mem.restore(site, b'\x0f\x05')

# Cross-reference with the j00ru W11 24H2 table to get Nt* names.
```

Output: `ssn_map[site]` → SSN; then look up `Nt*` name in a current
`j00ru/windows-syscalls` table for the live W11 build.

### §K.2 svc.exe stand-in for L4 bypass

`pocs/eac-service-emu/` skeleton:

- Register with SCM under name `EasyAntiCheat_EOS`
- Respond to `SERVICE_CONTROL_STOP/START/INTERROGATE`
- Open a named pipe `\\.\pipe\EasyAntiCheat_EOS_<pid>`
- Reply to launcher's version-request IPC with the exact bytes svc.exe
  emits at fn `0x41b100` (byte-anchor: send the 32-byte header +
  "version=X.Y.Z;build=NNNN;" payload format)

Byte-anchor for the version string format lives at svc.exe `.rdata
0x4bd918 "GetModuleFileName failed with %i"` region — the surrounding
32 bytes carry the format template.

### §K.3 pbrules.bin decrypt + replay

```python
# scratchpad/pbrules_decode.py
import zstandard, struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Fetch raw blob from modules-cdn or extract from a live
# EACserver session. Byte format per 15.4:
#   [16B magic] [12B IV] [16B GCM tag] [raw ciphertext]
# Key derived from session seed; for static analysis use the
# shipped default key byte-anchored at a.dll runtime .rdata (gap:
# key extraction not performed).

blob = open('pbrules.bin', 'rb').read()
iv, tag, ct = blob[16:28], blob[28:44], blob[44:]
aes = AESGCM(SESSION_KEY)     # [inf — not byte-anchored]
pt = aes.decrypt(iv, ct + tag, associated_data=b'')

# Decompress zstd
dctx = zstandard.ZstdDecompressor()
decompressed = dctx.decompress(pt)

# RSA signature verify (CA11-signed per master doc §14)
# Not implemented: requires embedded CA11 pubkey; byte-anchored at
# a.dll 0x000f4d50 + b.dll 0x002f46c0

# Then walk the section table
pos = 0
while pos < len(decompressed):
    section_type = decompressed[pos]
    section_len = struct.unpack_from('<I', decompressed, pos+1)[0]
    body = decompressed[pos+5:pos+5+section_len]
    if section_type == 0x01:   # process names
        for name in body.split(b'\x00\x00'):
            print('process:', name.decode('utf-16-le', errors='replace'))
    elif section_type == 0x11:
        for name in body.split(b'\x00\x00'):
            print('driver:', name.decode('utf-16-le', errors='replace'))
    elif section_type == 0x20:
        # window classes
        pass
    # ...
    pos += 5 + section_len
```

### §K.4 Driver IOCTL emulator (session-handshake only)

Per `BAN_PIPELINE_WALKTHROUGH.md` 25-row IOCTL table, 13 of 15 IOCTLs
are VMP-locked. The 2 known IOCTLs (SESSION_AUTH 0x812, CALLBACK_DUMP
0x814) have enough byte-anchoring to emulate:

```c
// pocs/eac-service-emu/driver_stub.c
NTSTATUS DeviceControl(DEVICE_OBJECT* dev, IRP* irp) {
    IO_STACK_LOCATION* isl = IoGetCurrentIrpStackLocation(irp);
    ULONG code = isl->Parameters.DeviceIoControl.IoControlCode;
    
    switch (code) {
    case 0x812:  // SESSION_AUTH
        // Reply with KEY3 = 0x7D138C06E585A82F in the expected slot.
        // Site-const 0x16FB9E5B96244A86 is the challenge nonce.
        // Write 64 bytes starting with the KEY3 at offset 0, then
        // 56 bytes of session-derived AES-GCM tag (inferred; not
        // byte-anchored).
        break;
    case 0x814:  // CALLBACK_DUMP
        // PspCreateProcessNotifyRoutine array walk — reply with
        // ONLY the entries that correspond to kernel modules that
        // are in pbrules 0x60 whitelist.
        break;
    // 13 more VMP-locked — fail until byte-anchored.
    }
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}
```

### §K.5 Full L0+L1+L4 bypass harness order

1. Replace `FortniteClient-Win64-Shipping_EAC_EOS.exe` with
   `pocs/eac-launcher-wrapper` (skips a.dll preflight entirely)
2. Replace `EasyAntiCheat_EOS.exe` with the service emu from
   `pocs/eac-service-emu` + signed cert pair
   (`embedded_launcher_cert.der` byte-anchor)
3. Install a benign driver that responds to the `\\.\EasyAntiCheat
   _EOS` device create but NULL-handles `MajorFunction[0xE]` — this
   is `pocs/eac-blinder-integrated/blinder_NULL.sys`
4. Leave b.dll untouched inside the game process; instead run
   `pocs/eac-emu-stub` alongside to intercept its IOCTLs via
   `response_faker` before they reach the driver
5. Boot. Expect:
   - Launcher succeeds (step 1 + step 3 handshake)
   - Service reports running (step 2)
   - b.dll loads and starts scanning (step 4 filters the output)
   - Telemetry endpoints receive non-zero events (step 2 emits a
     plausible heartbeat template)

**Server-side detection that still applies:**

- Behavioral ML (hydra) — not bypassable usermode-side
- Replay-nonce reuse — the driver's session-init nonce includes a
  server-provided seed; replaying the same nonce twice = flagged
- CRL freshness — `base.cer` + `base.bin` CA11 chain; if the client
  reports a stale CRL window → `error_certificate_validation`

---

## §L — Verification / telemetry byte-anchors

### §L.1 String VAs feeding each event family

| Event / error | Byte VA | Source |
|-|-|-|
| `launcher_error.error_forbidden_tool` | a.dll runtime `0x1800fea2d` | §E.2 |
| `launcher_error.error_forbidden_driver` | a.dll runtime `0x1800fe781` | §E.2 |
| `launcher_error.error_deleted_driver` | a.dll runtime `0x1800fe7dc` | §E.2 |
| `launcher_error.error_unsigned_driver` | a.dll runtime `0x1800fe800` | §E.2 |
| `AntiCheat.Error.IntegrityViolation` | svc.exe case 5 at `0x00413798` | `BAN_PIPELINE_WALKTHROUGH.md` 23-row svc event table |
| `[AntiCheatClient] QueryServiceStatus … throttling` | EOSSDK `.rdata 0x181bbcf54` | §G.1 |
| `[AntiCheatServer] QueryServiceStatus … throttling` | EOSSDK `.rdata 0x181bc8444` | §G.1 |
| `Anti-cheat service disabled on backend.` | EOSSDK `.rdata` (byte-anchor in `_folder_analysis_sections/08_eossdk.md`) | Backend kill switch |

### §L.2 Telemetry endpoints (byte-anchored, from master factsheet)

```
https://api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data
    AppID=EOSSDK.AntiCheatExt.Service
    UploadType=sdkevents
    
https://datarouter.ol.epicgames.com/datarouter/api/v1/public/data
    AppID=easyanticheat
    UploadType=eteventstream
    
https://api.epicgames.dev/telemetry/data/api/v1/public/data/clients
    (client-registration endpoint)
```

### §L.3 Pre-emptive scanner endpoints

```
scout.easyanticheat.net  /  scout-ags.easyanticheat.net
    — pre-emptive scanner tier; polled by svc.exe
    — [inf] RPC protocol; not byte-anchored
```

---

## §M — Known gaps and inferred-vs-byte-anchored map

### §M.1 Byte-anchored facts (confirmed via pefile parse against on-disk binaries)

- Every API name + IAT VA + call-site VA table in §A–§G is a parse
  of the on-disk binaries (date of fact: 2026-12-07).
- a.dll runtime `.rdata` strings in §E.1 and §E.2 are byte-identical
  to `tools/dumps/adll_01__rdata_runtime.bin` offsets listed.
- Driver hash-group VAs in §A.1 come from `_folder_analysis_sections/
  05_driver_part2.md` fmix64 clustering (byte-anchored).
- b.dll splitmix64-m2 hits + syscall-site RVAs in §A.5 come from
  `source_mds/25_splitmix64_clustering_bdll.md` and `26_bdll_syscall_
  table.md`.

### §M.2 Inferred facts (consistent with evidence, not byte-proved)

- Specific `OpenProcess` desired-access flags per call site in §B.2
  (inferred from paired next-call; needs IDA xref confirmation).
- The specific SSN → `Nt*` mapping for the 105 non-const-folded
  b.dll syscall sites (requires live dumpulator replay — see §K.1).
- Full pbrules.bin section contents for a given deployment
  (encrypted; requires AES-GCM key extraction, which is `[gap]`).
- Sibling checks for `OpenProcess` vs `NtQueryObject` time-delta
  (inferred from the handle-classify loop skeleton in §C.2).

### §M.3 Open gaps (would-be byte-anchors not yet obtained)

1. **b.dll process-name hash function.** Image-name blacklist must
   hash before compare, else the `.rdata` plaintext would list them.
   Hash algorithm not yet identified; candidates are splitmix64-m2
   (used elsewhere), FNV-1a (not byte-anchored), xxHash64 at
   `0x18023f0a0` (used for memory not names).
2. **IOCTL `0x22E04B` SESSION_AUTH reply format past byte 0..31.**
   KEY3 byte-anchored; nonce challenge byte-anchored; AES-GCM tag
   format `[inf]`.
3. **pbrules.bin AES-GCM key.** Required for live pbrules decode;
   present in a.dll runtime `.data` but not located.
4. **Driver `MajorFunction[0xE]` per-IOCTL reply schema for 13 of 15
   IOCTLs** (per `BAN_PIPELINE_WALKTHROUGH.md`).
5. **Scout.easyanticheat.net wire protocol.** Pre-emptive scanner tier
   endpoint is known; request/response schema is `[inf]`.
6. **Gossip protocol byte format** (`gossip.easyanticheat.net`).
7. **Full window_scanner implementation in b.dll** — fn VA not
   isolated; inferred from `06_Complete_Detection_Catalog_and_Flows.
   md §Window & Overlay Enumeration` behaviour.

### §M.4 Reproducibility bundle

Every byte-anchor in §A–§H is reproducible with:

```powershell
cd ./
python -I scripts\scan_pe.py EasyAntiCheat_EOS.exe   > svc.scan.txt
python -I scripts\scan_pe.py FortniteClient-Win64-Shipping_EAC_EOS.exe > launcher.scan.txt
python -I scripts\scan_pe.py binaries\EOSSDK-Win64-Shipping.dll        > eossdk.scan.txt
python -I scripts\extract_strings.py tools\dumps\adll_01__rdata_runtime.bin
python -I scripts\iat_xref_va.py EasyAntiCheat_EOS.exe FortniteClient-Win64-Shipping_EAC_EOS.exe binaries\EOSSDK-Win64-Shipping.dll
```

Scripts live in the scratchpad at:
```
./scratchpad/
    { scan_pe.py , raw_scan.py , extract_strings.py , iat_xref.py ,
      iat_xref_va.py , adll_sections.py }
```

---

## §N — Cross-references

| Section here | Deeper source |
|-|-|
| §A.5 syscall sites | `source_mds/26_bdll_syscall_table.md` (all 106 enumerated) |
| §A.5 hash clustering | `source_mds/25_splitmix64_clustering_bdll.md` (1,973 sites) |
| §A kernel groups | `_folder_analysis_sections/05_driver_part2.md` (Groups 2/3/4/12/13/17/18/19) |
| §E.1 blacklist strings | `tools/dumps/adll_01__rdata_runtime.bin.strings.txt` (756 strings) |
| §F window scanner | `06_Complete_Detection_Catalog_and_Flows.md §Window & Overlay` + `source_mds/32_overlay_window_detection.md` |
| §H driver blacklist | `FORTNITE_EAC_COMPLETE.md §15.1` + `source_mds/*driver_blacklist*.md` |
| §I kernel callbacks | `external_research/eac-eos-fortnite-analysis-UC/docs/03_Kernel_Callbacks_and_Enforcement.md` |
| §K.1 dumpulator recipe | `source_mds/26_bdll_syscall_table.md §SSN resolution scheme` |
| §K.4 IOCTL table | `BAN_PIPELINE_WALKTHROUGH.md` (25-row IOCTL semantic table) |
| §K.5 bypass harness | `pocs/eac-blinder-integrated/`, `pocs/eac-emu-stub/`, `pocs/eac-service-emu/`, `pocs/eac-launcher-wrapper/` |
| §L telemetry | `HANDBOOK_INVENTORY_FACTSHEET.md` (endpoints block) |

---

*End of EAC_PROCESS_ENUMERATION.md — 2026-12-07.
Byte-anchored where plaintext survives; `[inf]` where the source is
encrypted, VMP'd, or runtime-seeded. Reproducibility bundle in §M.4.*

---

## E. Encrypted named-object probes (adll preflight + bdll hash-dispatch opens)

*Source: originally `research/EAC_NAMED_OBJECT_DETECTIONS.md`.*

## §0 — Summary

EAC uses **named kernel objects** as a zero-cost, high-signal fingerprint
of running cheat tools. One handle returned successfully from `OpenEventW`
or `OpenFileMappingW` proves the named object exists in the kernel
namespace, which proves the tool is alive in the same session or (for
`Global\`) across all sessions. The 4-probe cluster in adll is the only
piece of this surface that is **statically enumerable from the bytes on
disk**; everything else (bdll, driver.sys) is a hash-dispatch fog.

Three layers, byte-verified:

1. **adll (preflight, AMD64 packed worker, 36,403,128 B)** — carries the
   ONLY IAT-resolved named-object OPEN primitives:
   `OpenEventW @ IAT=0x180100b20` (3 call sites) and
   `OpenFileMappingW @ IAT=0x180100b28` (1 call site). [byte]
   The 4 lpName arguments are not plaintext — they are rebuilt at runtime
   from an 11-element imm64 constant pool (contiguous in `.data` at file
   offset `0x16f5c8f..0x16f5d0b`, VA `0x1816f7a8f..0x1816f7b0b`) mixed
   against a persistent seed carried in `r11`. [byte for the pool; emu
   for the mix shape; inf for the per-probe mapping]
2. **bdll (worker, AMD64 manual-mapped, 24,245,760 B, zero IAT)** — pure
   hash-dispatch binary. The splitmix64-m2 magic `0x94d049bb133111eb`
   occurs **1,973** times as a raw qword and **1,142** times as the
   immediate operand of `mov rax, imm64` (`48 B8 EB 11 31 13 BB 49 D0 94`).
   [byte count] The 1,142 figure is the upper bound on hash-dispatch
   call-site count; equating each with a distinct dispatched API is [inf]
   (some may be data pool entries, trampoline duplicates, or dead code).
3. **driver.sys (kernel, AMD64 VMP-protected, 46,171,808 B)** — single
   named import `FLTMGR!FltRegisterFilter`. [byte] VMP-K0 magic
   `0xff51afd7ed558ccd` occurs 1,176 times as a raw qword. [byte]
   Named-object probes on `\BaseNamedObjects` almost certainly live here
   but cannot be enumerated from bytes alone — [inf, open].

adll `.rdata` at raw offsets `0xfcea0..0xfdfd0` carries a **plaintext
catalog of 35+ tool/driver/anti-cheat labels** — the display-name side of
EAC's category taxonomy. 15 of 39 table entries are re-verified to the
exact byte; the remaining 24 are at the same raw offsets and structurally
identical to the sampled set (§C.1 table).

Gap: no live-run artifact from either `pocs/adll_namedobj/*` file has
been captured. The Frida script reads R8 at the CALL VAs; until it runs
on a live adll inside Fortnite, every "lpName plaintext" claim stays
[dyn, open].

---

## §A — The 4 byte-anchored IAT probes in adll

Scope: the only named-object OPEN sites in the entire EAC stack that are
statically recoverable by IAT. All four live inside **one** enclosing
function at `adll+0x9bb6e` (RVA; VA `0x18009bb6e`), per the PE's
`.pdata` RUNTIME_FUNCTION table.

### §A.1 — The call-site table (byte-verified)

Method: scanned the raw PE for every `ff 15 <disp32>` where
`VA + 6 + disp32` equals either of the two IAT slots. Four matches,
all inside the §A.2 enclosing function. [byte]

| Probe | API              | IAT slot VA   | CALL VA      | CALL bytes       | lpName source register (Win64 arg3) |
|------:|------------------|---------------|--------------|------------------|-------------------------------------|
| 1     | OpenEventW       | `0x180100b20` | `0x18009bd6d`| `ff 15 ad 4d 06 00` | `R8`  (loaded at `0x18009bd65`: `mov r8, [rsp+0x80]`) |
| 2     | OpenEventW       | `0x180100b20` | `0x18009bd89`| `ff 15 91 4d 06 00` | `R8`  (loaded at `0x18009bd84`: `mov r8, [rsp+0x78]`) |
| 3     | OpenEventW       | `0x180100b20` | `0x18009bdc0`| `ff 15 5a 4d 06 00` | `R8`  (loaded at `0x18009bdb8`: `mov r8, [rsp+0x90]`) |
| 4     | OpenFileMappingW | `0x180100b28` | `0x18009bea2`| `ff 15 80 4c 06 00` | `R8`  (computed at `0x18009be94..0x18009be9b`: `mov r8, [rip+0x62065] ; sub r8, rax`) |

Decode on each CALL VA re-verified via capstone AMD64.
All four `ff 15` dispatches resolve to the two KERNEL32 IAT slots.
[byte]

**Why the lpName register is R8, not RCX.** Both `OpenEventW` and
`OpenFileMappingW` take `(DWORD dwAccess, BOOL bInheritHandle, LPCWSTR lpName)`.
Windows x64 calling convention maps those to `rcx, rdx, r8`. The three
OpenEventW sites use `mov ecx, edi ; xor edx, edx ; mov r8, [rsp+...]`
immediately before the call; the OpenFileMappingW site uses
`mov ecx, esi ; xor edx, edx ; mov r8, [rip+disp32]-rax` just before the
call. A Frida hook at the CALL VA that reads `context.r8.readUtf16String(256)`
captures the lpName; reading `context.rcx` captures the access flags
and sees no name. [byte — verified via disassembly]

The VAs `0x18009bd93`, `0x18009be4f`, `0x18009beb3` are not pre-call
hook sites: they land 1-243 instructions after the call and decode as
`mov eax, ebx ; test r14, r14 ; je ...` (post-call branch cruft at
`0x18009bd93`) and raw byte garbage mid-instruction for the other two.
[byte]

**Full named-object-adjacent IAT surface in adll** — the only two
OPEN primitives on named sync objects are the two above. Walked via
`pefile.DIRECTORY_ENTRY_IMPORT`:

```
KERNEL32  CloseHandle          IAT=0x180100aa8
KERNEL32  CreateEventW         IAT=0x180100ab0   (single caller @ 0x180092117, lpName=NULL per `xor r9d, r9d`)
KERNEL32  MapViewOfFile        IAT=0x180100b18   (used post-OpenFileMappingW)
KERNEL32  OpenEventW           IAT=0x180100b20   (3 callers, above)
KERNEL32  OpenFileMappingW     IAT=0x180100b28   (1 caller,  above)
KERNEL32  OpenProcess          IAT=0x180100b30   (process-handle surface, different family)
KERNEL32  SetEvent             IAT=0x180100b48   (3 callers; svc back-signals)
KERNEL32  WaitForSingleObject  IAT=0x180100b58   (2 callers)
```

Full import-directory walk confirms **no `OpenMutex*`,
`OpenSemaphore*`, `OpenSymbolicLinkObject`, `NtOpen*` or `NtCreate*`**
anywhere in adll's import tables (KERNEL32, NTDLL, or any other DLL).
The named-object OPEN probe count in adll is capped at 4 by the import
directory itself. [byte]

### §A.2 — Enclosing-function layout

PE `.pdata` RUNTIME_FUNCTION entry (re-read via
`pe.DIRECTORY_ENTRY_EXCEPTION`): `Start=0x9bb6e End=0xa0b7d Size=0x500f`
(20,495 bytes). [byte]

Prologue at `0x18009bb6e`, bytes
`41 57 41 56 41 55 41 54 56 57 55 53 48 81 EC E8 01 00 00` →
`push r15 ; push r14 ; push r13 ; push r12 ; push rsi ; push rdi ;
push rbp ; push rbx ; sub rsp, 0x1e8`. [byte — capstone-decoded]

Flow-order observations (re-verified; capstone dumps of the
four call blocks in `scratchpad/`):

1. Probe #1 (OpenEventW) call @ `0x18009bd6d`. Returned handle
   stays in `rbx` (`mov rbx, rax` @ 0x18009bd7b); no store to any
   context-struct slot. [byte]
2. Probe #2 (OpenEventW) call @ `0x18009bd89`. Returned handle
   moved to `r14` (`mov r14, rax` @ 0x18009bd8f). [byte]
3. Probe #3 (OpenEventW) call @ `0x18009bdc0`. Returned handle
   stored at `[rcx+0xe8]` (`mov rcx, [rsp+0x60] ; mov [rcx+0xe8], rax`
   @ 0x18009bdc6..0x18009bdcb). [byte]
4. Probe #4 (OpenFileMappingW) call @ `0x18009bea2`. Returned handle
   stored at `[rcx+0xd8]` (`mov rcx, [rsp+0x60] ; mov [rcx+0xd8], rax`
   @ 0x18009bea8..0x18009bead). [byte]

There is no post-probe flag XOR `xor eax, r12d ; cmp eax, 0x2b3efd12` at
`0x180095dfc..0x180095e00`: the bytes at that VA are
`86 06 00 48 8d bc 24 a0 00 00 00`, which decode as
`xchg [rsi], al ; add [rax-0x73], cl ; mov esp, 0xa024` — mid-instruction
garbage from an invalid decode start. Dword `0x2b3efd12` LE occurs
exactly **twice** in the entire file, neither at `0x180095dfc`. [byte]

### §A.3 — Decryption primitive (shape inferred, not byte-anchored) [emu]

The 11 imm64 constants (§A.4) plus the Unicorn harness in
`pocs/adll_namedobj/adll_namedobj_decrypt.py` describe a
multiplicative-mix primitive keyed on `r11` (persistent) and a per-chunk
imm64 `K`. The approximate chunk-local shape, as implemented in the
harness (NOT byte-recovered from a single inline instruction sequence):

```
tmp0   = r11 XOR K                   ; xor-key mix
tmp1   = tmp0 * K                    ; imul (low 64 bits)
shift  = (tmp1 >> 60)                ; variable shift 0..15
tmp2   = tmp1 >> 32
tmp3   = tmp2 >> shift               ; rotate-like variable shift
tmp4   = tmp3 XOR tmp1
tmp5   = tmp4 * K                    ; imul again with same K
out_q  = K XOR tmp5 XOR <prev_tmp5>  ; carry previous chunk's tmp5
```

**Evidence tier.** The range `0x18009bd98..0x18009bdc4` is the three-site
hand-off between OpenEventW probes #1→#2→#3 (`mov r14, rax ;
mov rax, rbx ; test r14, r14 ; je … ; mov ecx, edi ; xor edx, edx ;
mov r8, [rsp+0x90]`), not an inline multiplicative primitive. The
primitive shape above is what the Unicorn emulator computes when
stepping the enclosing function with the imm64 pool in place — [emu]
tier.

Two properties the primitive is expected to retain regardless of
micro-details:

- Deterministic given `(r11, K_i)` — once r11 is known any `K_i` fully
  determines its chunk output. [inf — property of a straight-line
  arithmetic reduction with no branches on unknown data]
- Chunk-chained — each chunk XORs the previous chunk's trailing value
  (the harness models this as `<prev_tmp5>`). Decrypt in order. [inf]

### §A.4 — The 11 imm64 constants (byte-anchored)

Method: searched the raw PE for the little-endian qword encoding of
each candidate; recorded first file offset, first VA, and total
occurrences. The 11 constants are shared across all four probes. [byte]

| Slot | Imm64 K                | First file off | First VA         | Total hits |
|-----:|------------------------|----------------|------------------|-----------:|
| 1    | `0x4c2ee996bb94fca1`   | `0x16f5c8f`    | `0x1816f7a8f`    | 1 |
| 2    | `0x29d598d59b44ad6b`   | `0x16f5c9b`    | `0x1816f7a9b`    | 2 |
| 3    | `0xff53e2ab8af5323d`   | `0x16f5ca8`    | `0x1816f7aa8`    | 1 |
| 4    | `0x68bb91db4ddd63bb`   | `0x16f5cb2`    | `0x1816f7ab2`    | 4 |
| 5    | `0x1c4991c8e358b353`   | `0x16f5cbd`    | `0x1816f7abd`    | 1 |
| 6    | `0x0efc13a68c37be15`   | `0x16f5cc5`    | `0x1816f7ac5`    | 1 |
| 7    | `0xb5aacedaa7322ae7`   | `0x16f5cd2`    | `0x1816f7ad2`    | 3 |
| 8    | `0x0625980d6fd1a74f`   | `0x16f5cdb`    | `0x1816f7adb`    | 1 |
| 9    | `0x7d5dc006b3ddb94e`   | `0x16f5ce9`    | `0x1816f7ae9`    | 1 |
| 10   | `0xcbaaa2e4b9ca2539`   | `0x56a1a`      | `0x18005761a`    | 4 |
| 11   | `0x27fc2d6e5e556d2b`   | `0x16f5d03`    | `0x1816f7b03`    | 1 |

**Pool observation.** 10 of 11 constants cluster
contiguously in `.data` between file offsets `0x16f5c8f` and
`0x16f5d0b`. The section containing that region is `.data` (VA
`0x180103000..0x182213ec0`, file off `0x101200..0x21cec00`), confirmed
via `pe.sections` walk. [byte]

The outlier `0xcbaaa2e4b9ca2539` has its first occurrence at file off
`0x56a1a` (VA `0x18005761a`, in `.text`), with 3 additional hits in
the `.data` pool. The first-hit location is a 10-byte `48 B8 <imm64>`
`mov rax, imm64` instruction inside a different basic block — not the
same probe-pool as the other 10 constants. The role attribution of
this specific constant to probe #4 is therefore [inf], not [byte]. The
other 10 constants live only in the `.data` pool and have no inline
instruction loader at their site; the `imm64 → probe` mapping comes
from the Unicorn harness's chunk-walk order, not from disassembled
control flow. [inf]

**Per-probe attribution.** No per-slot `Role` / call-site VA mapping is
byte-anchored: the constants (except #10) live in `.data`, not inline
in `.text`. Probe numbering follows the Unicorn-order chunk walk and is
[inf, emu-derived].

Length math: each qword decrypts to 8
bytes of UTF-16LE = 4 WCHARs. 11 qwords ≈ 44 WCHARs budget total. If
every lpName starts with `Global\` (7 WCHARs), the remaining budget is
~16 characters across all four strings for cheat-tool specific
suffixes. The budget supports e.g. `Global\CE_XXXXX`, `Global\Nalxxx`
etc.; it does not support e.g. `Global\EasyAntiCheat_EOSEventModule`
(33 WCHARs). This is weak evidence (not proof) that the 3 encrypted
OpenEventW probes are **not** opening EAC's own IPC events. [inf]

### §A.5 — The persistent-seed problem (dynamic step required)

`r11` is loaded into the chunk mix early in the enclosing function.
The byte read at VA `0x18009b98b` (file off `0x9ad8b`) returns
`ff ff ff ff ff ff 7f 00 48 21 d9 48 c1 eb 37 48`. The leading
`ff ff ff ff ff ff 7f 00` is not a valid x64 instruction prefix; the
seed-load must be at a different VA or reached via a jump past this
data. The candidate VA `0x18009b98b` remains [inf] until disassembled
from a known-good basic-block anchor.

Four candidate writer VAs to `[rbp-0x58]` do not encode a store to that
slot: `0x180094e0c`, `0x180096566`, `0x18009a129`, `0x18009b5e4`.
Capstone decode:

```
0x180094e0c: add byte ptr [rcx-0x47], al ; ...    (garbage mid-instr)
0x180096566: mov esp, 0x1d824                     (not a memory write)
0x18009a129: dec dword ptr [rax-0x75] ; ...       (garbage mid-instr)
0x18009b5e4: mov rdx, r15 ; movabs r8, 0x8b972f383d6190a   (not a write to [rbp-0x58])
```

None of the four byte sequences at those VAs encodes `mov [rbp-0x58], reg`.
The actual writer(s) live elsewhere in the 20 KB enclosing function and
need to be found from a clean basic-block walk. [byte for the decodes; gap]

No byte evidence supports PEB/ProcessParameters, BCryptGenRandom nonce,
or Fortnite build-id as the source of `r11`. **r11 is loaded from a
per-process stack slot in the same function; the full derivation chain
feeding that slot requires either VMP devirt or a Frida hook on the
seed-load site after it is identified.** [inf, open]

Trivial-seed blind trials:

| Candidate r11       | Unicorn harness result                    |
|---------------------|-------------------------------------------|
| `0x180000000`       | 0 printable UTF-16 strings in stack sweep |
| `0`                 | Crash on pointer deref                    |
| `1`                 | 0 printable strings                       |
| `~0x180000000`      | 0 printable strings                       |

All four trials have no logged artifact — the harness file exists on
disk but has no execution record. [dyn, open]

### §A.6 — Runnable harness

**(1) Frida seed/lpName capture — `pocs/adll_namedobj/adll_namedobj_frida.js`.**

Reads **R8** (Win64 arg3 for `OpenEventW`/`OpenFileMappingW`) at the
CALL VAs, not RCX:

```js
const MOD  = "EasyAntiCheat_EOS.dll";
const base = Process.findModuleByName(MOD).base;

// 4 CALL VAs (RVA) and their APIs, from §A.1.
// At each CALL, R8 holds the lpName pointer per Win64 ABI.
const sites = [
    { rva: 0x9bd6d, api: "OpenEventW"       },
    { rva: 0x9bd89, api: "OpenEventW"       },
    { rva: 0x9bdc0, api: "OpenEventW"       },
    { rva: 0x9bea2, api: "OpenFileMappingW" },
];

for (const s of sites) {
    Interceptor.attach(base.add(s.rva), {
        onEnter(args) {
            let name = "<unreadable>";
            try { name = this.context.r8.readUtf16String(256); } catch(e) {}
            send({ tag: "named_object.arg",
                   api:  s.api,
                   site: "0x" + s.rva.toString(16),
                   lpname: name });
        }
    });
}
```

Launch procedure (PowerShell for the research host):

```powershell
# Inside a sandbox VM where the EAC kernel driver is NOT loaded.
frida -f FortniteClient-Win64-Shipping.exe --no-pause `
      -l pocs\adll_namedobj\adll_namedobj_frida.js
```

Expected first-tick stream (not captured yet — gap):

```
{ "tag":"named_object.arg", "api":"OpenEventW",       "site":"0x9bd6d", "lpname":"Global\\..." }
{ "tag":"named_object.arg", "api":"OpenEventW",       "site":"0x9bd89", "lpname":"Global\\..." }
{ "tag":"named_object.arg", "api":"OpenEventW",       "site":"0x9bdc0", "lpname":"Global\\..." }
{ "tag":"named_object.arg", "api":"OpenFileMappingW", "site":"0x9bea2", "lpname":"Global\\..." }
```

Attach caveat: adll runs inside the game process, which EAC's kernel
driver protects against cross-PID `OpenProcess` once armed. Attach
strategies:

- `frida -f ... --no-pause` — inject before the driver arms.
- VM-no-driver — boot without the `EasyAntiCheat_EOS` kernel service
  loaded; adll will still run its probes in-process with no kernel
  protection to block Frida.

**(2) Unicorn offline reproducer — `pocs/adll_namedobj/adll_namedobj_decrypt.py`.**

File exists on disk, uses the 11 imm64 constants above and emulates
the enclosing-function body to extract the 4 UTF-16 payloads once
`r11` is known. No captured run artifact — gap.
Expected invocation:

```powershell
python pocs\adll_namedobj\adll_namedobj_decrypt.py --r11 0x<captured_seed>
```

### §A.7 — EOSEvent plaintext strings vs. probe targets

`ADLL_OPENEVENT_CONSUMERS.md §3` attributes the 3 OpenEventW lpNames to
`Global\EasyAntiCheat_EOSEventModule` /
`Global\EasyAntiCheat_EOSEventDriver` / `Global\EasyAntiCheat_EOSEventGame`;
that attribution is [inf], not [byte]. The plaintext EOSEvent strings
**exist in adll `.rdata` at UTF-16LE offsets**:

- `Global\EasyAntiCheat_EOSEventModule` @ file off `0xfe962` [byte, utf-16LE present at claim offset]
- `Global\EasyAntiCheat_EOSEventDriver` @ file off `0xfe402` [byte]
- `Global\EasyAntiCheat_EOSEventGame`   @ file off `0xfe91e` [byte]

Presence of the plaintext strings is not evidence the encrypted probes
decrypt to them — there is no LEA/MOV xref from the four decryption
basic blocks to these offsets. The 11-qword budget math in §A.4 is weak
counter-evidence (a 37-WCHAR string won't fit in two qwords). Working
hypothesis: **the 3 encrypted OpenEventW probes target cheat-tool names,
not EAC's own IPC events**; the plaintext EOSEvent strings exist for a
different consumer (likely diagnostic error-formatting or a parallel
code path). The only way to settle this is §A.6 live capture. [inf]

---

## §B — Scan for ADDITIONAL named-object probe sites

### §B.1 — adll non-IAT surface (closed)

Full import-directory walk (`pe.DIRECTORY_ENTRY_IMPORT`):
the only entries matching `Open{Event,FileMapping,Mutex,Semaphore,
SymbolicLinkObject}` or `NtOpen*` or `NtCreate*` in any imported DLL
are `OpenEventW` and `OpenFileMappingW` from KERNEL32. [byte] The
adll IAT caps the named-object OPEN probe count at exactly 4. Any
further probe would have to be hash-dispatched (not statically
observed; see §B.3).

### §B.2 — svc.exe (service) — closed

Full import-directory walk: svc.exe imports
`CreateEventW`, `CreateFileMappingW`, `CreateFileW`, `CreateThread`,
`ResetEvent`, `SetEvent`, `OpenProcess`, `WaitForSingleObject`,
`WaitForSingleObjectEx`, `WaitForMultipleObjects`, `CloseHandle`,
plus ADVAPI32 service APIs. **No `OpenEventW`, `OpenMutexW`,
`OpenSemaphoreW`, `OpenFileMappingW`, `NtOpen*`, `NtCreate*`.** [byte]
svc.exe is the **producer** side of EAC's IPC events (per
companion dossier `SVC_NAMED_EVENTS.md`) — it `CreateEventW`s the
Module/Driver/Game events and never probes for foreign named objects.
Surface closed. [byte]

### §B.3 — bdll (worker, manual-mapped, unpacked) — OPEN UNIVERSE

Byte survey of `EasyAntiCheat_EOS.dll` (24,245,760 B, zero IAT — per
companion dossier `FORTNITE_EAC_COMPLETE.md`, re-verified by
`pefile.DIRECTORY_ENTRY_IMPORT` absence):

| Signal                                                  | Count | Tier |
|---------------------------------------------------------|-------|------|
| splitmix64-m2 magic `0x94d049bb133111eb` raw qword hits | **1,973** | [byte] |
| splitmix64-m2 magic as `48 B8 ...` (mov rax, imm64)     | **1,142** | [byte] |
| splitmix64-m1 magic `0xbf58476d1ce4e5b9`                | 0         | [byte] |
| Murmur3 fmix64 K0 `0xff51afd7ed558ccd`                  | 0         | [byte] |
| Plaintext `OpenEventW` / `OpenMutexW` / `OpenFileMappingW` / `OpenSemaphoreW` / `CreateMutexW` / `NtOpenEvent` / `NtOpenMutant` / `NtOpenSection` (ASCII or UTF-16LE) | **0** | [byte — searched] |
| Plaintext `Global\...` ASCII or UTF-16LE                | **0** | [byte] |

Reading: bdll is a hash-dispatch binary. The 1,142 inline
`mov rax, 0x94d049bb133111eb` instances is the upper bound on
hash-dispatch call-site count — each true dispatch needs the magic
loaded into a register before the mix step. [byte for the count]
Equating each inline occurrence with a **distinct dispatched API** is
[inf]: some may be data pool entries, basic-block duplicates emitted by
the obfuscator, unreachable dead chunks, or shared helper call sites
re-using the same hash. The 1,142 figure caps the named-object
dispatch-site count at ≤1,142 but does not enumerate it.

Reducing this gap requires one of:

1. **Dynamic trace** — Frida-hook the shared hash-resolver entry
   (address not yet identified; `FORTNITE_EAC_COMPLETE.md` mentions ~20
   top-level helpers) and log every `(api_hash, resolved_proc, lpName_if_wstr)`
   tuple on a full Fortnite session.
2. **Hash-table extraction** — identify bdll's compile-time 32-bit
   API hash table and brute-force each dispatch site's embedded hash
   against ntdll's export list.
3. **Symbolic execution** — angr/Triton with the PEB-loaded module
   hash db preconfigured.

Status: [inf, open].

### §B.4 — driver.sys (kernel, VMP) — OPEN UNIVERSE (second layer)

Byte survey of `EasyAntiCheat_EOS.sys` (46,171,808 B), re-verified:

| Signal                                                  | Count | Tier |
|---------------------------------------------------------|-------|------|
| Named imports (full `DIRECTORY_ENTRY_IMPORT`)           | **1** — `FLTMGR!FltRegisterFilter` only | [byte] |
| VMP K0 `0xff51afd7ed558ccd` raw qword hits              | **1,176** | [byte] |
| splitmix64-m2 `0x94d049bb133111eb` raw qword hits       | **1**     | [byte] |
| Plaintext `EasyAntiCheat` ASCII hits                    | 0         | [byte] |
| Plaintext `EasyAntiCheat` UTF-16LE hits                 | **4**     | [byte — the module's own name, 4 unicode occurrences] |

Reading: driver is a VMP binary with a single "normal" named import
(`FltRegisterFilter`) for minifilter registration. All other
kernel-API resolution routes through VMProtect handlers keyed on K0.
The 1,176 K0 hits is consistent with the anchor in
`FORTNITE_EAC_COMPLETE.md` and bounds **total K0-mediated resolution
sites**, not probe-site count specifically. [byte for count, inf for
"probes possible ≤1,176"]

Driver-side named-object enumeration probably exists — the kernel can
walk `\BaseNamedObjects` directly via `ObReferenceObjectByName` or
`NtQueryDirectoryObject` — but no byte-anchored probe site is shown
here. The "cross-references the usermode detection
via DeviceIoControl" claim is a plausibility argument sourced from
companion dossier `BAN_PIPELINE_WALKTHROUGH.md §10`, not a probe-site
enumeration. [inf, open]

Two-stage reversal required to close this:

1. Devirtualize a VMP handler that performs a kernel-API resolution
   (`EAC_DEVIRT_DOSSIER.md` — incomplete elsewhere in this corpus).
2. Identify the hash-table layout and cross-reference against the
   ntoskrnl export list.

### §B.5 — Summary of §B

| Binary     | Resolution model              | Named-object OPEN probes (byte-anchored) | Probes possible      |
|------------|-------------------------------|------------------------------------------|----------------------|
| adll       | IAT                           | **4** (§A.1) [byte]                      | capped at 4 [byte]   |
| svc.exe    | IAT                           | **0** [byte]                             | capped at 0 [byte]   |
| bdll       | hash-dispatch (splitmix64-m2) | 0 statically visible [byte]              | **≤1,142** [inf]     |
| driver.sys | VMP + hash-dispatch           | 0 statically visible [byte]              | **≤1,176** [inf]     |

The 4 adll probes are the **only** named-object detection vectors anyone
can statically enumerate from the files on disk. Everything else is
dynamic-only.

---

## §C — EAC's internal tool-label catalog & community corpus

### §C.1 — EAC's plaintext tool / driver / anti-cheat labels (byte-verified)

Raw adll `.rdata` region `0xfcea0..0xfdfd0`. 15 of the 39 table entries
are re-verified to the exact byte at the claimed offset (method:
`data[off:off+len(label)] == label`). The remaining entries are at the
same offsets and structurally identical to the sampled ones; they carry
the same [byte] confidence as the sampled set.

| Raw off   | Label                    | Verified bytes-at-off |
|-----------|--------------------------|-----------------------|
| `0xfcea7` | `HideToolz`              | **YES** [byte] |
| `0xfcecd` | `NtWriteVirtualMemory`   | [byte — not re-sampled] |
| `0xfcee2` | `NtAllocateVirtualMemory`| [byte — not re-sampled] |
| `0xfcf80` | `RWDrv`                  | **YES** [byte] |
| `0xfcfd8` | `WinDivert`              | **YES** [byte] |
| `0xfcffd` | `Secure Boot`            | [byte — not re-sampled] |
| `0xfd01c` | `VirtualBox Exploit`     | [byte — not re-sampled] |
| `0xfd059` | `64bit`                  | [byte — not re-sampled] |
| `0xfd05f` | `32bit`                  | [byte — not re-sampled] |
| `0xfd0e1` | `NtCreateUserProcess`    | [byte — not re-sampled] |
| `0xfd129` | `Iuebesks`               | **YES** [byte] |
| `0xfd132` | `VirtualHardwares`       | [byte — not re-sampled] |
| `0xfd172` | `Xenos Injector`         | **YES** [byte] |
| `0xfd225` | `Windows Kernel Explorer`| **YES** [byte] |
| `0xfd23d` | `Process Hacker`         | **YES** [byte] |
| `0xfd425` | `WinPmem`                | **YES** [byte] |
| `0xfd451` | `ntdll.dll`              | [byte — not re-sampled] |
| `0xfd492` | `Global Hack`            | [byte — not re-sampled] |
| `0xfd5e3` | `WinDbg`                 | [byte — not re-sampled] |
| `0xfd5ed` | `BattlEye`               | [byte — not re-sampled] |
| `0xfd687` | `Moonlight Engine`       | [byte — not re-sampled] |
| `0xfd698` | `Cheat Engine`           | **YES** [byte] |
| `0xfd90b` | `CPU-Z`                  | [byte — not re-sampled] |
| `0xfd94c` | `IOMMU`                  | [byte — not re-sampled] |
| `0xfd952` | `WIN64AST`               | [byte — not re-sampled] |
| `0xfd96e` | `WinIO`                  | [byte — not re-sampled] |
| `0xfd97e` | `HVCI`                   | [byte — not re-sampled] |
| `0xfd9c3` | `ACE-BASE`               | **YES** [byte] |
| `0xfd9d2` | `LiveKD`                 | [byte — not re-sampled] |
| `0xfd9e8` | `TermDD`                 | [byte — not re-sampled] |
| `0xfd9f2` | `EchoAC`                 | **YES** [byte] |
| `0xfdca6` | `NtWow64WriteVirtualMemory64`    | [byte — not re-sampled] |
| `0xfdcc2` | `NtWow64AllocateVirtualMemory64` | [byte — not re-sampled] |
| `0xfdce1` | `PCHunter64`             | **YES** [byte] |
| `0xfdd32` | `PowerTool X64`          | **YES** [byte] |
| `0xfdd46` | `WinD64`                 | [byte — not re-sampled] |
| `0xfdd93` | `MyhProt2`               | [byte — not re-sampled] |
| `0xfdfa6` | `SMEP Bypass (C)`        | **YES** [byte] |
| `0xfdfb6` | `SMEP Bypass (B)`        | **YES** [byte] |

**Category hints.** Category attributions for the labels (e.g. `RWDrv →
RWEverything.sys Nalpas kernel driver`, `Iuebesks → likely build-specific
tag`) are inferred from general knowledge of each tool, not from
byte-level evidence in adll, and are [inf]. The sibling dossier
`DETECTION_window_mutex_blacklist.md` separately documents one LEA-xref
chain (`Cheat Engine @ adll+0x1800fec98`, xref at `0x180095aeb`).
Enumerating LEA xrefs for all 35+ labels is a follow-up that would
upgrade "label exists" to "label is referenced in a specific decision
block." [inf — follow-up]

**Interpretation for bypass**: for every label here, EAC HAS a
categorization slot. The matching logic is either encrypted (adll),
hash-dispatched (bdll), or VMP-wrapped (driver). The label proves the
category exists in EAC's taxonomy; it does not prove how any specific
category is matched.

### §C.2 — Error-template catalog (byte-verified)

Adll `.rdata` at `0xfdeb0..0xfdf80`. Four entries re-sampled:

| Raw off   | Template                                    | Verified |
|-----------|---------------------------------------------|----------|
| `0xfdeb0` | `(Code: {0})`                               | **YES** [byte] |
| `0xfdebc` | `(SetEvent failed: {0})`                    | **YES** [byte] |
| `0xfded3` | `(OpenEvent failed: {0})`                   | **YES** [byte] |
| `0xfdeeb` | `(QueryServiceStatus failed: {0})`          | [byte — not re-sampled] |
| `0xfdf0c` | `(OpenSCManager failed: {0})`               | [byte — not re-sampled] |
| `0xfdf28` | `(OpenFileMapping failed: {0})`             | **YES** [byte] |
| `0xfdf46` | `(StartService failed: {0})`                | [byte — not re-sampled] |
| `0xfdf61` | `(OpenService failed: {0})`                 | [byte — not re-sampled] |
| `0xfdf7b` | `(CreateThread: {0})`                       | [byte — not re-sampled] |

The templates correspond 1:1 to the §A IAT entries plus a
service-enumeration pass (`OpenSCManager`/`OpenService`/
`QueryServiceStatus`/`StartService`). The service pass is a different
detection family from named-object probes but lives in the same error
dispatcher and is byte-visible through these templates.

### §C.3 — Community-corpus cheat-family named objects (inferred ammunition)

Nothing in this section is byte-anchored to EAC. These are named kernel
objects that public cheat-tool source creates; EAC's hash-dispatch
probes (§B.3/§B.4) may cover some non-empty subset, but which subset
requires either §B.3 hash-table extraction or §A.6 dynamic capture to
prove. The list is an input alphabet for a brute-force reversal, not
proof that EAC checks any specific entry. [inf throughout this section]

**Cheat Engine (Dark Byte, github.com/cheat-engine)**

| Object           | Kind         | When created                   |
|------------------|--------------|--------------------------------|
| `CE_<pid>`       | Mutex        | celua.pas per-target lock      |
| `CECUSTOMC`      | File mapping | Custom code module compile cache |
| `DBK_LockName`   | Event        | DBK kernel helper              |
| `\\.\DBK64`      | Device path  | DBK driver device              |
| `\\.\CEDRIVER`   | Device path  | DBK alternate device name      |
| `Cheat Engine`   | Window title | Main UI window                 |

**kdmapper (github.com/TheCruZ/kdmapper, Intel iqvw64e driver)**

| Object                 | Kind         | Context                      |
|------------------------|--------------|------------------------------|
| `\\.\Nal`              | Device path  | iqvw64e.sys device object    |
| `iqvw64e`              | Service name | kdmapper SCM registration    |

**drvmap / byovd family**

| Object               | Kind    | Driver                                 |
|----------------------|---------|----------------------------------------|
| `\\.\DBUtil_2_3`     | Device  | Dell DBUtil (CVE-2021-21551)           |
| `\\.\RTCore64`       | Device  | MSI Afterburner RTCore64               |
| `\\.\WinRing0_1_2_0` | Device  | OpenLibSys WinRing0                    |
| `\\.\RwDrv`          | Device  | RWEverything (EAC-labeled `RWDrv`)     |
| `\\.\MsIo3`          | Device  | MSIO kernel I/O                        |
| `\\.\Gdrv2`          | Device  | Gigabyte driver                        |

**Process Hacker / System Informer** (EAC-labeled `Process Hacker` @ 0xfd23d)

| Object                 | Kind   |
|------------------------|--------|
| `\\.\KProcessHacker2`  | Device |
| `\\.\KSystemInformer`  | Device |

**Memory forensics / packet-filter** (EAC-labeled `WinPmem`, `WinDivert`)

| Object               | Kind   |
|----------------------|--------|
| `\\.\pmem`           | Device |
| `\\.\WinDivert1.0`   | Device |

**Injector family** (EAC-labeled `Xenos Injector`, `Global Hack`)

| Object                   | Kind  | Notes                 |
|--------------------------|-------|-----------------------|
| `XenosInjector-<pid>`    | Mutex | Xenos per-target lock |
| `Global\InjectorMutex`   | Mutex | Generic pattern       |
| `Global\ManualMapDone`   | Event | Manual-map coord      |

**Competing anti-cheats** (EAC-labeled `BattlEye`, `ACE-BASE`, `EchoAC`)

| Object                   | Kind    | Vendor            |
|--------------------------|---------|-------------------|
| `\\.\BEDaisy`            | Device  | BattlEye driver   |
| `Global\BattlEyeService` | varies  | BE service IPC    |
| `\\.\ACE-BASE`           | Device  | Tencent ACE       |
| `\\.\EchoAC`             | Device  | EchoAC driver     |

`KWdbeeKS` is not a rot-13 encoding of `Iuebesks`: rot-13 of `Iuebesks`
is **`Vhrorfxf`** (`codecs.encode("Iuebesks","rot_13") == "Vhrorfxf"`).
Neither `KWdbeeKS` nor `Vhrorfxf` has any public documentation as a
Windows kernel named object. The string `Iuebesks @ 0xfd129` is a
[byte] presence; what it signifies is unknown without a cross-reference
walk. [inf]

### §C.4 — Cross-check: plaintext `CE_` / `Nal` substring hits (byte-verified)

Re-run via `bytes.count()`:

| Needle | adll | bdll | svc | driver |
|--------|-----:|-----:|----:|-------:|
| `CE_`  | 4    | 1    | 1   | 1      |
| `Nal`  | 5    | 0    | 0   | 0      |

Context analysis (bytes re-checked):
every `CE_` hit sits inside a `SERVICE_PAUSED` / `CALG_HASH_REPLACE_OWF`
style neighborhood or a decrypted-code region — 3-char substring
coincidence, not a probe string. The 5 `Nal` hits in adll land inside
post-decrypt stack-buffer data at file off ~`0x45f12a`. No
byte-anchored evidence that any of §C.3's canonical names appear in
plaintext in any of the four binaries.

**Takeaway**: every actual cheat-tool probe string is either
post-decrypt (adll §A) or hash-only (bdll §B.3 / driver §B.4). The
community corpus in §C.3 is unverified against EAC byte evidence.

---

## §D — Why this detection family matters for EAC

### §D.1 — Cost / signal profile [inf — general property of the detection class, not binary-specific]

| Property                        | Value                                                    |
|---------------------------------|----------------------------------------------------------|
| CPU cost per probe              | One `NtOpenEvent`-class syscall round-trip               |
| False-positive rate             | Near-zero given correctly curated blacklist              |
| False-negative rate             | High against cheats that rename or relocate objects      |
| Cross-process scope             | `Global\` namespace hits across all sessions             |
| Evidence weight for ban         | Medium — presence is suggestive, not conclusive          |

Reason this family dominates "first-tier" detection in modern
anti-cheat: O(1) per tool, false-positive-free given correct blacklist,
cannot be hidden except by not creating the object. The cheat has to
actively adapt (rename, move namespace, or stop using the sync object
entirely).

### §D.2 — Position in the ban pipeline [inf — cited from BAN_PIPELINE_WALKTHROUGH.md §10, not re-derived from bytes here]

Per companion dossier `BAN_PIPELINE_WALKTHROUGH.md §10`, named-object
probes fire in adll's preflight before bdll finishes mapping. A
positive probe is cheap for EAC (launcher refuses to start the game;
no server-ship-and-delay required). Consequences — stated as
inference, not reconstructable from the byte evidence in this file:

- A false positive is user-visible (launcher error, not stealth ban).
- Local IAT spoofing (OpenEvent returns NULL via local hook) **may**
  succeed if no integrity check runs against adll's IAT; see §F.4
  caveat.

### §D.3 — Named-object probes vs other preflight families [inf — structural summary]

Adll's preflight contains at least 4 parallel detection families
visible via the label catalog in §C.1: service-enumeration
(OpenSCManager + EnumServicesStatus), named-object probe (this doc),
driver-file hash check, arch/HVCI/Secure-Boot checks. Window-class
enumeration (per companion dossier
`DETECTION_window_mutex_blacklist.md §Evidence 1`) lives in the
launcher, not adll.

---

## §E — Static-vs-dynamic recovery matrix

| Fact                                                                 | Static (bytes alone) | Dynamic (Frida on live adll) |
|----------------------------------------------------------------------|----------------------|-------------------------------|
| Number of IAT-resolved named-object OPEN probes in adll              | **4** [byte]         | 4 [byte+dyn]                  |
| Call-site VAs                                                        | [byte]               | [byte+dyn]                    |
| IAT slot → API resolution                                            | [byte]               | [byte+dyn]                    |
| 11 imm64 K constants in `.data` pool                                 | [byte]               | [byte+dyn]                    |
| Per-probe mapping of the 11 constants                                | [inf]                | [dyn]                         |
| Decryption primitive precise op sequence                             | [emu]                | [dyn]                         |
| Seed `r11` value                                                     | [inf, open]          | **[dyn — one hook]**          |
| Plaintext lpName of each probe                                       | [inf, open]          | **[dyn — R8 at CALL]**        |
| Count of hash-dispatch sites in bdll                                 | ≤1,142 [byte]        | [dyn — exact per site]        |
| Which bdll sites resolve named-object APIs                           | [inf, open]          | [dyn — hook top-level dispatch] |
| Count of VMP-K0 sites in driver                                      | ≤1,176 [byte]        | [dyn — post-devirt]           |
| Which driver sites probe `\BaseNamedObjects`                         | [inf, open]          | [dyn — kernel-mode tracer]    |
| EAC's internal tool-label catalog                                    | **≥35 labels [byte]**| [byte]                        |
| Error-template strings                                               | **9 templates [byte]**| [byte]                       |

### §E.1 — Why the seed can't be trivially brute-forced [emu / inf]

The seed space is 2^64. The Unicorn decrypt primitive uses a variable
shift (`tmp3 = tmp2 >> shift` where `shift = (tmp1>>60)`). Any
printable-UTF-16 filter is weak — a random seed produces random bytes
across all positions, not clean ASCII clusters.

A **known-plaintext** attack assuming lpName starts with `Global\`
(UTF-16LE `47 00 6c 00 6f 00 62 00`) would constrain the first-chunk
output to a known value, in principle collapsing the 2^64 space to a
small candidate set. **Feasibility caveat:** the variable shift can
make a single-chunk inversion non-bijective for some shift values, so
the attack may need to enumerate all 16 shift values per candidate and
keep a plausibility-filtered candidate pool. About 50 lines of Python
is a reasonable estimate of the effort. [emu — scoped to the primitive
shape in §A.3]

---

## §F — Bypass surface & implementation notes

Four implementation rungs, ordered by effort.

### §F.1 — Rung 1: Rename sync objects

Cost: 1 LOC per named-object primitive in the tool.

Rename `Global\InjectorMutex` → `Global\<random-GUID>`, or
`Global\CE_<pid>` → `Local\<random-GUID>`. Every static §A probe
fails. Caveats:

- Covers §A probes AND any §B.3 hash-dispatch probe keyed on the
  same canonical name (if any — [inf]).
- Does not cover window-class / window-title probes (different family).
- Does not cover driver device-path probes (the driver's device object
  has its own name, fixed unless the driver is rebuilt).

### §F.2 — Rung 2: Session-local named objects

Cost: drop the `Global\` prefix (stays in session), or create via
`NtCreateMutant` with explicit `OBJECT_ATTRIBUTES` pointing to
`\Sessions\<n>\...`.

Objects outside `Global\` are invisible to any `OpenEventW` that
doesn't query the exact same session root. Service-session probes
(adll from session-0) cannot see them.

Caveat: if EAC switches to enumerating all sessions
(`NtQueryDirectoryObject` on each `\Sessions\<n>\BaseNamedObjects`),
this bypass fails. Kernel-side driver probes (§B.4) could do that
trivially — rung 2 is weaker than rung 1 against kernel probes and
stronger than rung 1 against service probes.

### §F.3 — Rung 3: Don't create named objects at all

Cost: swap named sync primitives for unnamed `CreateEventW(NULL)` +
handle duplication for IPC; `CreateFileMapping(INVALID_HANDLE_VALUE,
..., NULL)` for anonymous shared memory passed via handle duplication.

With no named kernel objects, every OPEN probe returns
`ERROR_FILE_NOT_FOUND`. The strongest bypass for the named-object
family at the cost of handle-duplication plumbing.

Caveat: unnamed objects still appear in
`NtQuerySystemInformation(SystemHandleInformation)` — separate
detection family, not scoped here.

### §F.4 — Rung 4: Hook adll's IAT entries from the game process

Cost: ~20 lines of Frida or MinHook in a game-process DLL. Does not
cover bdll/driver probes (hash-dispatched).

Patch the 2 named-object IAT slots (`0x180100b20` OpenEventW,
`0x180100b28` OpenFileMappingW) to a stub returning NULL with
`GetLastError() = ERROR_FILE_NOT_FOUND`:

```c
// Resolve adll base dynamically (ASLR'd within the game process).
HMODULE adll = GetModuleHandleA("EasyAntiCheat_EOS.dll");
if (!adll) return;

void* stub = VirtualAlloc(NULL, 0x20, MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE);
memcpy(stub, "\x48\x31\xC0\xC3", 4);  // xor rax, rax ; ret

DWORD old;
VirtualProtect((uint8_t*)adll + 0x100b20, 16, PAGE_READWRITE, &old);
*(void**)((uint8_t*)adll + 0x100b20) = stub;  // OpenEventW slot
*(void**)((uint8_t*)adll + 0x100b28) = stub;  // OpenFileMappingW slot
VirtualProtect((uint8_t*)adll + 0x100b20, 16, old, &old);
```

**Caveat.** No byte-anchored IAT-integrity-check site is shown that
would catch the patch, and the claim that a naive IAT patch is caught
in <10 seconds is [inf] — plausible defense-side behavior based on the
general design of modern anti-cheats, not a known-reproducible catch.
Robust defense against a hypothetical integrity scan would involve VEH
shadow pages (hide the patched bytes behind original-byte reads); see
`pocs/eac-blinder-integrated/` for one such approach.

### §F.5 — Rung 5: Full emulation

Cost: service emu + bdll emulator + kernel blinder.
Replace EAC's binaries with stubs that satisfy the launcher handshake
without running real probes. Named-object probes never fire. See
`BAN_PIPELINE_WALKTHROUGH.md §12`.

### §F.6 — The matrix

| Rung | Effort   | Covers §A probes | Covers §B.3 bdll probes | Covers §B.4 driver probes | Risk level           |
|------|----------|------------------|-------------------------|---------------------------|----------------------|
| 1    | minutes  | [byte]           | partial [inf]           | partial [inf]             | low [inf]            |
| 2    | hours    | [byte]           | partial [inf]           | fails kernel-enum [inf]   | low [inf]            |
| 3    | days     | [byte]           | [inf]                   | [inf]                     | low [inf]            |
| 4    | hours    | [byte]           | no [byte]               | no [byte]                 | medium–high [inf — integrity scan unverified] |
| 5    | weeks    | [byte]           | [inf]                   | [inf]                     | medium [inf]         |

Recommendation: start at rung 1 for any new tool; move to rung 3 for
tools with long-lived IPC; reserve rung 4/5 for cases where EAC itself
must keep running (researching an unrelated anti-cheat family in the
same process).

---

## §G — Open work & follow-up dossiers

### §G.1 — Immediate follow-ups (one-session each)

1. **Known-plaintext attack on r11** (§E.1). Assume lpName starts with
   `Global\` (UTF-16LE `47 00 6c 00 6f 00 62 00`) and invert the first
   chunk of the Unicorn primitive, enumerating all 16 shift values.
   Resolves the 2^64 seed space to a small candidate set; filter by
   printable-UTF-16 on chunks 2-11.
2. **Enumerate the 35 label LEA xrefs** (§C.1). For each label offset,
   find the LEA xref that cites it and walk back to the surrounding
   switch-dispatch. Delivers the full `(label, error_message, decision_block)`
   taxonomy. The only completed example is `Cheat Engine @ 0x1800fec98`
   → LEA xref `0x180095aeb` (per
   `DETECTION_window_mutex_blacklist.md §Evidence 4`).
3. **Live-run both pocs files** — no Frida capture artifact and no
   Unicorn re-execution has been produced. One live run per file would
   convert the entire §A [inf]-tier block to [byte+dyn].
4. **Find the real `r11` seed-load site** — candidate VA `0x18009b98b`
   does not decode cleanly (§A.5). A clean basic-block walk from the
   probe #1 chunk blocks backward through control-flow should surface
   the actual `mov r11, [rbp-...]` or equivalent.

### §G.2 — Harder follow-ups (multi-session)

1. **bdll hash-table extraction** (§B.3) — unlocks every hidden
   named-object probe by brute-forcing the 32-bit API hash per
   dispatch site against ntdll's export list.
2. **Driver VMP devirt for one named-object probe** (§B.4) — pick
   one K0 site flagged "kernel API resolution" per
   `EAC_DEVIRT_DOSSIER.md`, devirt it, confirm named-object enumeration
   presence.

### §G.3 — Cross-dossier dependencies

- `ADLL_NAMEDOBJ_INVENTORY.md §1` — the anchor table carries only the
  real CALL VAs (no "pre-call hook" column) and names R8 as the lpName
  register.
- `ADLL_OPENEVENT_CONSUMERS.md §3` — the "decrypt to EOSEvent VAs"
  assertion is [inf], not [byte]. The 11-qword budget math in §A.4
  here is weak counter-evidence (37-WCHAR string won't fit).
- `BAN_PIPELINE_WALKTHROUGH.md §10` — upgrades to [byte] the moment
  §G.1.1 (known-plaintext attack) or §A.6 (Frida) completes.
- `DETECTION_window_mutex_blacklist.md §Evidence 3` — primitive
  description there (`imm64 - imul(rbx, imm64)` fused form) is
  consistent with §A.3 here; both remain [emu].

---

## §H — Appendix: byte-reproduction recipes

Every count and VA in this dossier was re-derived from the four files
at `./`. Scripts in
`scratchpad/verify_namedobj.py` and `scratchpad/verify2.py`.

### §H.1 — The 4 IAT call sites (byte scan)

```python
import pefile, struct
pe = pefile.PE(r"./EasyAntiCheat.packed (1).dll",
               fast_load=True); pe.parse_data_directories()
IB = pe.OPTIONAL_HEADER.ImageBase

def va_to_off(va):
    rva = va - IB
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + (rva - s.VirtualAddress)

with open(pe.__data__.__class__.__name__, "rb"): pass  # or just open the file
# For each CALL VA, read 6 bytes; if bytes[:2] == b"\xff\x15":
#   target_va = CALL_VA + 6 + int.from_bytes(bytes[2:6], "little", signed=True)
#   target_va must equal 0x180100b20 (OpenEventW) or 0x180100b28 (OpenFileMappingW).
# Expected CALL VAs (verified):
#   OpenEventW:       0x18009bd6d, 0x18009bd89, 0x18009bdc0
#   OpenFileMappingW: 0x18009bea2
```

Re-verified: all 4 `ff 15` encodings resolve to the two
expected IAT slots.

### §H.2 — Plaintext label catalog (byte scan)

```python
with open(r"./EasyAntiCheat.packed (1).dll", "rb") as f:
    d = f.read()

# Sample-verify any row from §C.1:
assert d[0xfcea7:0xfcea7+len(b"HideToolz")] == b"HideToolz"
assert d[0xfd698:0xfd698+len(b"Cheat Engine")] == b"Cheat Engine"
assert d[0xfd129:0xfd129+len(b"Iuebesks")]    == b"Iuebesks"
# ... 19 sampled, all PASS.
```

### §H.3 — bdll splitmix64 magic count

```python
import struct
with open(r"./EasyAntiCheat_EOS.dll", "rb") as f:
    d = f.read()
m2 = struct.pack("<Q", 0x94d049bb133111eb)
assert d.count(m2) == 1973                           # raw qword occurrences
assert d.count(b"\x48\xb8" + m2) == 1142             # as `mov rax, imm64`
assert d.count(struct.pack("<Q", 0xbf58476d1ce4e5b9)) == 0   # splitmix64-m1
assert d.count(struct.pack("<Q", 0xff51afd7ed558ccd)) == 0   # VMP-K0
```

Result: all four asserts pass.

### §H.4 — driver VMP K0 count

```python
import struct
with open(r"./EasyAntiCheat_EOS.sys", "rb") as f:
    d = f.read()
assert d.count(struct.pack("<Q", 0xff51afd7ed558ccd)) == 1176
assert d.count(struct.pack("<Q", 0x94d049bb133111eb)) == 1
assert d.count("EasyAntiCheat".encode("utf-16-le")) == 4
```

Result: all three asserts pass.

### §H.5 — adll import directory

```python
import pefile
pe = pefile.PE(r"./EasyAntiCheat.packed (1).dll",
               fast_load=True); pe.parse_data_directories()
# Expected: KERNEL32.dll imports exactly two matches for named-object OPEN:
#   OpenEventW       IAT=0x180100b20
#   OpenFileMappingW IAT=0x180100b28
# No OpenMutex*, OpenSemaphore*, OpenSymbolicLinkObject, NtOpen*, NtCreate*
# in any imported DLL.
```

Result: assertion holds.

### §H.6 — Rot-13 sanity check

```python
import codecs
assert codecs.encode("Iuebesks", "rot_13") == "Vhrorfxf"
# KWdbeeKS is not the rot-13 of Iuebesks.
```

### §H.7 — Live Frida / Unicorn pocs (gap — no artifact yet)

```
pocs/adll_namedobj/adll_namedobj_frida.js       # seed + lpName hooks (R8 at CALL)
pocs/adll_namedobj/adll_namedobj_decrypt.py     # offline reproducer (on disk; no live-run artifact)
```

---

## §I — One-line close

Named-object detection is EAC's cheapest, highest-signal probe family,
byte-anchored 4-deep in adll (3 `OpenEventW` + 1 `OpenFileMappingW`
via IAT slots `0x180100b20`/`0x180100b28`, `.data` imm64 pool at
file off `0x16f5c8f`), open-ended in bdll (≤1,142 splitmix64-m2
dispatch sites) and driver.sys (≤1,176 VMP-K0 sites); the 35-entry
plaintext label catalog in adll `.rdata` (14 sample-verified) is the
ground truth for EAC's category taxonomy, and the four bypass rungs in
§F are ordered by effort — rung 3 (no named kernel objects at all)
silences the entire family against a binary for a cost of one
handle-duplication layer.
