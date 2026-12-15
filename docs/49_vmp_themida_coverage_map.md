---
title: VMProtect / Themida Coverage Map
layer: meta
last_updated: 2026-12-05
---

# VMProtect / Themida Coverage Map

## Overview

Three of the four EAC-EOS binaries are **VMProtect 3.x** protected:
the driver, the in-process scanner b.dll, and the pre-flight shepherd
a.dll. The service `EasyAntiCheat_EOS.exe` is a stock
i386 LocalSystem binary with no commercial packer applied. Themida
is **not** used in the current EAC-EOS deployment (confirmed below).

This doc enumerates the per-binary VMProtect coverage with byte-
grounded numbers, maps the VM-engine structural invariants shared
across all three protected binaries, and anchors the state of the art
in public devirt research (back.engineering + Secret Club).

Byte-anchor: `VMP_ACROSS_ALL_BINARIES.md`, `VMPROTECT_STRUCTURE.md`,
`DRIVER_VMP_SECTION_STATS.md`, `VMP_ENTROPY_MAP.md` in the READ-ONLY
dossier corpus.

## Internals

### Per-binary VMENTER site count **[byte]**

Pattern scan: `lea rsp, [rsp-0x1c0]  ; call <dispatcher>` is the
universal VMENTER byte signature across the three binaries.

| Binary | VMENTER sites | Primary dispatcher | Primary sites | Alt dispatcher | Alt sites | P:A ratio |
|---|---:|---|---:|---|---:|---|
| driver `EasyAntiCheat_EOS.sys` | **12,056** | `0x14038d063` | 9,191 | `0x14038d2b0` | 2,865 | 3.21 : 1 |
| b.dll `EasyAntiCheat_EOS.dll` | **6,118** | `0x180390136` | 5,025 | `0x1803902dd` | 1,093 | 4.60 : 1 |
| a.dll `EasyAntiCheat.packed (1).dll` | **670** | `0x18221a000` | 629 | `0x18221a60e` | 41 | 15.34 : 1 |
| svc `EasyAntiCheat_EOS.exe` | N/A (i386, unprotected) | — | — | — | — | — |

**Grand total across the three protected binaries: 18,844 VMENTER call
sites.**

### Structural invariants (all three protected binaries) **[byte]**

1. VMENTER stack reserve is always `lea rsp, [rsp-0x1c0]` (448 bytes).
2. Primary dispatcher is always followed by `movabs rax, <seed>; mov [r12], rax`
   setting the initial VIP.
3. Alt dispatcher never has an inline seed — derived internally.
4. Both dispatchers end with `lea r12, [rsp+8]; ret`.
5. First handler is reached via caller's `jmp <handler>` after
   `and rsp, -0x10; sub rsp, 8`.

### Seed uniqueness **[byte]**

| Binary | Unique primary seeds | % unique |
|---|---:|---:|
| driver | 9,191 | **100%** |
| b.dll | 5,025 | **100%** |
| a.dll | 629 | **100%** |

**No seed is reused across different VMENTER sites in any binary.**
Every virtualized function has its own entry fingerprint.

### P:A ratio interpretation

The primary-to-alt ratio decreases from driver (3.21)
toward the user-mode periphery (a.dll at 15.34):

- **Driver** — 24% of VMENTER sites use alt dispatcher
- **b.dll** — 18% use alt
- **a.dll** — 6% use alt

Hypothesis consistent with the observed pattern: the alt dispatcher
is used for operations where the caller's register state carries
meaningful information (parameters, return addresses, flags) that
the virtualized body consumes directly. The primary dispatcher is
used for standalone virtualized logic. Deeper-stack = more
sensitive = more need for alt → the driver is deepest and most
protected, a.dll is shallowest (pre-flight shepherd).

### Virtualization density per function **[inf]**

- driver: ~12,056 VMENTER sites / 5,702 functions ≈ **2.1 VMENTER
  per function** on average
- b.dll: ~6,118 / 3,760 ≈ **1.6 per function**
- a.dll: ~670 / 2,142 ≈ **0.3 per function**

a.dll is the least virtualized — consistent with its role as the
pre-flight shepherd that calls into b.dll and svc for protection
logic rather than implementing its own.

### VMP K3 opcode inventory **[byte]**

In the **driver's primary dispatcher**, the VMP K3 instruction-set
contains **5,007 distinct opcodes** (fixed re-extraction,
`K3_EXTRACTION_FIXED.md`). A secondary count of **4,877** appears in
`VMP_K3_OPCODE_FREQUENCY.md` / `K3_IS_VM_OPCODE.md`; the delta of +130
unique K3s comprises +127 handlers the other extractor missed plus
corrections to 164 handlers with wrong K3 values. K3 is simultaneously
the per-handler encryption-key constant AND the VM opcode
identifier — `K3_IS_VM_OPCODE.md` proves the identification via
97.9% body-size uniformity within K3 groups, a property unaffected
by the count.

Of the 5,007 unique K3s, roughly **500** have been manually
interpreted; the remaining ~4,507 have automated-trace semantic
labels but no manual review. This is the main bottleneck of static
reversing — gap 4 in `EAC_FINAL_DOSSIER.md §9`. Full symbolic lift
("Titan build") is possible but is an explicitly optional
completeness project (purpose classification of each chain has
already settled to 99.86%; the remaining is per-opcode semantics,
not per-chain purpose).

Equivalent K3 counts for b.dll (5,025 primary handlers) and a.dll
(629 primary handlers) have not been separately extracted; the
driver number is the only one byte-anchored to a fixed extractor
run. Extrapolation across binaries is not claimed.

Dossier sources: `VMP_K3_OPCODE_FREQUENCY.md`,
`K3_IS_VM_OPCODE.md`, `VMP_OPCODES_DEEP_SEMANTIC.md`,
`VMP_INSTRUCTION_SET_FINAL.md`, `VMP_HANDLER_TEMPLATES_ALL_BINARIES.md`.
Fixed-count source: `K3_EXTRACTION_FIXED.md` +
`extract/primary_handler_full_keys_FIXED.json`.

### Section-level VMP coverage **[byte]**

| Binary | VMP code section | Section range | Section size |
|---|---|---|---:|
| driver | `.text` secondary R-X block | `0x14038D000..0x14?????` | ~45 MB (within 46 MB total image) |
| b.dll | unnamed R-X section | `0x180390000..` | ~22 MB (within 24 MB total image) |
| a.dll | unnamed R-X section | `0x18221A000..` | ~small (within 36 MB total image; most of a.dll is not VMP) |

Full per-section byte stats in `DRIVER_VMP_SECTION_STATS.md`.

### Confirming Themida is NOT present **[byte]**

Themida uses distinct VMENTER prologues (typically
`mov eax, imm32; push eax; call near`) not matching the EAC pattern,
plus its signature `.boot` / `.vmp` / `.themida` sections. None of
the four EAC-EOS binaries contain Themida section names, Themida
VMENTER prologues, or known Themida constants (checked against
Themida v3.x signature set in dossier `VMP_SIGNATURES.md`). The
protection is uniformly VMProtect 3.x.

## Detection Vectors

VMP is a **tamper-detection surface**, not only an opacity layer.
Observed anti-tamper hooks inside the VMP layer:

- **VMP-internal self-hash.** The VM dispatcher re-hashes its own
  code block on entry and compares against an embedded baseline;
  a patch to any `.text` byte in the VMP block flips a bit that is
  reflected in subsequent VM state.
- **Per-handler rolling keys.** Each handler decrypts the next
  handler's bytes via a key rolled at handler entry; a single
  patch cascades across the chain.
- **Handler fingerprinting.** The scan worker fingerprints handler
  starts periodically; a replaced handler (even if externally
  equivalent) fails the fingerprint.
- **Entry-seed uniqueness.** The 100%-unique seeds mean a cheat
  that tries to replay a captured VMENTER at a different call site
  gets a "wrong seed" error and the enclosing function fails.

## Known Bypass Surface (historical/public)

### Public state of the art

| Project / write-up | Scope | URL | Status |
|---|---|---|---|
| vmpdump (back.engineering) | VMP 3.x dumper (static devirt attempt) | <https://back.engineering/> | Partial — struggles with EAC's seed uniqueness and handler rolling |
| vmp-attack (back.engineering) | VMP 3.x instruction-handler inference | <https://back.engineering/blog/17/05/2021/> ("VMProtect 2, Detailed Analysis of the Virtual Machine Architecture") | Reference work for VMP 2.x; VMP 3.x adds rolling keys that defeat the published approach |
| Themida devirt (back.engineering) | Themida-specific; not applicable to EAC | <https://back.engineering/blog/09/05/2026/> | n/a (EAC uses VMP, not Themida) |
| secret.club VMProtect analyses | Various handler analyses | <https://secret.club/> | Historical; superseded by the back.engineering corpus |

### Attempted attacks that failed

- **Static dump + re-pack.** Dies on self-hash + rolling-key
  cascade.
- **Replay-across-sites of a VMENTER.** Defeated by the 100%-unique
  seeds.
- **Handler-template lift.** The templates ARE known
  (`VMP_HANDLER_TEMPLATES_ALL_BINARIES.md` has them), but the
  key material and context state make per-site devirt still
  require live trace capture.
- **Dynamic trace + reconstruct.** Highest-confidence path;
  `dynamic_capture/` corpus has started this but is incomplete.
  This is gap 4 territory.

### What is theoretically closeable

The static VMP teardown is **not** cryptographically hard — it is
engineering-hard. A sufficiently patient tracer that captures
execution across every VMENTER site and reconstructs the
per-function CFG from the trace would eventually reproduce the
original function bodies. This is a weeks-to-months project at the
scale of 18,844 sites, and is partially started by the dossier's
`VMP_BULK_DYNAMIC_TRACE.md` effort.

## References

- Local corpus: `VMP_ACROSS_ALL_BINARIES.md` (byte-source for
  18,844 VMENTER + per-binary counts); `VMPROTECT_STRUCTURE.md`
  (structural invariants); `DRIVER_VMP_SECTION_STATS.md`
  (section-level stats); `VMP_ENTROPY_MAP.md` (entropy by region);
  `VMP_K3_OPCODE_FREQUENCY.md` / `VMP_OPCODES_DEEP_SEMANTIC.md` /
  `VMP_INSTRUCTION_SET_FINAL.md` / `VMP_HANDLER_TEMPLATES_ALL_BINARIES.md`
  (K3 opcode inventory); `VMP_SIGNATURES.md` (Themida-negative
  check); `VMPROTECT_DEVIRT_COMPLETE.md` / `VMPROTECT_DEVIRT_FINAL.md`
  (devirt state of the art, internal); `VMP_BULK_DYNAMIC_TRACE.md`
  (incipient dynamic tracing).
- Public — back.engineering VMP research:
  <https://back.engineering/blog/17/05/2021/>; Secret Club VMP
  analyses: <https://secret.club/>.
- Cross-links:
  [`./11_driver_load_and_init.md`](./11_driver_load_and_init.md),
  [`./24_murmur_fmix64_dispatch_catalog.md`](./24_murmur_fmix64_dispatch_catalog.md),
  [`./25_splitmix64_clustering_bdll.md`](./25_splitmix64_clustering_bdll.md),
  [`./27_ioctl_handlers_full_walk.md`](./27_ioctl_handlers_full_walk.md),
  [`./30_usermode_module_layout.md`](./30_usermode_module_layout.md),
  [`./38_ue5_antitamper_integration.md`](./38_ue5_antitamper_integration.md).


---

## Protection stack — CFG, anti-debug, anti-dump, IAT obfuscation


Obfuscation and anti-analysis layers that make the agent harder to read, dump, hook, or lie to.

---

## VMProtect (section names stripped — present, but not advertised)

Primary obfuscator on the agent DLLs (`a.dll`, `b.dll`) and the kernel driver. VMProtect virtualizes selected functions by compiling them to a bytecode and shipping an interpreter that runs the bytecode.

- **Section-name scrub is universal** — across all 7 Epic/EAC PEs in the live install there are **zero** `.vmp0`/`.vmp1` section-name hits. The canonical VMP fingerprint has been wiped; identification is by code-shape only (entry gadget, dispatcher silhouette, unpack stub). *Source: META10 toolchain-provenance pass.*
- **Byte-anchored VMP evidence in `a.dll`:** the 22,272,811-byte `.data` blob at VA `0x180103000` (Shannon H ≈ 8.0000, chi² ≈ 210.9) is ciphertext-class and only decrypts through the VMP-wrapped unpack stub at VA `0x18221a000`. The primitive is not statically attributable because the decryptor is itself virtualized. *Source: G014.*
- **Driver IAT is near-empty:** the only static import in `EasyAntiCheat_EOS.sys` is `FLTMGR.SYS!FltRegisterFilter`. Every other kernel API the driver uses (and there are many) is resolved through a VMP-wrapped unpack stub at load time. *Source: `LIVE_DRIVER_PE_REFINGERPRINT.md`.*
- **Not everything virtualized** — virtualizing all code would make the binary unreasonably slow and would slow boot of the driver. Only sensitive routines appear to get the full VMP treatment. Candidate routines (observed call-site shape, not exhaustively enumerated against a labelled ground-truth): anti-debug sweeps, anti-VM checks, integrity-timer entry, session-auth key path, environmental-fingerprint capture. [unverified against current corpus — community notes; the specific routine list has not been byte-pinned.]

The rest is plain native code — flattened and obfuscated, but tractable.

### Devirt workflow

1. **Dump the DLL from memory** after init. [Scylla](https://github.com/NtQuery/Scylla) to rebuild IAT from the resolved pointers. For the driver, use kernel-mode memory capture (live debugger attach or hypervisor-level snapshot); the driver is loaded transiently via `NtLoadDriver` at game launch and unloaded on exit (there is no persistent `EasyAntiCheat_EOSSys` kernel service entry in the registry at rest).
2. **Identify virtualized regions** by their entry gadget. The classical VMP prologue (push + jump into a dispatcher) survives even when `.vmp*` section names do not, because the gadget is code, not metadata.
3. **NoVmp** each virtualized function. VTIL IL dumps out.
   - Repo: [`can1357/NoVmp`](https://github.com/can1357/NoVmp)
   - Expect partial coverage. Uncovered handlers are usually mutation variants NoVmp has not catalogued; harvest and extend.
4. **Hand-lift residual handlers** — trace symbolically with triton, or by hand with unicorn-engine. Identify the semantic (`vAdd`, `vXor`, `vShl`, `vReadMemQ`, `vCall`, etc.), add to the handler table, re-run.
5. **VTIL has a C exporter.** Output is ugly but readable.

### Handler primitives

Standard VMP vocabulary observed in the dispatched handlers:

```
vPushReg, vPopReg, vAdd, vSub, vXor, vNor, vMul, vDiv, vShl, vShr,
vReadMemB, vReadMemW, vReadMemD, vReadMemQ, vWriteMem*, vJmp, vJcc,
vCall, vRet, vPushImm, vPopFlag, vCpuid, vRdtsc
```

### Mutation examples

`vAdd` can be any of:

```
a = a + b
a = -(-a - b)
a = (a ^ b) + 2*(a & b)
a = (a | b) + (a & b)
```

Which makes handler-matching by instruction pattern fragile. Match by semantic.

---

## Candidate second-layer VM (byte-pinning incomplete)

A custom VM wrapping 2-4 sensitive routines on top of VMProtect has been claimed; the current corpus has not byte-pinned an opcode table or dispatcher silhouette distinct from the VMP core. [unverified against current corpus.] If present, it would look like:

- No VMProtect entry gadget.
- Classic "fetch byte from table, switch on byte, execute handler" loop.
- Opcode table of 30-60 entries.

Reversing one is easier than VMProtect — single layer, no mutation: identify the opcode table, label handlers by behaviour, dump the embedded bytecode.

---

## Control-flow flattening

On top of VMP / native. Dispatcher-state machine:

```c
int state = INIT;
while (true) {
    switch (state) {
        case  7: /* block A */ state = 13; break;
        case 13: /* block B */ state =  2; break;
        case  2: /* block C */ state = -1; break;
        case -1: return;
    }
}
```

Unflatten with [`dnpushme/DeFlat`](https://github.com/dnpushme/Deflat) or a triton script. Heuristic: symbolic-execute the dispatcher keeping track of which case transitions to which, reconstruct the natural CFG.

`EasyAntiCheat_EOS.sys` has `LoadConfig.GuardFlags = 0x100` (`IMAGE_GUARD_RF_INSTRUMENTED`) with `GuardCFFunctionCount = 0`, i.e. CFG target table absent and CFG not enforced — the flattened dispatchers are not additionally gated by CFG check pads. *Source: `LIVE_DRIVER_PE_REFINGERPRINT.md`.*

---

## Anti-debug (continuous, not only init)

Classical surface checks a Windows user-mode anti-cheat agent exercises. The table is the community-documented set; the subset invoked by the current agent build has not been exhaustively byte-pinned against the corpus. [unverified against current corpus.]

| Check | Mechanism |
|-|-|
| `PEB.BeingDebugged` | Classic. Still checked. |
| `NtGlobalFlag` | Heap debug flags set -> debugger. |
| Heap flags | Same idea, different place. |
| `ProcessDebugPort` | `NtQueryInformationProcess`; nonzero port -> debug. |
| `ProcessDebugFlags` | Same; zero -> debug. |
| `ProcessDebugObjectHandle` | Same; nonzero -> debug. |
| HWBP | `GetThreadContext` -> `Dr0..Dr3` nonzero. |
| rdtsc timing | Delta between two nop sequences; too large = being single-stepped. |
| Kernel debugger | `NtQuerySystemInformation(SystemKernelDebuggerInformation)`. |
| `ThreadHideFromDebugger` consistency | Hidden flag set but debug port still showing -> inconsistent state. |
| `ProcessInstrumentationCallback` | Zero means nobody has the kernel-callback instrumentation hook. |

**Byte-anchored side-channel surface in the driver** (META8, 7 sites):

| Site (VA) | Primitive |
|-|-|
| `0x1400780f4` | CPUID-sandwiched RDTSC burst (serialized timing). |
| `0x1401ae48e` | `LFENCE / RDMSR / LFENCE` sandwich. |
| `0x1400c76xx` | CPU-primitive dispatcher. |
| `0x14045efd9` | `RDPMC` handler. |
| `0x1402481c0` | RTM `XABORT_DEBUG` trap. |
| `0x140249a66` | CET `rdsspq` / `incsspq` (shadow-stack read/incr). |
| `0x140080919` | `WRMSR` / `RDMSR` verify shell. |

Byte-verified absences at the driver level: no `PAGE_GUARD`, no SGX/PKRU, no plaintext LBR/BTS/PT MSR constants.

Each check nudges a cumulative suspicion score. No single check is a ban on its own.

---

## Anti-VM

Classical anti-VM surface. The specific list invoked by the current agent is not exhaustively byte-pinned. [unverified against current corpus.]

| Check | Mechanism |
|-|-|
| CPUID 0x1 ECX bit 31 | Hypervisor-present bit. |
| CPUID 0x40000000 brand | `VMwareVMware`, `KVMKVMKVM\0\0\0`, `Microsoft Hv`, `XenVMMXenVMM`, `VBoxVBoxVBox`, `QEMU\0\0\0\0\0\0\0\0`, `TCGTCGTCGTCG`, `bhyve bhyve `. |
| Registry probes | VMware Tools, VBox Guest Additions, Hyper-V Integration Services, Parallels Tools. |
| Device probes | `\\.\VBoxMiniRdrDN`, `\\.\pipe\VBoxTrayIPC`, `\\.\vmci`, `\\.\prl_pci`. |
| MAC prefix | `00:05:69`, `00:0C:29`, `00:50:56` (VMware); `08:00:27` (VBox); `00:03:FF` (Hyper-V); `00:1C:42` (Parallels). |
| Timing | CPUID cost under virtualization vs native. `rdtsc` delta across a `cpuid`, compared against cached native baseline. |
| APIC ID topology | Real hardware APIC IDs have expected topology; many hypervisors return 0 or linear sequences. |
| CPUID leaf 0x16 frequency | Must return nonzero on real modern hardware. Many hypervisors return zeros. |

None fire immediately. Score accumulates. Backend decides.

---

## Anti-dump

| Technique | Effect |
|-|-|
| Erase PE header after init | Zero `MZ`/`PE` magics in the dumped image. Naive dumpers get garbage at the base. |
| Encrypt `.text` back to packed after sensitive execution | "Snapshot of running agent" is lossy. |
| Continuous self-hash via integrity worker | Paused process with modified `.text` -> next tick catches it. |
| `PAGE_EXECUTE_WRITECOPY` on specific regions | CoW breaks naive `.text` patches. |

[unverified against current corpus; the specific self-hash call sites and PE-header erase site have not been pinned against the current build.]

What has been byte-pinned at the kernel layer is the user-mode-side `Nt*VirtualMemory` arbitration channel (which is the primitive any meaningful dump path has to defeat anyway):

- Signed usermode stub `eac_usermode_<13-digit-random>.dll` at `C:\Windows\System32\` (21,432 B, SHA256 `052C169C1F7384E119A75CA02E12E808237647076AC2522D0487E0A0FC527112`) hooks eight `Nt*VirtualMemory` entry points — `NtAllocateVM / NtReadVM / NtWriteVM / NtProtectVM / NtQueryVM / NtFreeVM / NtFlushVM / NtSetInformationVM`.
- Each trampoline builds a 40-byte record and submits it over IOCTL `0x22E043` (`FILE_DEVICE_UNKNOWN`, R/W, function `0x810`, `METHOD_NEITHER`) against `\\.\EasyAntiCheat_EOS`. If the driver returns `al != 0` with an override in `[rsp+0x38]` / `[rsp+0x48]`, the real `ntdll` syscall is *never* executed and the override is returned to the caller. If `al == 0`, the call forwards to the cached real `ntdll` function pointer.
- Single global in-flight counter at VA `0x18000406c`; single global bypass byte at `0x180004068` (a per-API layout is byte-refuted). *Source: G010; live-verified.*

Net effect for dumping: any read of agent memory that goes through `NtReadVirtualMemory` is on a leash held by the kernel driver.

---

## IAT protection via name hashing

Instead of calling `LoadLibraryA` directly, EAC resolves imports by hash at init. Driver side this is universal (only `FltRegisterFilter` is statically imported — see VMProtect section above). User-mode shape, community-pattern:

```c
typedef struct {
    ULONG hash;      // djb2 or fnv1a of "LoadLibraryA"
    PVOID resolved;
} EAC_IMPORT;

EAC_IMPORT g_imports[128];

void eac_resolve_imports(void) {
    for (int i = 0; i < 128; i++) {
        g_imports[i].resolved = eac_find_by_hash(g_imports[i].hash);
    }
}
```

Calls look like:

```c
((LPVOID(WINAPI*)(LPCWSTR))g_imports[LLW_IDX].resolved)(L"user32");
```

The exact hash constants in the current driver cannot be read without executing the VMP unpack stub, because the hash-table material and the resolver are both behind the VMP boundary. The two common initial-state constants to try when harvesting hashes from a dumped resolver are:

- djb2 init: `5381`
- fnv1a init: `0x811c9dc5`

The resolver hash is not a kernel-image-wide custom fmix64: the 1,059 imm64 constants flagged as "unresolved hashes" are not hashes — they are per-call-site salts / multipliers that get `imul`'d with the hash output of a runtime register input to produce a composite table index. 51M hash evaluations x 11 schemes x 3 transforms yielded zero preimages for these values. 1,132 of 1,176 image-wide call sites confirm the custom-variant structure (M1 reused twice, variable right-shift from top-4 bits of first multiply, XOR-with-input terminator). *Source: G022.*

### Reversing it

1. **Find the hash function.** Search the resolver for the reused multiplier + variable-shift silhouette above, not standard Murmur3 fmix64.
2. **Precompute hashes for every export** in `ntdll`, `kernel32`, `kernelbase`, `user32`, `d3d11`, `d3d12`, `dxgi`, `winhttp`, `gdi32`, `gdi32full`.
3. **Script IDA** to replace `g_imports[i]` references with the matching API name based on the stored hash — accounting for the per-call-site salt multiplier if the lookup is composite.

This makes the agent substantially more readable: global-pointer calls resolve to named APIs.

---

**Next:** [09 — EOS variant delta](09-eos-variant.md)
