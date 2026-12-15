# `eac-blinder-integrated` — manual-map integrated EAC blinder

> **Status: scaffolding + infrastructure, not a finished blinder.** The
> following load-bearing pieces are incomplete:
>
> - `filter_memory_buffer()` in `nt_hooks.c` — **status: not implemented**
>   (page-selection policy); the hook infrastructure routes every
>   NtReadVirtualMemory and MmCopyVirtualMemory through this gate but the
>   gate currently lets everything through.
> - Caller-whitelist narrowing in `ob_callback.c` — **currently restores
>   handle rights to ALL non-EAC callers**; too broad, restoring rights to
>   processes that are not the cheat as well.
> - VAD hide-range registration in `vad_filter.c` — **no ranges wired up by
>   default**; the hook table is live but populated only via an IOCTL that
>   the loader must call after module-map. If the IOCTL is never issued,
>   no VAD ranges are hidden.
> - ETW primary/fallback resolution in `etwti.c` — **PATH A fallback not
>   byte-anchored**; PATH B (primary) works, but if it fails the fallback
>   is best-effort.
> - Current-Windows pattern verification — **not done**; see the paragraph
>   below.
>
> A successful compile does not validate runtime behavior; the core policy
> layers must be implemented before the blinder does anything useful at
> runtime.

> **Research PoC. Kernel patterns are unverified against current Windows
> builds.** Several signature patterns in this driver — notably the
> `PiDDBCacheTable` anchor bytes, the `MiLocateVad` prologue scan, and the
> `MmUnloadedDrivers` traversal pattern — come from older community
> references and have **not** been rechecked against the installed Windows
> kernel. Loading an out-of-date pattern against a newer `ntoskrnl.exe` can
> bugcheck (`KMODE_EXCEPTION_NOT_HANDLED`, `PAGE_FAULT_IN_NONPAGED_AREA`).
> Re-verify every `0x_PATTERN_*` constant in `blinder.h` against the target
> kernel image before loading.

This is the **v0.3 blinder**: `v0.1 eac-kernel-blinder` (4 counter-hooks) + manual-map loader's forensic scrub + DKOM self-hide + **response_faker** (local ban suppression), all in one `.sys` file designed to be manual-mapped by a manual-map mapper (or any MSR-LSTAR / BYOVD manual-mapper using LnvMSRIO.sys / CVE-2025-8061).

**v0.3 additions over v0.2:** `response_faker.c` implements **4 of the 5** local side-effects of an EAC ban or flag decision. The fifth (TPM quote request suppression) is an unwired stub; see the table and status banner above.

| Side-effect | Interception |
|-|-|
| Telemetry POST to `api.epicgames.dev` | `NtDeviceIoControlFile` hook on AFD send IOCTLs matching `/sdkevents`, `/eteventstream`, `AppID=EOSSDK.AntiCheatExt.*`, `AppID=easyanticheat`. **Not a reliable primary mute — see "AFD-layer telemetry match is unreliable" below:** live EAC telemetry is HTTPS over Schannel/TLS, so URL and AppID strings are inside the encrypted TLS record at the AFD layer and do not match. Catches only the plaintext fallback path (retries, dev builds, non-TLS targets). Byte-anchored TLS pin: docs/19 §Public Authenticode / Schannel. |
| `OnClientIntegrityViolated` callback → game disconnect | Pattern-scan EAC agent dispatch, inline-hook to short-circuit when violation flag set |
| `EOS_AntiCheatClient_PollStatus` returning ban msg | Deferred user-mode patch of EOS SDK export in Fortnite (PsCreateProcess notify) → always returns EOS_NOT_FOUND |
| `ErrRpt_*` registry writes recording violation | `NtSetValueKey` hook rewrites violation-flavored values to clean (QuoteKeyStatus→2, ErrRpt_GameState→0, GameCrash→0) |
| TPM quote request | **Status: not implemented.** Planned: `tbs.dll!Tbsip_Submit_Command` filter returning `TPM_RC_FAILURE` for the `TPM2_Quote` CC. Not wired; the hook structure exists but the hook body is a no-op. |

> **Open lifetime / teardown hazards:** two issues that `response_faker.c`
> and the integrated teardown path do not yet resolve:
>
> - **Process-object lifetime.** `g_rf.fortnite_eproc_ptr` caches an
>   EPROCESS pointer taken inside the process-create notify callback
>   without calling `ObReferenceObject`. Once the notify returns the
>   pointer can become stale under process-teardown races. **Status: not
>   implemented** (kernel-memory-safety fix): `ObReferenceObject` at store
>   time + `ObDereferenceObject` at unload.
> - **In-process shim is not reversed on unload.** The user-mode patch
>   of `EOS_AntiCheatClient_PollStatus` is a one-way write into
>   Fortnite's address space; the uninstall path explicitly leaves the
>   shim installed until the Fortnite process exits. Full reversibility
>   requires saving + restoring the original prologue at install/teardown.
>   **Status: not implemented** — neither save nor restore exists.

> **AFD-layer telemetry match is unreliable.** The URL/AppID needle match
> in `response_faker.c` lives at the `NtDeviceIoControlFile` hook
> intercepting AFD send IOCTLs (`0x0001201F`, `0x00012023`, `0x0001203F`).
> The live EAC/EOS telemetry path is **HTTPS over Schannel against
> `api.epicgames.dev`** (TLS 1.2, RSA-only cipher-suite allowlist per
> docs/62 §24.6). By the time the send buffer reaches AFD it is a TLS record,
> not an HTTP request — the URL path, the `AppID=` query string, and the JSON
> body are encrypted and will not substring-match the plaintext needles.
> `response_faker.c` line 73 notes this case. Reliable telemetry muting
> requires **either** an SSPI/Schannel pre-encrypt hook (hook `EncryptMessage`
> / `InitializeSecurityContext` and inspect the plaintext buffer before the
> TLS record builder) **or** a WinHTTP/libcurl-layer hook above the TLS
> boundary in the EAC service process. Neither is implemented here. The AFD
> hook is a defensive backstop for plaintext fallback paths only.

Active bitmask bit 6 (0x40) reports response_faker installed.

Replaces `eac-kernel-blinder` for Fortnite use.

---

## Why this version

The standalone `eac-kernel-blinder` has two gaps exposed by an external manual-map loader design (`MANUAL_MAP_LOADER_NOTES.txt` is external and not included):

1. **Load traces** — even if EAC is blinded post-load, PiDDBCacheTable + MmUnloadedDrivers + ci.dll hash bucket + ETW ring buffer all keep records of LnvMSRIO's load/unload cycle. If EAC's service starts and scans these, the load is visible.

2. **Self-visibility** — the standalone blinder lives visibly in `PsLoadedModuleList`. Even if it's not registered as a service, EAC's module walker would find it on scan.

This integrated version fixes both. It clones the manual-map loader's `blinder.sys` architecture: forensic scrub all 5 artifact channels for 8 known needles, then DKOM-hide self with the inverted-function-table trick, then install the 4 counter-hooks.

---

## File layout (5,100+ total lines)

```
pocs/eac-blinder-integrated/
├── blinder.h           240+ shared types, EAC targets, 8-needle scrub list
├── main.c              515+ DriverEntry orchestration + IOCTL dispatch
├── forensic_scrub.c    762  PiDDB/MmUnloaded/ci-hash/ETW-ring scrub
├── dkom_hide.c         446  self-hide with inverted function table
├── nt_hooks.c          411  NtReadVM/MmCopyVM inline hooks
├── ob_callback.c       285  ObRegisterCallbacks alt 395000
├── etwti.c             378  ETW-TI mute (consolidates with scrub)
├── vad_filter.c        349  MiLocateVad hook + hide-range table
├── response_faker.c   1225  v0.3 — intercepts the 5 local ban side-effects
├── utils.c             337  kernel resolution + caller identity
├── loader_example.c    173  user-mode IOCTL control
├── build.bat            54  WDK 10 + VS 2022 build
└── README.md               this file
```

---

## DriverEntry sequence

```
1. RtlZeroMemory(&g_blinder)
2. Stash DriverStart + DriverSize into ctx->kernel.self_image_base + size
3. ResolveKernelApis(&ctx->apis)
   — all needed ntoskrnl pointers (Ob*, Ps*, Mm*, Zw*, Rtl*)
4. ResolveKernelInternals(&ctx)
   — pattern-scan ntoskrnl + ci.dll for:
     PiDDBCacheTable, PiDDBLock, MmUnloadedDrivers,
     MmLastUnloadedDriver, MmUnloadedDriverCount,
     ci!g_KernelHashBucketList, EtwpDebuggerData,
     PsLoadedModuleList, its own KLDR_DATA_TABLE_ENTRY
5. ForensicScrub_All(&ctx)
   — iterate BLINDER_SCRUB_NEEDLES (8 names):
     • ForensicScrub_PiDDB         — RTL_AVL walk, ERESOURCE-locked remove
     • ForensicScrub_MmUnloaded    — 50-slot ring entry zero + count decrement
     • ForensicScrub_CiHashBucket  — randomize SHA1/SHA256/SHA384 hash field
     • ForensicScrub_EtwRingBuffer — SEH-guarded 8KB-window scrub around
                                     each needle in each ETW consumer buffer
6. Install 4 counter-hook subsystems:
   • NtHooks_Install     (NtReadVM/MmCopyVM inline filters)
   • ObCallback_Install  (altitude 395000, handle-rights restore)
   • Etwti_Install       (provider mute — defense in depth w/ scrub)
   • VadFilter_Install   (MiLocateVad hook + hide-range table)
7. IoCreateDevice \Device\eac_blinder_ctl + symlink
8. Register DriverUnload
9. Dkom_HideSelf
   — RtlInsertInvertedFunctionTable FIRST (preserve SEH lookup)
   — snapshot BaseDllName + FullDllName into ctx->kernel.saved_*
   — rename in-place to "tcpip.sys" / "\\SystemRoot\\System32\\drivers\\tcpip.sys"
   — RemoveEntryList InLoadOrderLinks + InMemoryOrderLinks
   — KEEP InInitializationOrderLinks intact
   — set ctx->active bit 0x20
10. DbgPrintEx: integrated init complete, active bitmask
11. return STATUS_SUCCESS → control returns to manual-map mapper
```

---

## Full flow with manual-map mapper

```
┌─────────────────────────────────────────────────────────────────────┐
│ STAGE 0-3 (manual-map loader side — external design)                      │
│                                                                     │
│ launcher.exe:                                                       │
│   • Pre-flight scrub: stop+delete known BYOVD services from SCM     │
│   • CreateServiceW("WinMsrDev", LnvMSRIO.sys, DEMAND_START)         │
│   • StartServiceW("WinMsrDev") — Lenovo WHQL sig passes CI          │
│                                                                     │
│ fw_updater.exe (mapper):                                            │
│   • Open \\.\WinMsrDev                                              │
│   • Read IA32_LSTAR MSR → nt!KiSystemCall64 address                 │
│   • Superfetch PFN walk → find target physical address              │
│   • Build usermode trampoline, write blinder payload via phys-W    │
│   • Overwrite IA32_LSTAR with trampoline pointer                    │
│   • syscall from usermode → CPU jumps into trampoline               │
│   • Trampoline calls blinder's DriverEntry at PASSIVE_LEVEL        │
│   • Restore IA32_LSTAR immediately                                  │
│                                                                     │
│ ───────────────────── INTEGRATED BLINDER STARTS HERE ─────────────  │
│                                                                     │
│ blinder.sys DriverEntry (this PoC):                                │
│   1-4. Resolve APIs + kernel internals                              │
│   5.   ForensicScrub_All — wipe LnvMSRIO traces from every channel  │
│          before anything else happens                               │
│   6.   Install 4 counter-hook subsystems                            │
│   7.   Create \Device\eac_blinder_ctl                               │
│   8.   Register DriverUnload                                        │
│   9.   Dkom_HideSelf — unlink from PsLoadedModuleList, rename to    │
│          tcpip.sys                                                  │
│   10.  return SUCCESS                                               │
│                                                                     │
│ fw_updater.exe (back):                                              │
│   • Sleep(3000) — DPC drain pre-unload                              │
│   • ControlService(WinMsrDev, STOP) + DeleteService                 │
│   • Sleep(12000) — DPC drain post-unload                            │
│                                                                     │
│ launcher.exe (back):                                                │
│   • forensics::clear_event_logs — EvtClearLog on 5 channels         │
│   • System state now looks pristine                                 │
│                                                                     │
│ ─────────────────── USER LAUNCHES FORTNITE ────────────────────── │
│                                                                     │
│ EasyAntiCheat_EOSSys service starts for the first time this boot    │
│   • Registers PsSetLoadImageNotifyRoutine → sees nothing (nothing   │
│     is loading right now)                                           │
│   • Registers Ob callbacks → the blinder's altitude 395000 runs     │
│     AFTER EAC's, restores stripped handle rights for non-EAC caller │
│   • Subscribes to ETW-TI → EAC's EnableMask is zeroed, provider     │
│     silent                                                          │
│   • Runs DRIVER_LIST scan on PsLoadedModuleList:                    │
│       - LnvMSRIO entry gone (scrubbed from MmUnloaded)              │
│       - blinder not in InLoadOrder/InMemoryOrder (DKOM)            │
│       - blinder's RtlLookupFunctionEntry works (inverted FT)       │
│       - Any walker finding its remnant sees "tcpip.sys" (cover)     │
│   • Starts scanning Fortnite memory:                                │
│       - NtReadVM/MmCopyVM hooks lie about hidden ranges             │
│       - MiLocateVad returns NULL for hide-range queries             │
│       - Handle-grant restoration lets the cheat open Fortnite       │
│                                                                     │
│ A cheat runs on top via any method:                                 │
│   • Internal DLL manual-mapped                                      │
│   • External process reading memory                                 │
│   • Another kernel driver loaded via a second mapping round         │
│   • DMA hardware                                                    │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Build

Open **x64 Native Tools Command Prompt for VS 2022** and run:

```cmd
cd poc\eac-blinder-integrated
build.bat
```

Output: `blinder.sys` (unsigned, meant to be manual-mapped — NOT `sc create`'d).

---

## Running the full stack

1. **Prereqs:**
   - Windows 10 22H2 or Windows 11 (anything newer than 10 21H2 EAC refuses)
   - HVCI OFF (`bcdedit /set hypervisorlaunchtype off` — manual-map mapper's prereq)
   - Secure Boot can be on (doesn't matter for BYOVD if HVCI off)
   - Defender OFF or at minimum `WdFilter.sys` neutered (Defender has its own ETW AutoLogger that captures LnvMSRIO load independent of EAC — see note in research)
   - EAC service NOT running (`sc query EasyAntiCheat_EOSSys` should show STOPPED or non-existent)
   - Fortnite NOT running

2. **Deploy manual-map mapper + this blinder:**
   ```
   loader_final\
     launcher.exe             (pre-flight scrub + service orchestrator)
     mapper\fw_updater.exe    (the MSR-LSTAR mapper)
     deploy\LnvMSRIO.sys      (the vuln BYOVD)
     deploy\blinder.sys      ← built blinder goes here
   ```

3. **Run:**
   ```
   loader_final\launcher.exe
   ```
   
   Watch DebugView (Sysinternals, Capture Kernel enabled) for:
   ```
   [blinder:scrub] PiDDB entry removed for LnvMSRIO.sys
   [blinder:scrub] MmUnloaded entry zeroed for LnvMSRIO.sys
   [blinder:scrub] CI hash bucket randomized for LnvMSRIO.sys
   [blinder:scrub] ETW ring buffer scrubbed (8 needles)
   [blinder:dkom] self-hidden as tcpip.sys at <base>
   [blinder] NtHooks installed
   [blinder] ObCallback installed at altitude 395000
   [blinder] Etwti muted
   [blinder] VadFilter installed
   [blinder] integrated init complete — active mask=0x3F
   ```
   active mask `0x3F` = all 6 bits set (scrub + dkom + 4 subsystems).

4. **Launch Fortnite.**

5. **From user-mode (blinder_ctl.exe built from loader_example.c):**
   ```cmd
   blinder_ctl.exe set-pid fortnite
   blinder_ctl.exe hide 0x7FF800000000 0x10000
   blinder_ctl.exe status
   ```

6. **Load the cheat** via any method; the blinder is filtering.

---

## What's byte-verified vs not implemented

### Byte-verified complete

- manual-map loader flow (external design — see "External dependencies" at bottom of this README)
- Forensic scrub technique (standard PiDDB/MmUnloaded/ci-hash patterns from public rootkit research)
- DKOM self-hide pattern with inverted function table (manual-map loader technique, documented)
- ETW-TI provider GUID (from doc 02 Part 6)
- EAC's DRIVER_LIST scan mechanism (from doc 02 Part 4)

### Infrastructure complete, policy not implemented

- `filter_memory_buffer()` in nt_hooks.c — **status: not implemented**; filter policy for which pages are cheat pages currently passes everything through
- Caller whitelist narrowing in ob_callback.c — currently restores rights to ALL non-EAC callers; target is the cheat's EPROC pointer
- VAD hide ranges — registered via IOCTL after the cheat module loads
- ETW primary vs fallback resolution in etwti.c — PATH B is primary (working), PATH A is the unverified documented fallback

### Needs per-Windows-build tuning

- Pattern scan signatures in forensic_scrub.c for PiDDBCacheTable, MmUnloadedDrivers, ci.dll internals, EtwpDebuggerData — these rotate between Windows builds; validate against the target build. Each scan has a fallback path documented in comments.
- `MiLocateVad` prologue pattern in vad_filter.c — same caveat.

---

## Residual leak surface (per the manual-map loader's own residual list)

- **TPM PCR 7** — hardware records LnvMSRIO measured-boot load. Unspoofable. WBCL software scrub covers the LOG but not the PCR. Latent: EAC doesn't currently deep-correlate PCR 7 against expected drivers, but could.
- **HVCI off requirement** — cannot be defeated from the kernel side. If HVCI is enabled (or enforced by IT policy), LnvMSRIO.sys blocks at the CI level before any of this runs.
- **LnvMSRIO.sys on disk** — the manual-map loader launcher leaves `deploy\LnvMSRIO.sys` in place for the next session. Zero-fill + delete post-session for zero file-system footprint.
- **Defender cloud telemetry** — if Defender is active, `WdFilter.sys`'s DefenderApiLogger captures LnvMSRIO's load and ships to Microsoft cloud BEFORE the scrub runs. Not EAC-visible directly, but a cross-forensic signal.

---

## Comparison with v0.1 (`eac-kernel-blinder`)

| | v0.1 | v0.2 integrated |
|-|-|-|
| 4 counter-hooks | ✓ | ✓ |
| Compile-ready | ✓ | ✓ |
| Hides vuln driver load traces | ✗ | ✓ (5 artifact channels) |
| Hides self from PsLoadedModuleList | ✗ | ✓ (DKOM) |
| Inverted function table | ✗ | ✓ (SEH preserved) |
| Cover rename | ✗ | ✓ (tcpip.sys) |
| ETW-TI provider mute | ✓ | ✓ (consolidated with scrub) |
| ETW Kernel-Logger ring scrub | ✗ | ✓ |
| Designed for manual-map loader | ✗ | ✓ |
| Compile output name | eac_blinder.sys | blinder.sys |

Use `eac-blinder-integrated` for Fortnite. Keep `eac-kernel-blinder` as a reference for the pure counter-hook pattern.

---

## See also

- [`../eac-kernel-blinder/`](../eac-kernel-blinder/) — v0.1 counter-hooks only
- [`docs/10_architecture_overview.md`](../../docs/10_architecture_overview.md) — EAC driver internals
- [`docs/42_hwid_fingerprinting.md`](../../docs/42_hwid_fingerprinting.md) — ETW-TI constraint
- manual-map loader: external. The relevant public primitive is any WHQL-signed MSR-write BYOVD plus an MSR-LSTAR syscall-stub relocator — see the `ntoskrnl.exe`/`KiSystemCall64` MSR-hijack literature. Not included.
- manual-map mapper source: external — the MSR-LSTAR hijack implementation. Not included.

## External dependencies

Reproducing the integrated blinder end-to-end requires:

1. **A WHQL-signed MSR-write-capable BYOVD** (Lenovo `LnvMSRIO.sys`, AMD `AMDRyzenMasterDriver.sys`, Intel-equivalents) to install the kernel-mode mapping primitive. Not included.
2. **A manual-map loader that uses `MSR_LSTAR` hijack** to relocate the syscall entry through the mapped payload. Not included (external design). The layout this integrates against is sketched in the ASCII diagram above as STAGE 0-3.
3. **An `ntoskrnl.exe` symbol harvest** (public `.pdb` from Microsoft Symbol Server) so the blinder can resolve `PiDDBCacheTable`, `MiLocateVad`, `MmUnloadedDrivers`, and the ETW ring-buffer root. **Not byte-anchored against current Windows 11 builds** — the patterns in `forensic_scrub.c` and `vad_filter.c` come from pre-2026 public rootkit research and drift against newer Windows builds. See the kernel-pattern status note at the top of this README.

**Without all three, this directory builds but does not produce a working end-to-end blinder.**

---

Build, place `blinder.sys` in the manual-map loader deploy directory, run the launcher, verify DebugView shows the init sequence, launch Fortnite.
