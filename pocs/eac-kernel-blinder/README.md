# `eac-kernel-blinder` — kernel-mode EAC blinder (PoC)

Windows kernel driver that, once mapped into kernel memory, **blinds EAC to activity in the game process**. EAC keeps running — service, driver, user-mode scanner — but its observation points are counter-hooked so scans come back clean. Cheats (internal DLL, external process, DMA helper) run on top.

> **Status:** PoC skeleton. Hook infrastructure is working kernel code. Hook bodies leave filter decisions unimplemented (which pages to hide, which modules to filter, which VAD ranges to blank) — **status: not implemented**. Compiles in WDK; needs offset-specific tuning per EAC build.

---

## What each file does

| File | Lines | Role |
|-|-|-|
| [`blinder.h`](blinder.h) | 202 | Shared types, EAC target constants, resolved-API struct, subsystem prototypes |
| [`main.c`](main.c) | 315 | `DriverEntry` / `DriverUnload` / IOCTL dispatch for user-mode control |
| [`nt_hooks.c`](nt_hooks.c) | 411 | Inline hooks on `NtReadVirtualMemory` + `MmCopyVirtualMemory` with CR0.WP toggle + trampolines |
| [`ob_callback.c`](ob_callback.c) | 285 | `ObRegisterCallbacks` at altitude 395000 *[unverified — legacy community value; see STATUS.md I.1]* — restores handle rights EAC stripped |
| [`etwti.c`](etwti.c) | 378 | Detaches EAC's ETW-Threat-Intelligence subscription by zeroing EnableMask |
| [`vad_filter.c`](vad_filter.c) | 349 | Inline hook on `MiLocateVad` — blanks hidden ranges from EAC's walker |
| [`utils.c`](utils.c) | 337 | Module/process resolution, API resolve, pattern scan, caller identity check |

~2,277 lines total.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│ Ring 0 (kernel)                                                 │
│                                                                 │
│  ┌──────────────────┐         ┌──────────────────────────────┐  │
│  │ EAC driver       │ scan →  │ eac_blinder.sys (this PoC)   │  │
│  │ EasyAntiCheat_   │ ←blind──┤                              │  │
│  │ EOS.sys          │         │ 4 counter-hook subsystems:   │  │
│  └──────────────────┘         │                              │  │
│          │                    │ ① NT syscall filter          │  │
│          │ hooked via         │    NtReadVirtualMemory       │  │
│          │ trampolines +      │    MmCopyVirtualMemory       │  │
│          │ callbacks          │                              │  │
│                               │ ② ObRegisterCallbacks        │  │
│  ┌──────────────────┐         │    restores rights EAC       │  │
│  │ ntoskrnl.exe     │ ←hook───┤    stripped (alt 395000)     │  │
│  │ (NT, Ob, Etw,    │         │                              │  │
│  │  Mi, Ps APIs)    │         │ ③ ETW-TI detach              │  │
│  └──────────────────┘         │    zero EnableMask on        │  │
│                               │    EAC's provider reg entry  │  │
│                               │                              │  │
│                               │ ④ VAD walker filter          │  │
│                               │    MiLocateVad returns NULL  │  │
│                               │    for hidden ranges         │  │
│                               └──────────────────────────────┘  │
│                                            │ IOCTL              │
├────────────────────────────────────────────┼────────────────────┤
│ Ring 3 (user)                              ▼                    │
│                                                                 │
│  ┌─────────────────────┐    ┌─────────────────────────────────┐ │
│  │ FortniteClient-     │    │ control app (user-mode)         │ │
│  │ Win64-Shipping.exe  │    │ sets Fortnite PID + hide ranges │ │
│  │ + cheat             │    │ via \\.\eac_blinder_ctl         │ │
│  └─────────────────────┘    └─────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────┘
```

**Flow:**

1. Boot normally. Launch Fortnite normally. EAC service + driver load.
2. Load this blinder via a BYOVD mapper (see below) — the mapper puts `eac_blinder.sys` into kernel memory with no file / service / registry footprint.
3. `DriverEntry` resolves kernel APIs, finds EAC's driver base + service process, then installs all 4 hook subsystems.
4. Open `\\.\eac_blinder_ctl` from user-mode, send `IOCTL_BLINDER_SET_FORTNITE_PID` with Fortnite's PID. Blinder resolves PEPROCESS + enables filtering.
5. (Optional) Send `IOCTL_BLINDER_ADD_HIDE_RANGE` for each memory range to blank from EAC's view.
6. Inject/run a cheat on top. The blinder lies to EAC about memory reads, handle grants, ETW events, and VAD walks involving the Fortnite process.
7. On exit: send a stop IOCTL (or unmap via mapper) — all 4 subsystems uninstall, kernel state restored.

---

## IOCTL interface (see `main.c` for codes)

| IOCTL | Direction | Purpose |
|-|-|-|
| `IOCTL_BLINDER_STATUS` | OUT | Returns `{active bitmask, Fortnite PID, EAC driver base, hook counts}` |
| `IOCTL_BLINDER_SET_FORTNITE_PID` | IN `HANDLE` | Set target process. Blinder resolves to PEPROCESS. |
| `IOCTL_BLINDER_ADD_HIDE_RANGE` | IN `{PVOID start; SIZE_T size}` | Add VAD + memory-read hide range |
| `IOCTL_BLINDER_CLEAR_RANGES` | — | Flush the hide-range table |

---

## Build

Open **x64 Native Tools Command Prompt for VS 2022** and run:

```cmd
cd poc\eac-kernel-blinder
build.bat
```

Output: `eac_blinder.sys` (unsigned, cannot be loaded via `sc create` on a normal DSE-enabled Windows — see mapper section below).

Requirements:
- Visual Studio 2022 with Desktop C++
- Windows Driver Kit 10 (install via VS installer)
- Windows SDK 10

---

## Loading — BYOVD mapper required

**Requires a BYOVD (Bring Your Own Vulnerable Driver) mapper.** This PoC does not include one. Every public BYOVD mapper is detected: EAC's `DRIVER_LIST` IOCTL + Microsoft's WDAC Vulnerable Driver block-list cover popular public vulnerable drivers. `kdmapper`, `dbkdrv`, `inpoutx64`, `RTCore64`, `GDRV`, `DBUTIL_2_3` are all flagged; loading any of them triggers a ban via EAC's kernel scan + Microsoft's block-list. Private mappers are required: either a custom mapper around a WHQL-signed driver with an arbitrary write primitive that EAC's catalog does not yet flag, or one from a vendor that maintains fresh mappers as detections land.

### What mapper qualifies

A mapper for this PoC needs:
- **Not** in EAC's `DRIVER_LIST` IOCTL response (verify first — see [doc 02 Part 4](../../docs/10_architecture_overview.md))
- **Not** in Microsoft WDAC Vulnerable Driver block-list (`Get-MpPreference | Select-Object -Expand ExclusionPath`)
- Kernel-mode arbitrary read + write OR raw page-table write
- `MmMapIoSpace` or equivalent to map the blinder's image into non-paged pool
- Bootstrap of the blinder by fixing up relocations + calling `DriverEntry` with crafted args

### Existing public references (architecture only)

All are detected; use for architecture reference only:

- `kdmapper` (github.com/TheCruZ/kdmapper) — classic Intel `iqvw64e.sys` vuln. Detected since ~2022.
- `drvmap` variants — generally detected.
- `kdu` (github.com/hfiref0x/KDU) — comprehensive multi-vuln framework. Detected signatures.

### What production cheats do

Private mappers using drivers Microsoft has not yet added to the block-list. These rotate every few weeks as each new vulnerable driver gets added. Commercial cheat vendors maintain a rotating "driver of the week" alongside the loader. Lifespan: days to weeks per driver.

### Alternative load paths

Alternatives to BYOVD:
- **DMA card** — map via PCIe DMA from a second PC (no mapper needed on target). See [doc 12 Part 5](../../docs/59_cheat_architectures.md).
- **DSE disabled via testsigning** — test machines only; EAC refuses to launch if `bcdedit /enum` shows testsigning on.
- **Hyper-V-based mapping** — host OS has kernel access by virtue of being the hypervisor; guest is Fortnite. Setup project in itself.

---

## Implementation status

### Working infrastructure

- Inline hook pattern (CR0.WP toggle + trampoline + 12-byte abs-jmp)
- `ObRegisterCallbacks` registration at altitude 395000 *[unverified — legacy community value; see STATUS.md I.1]*
- ETW-TI subscription detach via `EtwpDebuggerData[0x60]` → GUID hash walk
- `MiLocateVad` pattern scan + inline hook
- Runtime API resolution via `MmGetSystemRoutineAddress` + pattern scan
- Process identity (`PsGetCurrentProcess` + stack-frame return-address check for "is caller EAC?")
- Install/Uninstall symmetric + idempotent across all 4 subsystems
- Proper IRQL management (DISPATCH_LEVEL + CLI window for patch writes)
- Non-paged pool allocations with `BLINDER_POOL_TAG` for easy leak-check

### Not implemented

- **Memory read filter** in `nt_hooks.c::filter_memory_buffer` — **status: not implemented**; intended to decide which bytes of a buffer are cheat pages, zero them, and pass the rest.
- **VAD hide ranges** — status: not wired by default; register via IOCTL from user-mode after the cheat is loaded.
- **Cheat-caller whitelist** in `ob_callback.c` — **status: not implemented**; currently restores rights to all non-EAC callers instead of only the cheat's process.
- **ETW-TI primary vs fallback path** in `etwti.c` — PATH A (older) and PATH B (modern) are both documented; select based on Windows build.

### Per-EAC-build validation

- EAC's current ObRegisterCallbacks altitude (search range 350000-390000 in `blinder.h`)
- EAC's current ETW-TI registration entry walk pattern (may rotate)
- EAC's driver image base + size (resolved at runtime via `FindKernelModule`)
- `MiLocateVad` prologue pattern (the 17-byte anchor in `vad_filter.c`)
- EAC may add new observation surfaces per build — monitor doc 00's changelog

---

## Known limits + detection risks

| Risk | Severity | Mitigation |
|-|-|-|
| Public BYOVD mapper detected | **Critical** | Use private / undetected mapper (see above) |
| CR0.WP toggle traced by PatchGuard | High | Keep WP-cleared window under 1000 cycles; use IRQL raise + CLI |
| ObCallback at altitude 395000 *[unverified — legacy community value; see STATUS.md I.1]* may collide with newer AV | Medium | Enumerate existing callbacks first; pick next-free altitude |
| EAC may add ETW-TI reconnect heuristic | Medium | Monitor doc 00 for new build notes; hook `EtwRegister` as fallback |
| Hot-unload race against in-flight detour frames | Medium | Uninstall clears `active` first + `KeMemoryBarrier` before byte-restore |
| Blinder's own pool allocations visible to EAC | Low | Pool tag is random-ish (`BdcE`); add tag rotation if it starts flagging |
| Blinder's own module in `PsLoadedModuleList` | **Critical (if mapped visibly)** | Use a mapper that strips the LDR entry — any decent BYOVD mapper does |

### Server-side correlation still applies

The blinder prevents EAC's **local** scanner from seeing a cheat. Epic's **server-side** correlation still operates on behavioral signals: impossible aim, pre-fire patterns, wallbang anomalies, win-rate statistics. No kernel blinder defeats those; the blinder extends the ban-cadence window, not permanent invisibility.

Expected ban cadence with just the blinder: **7-30 days per account**, depending on how obvious the cheat is. Blinder + statistical restraint (randomize aim, don't pre-fire, don't 100% win-rate): **30-90+ days**.

---

## Debug / observability

- Install debug build: enable `DbgPrintEx` output via `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Debug Print Filter\IHVDRIVER = 0xf`.
- Open DebugView from Sysinternals as Administrator with "Capture Kernel" enabled.
- Blinder logs every hook install, every detour firing, every uninstall.
- Status via `IOCTL_BLINDER_STATUS` returns real-time hook state.

### Example user-mode control app

```c
HANDLE h = CreateFileW(L"\\\\.\\eac_blinder_ctl",
                      GENERIC_READ|GENERIC_WRITE, 0, NULL,
                      OPEN_EXISTING, 0, NULL);

/* Tell blinder which process to protect */
HANDLE pid = (HANDLE)(uintptr_t)GetProcessIdOfFortnite();
DeviceIoControl(h, IOCTL_BLINDER_SET_FORTNITE_PID,
                &pid, sizeof(pid), NULL, 0, &bytes, NULL);

/* Add a hide range (page containing the cheat module) */
struct { PVOID start; SIZE_T size; } range = { module_base, module_size };
DeviceIoControl(h, IOCTL_BLINDER_ADD_HIDE_RANGE,
                &range, sizeof(range), NULL, 0, &bytes, NULL);

/* Blinder is live. */
```

Define the IOCTL codes exactly as `main.c` does (same `CTL_CODE` triplet).

---

## See also

- [doc 02 — Kernel driver](../../docs/10_architecture_overview.md) — EAC's driver internals that this blinder hooks
- [doc 11 — HWID spoofing](../../docs/42_hwid_fingerprinting.md) — the ETW-TI constraint this blinder's subsystem 3 removes
- [doc 12 — Cheat detection](../../docs/59_cheat_architectures.md) — full BYOVD catalog + what's detected
- [doc 13 — EAC emulation reality](../../docs/60_eac_emulation_reality.md) — why this is one of several bypass architectures
- `../eac-emu-stub/` — client-side agent replacement (different pattern — this one keeps real EAC running)
- `../eac-service-emu/` — service emulator (replaces EAC's service; this blinder leaves EAC's service running)

---

**PoC-tier research code.** Hook infrastructure is complete; filter policy is not implemented. Verify each subsystem's install path on the target Windows build.
