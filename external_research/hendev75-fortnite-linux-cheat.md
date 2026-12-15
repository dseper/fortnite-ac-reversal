# hendev75 / fortnite-linux-cheat — anti-cheat analysis

**Repo:** `https://github.com/hendev75/fortnite-linux-cheat`
**Stated name:** `fortnite-linux-external`
**Captured:** 2026-12-07 (README main branch, commit-resolved artifacts)
**Scope:** How this external cheat evades Fortnite / EAC detection on Linux-via-Proton. Documentation only — source not vendored.

---

## One-line verdict

A fully external, **zero-touch** Fortnite ESP + aimbot for Linux-Proton clients that avoids every EAC in-process detection surface by reading the game through the Linux kernel's own memory interfaces (`/proc/<pid>/pagemap` + `/proc/kcore`) and injecting mouse input through X11's test extension — **the game process is never attached, never written, never hooked**.

## Stated detection status

- **Undetected as of December 2026**
- Game build: Fortnite **44.00** (`CL-61084164`), running under Proton on Linux
- Tested platform: Linux Mint, KDE, X11 only — Wayland + other distros not verified

---

## How the undetection works — the three design choices

### 1. No `ptrace` → bypasses EAC's LSM hook
The read path resolves virtual addresses through `/proc/<pid>/pagemap` and reads physical memory through `/proc/kcore`. **Neither call goes through `ptrace_may_access`**.

**Why this matters to EAC:**
- EAC's Linux-EOS variant registers an LSM hook on `PtraceAccessCheck` (see `FORTNITE_EAC_COMPLETE.md` §18 Linux EAC v2 port)
- Any process that calls `ptrace(PTRACE_ATTACH, …)`, `PTRACE_PEEKDATA/PEEKTEXT`, or opens `/proc/<pid>/mem` (which internally triggers `__check_mem_permission` → `ptrace_may_access`) is flagged with a `DenialRecord` emitted to the EAC usermode daemon
- `pagemap` + `kcore` are **separate kernel interfaces** that read physical memory directly; they don't walk through the ptrace permission model
- Result: the cheat reads the game's address space **without appearing in EAC's attach-tracking telemetry**

### 2. No injection, no driver, no game-side writes
From the README: *"no injection, no driver, no ptrace … the cheat lives entirely outside the game process; nothing is written into the image."*

**What EAC usually catches that this avoids:**
- EAC in-process scanner (the `easyanticheat_x64.eac` module manually-mapped into the game) walks the loaded module list, catalog-hashes `.text` sections, and tracks RWX VADs. Zero injection = **nothing in the game's module list, nothing in its VAD tree**.
- No Wine-side DLL injection, no `LD_PRELOAD` into the Proton container, no `Xlib` function hooking in the game's X11 call path
- Zero file-modification trail — no `.rdata`/`.text` patches, no `game.bin` divergence, no module signature mismatch
- No `ETW-TI`-equivalent cross-process write events (though ETW-TI is Windows-only, the same class of detection exists in EAC-Linux via BPF LSM hooks on `vm_write`)

### 3. Mouse input via XTest, not SendInput/raw devices
Aimbot moves the cursor through the X11 **`XTEST` extension** (`XTestFakeMotionEvent` / `XTestFakeButtonEvent`).

**Why XTest is detection-safe in this context:**
- Proton runs the Windows Fortnite client; Fortnite's **Windows-side** input-integrity path (`WH_MOUSE_LL` + RawInput audit, mouclass.sys/mouhid.sys driver-stack walk — see master MD §16.11) only inspects the Windows input model
- XTest injection happens at the **X11 server**, upstream of Proton's input translation layer — Fortnite sees the cursor movement as native X11 pointer events translated by Proton's input shim, indistinguishable from real hardware
- No Windows-side `hDevice=NULL` fingerprint (the signature of `SendInput` under Windows) because Windows-side mouse origin is the Proton translation shim, not a synthetic API call
- No `/dev/input/*` write traffic for EAC-Linux to BPF-monitor

---

## Technical specifics (from the repo's own OFFSETS.md + mem.h)

### Memory read layer (`include/mem.h`)
- Physical-page cache keyed by VPN → PA translation, 15-bit bucket, 8-way set-associative (`PTC_BITS=15, PTC_SIZE=32768, PTC_WAYS=8`)
- Parses the game process's `/proc/<pid>/maps` + ELF program headers to build a 128-entry sorted PHDR table (`Elf64_Phdr ph[128]`)
- Opens two file descriptors at startup: `/proc/<pid>/pagemap` (for VA→PA) and `/proc/kcore` (for PA→bytes)
- `mem_find_pid` walks `/proc/` numerically scanning for the target comm name

### Dependency surface (what has to exist on the box)
- Root privileges (kcore + pagemap are root-only)
- GLFW + GL + X11 dev headers — the overlay renders through OpenGL ImGui on top of the X11 compositor
- NVIDIA or AMD GPU
- Steam + Proton for Fortnite

### Game build / offsets captured (Fortnite 44.00)
- `FortniteClient-Win64-Shipping.exe` image base `0x140000000`
- `GNames` (FNamePool) `0x1C4786C0`, encrypted pool, `Blocks` at `+0x6768`
- `GEngine` `0x1C5CBD78`, `GWorld` encrypted fallback `0x1C5CA2F0` (world = `0xB52B23A9 - read64(slot)`)
- World path: `GEngine → +0xB70 GameViewport → +0x78 World`
- `UWorld::PersistentLevel` `0x40`, `Levels` `0x1F8`, `GameState` `0x1E0`, `Seconds` `0x1A0` (double)
- Visibility check: mesh rendered iff `UWorld::Seconds - mesh+0x330 (LastRenderTime) <= 0.06`
- `AFortPlayerStateAthena::TeamIndex` `0x1001`, `PlayerName` FString `0xA70`
- `APawn::CurrentWeapon` `0x9F8`, `WeaponData` `0x698`, `AmmoCount` `0x1230`, projectile speed `0x2428`, gravity `0x242C`
- Class identity resolved dynamically via encrypted FName pool + `SuperStruct` walk (`0x40`) — no static class RVAs needed, class-layout drift tolerant

### Feature surface (from README)
- **Player ESP:** dynamic box (follows anim), skeleton, names, distance, snaplines, team filter, render-distance slider
- **Chest ESP:** containers coloured by rarity, opened filter, distance labels, distance fade, scans persistent level + every streaming sublevel
- **Aimbot:** XTest mouse injection, hold/toggle, sticky target, FOV circle, smoothing, target bone selection, visible-only wall check
- **Menu:** ImGui, three tabs (Main/Visuals/Misc), rebindable keys, config profiles (`configs/<name>.cfg`), black/white theme

### Run surface
- Launcher script: `scripts/run.sh` re-execs under `sudo` with inherited `DISPLAY` + `XAUTHORITY` (falls back to searching `/tmp/xauth_*` then `$HOME/.Xauthority`)
- Default binds: `INSERT` open menu, `END` quit

---

## Where EAC would have to extend detection to catch this

If an EAC-Linux build wanted to detect this specific class of external cheat, it would need to add at least one of:

1. **BPF LSM hook on `filp_open` of `/proc/kcore`** — flag any non-root-daemon process opening the kernel-memory ELF export
2. **BPF LSM hook on `pagemap_read`** — flag reads of `/proc/<other-pid>/pagemap` from processes outside the cheat-free allowlist
3. **X11 server audit** — monitor the local DISPLAY for XTest input sources (`XTestFakeMotionEvent` leaves a `XInputExtension` event-mask trail observable via `XIQueryDevice` enumeration of master pointer source hierarchy)
4. **Cross-process read anomaly via `/proc/<fortnite-pid>/status` tracker** — EAC-Linux daemon already has elevated permissions; it could periodically `inotify` the game process's pagemap fd-reader set
5. **Server-side ML on aim telemetry** — the usual escape hatch, independent of client platform: aim-pattern anomaly detection, shot-first-frame distribution, through-wall aim-snap

**None of these are present in the current (Dec 2026) EAC-Linux build** per `FORTNITE_EAC_COMPLETE.md` §18.

---

## Durability analysis

### What breaks it
- **Any game patch** — all offsets in `docs/OFFSETS.md` are build-pinned to 44.00 CL-61084164. Next patch invalidates `GNames`, `GEngine`, every UObject offset, the encrypted `GWorld` constant `0xB52B23A9`
- **Wayland migration** — the X11 XTest input path doesn't exist on Wayland. `libei` (Emulated Input) is the Wayland equivalent but has different trust semantics and compositor-level permission prompts
- **EAC switching to BPF LSM hooks on `/proc/kcore` opens** — would be a one-byte-cost change on EAC's end
- **Linux kernel removing `/proc/kcore` by default** — some hardened distros (Ubuntu with `CONFIG_PROC_KCORE=n`) already do this
- **Fortnite enabling server-side aim-pattern ML with strict thresholds** — platform-independent

### What keeps it durable
- `/proc/kcore` is a standard kernel feature, not Linux-Mint-specific
- Pagemap is the Linux-native way to translate VA→PA; removing it would break many legitimate observability tools (perf, bcc, etc.)
- XTest is the X11 blessed input injection path (used by legit accessibility and test automation tooling); X11 isn't going anywhere on Linux desktops for the foreseeable future
- EAC's Linux build is **optional** for Fortnite (per the upstream README and the known Proton-compatibility path); Epic has historically been cautious about aggressive Linux-side detection due to install-base politics

---

## Reference map for anti-cheat research

| Research question | Where to look (upstream repo) |
|-|-|
| How to walk `/proc/<pid>/maps` + ELF PHDRs for VA translation | `include/mem.h` lines 1–100 |
| How to cache VA→PA translations at scale | `mem.h` PTEntry / PTC_BITS |
| X11 XTest input-injection minimal surface | `src/xinput*.c` (not read here, but README describes XTest mouse motion + button events) |
| FNamePool encrypted decode for current UE5 Fortnite | `docs/OFFSETS.md` encrypted GNames note |
| Visibility clock model (`LastRenderTime`) used for wall-check | `docs/OFFSETS.md` + render-logic section |

---

## Cross-reference

- **Master dossier link:** This cheat exploits gap #1 in `FORTNITE_EAC_COMPLETE.md §18 Linux EAC v2 port` — the LSM hook set listed there does NOT include `filp_open` on `/proc/kcore` or `pagemap_read`
- **Similar external-read pattern on Windows:** DMA/PCILeech/MemProcFS — see `FORTNITE_EAC_COMPLETE.md §1.14 Physical memory watch` + `§20.2 "Hardware-in-the-middle"` under historical bypass surface
- **Dependency class:** This is a **software-only external** cheat (as opposed to the DMA hardware class covered in the master MD). Same read-without-touch philosophy, different kernel interface
