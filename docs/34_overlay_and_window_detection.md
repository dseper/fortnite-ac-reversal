---
title: Overlay and Window Detection
layer: user
status: final
last_updated: 2026-12-05
---

# Overlay and Window Detection

## Overview

External cheats avoid touching game memory by drawing on a separate
**overlay window** (typically a transparent, click-through, topmost layered
window composed by DWM). EAC's overlay/window detection is the user-mode
census of windows, window classes, and composition state around the game.
This document separates the byte-verified local findings — including one
important **negative result** — from the public-research surface.

## Internals

### Byte-verified findings (this build)

1. **The launcher enumerates windows, but only to find its own game.**
   `FortniteClient-Win64-Shipping_EAC_EOS.exe` imports `EnumWindows`,
   `GetWindowThreadProcessId`, `IsWindowVisible`; the callback is a
   "locate my own game's top-level window" pattern, not a blacklist scan.
   **[byte]** (`DETECTION_window_mutex_blacklist.md` §Evidence 1)
2. **No static window-class / cheat-mutex blacklist exists in plaintext.**
   No `FindWindowA/W`, no `OpenMutexA/W`, and none of the canonical
   debugger/cheat window classes (`OLLYDBG`, `WinDbgFrameClass`,
   `ZeekDeviceClass`, `GBDYLLO`, `FilemonClass`, `RegmonClass`,
   `Qt5QWindowOwnDCIcon`, `Immunity Debugger`, `Scylla`, `x64dbg`,
   `WinHex`, `ReClass`) occur with code xrefs in any of the seven pinned
   binaries. **[byte: negative result]** (`DETECTION_window_mutex_blacklist.md`
   §Headline)
3. **Runtime-decrypted object names exist.** a.dll's VMP-obfuscated unpacker
   computes `OpenEventW`×3 + `OpenFileMappingW` target names at runtime
   (`imm64 - imul(imm64, rbx)` obfuscation); those names are not statically
   recoverable. The named-section handshake (`Global\EasyAntiCheat_EOSBin`,
   `Driver`/`Game`/`Module` events) is part of that machinery. **[byte]**
   (`DETECTION_window_mutex_blacklist.md`, `EAC_IPC_ARCHITECTURE_CRACKED.md`)

Interpretation **[inf]**: the window/overlay detection family in this build
is either (a) implemented inside import-free b.dll with hash-resolved APIs,
(b) keyed on runtime-decrypted strings, or (c) delegated to kernel-side
thread/window-context inspection. Static analysis cannot rank these; the
negative result above marks the limit of static analysis.

### Public overlay-detection model **[ext]**

The established public model for how EAC-class products detect overlays:

1. **Layered topmost window census** — enumerate top-level windows with
   `WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST`, filter out
   allowlisted OS/overlay-framework owners (Xbox Game Bar, Steam, Discord,
   RTSS), and treat unknowns as suspects.
2. **Owner-process correlation** — `GetWindowThreadProcessId` on suspects;
   an overlay owned by a process with no signed pedigree and no allowlist
   entry scores badly. This dovetails with the module-signature and cert
   checks in [./32_process_environment_scans.md](./32_process_environment_scans.md).
3. **DWM composition probes** — `DwmGetWindowAttribute`,
   DWM thumbnail registration (`DwmRegisterThumbnail`) to detect
   thumbnail-based "stream-proof" capture tricks; hardware-cursor checks
   (a cheat drawing its own cursor vs. the composed hardware cursor).
4. **Swapchain hooks** — overlays that draw *inside* the game (Discord,
   Steam, cheats alike) hook DXGI `Present`; detecting the hook is the DXGI
   surface, covered in [./35_dxgi_and_gpu_surface.md](./35_dxgi_and_gpu_surface.md).

## Detection Vectors

| Vector | Class | Status in this build |
|---|---|---|
| Own-window location (launcher) | utility | **[byte]** |
| Static window-class/mutex blacklist | detection | **falsified** in plaintext; runtime-decrypted possible **[byte: negative]** |
| Layered/topmost unknown-owner window census | detection | **[ext]** public model |
| Overlay-framework allowlist (Game Bar/Steam/Discord/RTSS) | policy | **[ext]** public reports of overlay-specific enforcement actions |
| DWM thumbnail / hardware-cursor anomalies | detection | **[ext]** |
| DXGI `Present` hook (in-process overlay) | detection | see [./35_dxgi_and_gpu_surface.md](./35_dxgi_and_gpu_surface.md) **[ext + scanner-class byte support]** |

## Known Bypass Surface (historical/public)

Conceptual only:

- **"Stream-proof" capture exclusion** — rendering the overlay through
  `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` / DWM thumbnail tricks
  so capture-based verification sees nothing; publicly answered by
  owner-process correlation rather than pixels. **[ext]**
- **Kernel/DMA-drawn overlays** — draw from a second PC (fuser class) so no
  window exists on the game machine at all; nothing for a window census to
  find. Counter-pressure is backend aim analytics, not window APIs
  ([./40_backend_verdict_pipeline.md](./40_backend_verdict_pipeline.md)).
  **[ext]**
- **Abusing allowlisted frameworks** — hosting cheat rendering inside a
  legitimate overlay's process (publicly reported Discord-overlay abuse
  circa 2019–2021) until per-framework hardening landed. **[ext]**
- **In-process DXGI hook instead of a window** — no layered window at all;
  moves the fight to [./35_dxgi_and_gpu_surface.md](./35_dxgi_and_gpu_surface.md). **[ext]**

## References

- Local corpus (byte-verified): `DETECTION_window_mutex_blacklist.md`,
  `EAC_IPC_ARCHITECTURE_CRACKED.md`, `LAUNCHER_STRINGS.md`
- Cross-links: [./35_dxgi_and_gpu_surface.md](./35_dxgi_and_gpu_surface.md),
  [./32_process_environment_scans.md](./32_process_environment_scans.md),
  [./40_backend_verdict_pipeline.md](./40_backend_verdict_pipeline.md)
- Public background: UnknownCheats overlay/ESP sections
  <https://www.unknowncheats.me/forum/anti-cheat-bypass/> (local archive:
  `more ac/eac-eos-fortnite-analysis-main_[unknowncheats.me]_`); Microsoft
  DWM docs <https://learn.microsoft.com/windows/win32/dwm/dwm-overview>
