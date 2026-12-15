---
title: External Research Index and MCP RE Tooling
layer: meta
last_updated: 2026-12-07
extends: 45_references_and_sources
---

# External Research Index and MCP RE Tooling

**Scope:** Curated meta-index of non-redundant external hop targets (the NeverSight C/D pair, the KACE ring-3 driver emulator, Tencent ACE research surfacing through `powervm`, and the MCP-for-reverse-engineering tool cluster) plus the thirteen bundled `.claude/skills` from `gmh5225/awesome-game-security` that map directly onto EAC/kernel work.

**Extends:** `45_references_and_sources`.

**Context:** `gmh5225/awesome-game-security` is a pointer index, not a disclosure doc — zero IOCTLs, zero syscalls, zero hostnames, zero offsets. It names research repositories, an emulator that sidesteps BYOVD, and a cluster of MCP servers automating Ghidra / IDA / Binary Ninja / x64dbg / WinDbg / Cheat Engine / `pcileech`+`MemProcFS`. None duplicates the 10–49 corpus.

## Repos covered

### gmh5225/awesome-game-security — https://github.com/gmh5225/awesome-game-security

- The aggregator. ~3800 stars, ~20,871 commits on `main`, MIT, 543 KB `README.md`, active.
- Unique contribution: the index itself (hundreds of curated links grouped by AC vendor, platform, and technique), thirteen bundled `.claude/skills` under `.claude/skills/` (`anti-cheat-systems`, `windows-kernel-security`, `dma-attack-techniques`, `graphics-api-hooking`, `game-hacking-techniques`, `reverse-engineering-tools`, `game-security-research-rigor`, plus adjacent kernel/RE skills), and a deeper-than-usual MCP-for-RE section. The skills are drop-in agent prompts covering EAC/BE/Vanguard vocabulary; cloning the folder provides the skill set to a Claude Code session.
- Cross-ref: extends `45_references_and_sources` as an aggregator tier.

### NeverSight/NeverC — C-side anti-cheat research — linked from gmh5225 index

- The "C-side" half of the NeverSight pair: a public AC-style userland/kernel scanner documenting what an EAC-class product must do (handle stripping, callback registration, periodic integrity sweeps, telemetry packet shape).
- Unique contribution: one of the few open projects that tries to *build* an EAC-shaped stack rather than only reverse one. A second independent implementation to diff against — if a callback-registration sequence, handle-strip policy, or scan cadence shows up in both EAC and NeverC, it is load-bearing.
- Cross-ref: complements `12_kernel_callbacks`, `13_handle_stripping`, `14_memory_integrity_scans`, `22_kernel_module_integrity`.

### NeverSight/NeverD — D-side bypass research — linked from gmh5225 index

- Defeat-side half. Manual-maps a VEH-registering DLL into a protected target, uses page-protection remap to blunt anti-debug reads, and documents a Vulkan implicit-layer injection path through `VkLayer_callisto_spvswap`.
- Unique contribution: three primitives not in the 30-series. (1) VEH-first manual map — DLL registers a vectored exception handler before returning to loader so the first first-chance exception hands control back to attacker code even if the loader is stripped. (2) "Bypass Remap Memory" / force-page-protection — remap the page holding the anti-debug probe with a second view at different protections so reads come from the shadow. (3) Vulkan implicit-layer injection — register a JSON under `HKLM\Software\Khronos\Vulkan\ImplicitLayers` pointing at the attacker DLL; the Vulkan loader signs the parent, loads the layer.
- Cross-ref: extends `30_usermode_module_layout`, `31_usermode_hooks`, `35_dxgi_and_gpu_surface`, `44_historical_bypass_surface_usermode`.

### KACE — Kernel-mode Ring-3 Driver Emulator — linked from gmh5225 index

- Loads an unmodified `*.sys` image into a ring-3 process and emulates enough of the NT kernel surface (IoCreateDevice, IoCompleteRequest, ExAllocatePoolWithTag, KeInitializeDpc, the critical ObRegister / PsSetCreateProcessNotifyRoutineEx / CmRegisterCallback stubs) to let the driver initialize and respond to synthesized IRPs without ever loading it into the real kernel.
- Unique contribution: *no BYOVD required*. Where the historical bypass surface (`23_historical_bypass_surface_kernel`) assumes an attacker ring-0 primitive from a signed-but-vulnerable third-party driver, KACE lets a researcher exercise the EAC driver's dispatch table (the 0x22E04B SESSION_AUTH path from `27_ioctl_handlers_full_walk`, the minifilter extension table from `28_minifilter_extension_table`) from ring-3 against emulated kernel objects. For fuzzing IOCTL surfaces or diffing callback registration order across EAC builds, this is faster and safer than a VM round-trip.
- Cross-ref: complements `21_ioctl_surface`, `27_ioctl_handlers_full_walk`, `28_minifilter_extension_table`, replaces some use cases of `23_historical_bypass_surface_kernel`.

### Tencent ACE research via powervm — linked from gmh5225 index

- `powervm` and sibling writeups document Tencent ACE's hypervisor-adjacent protected-process design: how ACE wraps the game process behind a lightweight VMX layer, intercepts cross-ring reads, and mirrors protected pages. A separate thread covers ACE-protected-process behavior, the shared-memory IPC between game and `ACE-*.sys`, and the detection cadence.
- The corpus is EAC-first with a `43_battleye_coexistence` side-channel; it does not cover ACE. Tencent ACE is the Asian-market analogue with cross-pollination from EAC/BE architecture (see `17_patchguard_interaction` and `16_hypervisor_detection` — ACE pushed the hypervisor-presence detection path before EAC did). Useful for forward-looking comparison, not day-one kernel work.
- Cross-ref: orthogonal to EAC core; adjacent to `16_hypervisor_detection`, `17_patchguard_interaction`.

### MCP-for-RE cluster — linked from gmh5225 index

- Ten+ MCP servers exposing RE tooling to an LLM agent: **GhidraMCP** (headless function/xref/decomp), **ida-pro-mcp** (`get_func_by_name`, `decompile_function`), **binary_ninja_mcp**, **CE-MCP** (Cheat Engine table/aobscan/pointer scan), **pcileech-memprocfs-mcp** (DMA via `pcileech`+`MemProcFS` over FPGA), **windbg-copilot**, **mcp-gdb**, **x64dbg-mcp**, plus higher-level frameworks **pocsmith**, **revelix**, **rampage**, **apex-re** that stitch those primitives into exploit/game-hack workflows.
- Unique contribution: scripted RE automation. `pcileech-memprocfs-mcp` for DMA-side verification against a running Fortnite process (complements `20_physical_memory_paths`); GhidraMCP or ida-pro-mcp against the pinned `eac_usermode` stub, EOSSDK, and b.dll scanner; CE-MCP for live offset discovery; windbg-copilot for kernel-side callback tracing.
- Cross-ref: tooling layer underneath everything 10–49, especially `24_murmur_fmix64_dispatch_catalog`, `25_splitmix64_clustering_bdll`, `47_eossdk_full_export_walk`.

### Thirteen `.claude/skills` from gmh5225 — bundled in the repository

- `anti-cheat-systems`, `windows-kernel-security`, `dma-attack-techniques`, `graphics-api-hooking`, `game-hacking-techniques`, `reverse-engineering-tools`, `game-security-research-rigor`, plus kernel-debugging, pe-format, and pattern-scanning adjacents.
- Unique contribution: agent prompts, not research. Adding `.claude/skills/` to a workspace provides the vocabulary and escalation checklist for AC/kernel work.
- Cross-ref: operational layer over the numbered reading order in `./README.md`.

## Synthesis — what emerges across these repos

Four concrete primitives surface that the 10–49 corpus either does not name or names only in passing.

First, **ring-3 driver emulation** (KACE) changes a class of bypass research. Any catalogued kernel-side dispatch — the SESSION_AUTH 0x22E04B handler in `27_ioctl_handlers_full_walk`, the minifilter extensions in `28_minifilter_extension_table`, callback registration order in `12_kernel_callbacks` — can be exercised from usermode with emulated `IRP`/`IO_STACK_LOCATION`/`DEVICE_OBJECT`. This flips the attacker model in `23_historical_bypass_surface_kernel` from "obtain ring-0 via BYOVD" to "emulate ring-0 against a frozen copy of the driver." For diff-across-builds it is strictly faster.

Second, **VEH-first manual-map + page-protection remap + Vulkan implicit-layer injection** (NeverD) are three composable usermode landing primitives. VEH-first defeats a loader that strips the module list; remap defeats page-read probes looking for `INT3`/patches; the Vulkan implicit layer gives signed-adjacent code execution inside the renderer without hooking Direct3D. `30_usermode_module_layout` through `35_dxgi_and_gpu_surface` describe EAC's defensive surface against these; NeverD documents the attacker primitive cleaner than the forum posts in `46_unknowncheats_thread_catalog`.

Third, the **MCP RE cluster** turns the corpus into a live query surface. Pointed at the pinned binaries in `BINARIES_PIN_MANIFEST.md`, GhidraMCP or ida-pro-mcp can resolve every symbol in `47_eossdk_full_export_walk` on demand; `pcileech-memprocfs-mcp` can validate `42_hwid_fingerprinting` by reading SMBIOS/TPM/GPU regions straight out of a live Fortnite process over DMA; CE-MCP can replay the b.dll pointer walks from `25_splitmix64_clustering_bdll` under agentic control.

Fourth, the **Tencent ACE gap** is the main new research axis. EAC has been catching up to ACE on hypervisor-presence detection (`16_hypervisor_detection`) and process-protection ergonomics; `powervm` shows where that road ends.

**Nothing in the gmh5225 index covers VAC, Hyperion, PunkBuster, XignCode, or nProtect at depth**; the EAC-first scope stays intact.

## Cross-reference to existing corpus

- Kernel callback registration semantics: `12_kernel_callbacks` and `28_minifilter_extension_table`; NeverC mirrors the defender side.
- Ring-0 bypass primitives without BYOVD: `23_historical_bypass_surface_kernel`; KACE sidesteps the whole chain.
- Manual-map / VEH / implicit-layer usermode injection: `30_usermode_module_layout`, `31_usermode_hooks`, `35_dxgi_and_gpu_surface`, `44_historical_bypass_surface_usermode`.
- IOCTL dispatch fuzzing: `21_ioctl_surface`, `27_ioctl_handlers_full_walk`; run inside KACE.
- DMA-side verification of HWID or memory primitives: `20_physical_memory_paths`, `42_hwid_fingerprinting`; drive with `pcileech-memprocfs-mcp`.
- EOSSDK and launcher surface automation: `36_launcher_and_easy_services`, `37_eos_sdk_touchpoints`, `47_eossdk_full_export_walk`; drive with GhidraMCP or ida-pro-mcp.
- Scanner internals and dispatch hashing: `24_murmur_fmix64_dispatch_catalog`, `25_splitmix64_clustering_bdll`, `26_bdll_syscall_table`; CE-MCP is the live-process complement.
- Hypervisor-presence detection evolution: `16_hypervisor_detection`, `17_patchguard_interaction`; Tencent ACE via `powervm` is the forward reference.
- Agent-driven workflow over the corpus: the numbered reading order in `./README.md`; `.claude/skills/` from gmh5225 is the operational layer.

## Extraction notes

- `gmh5225/awesome-game-security` — clone `.claude/skills/` wholesale into `~/.claude/skills/` or project `.claude/skills/`. Pull `README.md` sections tagged "Anti-Cheat", "Windows Kernel", "DMA", "Graphics API Hooking"; skip mobile/macOS.
- NeverSight/NeverC — read callback-registration and handle-strip modules, then telemetry packet builders. Diff against `12_kernel_callbacks`, `13_handle_stripping`.
- NeverSight/NeverD — read the manual-map entry, page-protection-remap helper, and Vulkan implicit-layer JSON + DLL entry. Diff against `44_historical_bypass_surface_usermode`.
- KACE — build the ring-3 host; load a benign MSDN sample `*.sys` first to validate the emulation surface. Pin the emulated API coverage list in `NOTES.md`.
- Tencent ACE (`powervm` + ACE-protected-process writeups) — read-only pass; extract hypervisor-presence and shared-memory IPC notes into a future `50_tencent_ace_comparative.md`.
- MCP RE cluster — install priority: `pcileech-memprocfs-mcp`, then `ida-pro-mcp` or `GhidraMCP`, then `windbg-copilot`, then CE-MCP. Skip `pocsmith`/`revelix`/`rampage`/`apex-re` until primitives are wired.

## References

- https://github.com/gmh5225/awesome-game-security
- NeverSight/NeverC (linked from above index, C-side AC research)
- NeverSight/NeverD (linked from above index, D-side bypass research)
- KACE — ring-3 Windows driver emulator (linked from above index)
- `powervm` and Tencent ACE-protected-process writeups (linked from above index)
- GhidraMCP, ida-pro-mcp, binary_ninja_mcp, x64dbg-mcp, CE-MCP, mcp-gdb, windbg-copilot, pcileech-memprocfs-mcp, pocsmith, revelix, rampage, apex-re (MCP cluster, all linked from above index)
- Upstream vendor docs already catalogued in `45_references_and_sources` (Microsoft kernel docs, EOS SDK docs, Epic launcher docs)
- Internal corpus: `45_references_and_sources`, `46_unknowncheats_thread_catalog`, `BINARIES_PIN_MANIFEST.md`
