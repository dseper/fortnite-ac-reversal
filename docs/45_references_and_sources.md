---
title: References and Sources
layer: meta
last_updated: 2026-12-05
---

# References and Sources

## Overview

Master reference list for the 30–45 user-mode/telemetry/network/backend
docs (and usable by the whole 00–45 set). Three tiers: **local corpus**
(byte-verified against pinned samples in this folder), **official vendor
documentation**, and **public research**. Items marked **[verify]** have
not been re-checked; deep URLs are omitted where only the site root is
certain.

## Internals

### 1. Local corpus anchors (byte-verified, this folder)

Pinned binaries and manifests:

- `BINARIES_PIN_MANIFEST.md` — SHA-256 pins for EOSSDK, launcher,
  eac_usermode stub (`binaries/`)
- `EAC_FINAL_DOSSIER.md` — authoritative synthesis
- `_MASTER_INDEX_FINAL.md` — full corpus index
- `_AUDIT_REPORT.md` — verified counts, open gaps
- `ARCHITECTURAL_FACTS.md` — byte-verified fact register
- `CORRECTIONS.md` / `CORRECTIONS_V2.md` / `CORRECTIONS_V3.md` /
  `CORRECTION_V4_K3_EXTRACTION_ERROR.md` /
  `CORRECTION_V5_DISPATCHER_BASE_UNIFIED.md`

User-mode structure and hooks:

- `EAC_USERMODE_STUB_ANALYSIS.md`, `EAC_USERMODE_STUB_ALL_TRAMPOLINES.md`,
  `EAC_USERMODE_STUB_IPC_DISPATCHER.md`, `EAC_USERMODE_STUB_PRESERVED.md`
- `EAC_IPC_ARCHITECTURE_CRACKED.md`
- `MANUAL_MAP_FN_DOSSIER.md`, `IAT_ANALYSIS.md`, `MASTER_IAT_USAGE.md`

Scanner / VM:

- `BDLL_SYSCALLS.md`, `BDLL_SYSCALLS_FULL_RESOLVED.md`,
  `BDLL_SSN_CONSTFOLD_RESOLVED.md`, `DETECTION_syscall_resolution.md`
- `_ALL_CHAINS_ANTICHEAT_PURPOSE_FINAL.md`,
  `_ALL_14845_HASH_EMPIRICALLY_VERIFIED.md`
- `VMP_ARCHITECTURE_COMPLETE.md`, `VMP_PRIMARY_HANDLER_SPINE.md`,
  `VM_CONTEXT_FULL_CATALOG.md`
- `CAPA_FINDINGS.md`

Detection categories:

- `EAC_COMPLETE_DETECTION_MAP.md`, `DETECTION_CATEGORY_TO_EVENT.md`,
  `DETECTION_trigger_to_event_xref.md`
- `DETECTION_process_blacklist.md`, `DETECTION_driver_blacklist.md`,
  `DETECTION_file_path_blacklist.md`, `DETECTION_window_mutex_blacklist.md`,
  `DETECTION_registry_watchlist.md`, `DETECTION_module_sig_verify.md`,
  `DETECTION_memory_scan_targets.md`,
  `DETECTION_hardware_fingerprint.md`, `DETECTION_injection_prevention.md`,
  `DETECTION_ioctl_semantics.md`, `DETECTION_tpm_attestation.md`
- `BLACKLIST_STRINGS.md`, `CPUID_LEAFS.md`, `WINE_DETECTION_FLOW.md`

Launcher / service / network:

- `LAUNCHER_STRINGS.md`, `EAC_VERSION_TIMELINE_AND_INSTALLATION.md`,
  `ANTICHEATLAUNCHER_LOG_CATALOG.md`
- `SVC_TELEMETRY_ENDPOINTS.md`, `SVC_TELEMETRY_SENDER.md`,
  `SVC_STATICALLY_LINKED_LIBCURL.md`, `SVC_LIBCURL_PIN_ANALYSIS.md`,
  `SVC_WINSOCK_FNS_DISASM.md`, `SVC_MAIN_LOOP_27_HELPERS.md`,
  `SVC_WATCHDOG_PATTERN.md`, `SVC_TPM_MANUAL_WALKTHROUGH.md`,
  `SVC_TPM_CALL_SITES_DISASM.md`
- `AUTHENTICODE.md`, `epic_games_cert.der`, `embedded_launcher_cert.der`

EOS SDK:

- `EOS_ANTICHEAT_EXPORTS_FULL.md`, `EOS_API_NAMES.md`,
  `EOS_PLATFORM_INTERFACE_TREE.md`, `BAN_PAYLOAD_CARVE.md`
- `fortnite_side/` (launcher exe + `Settings.json` /
  `DefaultSettings.json`)

Local public-research archives:

- `fortnite-ac-reversal-main/` — cloned public Fortnite AC reversal repo
- `more ac/eac-eos-fortnite-analysis-main_[unknowncheats.me]_` — archived
  UnknownCheats material
- `BYPASS_POC_CORPUS_INDEX.md` — local index of public PoC references

### 2. Official documentation

- EOS Anti-Cheat product/integration docs:
  <https://dev.epicgames.com/docs/game-services/anti-cheat>
- EOS API reference (AntiCheat interfaces and
  `eos_anticheatcommon_types.h` enums):
  <https://dev.epicgames.com/docs/api-ref>
- Easy Anti-Cheat site: <https://easy.ac>
- BattlEye site: <https://www.battleye.com>
- Epic support (ban enforcement/appeals):
  <https://www.epicgames.com/help/>
- Microsoft vulnerable-driver blocklist (BYOVD policy):
  <https://learn.microsoft.com/windows/security/threat-protection/windows-defender-application-control/microsoft-recommended-driver-block-rules>
- Windows internals used across the set (ObRegisterCallbacks, process/
  thread/image notify routines, minifilters, TBS):
  <https://learn.microsoft.com/windows-hardware/drivers/> and
  <https://learn.microsoft.com/windows/win32/>
- DXGI/DWM API surface: <https://learn.microsoft.com/windows/win32/direct3ddxgi/d3d10-graphics-programming-guide-dxgi>,
  <https://learn.microsoft.com/windows/win32/dwm/dwm-overview>
- TCG TPM 2.0 Library Specification:
  <https://trustedcomputinggroup.org/resource/tpm-library-specification/>
- UE pak/IoStore signing:
  <https://dev.epicgames.com/documentation/unreal-engine>

### 3. Public research (community)

- UnknownCheats anti-cheat section:
  <https://www.unknowncheats.me/forum/anti-cheat-bypass/> (local archive
  under `more ac/`)
- Guided Hacking anti-cheat content: <https://guidedhacking.com>
- VMProtect devirtualization background (the VM family documented across
  `VMP_*`): back.engineering — "VMProtect 2, Detailed Analysis of the
  Virtual Machine Architecture"
  <https://back.engineering/blog/17/05/2021/> (fetched 2026-12-05) and
  "Static Devirtualization of Themida"
  <https://back.engineering/blog/09/05/2026/>; companion tooling
  <https://github.com/backengineering/vmp2>
- BattlEye internals background (comparison only, different product):
  vmcall's series at secret.club — "BattlEye anti-cheat: analysis and
  mitigation" <https://secret.club/2019/02/10/battleye-anticheat.html>
  (2019), "BattlEye Hypervisor Detection"
  <https://secret.club/2020/01/12/battleye-hypervisor-detection.html>
  (2020), "Why anti-cheat software utilize kernel drivers"
  <https://secret.club/2020/04/17/kernel-anticheats.html> (2020) — all
  URLs web-confirmed 2026-12-05
- SysWhispers (direct-syscall lineage):
  <https://github.com/jthuraisamy/SysWhispers>
- ScyllaHide (anti-anti-debug reference):
  <https://github.com/x64dbg/ScyllaHide>
- Interception driver: <https://github.com/oblitum/Interception>
- ViGEmBus: <https://github.com/nefarius/ViGEmBus>
- capa (capability detection used in this corpus):
  <https://github.com/mandiant/capa>
- LOLDrivers (vulnerable-driver catalog, BYOVD cross-reference):
  <https://www.loldrivers.io>

### 4. BYOVD CVE cross-reference (for driver-blacklist context)

Byte-verified EAC blacklist names
(`DETECTION_driver_blacklist.md`) mapped to public CVEs:

| Driver | CVE | Status |
|---|---|---|
| Dell DBUtil_2_3 | CVE-2021-21551 | confirmed |
| MSI RTCore64 | CVE-2019-16098 | confirmed |
| Gigabyte GDRV | CVE-2018-19320 | confirmed |
| Intel NAL (iqvw64e) | CVE-2015-2291 | confirmed |
| WinRing0 (WinRing0.sys/x64 v1.2.0, EVGA Precision X1) | CVE-2020-14979 | **web-confirmed** 2026-12-05 — [SentinelOne vuln DB](https://www.sentinelone.com/vulnerability-database/cve-2020-14979/) |
| ASUS ATSZIO64.sys v0.2.1.7 | CVE-2024-33222 | **web-confirmed** 2026-12-05 — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-33222), [LOLDrivers entry](https://www.loldrivers.io/drivers/23f11e19-0776-4dd4-9c9c-7f6b60f8553f/) |
| ASUS AsIO2_64.sys (same vendor family) | CVE-2021-28685 / CVE-2021-28686 | **web-confirmed** 2026-12-05 — [LOLDrivers issue #295](https://github.com/magicsword-io/LOLDrivers/issues/295) |
| EneIo / eneio64.sys (ENE RGB) | CVE-2020-12446 | **web-confirmed** 2026-12-05 — [Xacone/Eneio64-Driver-Exploit](https://github.com/Xacone/Eneio64-Driver-Exploits), [write-up](https://xacone.github.io/eneio-driver.html) |
| AMDRyzenMasterDriver.sys | CVE-2023-20564 (IOCTL validation); also CVE-2020-12928 | **web-confirmed** 2026-12-05 — [LOLDrivers entry](https://www.loldrivers.io/drivers/13973a71-412f-4a18-a2a6-476d3853f8de/), [h0mbre PoC write-up](https://h0mbre.github.io/RyzenMaster_CVE/) |
| rzpnk.sys (Razer Synapse 2.20.15.1104) | CVE-2017-14398 (arbitrary R/W); also CVE-2017-9769 (`ZwOpenProcess` IOCTL) | **web-confirmed** 2026-12-05 — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2017-14398), [GitHub advisory GHSA-h552-jrvp-gg25](https://github.com/advisories/GHSA-h552-jrvp-gg25), [LOLDrivers entry](https://www.loldrivers.io/drivers/1c6e1d3b-f825-4065-9e0c-83386883e40f/) |
| GLCKIO2.sys | no formal CVE listed | **[ext]** — LOLDrivers-cataloged BYOVD ([entry 1](https://www.loldrivers.io/drivers/52ded752-2708-499e-8f37-98e4a9adc23c/), [entry 2](https://www.loldrivers.io/drivers/868c6920-f6cb-4088-8277-095a1358abe1/)), web-checked 2026-12-05 |
| cpuz141.sys / cpuz149.sys (CPUID CPU-Z) | no per-version CVE mapping confirmed | **[ext]** — LOLDrivers-cataloged BYOVD ([cpuz141 entry](https://www.loldrivers.io/drivers/fab98aaa-e4e7-4c4a-af65-c00d35cf66e9/), [cpuz entry](https://www.loldrivers.io/drivers/0f59ce3b-20ac-41ba-8010-2abc74827eb8/)); CPU-Z family CVEs exist (e.g. CVE-2025-65264 per [SentinelOne](https://www.sentinelone.com/vulnerability-database/cve-2025-65264/)) but no authoritative cpuz141/149-specific mapping found 2026-12-05 |

## UC thread catalog

UnknownCheats references are resolved into a per-thread citation index —
URL + indexed date + topic + EAC relevance — in
[`./46_unknowncheats_thread_catalog.md`](./46_unknowncheats_thread_catalog.md)
(11 threads from the local UC MCP index, queried 2026-12-05). UC thread
content is treated as untrusted data: discovery evidence, not
implementation reference.

## Detection Vectors

N/A — meta document. See per-topic docs 30–44.

## Known Bypass Surface (historical/public)

N/A — meta document. See [./44_historical_bypass_surface_usermode.md](./44_historical_bypass_surface_usermode.md)
and [./23_historical_bypass_surface_kernel.md](./23_historical_bypass_surface_kernel.md).

## References

Citation conventions for the set: local `[byte]` claims name their
dossier file; public claims name site + artifact and carry **[verify]**
when unchecked.
