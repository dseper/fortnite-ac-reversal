---
title: Launcher Strings and Error Catalog
layer: usermode
status: final
last_updated: 2026-12-05
---

# Launcher Strings and Error Catalog

## Overview

The EAC launcher component (a.dll / `EasyAntiCheat.packed (1).dll`
pre-flight + the user-facing Fortnite bootstrapper) refuses to
launch for 62 distinct conditions, each identified by a
`launcher_error.error_*` localization key. This doc enumerates
all 62 keys, maps each to the refusal condition and the detection
vector it hints at, and ties them back to the relevant numbered
docs.

A launch refusal is **not a ban** — it carries no account mark.
Confusing the two is a common taxonomy error in public writeups
(see [`./41_ban_taxonomy.md`](./41_ban_taxonomy.md) §Launcher-side
refusal).

Byte-anchor: the 62 keys are byte-extracted from
`STRING_CORPUS_launcher.txt` and `STRING_CORPUS_adll.txt` in the
READ-ONLY dossier corpus, cross-verified against `LAUNCHER_STRINGS.md`
and `EAC_STRING_REFS_MASTER.md`.

## Internals

### The 62 keys — full enumeration **[byte]**

Grouped by refusal category:

#### Environment / kernel integrity (12)

| Key | Refusal condition | Detection vector |
|---|---|---|
| `error_kernel_modified` | Kernel code integrity fails (unsigned driver, CI patch) | DSE/HVCI posture check |
| `error_kernel_debug` | Kernel debugger active (`KdDebuggerEnabled`) | debugger detection |
| `error_kernel_dse` | DSE disabled (`CI!g_CiOptions` byte-flip) | [`./15_dse_hvci_vbs.md`](./15_dse_hvci_vbs.md) |
| `error_debugger` | User-mode debugger attached | anti-debug (`IsDebuggerPresent` family) |
| `error_patched` | EAC's own module patched at launch | self-hash mismatch |
| `error_patched_boot_loader` | Bootloader patched (test-signing) | boot-time integrity |
| `error_safe_mode` | Windows booted in Safe Mode | registry flag check |
| `error_dtrace_enabled` | DTrace for Windows active | feature-flag probe |
| `error_driver_verifier_enabled` | Driver Verifier flagged on EAC's driver | pre-launch policy check |
| `error_dotlocal` | `.local` DLL redirection enabled | injection vector |
| `error_set_environment_variables` | Env-var hijack (`COR_ENABLE_PROFILING`, `MI_CORECLR_GUEST`, etc.) | env-var scrub |
| `error_uncpath_forbidden` | Game image on UNC path (SMB / WebDAV) | path validator |

#### Driver / tool blacklists (8)

| Key | Refusal condition |
|---|---|
| `error_forbidden_driver` | Loaded driver matches hard blacklist (vulnerable / RE tool / cheat helper) |
| `error_unsigned_driver` | Unsigned driver loaded (test-signing off but driver has no signature) |
| `error_deleted_driver` | Driver service exists but image file is missing (unload-after-load evasion) |
| `error_unrecognized_blacklisted_driver` | Driver matches a heuristic pattern on the blacklist |
| `error_incompatible_driver_version` | EAC driver version mismatch (stale pin attempt) |
| `error_forbidden_tool` | Blacklisted RE tool running (x64dbg / Cheat Engine / etc.) |
| `error_game_security_violation` | Composite security violation (multi-signal) |
| `error_driver_handle` | Failure obtaining handle to EAC driver `\\.\EasyAntiCheat_EOS` |

#### Game binary / path integrity (10)

| Key | Refusal condition |
|---|---|
| `error_game_binary_is_directory` | The configured path points to a directory, not a file |
| `error_game_binary_not_found` | The configured binary doesn't exist |
| `error_game_binary_not_found_wine` | Same on Wine/Proton (separate path for different error dialog) |
| `error_unknown_game` | `AppId` not recognized |
| `error_bad_exe_format` | PE header invalid |
| `error_invalid_executable_path` | Path validator rejected the game binary path |
| `error_case_sensitive_game_path` | Path requires case-sensitive filesystem (Wine edge case) |
| `error_missing_binary_path` | No binary path configured |
| `error_missing_directory_path` | No working directory configured |
| `error_failed_path_query` | Could not query game process executable directory |

#### Architecture / platform (5)

| Key | Refusal condition |
|---|---|
| `error_unsupported_arm64` | Host is Windows ARM64 (unsupported for EAC-EOS) |
| `error_arm64_not_supported_for_game` | Game not built for ARM64 under ARM64 Windows |
| `error_win10_22h2_required` | Running on pre-22H2 Win10; policy minimum |
| `error_configuration_validation` | Configuration file fails schema |
| `error_bitset_64` | 64-bit requirement not met |

#### Launcher / process management (9)

| Key | Refusal condition |
|---|---|
| `error_already_running` | Another instance of the launcher is running (semaphore `EasyAntiCheatLauncherSemaphore`) |
| `error_another_launcher` | A competing AC launcher is on-system (BattlEye / Vanguard / etc.) |
| `error_game_running` | Game is already running, EAC can't attach mid-flight |
| `error_instance_count_limit` | Instance count exceeded |
| `error_create_process` | `CreateProcessW` failed launching the game |
| `error_failed_to_execute` | Pre-flight execute step failed |
| `error_process_crash` | Game process crashed during init |
| `error_start` | Generic start failure |
| `error_unknown_process` | Process ID lookup failed |

#### CDN / module delivery (9)

| Key | Refusal condition |
|---|---|
| `error_disallowed_cdn_path` | CDN response referenced a forbidden path |
| `error_module_loading` | Dynamic AC module load failed |
| `error_module_initialize` | AC module init returned error |
| `error_module_not_found` | Expected module not in CDN manifest |
| `error_http_response` | CDN returned non-2xx HTTP |
| `error_dns` | DNS failed (hostname stage) |
| `error_dns_connection_failed` | Transport layer failed post-DNS |
| `error_dns_resolve_failed` | DNS resolution failed outright |
| `error_connection_failed` | Non-DNS connection failure |

#### Cryptographic / signing (3)

| Key | Refusal condition |
|---|---|
| `error_certificate_validation` | Game code-signing certificate validation failed (`WinVerifyTrust` family) |
| `error_service_update_timeout` | Service update exchange timed out |
| `error_incompatible_service` | Service version/protocol mismatch |

#### Resource / internal (6)

| Key | Refusal condition |
|---|---|
| `error_disk_space` | Insufficient disk space |
| `error_memory` | Memory allocation failed |
| `error_memory_ex` | Memory allocation failed (verbose variant with size) |
| `error_internal` | Catch-all internal error |
| `error_generic` | Catch-all generic error |
| `error_generic_ex` | Generic error with extended payload |
| `error_cancelled` | User cancelled launch |

**Total: 62 keys, consistent with EAC_MASTER_DOSSIER / dossier claim.**

### Localization & formatting **[byte]**

Every key feeds into a localized message via the launcher's string
table (keys resolve through `AntiCheat.Info.BootstrapperResult`
schema). Message strings in the current EN locale live in the
launcher PE's `.rdata` with `Failed to …` / `Easy Anti-Cheat …`
prefixes (see `LAUNCHER_STRINGS.md` for the full catalog of 334
unique strings).

### Semaphore / mutex names **[byte]**

Named sync objects used by the launcher (from `LAUNCHER_STRINGS.md`):

- `EasyAntiCheatLauncherSemaphore` — single-instance guard
  (triggers `error_already_running`)

### Telemetry schema keys **[byte]**

Launch outcomes are reported to Epic telemetry under:

- `AntiCheat.Info.BootstrapperResult`
- `AntiCheat.Info.BootstrapperInitPerf`
- `AntiCheat.Info.BootstrapperDownloadPerf`
- `AntiCheat.Info.BootstrapperGameWindowVisibilityCheckDuration`

Payload fields observed: `LaunchResult`, `DownloadDurationMs`,
`DownloadBytesTotal`, `DownloadBytesCompleted`, `DownloadRateKBPS`,
`DownloadCancelledByUser`. All send over the same datarouter
endpoint used by the rest of the EOS telemetry pipeline (see
[`./39_telemetry_channel.md`](./39_telemetry_channel.md)).

### CDN endpoints **[byte]**

- `https://modules-cdn.eac-gamedev.on.epicgames.com/modules/{{productid}}/{{deploymentid}}/{{system}}` — dev/staging
- `https://modules-cdn.eac-prod.on.epicgames.com/modules/{{productid}}/{{deploymentid}}/{{system}}` — production
- User-Agent: `EasyAntiCheat-Client/1.0`

### Stock SDK v1.20.1.2 `en_us.cfg` delta (2026-12-14) **[pkg]**

The Easy Anti-Cheat-site SDK package (`EOS-SDK-61032899-Release-v1.20.1.2.zip`,
`EOS_AntiCheatTools-win32-x64-2.4.2.zip` ->
`dist/EasyAntiCheat/Localization/en_us.cfg`, 11,260 B) carries the same
localization schema at a newer cut than the Fortnite copy (10,942 B):
`bugreport` 11, `game_error` **18**, `launcher` 18, `launcher_error`
**96**, `setup_error` **7** keys.

Keys in the package file that appear in neither this doc nor
`corpus/_folder_analysis_sections/08_eossdk.md`:

| Key | String |
|---|---|
| `error_application` | Game client encountered an application error. Error code: {0} |
| `error_bitset_32` | Please use the 32-bit version of the game |
| `error_disk_space_ex` | Insufficient disk space, needed {0} bytes. |
| `error_empty_executable_field` | The path to the game binary was not provided. |
| `error_launch_ex` | Launch Error: {0} |
| `error_service_required` | Easy Anti-Cheat service required. |
| `error_service_update_failed` | The Easy Anti-Cheat service could not be updated. Please launch the game again. |
| `error_untrusted_boot_signer` | This game only recognizes the Secure Boot keys of supported Linux distributions. This system's boot keys are not among them. |
| `success_initialized` | Easy Anti-Cheat successfully initialized |
| `success_loaded` | Easy Anti-Cheat successfully loaded in-game |

`game_error` adds `error_missing_secure_core_feature_list = "{0} are
required to play."` (the singular form was already listed).

`setup_error` (not documented elsewhere in the repo):

| Key | String |
|---|---|
| `error_encrypted` | Easy Anti-Cheat installation folder has been encrypted |
| `error_not_installed` | Easy Anti-Cheat is not installed. |
| `error_registry` | Access to registry denied |
| `error_rights` | Insufficient privileges |
| `error_service` | Cannot create service |
| `error_service_ex` | Cannot create service {0} |
| `error_system` | Access to System32 denied |

Full delta + source hashes: `research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md` §11.5.

## Detection Vectors

Every `launcher_error.error_*` key is a surface marker — the
condition itself is checked earlier in the pre-flight pipeline.
The catalog tells you which conditions the launcher cares about:

- Debugger detection via `IsDebuggerPresent` (user-mode) +
  `KdDebuggerEnabled` (kernel) — paired with `error_debugger` /
  `error_kernel_debug`.
- DSE-posture via `CI!g_CiOptions` runtime read — paired with
  `error_kernel_dse`.
- Driver-blacklist via image-load notifier walk + authenticode
  hash match — paired with the 8 driver-related keys.
- Env-var hijack via scrub pass over `COR_ENABLE_PROFILING` /
  `_NT_SYMBOL_PATH` / `MI_CORECLR_GUEST` / related — paired
  with `error_set_environment_variables`.
- CDN-path validator — rejects responses whose module manifest
  points outside the configured bucket — paired with
  `error_disallowed_cdn_path`.

## Known Bypass Surface (historical/public)

- **Suppressing a specific error dialog** — historically
  attempted by hooking the launcher's localization lookup to
  return success for every key. Blocked in current builds because
  the key is also written into the launch-result telemetry
  payload sent to Epic — a suppression that hides it from UI does
  not hide it from backend correlation.
- **Spoofing environment-check results** — 20+ years of history;
  current `error_kernel_debug` / `error_debugger` / `error_kernel_dse`
  checks use multiple redundant observations (direct syscall vs.
  user-mode flag vs. callback-notifier), so a single hook misses
  the other paths.
- **Replacing the launcher with a stub** — defeated because the
  launcher is Authenticode-signed with the DigiCert G4 chain and
  the game process won't accept a module-load callback from an
  unsigned launcher.

## References

- Local corpus: `LAUNCHER_STRINGS.md` (334-string master list);
  `STRING_CORPUS_launcher.txt`, `STRING_CORPUS_adll.txt` (raw byte
  extracts used for the 62-key canonical set); `EAC_STRING_REFS_MASTER.md`
  (cross-ref index); `ANTICHEATLAUNCHER_LOG_CATALOG.md`
  (log-event schema); `FORTNITE_EAC_LAUNCHER_ENV_VARS_CRACKED.md`
  (env-var scrub list); `FORTNITE_EAC_LAUNCHER_INITIAL_ANALYSIS.md`
  (pre-flight pipeline order).
- Vendor baseline: `research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md`
  (stock SDK v1.20.1.2 `en_us.cfg` + stock `start_protected_game.exe`
  bootstrapper strings, 2026-12-14).
- Cross-links:
  [`./36_launcher_and_easy_services.md`](./36_launcher_and_easy_services.md),
  [`./32_process_environment_scans.md`](./32_process_environment_scans.md),
  [`./39_telemetry_channel.md`](./39_telemetry_channel.md),
  [`./41_ban_taxonomy.md`](./41_ban_taxonomy.md),
  [`./15_dse_hvci_vbs.md`](./15_dse_hvci_vbs.md),
  [`./19_driver_signature_and_cert_chain.md`](./19_driver_signature_and_cert_chain.md).
