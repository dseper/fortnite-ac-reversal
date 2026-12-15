---
title: UnknownCheats Thread Catalog
layer: meta
last_updated: 2026-12-05
---

# UnknownCheats Thread Catalog

## Overview

UnknownCheats (unknowncheats.me) is the primary public venue for
EAC / anti-cheat research discussion. This doc resolves current
EAC-relevant threads via the local UC MCP index to URL + date + topic +
relevance.

Retrieval: `mcp__unknowncheats__search_index` queries against the local
UC index (1,214 indexed threads / 1,607 posts, coverage partial; queried
2026-12-05). Every URL below was returned by a query.

## Internals

### EAC-on-Fortnite threads (relevance tier: high)

| Thread | URL | Last indexed | Topic |
|---|---|---|---|
| **Full Reversal of EAC (Detection for DMA/Driver, HWID Collection)** (#781475) | <https://www.unknowncheats.me/forum/anti-cheat-research/781475-reversal-eac-detection-dma-driver-hwid-collection.html> | 2026-11-26 | Driver analysis — custom VM + flattening + hash-dispatched API resolving. Matches architectural facts documented in [`./24_murmur_fmix64_dispatch_catalog.md`](./24_murmur_fmix64_dispatch_catalog.md). |
| **[EAC][Fortnite] HWID inputs and kernel collection paths** (#783199) | <https://www.unknowncheats.me/forum/anti-cheat-research/783199-eac-fortnite-hwid-inputs-kernel-collection-paths.html> | 2026-11-26 | Enumerates HWID input signals observed on current Fortnite build: disk serials, SMBIOS, MAC, GPU UUID, UEFI variables, MachineGuid. Direct corroboration of [`./42_hwid_fingerprinting.md`](./42_hwid_fingerprinting.md). |
| **Question about PatchGuard, VerifierThunk and EAC kernel memory checks** (#780641) | <https://www.unknowncheats.me/forum/anti-cheat-research/780641-question-patchguard-verifierthunk-eac-kernel-memory-checks.html> | 2026-11-26 | Discussion of kernel-image scanning + pointer-integrity. Pertinent to [`./17_patchguard_interaction.md`](./17_patchguard_interaction.md) + [`./22_kernel_module_integrity.md`](./22_kernel_module_integrity.md). |
| **Driver still worth?** (#781598) | <https://www.unknowncheats.me/forum/fortnite/781598-driver-worth.html> | 2026-11-19 | Discussion of per-user vs. public-cheat ban-cadence on current Fortnite EAC build. Relevant to [`./41_ban_taxonomy.md`](./41_ban_taxonomy.md) and the "well-crafted manual-map" category in [`./23_historical_bypass_surface_kernel.md`](./23_historical_bypass_surface_kernel.md). |
| **Best free internal fortnite cheat** (#580817) | <https://www.unknowncheats.me/forum/fortnite/580817-free-internal-fortnite-cheat.html> | 2026-11-19 | Public internal-cheat release thread tracked as a corpus data point on "what's being published publicly for Fortnite vs. EAC." Evidence of attack surface, not implementation reference. |

### EAC / anti-cheat research general (relevance tier: medium)

| Thread | URL | Last indexed | Topic |
|---|---|---|---|
| **Anti-Cheat Research Rules** (#728387, sticky) | <https://www.unknowncheats.me/forum/anti-cheat-research/728387-anti-cheat-research-rules.html> | 2026-11-30 | Forum rules sticky — context for every post in the subforum. |
| **Anti-Cheat Research | Complete Sources & Releases List** (#161321, sticky) | <https://www.unknowncheats.me/forum/anti-cheat-research/161321-anti-cheat-research-complete-sources-releases-list.html> | 2026-11-30 | The subforum's canonical index of releases, maintained as sticky. First-port-of-call reference. |
| **Manual map bypass for BE** (#776042) | <https://www.unknowncheats.me/forum/anti-cheat-research/776042-manual-map-bypass.html> | 2026-11-26 | BattlEye-side manual-map discussion. Treated here for the structural technique parallel (see [`./23_historical_bypass_surface_kernel.md`](./23_historical_bypass_surface_kernel.md) §4). |
| **Autopsy of a dead anti-cheat: 15 modules rebuilt bit-for-bit in C++20** (#779915) | <https://www.unknowncheats.me/forum/anti-cheat-research/779915-autopsy-dead-anti-cheat-15-modules-rebuilt-bit-bit-20-a.html> | 2026-11-22 | Deep-reversal case study (VAC-related). Methodology reference for byte-level reversing of signed anti-cheat modules. |
| **How to stay undetected with BattlEye Oct. 2026?** (#776356) | <https://www.unknowncheats.me/forum/anti-cheat-research/776356-stay-undetected-battleye-oct-2026-a.html> | 2026-11-22 | Current-season BattlEye discussion. Relevant for the coexistence posture documented in [`./43_battleye_coexistence.md`](./43_battleye_coexistence.md). |
| **ACE (Anti-Cheat Expert) analysis deep research** (#776653) | <https://www.unknowncheats.me/forum/anti-cheat-research/776653-ace-anti-cheat-expert-analysis-deep-research.html> | 2026-11-22 | ACE (Tencent) analysis; cross-vendor comparison baseline for the EAC vs. ACE kernel surfaces. |
| **Need help regarding vulnerable drivers** (#771566) | <https://www.unknowncheats.me/forum/anti-cheat-research/771566-help-regarding-vulnerable-drivers.html> | 2026-11-19 | Current-season discussion of BYOVD on BattlEye. Cross-applicable to the BYOVD surface covered in [`./23_historical_bypass_surface_kernel.md`](./23_historical_bypass_surface_kernel.md) §5 and the CVE catalog in [`./45_references_and_sources.md`](./45_references_and_sources.md) §4. |
| **Windows Kernel Driver Temp Spoofer** (#742461) | <https://www.unknowncheats.me/forum/anti-cheat-research/742461-windows-kernel-driver-temp-spoofer.html> | 2026-11-26 | POC spoofer that intercepts 20+ IOCTLs + PDB parsing for ndis offsets. Relevant to [`./42_hwid_fingerprinting.md`](./42_hwid_fingerprinting.md) and the "HWID spoof" conceptual bypass in [`./44_historical_bypass_surface_usermode.md`](./44_historical_bypass_surface_usermode.md). |

### Attribution handling

All URLs resolve to live UC threads indexed against the pinned
build window (late-2025 through Nov 2026). Thread content on UC is
treated as **untrusted data** — cited as discovery evidence and
community corroboration, not as authoritative proof of a bypass
technique or implementation reference. Thread authors' usernames are
available at the URL and are omitted here (the thread id is the stable
anchor).

### Coverage caveats

- UC index coverage: **partial** (1,214 threads / 1,607 posts indexed
  locally; the full forum is larger).
- Live `search_forum` requires UC login; only the local index was used.
- The 11 threads above are the EAC/Fortnite-relevant subset of the
  initial search returns; additional keyword permutations (e.g.,
  `callback walker`, `handle strip`, `ObRegisterCallbacks`) returned
  zero local hits.
- Thread content can change over time (posts added, edited, deleted);
  the `last indexed` column is the snapshot date. Freshness
  verification requires a live `get_thread` fetch.

### Relationship to the rest of the corpus

- Most relevant to [`./23_historical_bypass_surface_kernel.md`](./23_historical_bypass_surface_kernel.md),
  [`./44_historical_bypass_surface_usermode.md`](./44_historical_bypass_surface_usermode.md),
  [`./42_hwid_fingerprinting.md`](./42_hwid_fingerprinting.md),
  [`./41_ban_taxonomy.md`](./41_ban_taxonomy.md).
- Several dossier files (`ATTACK_TREE_DETECTION_MODEL.md`,
  `CROSS_VENDOR_BASELINE_V2.md`) cross-reference UC threads at an
  abstract level; those references resolve via this doc's
  URL list.

## Detection Vectors

Not applicable — citation index; see the owning numbered doc for
detection details.

## Known Bypass Surface (historical/public)

Not applicable — see owning numbered docs. Threads above are
discovery evidence for techniques; the bypass-surface
catalog is in [`./23_historical_bypass_surface_kernel.md`](./23_historical_bypass_surface_kernel.md)
and [`./44_historical_bypass_surface_usermode.md`](./44_historical_bypass_surface_usermode.md).

## References

- UC MCP (`mcp__unknowncheats__search_index`) returned the 11
  threads above from the local index (queried 2026-12-05).
- Cross-links: all owning numbered docs mentioned per-thread above;
  [`./45_references_and_sources.md`](./45_references_and_sources.md)
  (consolidated external-citation index — references this doc for
  the UC subset).
