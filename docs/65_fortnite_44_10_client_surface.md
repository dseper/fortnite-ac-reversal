---
title: Fortnite 44.10 Client-Side Anti-Cheat Surface
layer: user
status: final
last_updated: 2026-12-19
---

# 65 — Fortnite 44.10 client-side anti-cheat surface

**Pin:** `FortniteClient-Win64-Shipping` **44.10, CL-61568780** (dumped 2026-12-17).
**Companion EAC pin:** Dec 7 2026 binaries in [./64_dec_2026_update_delta.md](./64_dec_2026_update_delta.md).
Whether the Dec-7 EAC binaries pair with client 44.10 or with the preceding
44.00 (CL-61084164, the client pin previously recorded in `STATUS.md` §A) is
**UNRESOLVED** — the two samples were captured ten days apart and no
launcher-side version join is byte-anchored yet.

> **Scope:** the in-process surface inside the game binary — the section the
> EAC glue is linked into, the EOS imports the client actually resolves, and
> the reflected (UObject) anti-cheat classes. Kernel driver, service, and
> agent internals are docs 10–36; the EOS C-API contract is
> [./37_eos_sdk_touchpoints.md](./37_eos_sdk_touchpoints.md) and
> [./47_eossdk_full_export_walk.md](./47_eossdk_full_export_walk.md).
> Raw artifacts: `corpus/fortnite_side/44.10_CL-61568780/`.

---

## Overview

Three layers, three different mechanisms, all inside one PE **[byte]**:

1. **Linked-in VM glue.** An unnamed RX section at RVA `0x1E1C6000`
   (532,480 B) carries VMProtect-style mutated control flow welded into
   `.text` — function bodies are fragmented and trampoline through this
   section and back. It is baked into the on-disk image (identical in the
   runtime dump), so it exists from load; it is not the manually-mapped
   agent (`b.dll`, doc 30) and not a dump artifact.
2. **EOS delay-load imports.** The client resolves its EAC contract through
   `EOSSDK-Win64-Shipping.dll` delay-loads: 13 `EOS_AntiCheatClient_*`
   functions plus `EOS_Platform_GetAntiCheatClientInterface`, contiguous in
   the delay IAT. No `EasyAntiCheat.*` module appears in the import tables
   at all — consistent with the manual-map delivery in doc 30/36.
3. **Reflected Fortnite classes.** A small set of `UObject` classes carries
   Fortnite's *own* anti-abuse surface: server-RPC rate limiting, an
   ability-system anti-cheat gate flag, a system-config sanction UI, and a
   BattlEye-platform query.

Everything below is derived from a byte-verified reversal archive of the
44.10 sample (PE walk, symbol cross-link at 99.96%, decryption parity
14/14). Claim tiers follow the repo convention.

## Internals

### 1. Binary pin **[byte]**

| Artifact | Size (B) | SHA-256 |
|---|---:|---|
| `44.10.exe` (shipping PE) | 505,705,472 | `74563ff63041fd1cd13cb4f5fd9dc143190ac52879a11ed0580ddabe35a697d8` |
| runtime image dump | 506,843,368 | `33d6595556503537e1bdb0ef78f5d51fc8d8fb28b4d6b9f98ec868a03f3b8da5` |

Image base `0x140000000`; `.text` 329 MB RX; PDB name
`FortniteClient-Win64-Shipping.pdb` in the RSDS record. Full hashes,
section table, and exe↔dump diff: `corpus/fortnite_side/44.10_CL-61568780/binary_hashes.*`,
`pe_header.*`. The dump's `.pdata`/`.reloc` are absent (loader-consumed);
the trailing RX section is present in both images at the same RVA.

### 2. Trailing RX section — the in-process EAC glue **[byte]**

Disassembly signature (first ~500 B sampled, `disasm_samples` in the
source archive): `mov rN, imm64 → jmp rel32` chains, stack-swap
`xchg [rsp+X], r11; call qword ptr [rsp+X]` indirection that hides call
targets, cross-register `movq` smuggling, `popfq`/bad-byte land-mines —
textbook VMProtect-style dispatch, matching the VMP coverage map in
[./49_vmp_themida_coverage_map.md](./49_vmp_themida_coverage_map.md). **[inf]**
attribution to EAC's integrity layer (as opposed to a general
anti-tamper pass) rests on placement (post-link, after `.reloc`) and on
the xref census below; the section contains no readable strings.

Xref census (`eac_xref.*`, byte-pattern recogniser over `E8/E9 rel32`,
`0F 8x rel32`, RIP-relative `lea`, embedded VA qwords):

| Direction | Edges | Shape |
|---|---:|---|
| `.text` → trailing RX | **999** | 961 `jmp rel32` + 38 `call rel32` |
| trailing RX → `.text` | **2,530** | 1,174 `jmp rel32`, 37 `call rel32`, 1,318 RIP-relative `lea` (all 16 GPRs), 10 embedded absolute VAs, 1 `jns` |
| **Total** | **3,529** | scanner-classified: 1,308 `lea` loads labelled integrity/hook-check **[inf]** |

Keystone watch list — references from the glue section into the named
reversal keystones (ProcessEvent `0x802E8`, StaticFindObject `0xA2FCF55`,
GetBoneMatrix `0x58B98E`, PostRender thunk `0x5EA6DC`, globals):

- `process_event`, `get_bone_matrix`, `static_load_object`, `post_render`,
  `draw_transition`, `playername_decode`, and every named global:
  **zero** references within the 32 KiB attribution window. **[byte]**
- `blueprint_vm_dispatcher` (`0x8E57C`), `static_find_object`: 1 distant
  reference each, **none at the prologue**. **[byte]**
- `fname_to_string` (`0x46F2C`): 13 references in-window — the only
  keystone with glue activity nearby. **UNRESOLVED:** the source table
  counts 7 of these as prologue-exact while its own discussion prose says
  no edge lands on the prologue; the census needs a re-walk before either
  number is promoted. Recorded here so the discrepancy is not lost.

Reading **[inf]**: the glue is not running per-function CRC over the named
keystones — it rewires mutated bodies so control flow re-enters *past*
the first bytes. The practical consequence is recorded under Detection
Vectors; which of the 1,308 `lea` loads are genuine integrity checks
versus dispatch rewiring is heuristic classification, not proven
semantics.

### 3. EOS delay-load surface — what the client actually imports **[byte]**

Delay-import directory: 23 DLLs; `EOSSDK-Win64-Shipping.dll` is the largest
source with **654** delay-load entries (IAT RVA `0x178DF890`). The
anti-cheat block is contiguous (IAT slots step 8 B):

| Delay-IAT slot RVA | Import |
|---|---|
| `0x1C4B42D8` | `EOS_AntiCheatClient_AddNotifyClientIntegrityViolated` |
| `0x1C4B42E0` | `EOS_AntiCheatClient_AddNotifyMessageToServer` |
| `0x1C4B42E8` | `EOS_AntiCheatClient_BeginSession` |
| `0x1C4B42F0` | `EOS_AntiCheatClient_EndSession` |
| `0x1C4B42F8` | `EOS_AntiCheatClient_GetModuleBuildId` |
| `0x1C4B4300` | `EOS_AntiCheatClient_GetPersistentSetting` |
| `0x1C4B4308` | `EOS_AntiCheatClient_GetSystemConfig` |
| `0x1C4B4310` | `EOS_AntiCheatClient_GetSystemRequirementStatus` |
| `0x1C4B4318` | `EOS_AntiCheatClient_ReceiveMessageFromServer` |
| `0x1C4B4320` | `EOS_AntiCheatClient_RemoveNotifyClientIntegrityViolated` |
| `0x1C4B4328` | `EOS_AntiCheatClient_RemoveNotifyMessageToServer` |
| `0x1C4B4330` | `EOS_AntiCheatClient_Reserved02` |
| `0x1C4B4338` | `EOS_AntiCheatClient_SetPersistentSetting` |
| `0x1C4B4D60` | `EOS_Platform_GetAntiCheatClientInterface` |

Full 2,240-import reconstruction: `iat.*`. Also **[byte]**: no
`EasyAntiCheat.*` DLL in either import directory, and no direct `ntdll`
imports — any `Nt*`/`Zw*` reach is dynamic-resolve or inline syscall
(doc 26 census territory), not IAT.

Against the 27-export client interface in doc 37, **14 exports have no
client IAT entry**: `PollStatus`, `AddExternalIntegrityCatalog`, the
peer-message family (6), the peer-auth family (4), and the
message-protection family (3). **[byte]** (absence) / **[inf]** (meaning):
absence from the IAT does not prove non-use — calls through the interface
object obtained via `EOS_Platform_GetAntiCheatClientInterface` (vtable
slot `0xE0`, doc 37) need no import entry. What the table *does* prove is
the direct-import contract the shipping binary was linked with: session
lifecycle, system-config/requirement queries, persistent settings,
server-message channel, and the integrity-violated notify pair.

### 4. Reflected anti-cheat classes **[byte]**

From the live GObjects table (467,680 objects) and SDK headers:

| Class | Module | Anchor |
|---|---|---|
| `UFortAntiCheatBlueprintLibrary` | `/Script/FortniteGame` | `SetServerRpcRateLimit` exec `0x69E3600`; `VerifyServerRpcRateLimit` exec `0x69E3CBE`; `DisableServerRpcRateLimit` exec `0x44C2606` — all `BlueprintAuthorityOnly`. GObjects idx 79705–79708 |
| `UFortGameplayAbility_SBO_AntiCheatChecked` | `/Script/ScubaBondOakGameplayRuntime` | Field `ShouldPerformAntiCheatChecks` (`FScalableFloat`) @ `0xB40`; base of `..._ScubaBondOak_Activation` / `..._Use` |
| `UAntiCheatSystemConfigErrorUI` | `/Script/FortniteUI` | `UReadyUpErrorUI` subclass; field `AntiCheatSystemRequirementsHelpURL` (`FString`) @ `0xCE0` |
| `UGenerateAntiCheatConsoleUtilsCommandlet` | `/Script/FortniteGame` | `UCommandlet` subclass (editor/console-side surface) |
| `EAntiCheatReadyUpErrors` | `/Script/FortniteGame` | `SystemConfigSanctionNotMet = 0`, `Num = 1` |
| `UFortKismetLibrary::IsUsingBattlEye` | `/Script/FortniteGame` | exec `0xD306506` **[byte]**; header return type (`void`) is a dumper artifact — semantics UNRESOLVED |

Notes:

- The RPC rate-limit trio is Fortnite's *own* server-side anti-abuse on
  its replicated-function surface (burst/window/lock parameters on
  `Set...`), not EAC: `Verify...` takes a `bSkipReporting` flag, i.e.
  reporting to the telemetry/verdict pipeline is a distinct step from
  enforcement. **[byte]** (signatures) **[inf]** (role split)
- `EFortLinksMatchmakingResult::FailedAnticheat` (FName idx 4080324) puts
  an anti-cheat failure on the matchmaking
  result surface — the client-visible end of the sanction path before
  ready-up. **[byte]** (name) **[inf]** (path)
- `IsUsingBattlEye` is the game-side platform query behind doc 43's
  coexistence model: the client can ask which AC product is active.
  **[byte]** (existence/exec) **[inf]** (role)

### 5. Negatives — surfaces that are *not* in the 44.10 client **[byte]**

Searched across all three corpora (2.46M FNames, 467,680 GObjects,
247,311 symbols):

- **`FortIntegrity*` reflected classes: absent.** Every `Integrity` FName
  hit is a false positive (building structural-integrity check, voice
  lines, chat-filter categories). Client integrity lives in the native
  glue (§2) and the EOS notify pair (§3), not in reflected classes. This
  corrects a standing guess in the source archive's subsystem probe.
- **`IOnlineAntiCheatCommon` / `IAntiCheatModularFeature`: absent.**
  Zero hits in fnames, gobjects, and symbols (`ModularFeature` hits are
  DLSS settings only). STATUS §H previously carried these as COMMUNITY;
  they are downgraded there — if either interface exists in the client it
  is native-only, unreflected.
- **`EasyAntiCheatEOSClient` module: name-only.** The FName pool carries
  `/Script/EasyAntiCheatEOSClient`, a Verse VNI path, and the log
  category names `LogEasyAntiCheatClient` / `LogEasyAntiCheatServer` —
  but zero GObjects, zero SDK files, zero symbols. **[byte]** (observed
  absence) **[inf]**: a native plugin module with no reflected classes
  loaded at dump time, consistent with the manually-mapped agent being
  the real user-mode body (doc 30).

### 6. Keystone offsets (supporting context) **[byte]**

Byte-verified against the PE and joined to symbols (full table +
patch-surviving AOB patterns in `offsets_verified.*`, `signatures.*`):

| Keystone | RVA | Note |
|---|---:|---|
| `UObject::ProcessEvent` | `0x802E8` | vtable slot 17; **0** glue references (§2) |
| `StaticFindObject` | `0xA2FCF55` | 1 in-window glue reference, not prologue-exact |
| `FName::ToString` | `0x46F2C` | only keystone with in-window glue activity (UNRESOLVED count, §2) |
| `USkinnedMeshComponent::GetBoneMatrix` | `0x58B98E` | 0 glue references |
| PostRender thunk → slot 102 | `0x5EA6DC` | 10-byte vtable thunk; slot 102 is this fork's layout, not stock UE |
| `GObjects` table/count | `0x1C6DEE28` / `0x1C6DEE3C` | encoded-indirection decode, parity-verified |
| `FNamePool` (GNames) | `0x1C603B00` | inline pool struct, not a pointer — live block walk recovered from dump |
| `GWorld` | `0x1C753820` | encoded; live decoded pointer recovered from dump |

## Detection Vectors

- **Mutated-body re-entry.** With 961 `jmp rel32` edges from `.text` into
  the glue section and 2,530 back, mutated function bodies routinely
  re-enter *past* their prologues. A 5-byte prologue patch on such a
  function is bypassed by control flow that never executes byte 0 —
  the census, not a hook recipe, is the deliverable here (`eac_xref.*`).
  Keystones with zero glue references (ProcessEvent, GetBoneMatrix,
  PostRender/DrawTransition thunks) are unwatched *at their entry
  points* by this section; that says nothing about the agent (`b.dll`)
  or driver watches in docs 14/30–34. **[byte]** (census) **[inf]**
  (bypass reading)
- **EOS session + integrity notify.** `BeginSession`/`EndSession` and the
  `AddNotifyClientIntegrityViolated` pair are directly imported (§3) —
  the client-side triggers for doc 37's session-presence and
  integrity-catalog detection vectors. **[byte]**
- **Server RPC rate limiting.** `VerifyServerRpcRateLimit` with its
  `bSkipReporting` split is a Fortnite-native limiter on the replicated
  RPC surface, upstream of any EAC signal. **[byte]** (surface)
  **[inf]** (pipeline position)
- **System-config sanction gate.** `EAntiCheatReadyUpErrors::
  SystemConfigSanctionNotMet` + `UAntiCheatSystemConfigErrorUI` +
  `GetSystemRequirementStatus`/`GetSystemConfig` imports form the
  ready-up block for machines failing EOS system requirements — a
  client-visible sanction that lands before matchmaking completes.
  **[byte]** (surface) **[inf]** (flow)

## Known Bypass Surface (historical / public)

No new bypass claims. The historical/public record stays in
[./23_historical_bypass_surface_kernel.md](./23_historical_bypass_surface_kernel.md),
[./44_historical_bypass_surface_usermode.md](./44_historical_bypass_surface_usermode.md),
[./59_cheat_architectures.md](./59_cheat_architectures.md), and
[./60_eac_emulation_reality.md](./60_eac_emulation_reality.md). What this
doc adds for those surfaces is the 44.10 client-side ground truth they
rest on: the glue section's xref census bounds what in-process patching
is even observable from inside the binary, and §5 removes two reflected
interfaces that prior community notes assumed existed.

Open items carried forward **UNRESOLVED**:

1. Dec-7 EAC binaries ↔ client 44.00/44.10 pairing (version join).
2. `fname_to_string` prologue-exact glue count (7 vs 0, §2).
3. Semantics of the 1,308 classified `lea` loads (integrity check vs
   dispatch rewiring) — needs disassembly, not pattern census.
4. Reachability of the 14 non-imported EOS client exports via the
   interface vtable (§3 caveat).
5. `IsUsingBattlEye` return semantics and callers.
6. Trailing-RX handler semantics beyond the sampled prologue
   (full lift is a devirt pass, cf. `corpus/devirt_chains/`).

## References

- Artifacts: `corpus/fortnite_side/44.10_CL-61568780/`
  (`pe_header.*`, `binary_hashes.*`, `eac_xref.*`,
  `trailing_rx_section.bin`, `iat.*`, `offsets_verified.*`,
  `signatures.*`, `decryption/`) — see that directory's README for
  provenance and exclusions.
- [./30_usermode_module_layout.md](./30_usermode_module_layout.md) —
  manually-mapped agent delivery the import evidence corroborates.
- [./36_launcher_and_easy_services.md](./36_launcher_and_easy_services.md)
  — launcher/service side of the same session lifecycle.
- [./37_eos_sdk_touchpoints.md](./37_eos_sdk_touchpoints.md) /
  [./47_eossdk_full_export_walk.md](./47_eossdk_full_export_walk.md) —
  the 27-export contract; §3 above is its client-import subset.
- [./38_ue5_antitamper_integration.md](./38_ue5_antitamper_integration.md)
  — UE-side anti-tamper integration this section sits next to.
- [./43_battleye_coexistence.md](./43_battleye_coexistence.md) —
  coexistence model; `IsUsingBattlEye` (§4) is its game-side query.
- [./49_vmp_themida_coverage_map.md](./49_vmp_themida_coverage_map.md) —
  VMP coverage the trailing-RX signature matches.
- [./54_fortnite_backend_client_surface.md](./54_fortnite_backend_client_surface.md)
  / [./55_fortnite_backend_fork_sprawl_and_endpoint_drift.md](./55_fortnite_backend_fork_sprawl_and_endpoint_drift.md)
  — backend surface the RPC rate-limit trio feeds.
- `STATUS.md` §H (corrected by this doc) and §A (44.00 client pin).
