# `eac-launcher-wrapper` — launcher wrapper **mock** (`a.dll`)

> **Status: mock, not a drop-in launcher replacement.**
> This directory produces a `EasyAntiCheat.dll` with the same export
> table **shape** as the real `a.dll` (5 named exports at the same
> ordinals and matching per-export RVA clustering), so a caller that
> links against the name can load this DLL. It **does not reproduce**
> the real launcher's:
>
> - Pre-flight environment checks (`error_dtrace_enabled`,
>   `error_dotlocal`, `error_patched_boot_loader`, etc. — see
>   `docs/59_cheat_architectures.md`).
> - Game-process lifecycle behaviour (the real `d` export waits for the
>   game or returns according to lifecycle rules; this mock returns
>   immediately after `CreateProcessW`).
> - Cleanup semantics (the real `e` export has a defined teardown
>   contract; this mock closes the process handle without proving the
>   game has exited).
>
> Export **names and ordinals** are byte-verified against the
> export table of the current `a.dll`. Export **roles and signatures**
> are inferred from RVA clustering and prior community RE; the `d`
> export's calling convention is unverified (see "Known limits" below).
> Shape-compatible mock, not an ABI-faithful replacement.

Mock replacement for `EasyAntiCheat.packed (1).dll` (internal name `a.dll`) — the pre-flight + game-launch DLL.

## Why a separate PoC

The agent (`b.dll`) and the launcher wrapper (`a.dll`) are two different DLLs with two different responsibilities:

| DLL | Role | Runs in |
|-|-|-|
| `a.dll` (this PoC) | Pre-flight checks + launch game | FortniteLauncher.exe |
| `b.dll` (../eac-emu-stub) | Scanning / EOS SDK integration | FortniteClient-Win64-Shipping.exe |

The launcher wrapper is where the long error-code list lives (`error_dtrace_enabled`, `error_dotlocal`, `error_patched_boot_loader`, etc. — see `docs/59_cheat_architectures.md`). Replacing it bypasses the pre-launch environment checks.

## Export-table shape — ordinals + RVAs byte-verified, function **roles** inferred

**Dec 2026 drop (primary pin, PE TDS 2026-12-07, `a.dll` 37,152,184 B):**

```
ord 1 'a'  RVA 0xCCCAA   — status getter (small, in cluster)
ord 2 'b'  RVA 0xCCD15   — error getter (small, in cluster)
ord 3 'c'  RVA 0xCCD49   — product state getter (small, in cluster)
ord 4 'd'  RVA 0x4D9AA   — pre-flight + launch game  ← HEAVY
ord 5 'e'  RVA 0xCCD86   — cleanup (small, in cluster)
```

**Nov 17 2026 PE build (SUPERSEDED, retained for diff reference, 36,403,128 B):**

```
ord 1 'a'  RVA 0xC7837   — status getter (small, in cluster)
ord 2 'b'  RVA 0xC7892   — error getter (small, in cluster)
ord 3 'c'  RVA 0xC78C1   — product state getter (small, in cluster)
ord 4 'd'  RVA 0x2DDB2   — pre-flight + launch game  ← HEAVY
ord 5 'e'  RVA 0xC78F3   — cleanup (small, in cluster)
```

The export **names + ordinal numbers** are invariant across both drops; the
RVA values rotate every PE drop. Re-derive RVAs against the target sample
before trusting any address. See `docs/64_dec_2026_update_delta.md` §6 for
the full byte-level delta and `pocs/eac_launcher_wrapper.c` (source-level
RVA constants, Nov-pin baked).

This stub uses the same ordinals + names. Drop-in order compatible.

## Build

```cmd
cl /LD /O2 eac_launcher_wrapper.c /Fe:EasyAntiCheat.dll ^
   /link /DEF:eac_launcher_wrapper.def kernel32.lib
```

## Install

Copy the output `EasyAntiCheat.dll` to Fortnite's `EasyAntiCheat\` directory (back up the real one first):

```cmd
cd "C:\Program Files\Epic Games\Fortnite\FortniteGame\Binaries\Win64\EasyAntiCheat"
copy EasyAntiCheat.dll EasyAntiCheat.dll.backup
copy <path-to-built-stub>\EasyAntiCheat.dll EasyAntiCheat.dll
```

The real wrapper has VMProtect packing. The replacement does not need packing — Fortnite's launcher only checks that the named exports are present and return expected values.

## Known limits

- **Calling convention is uncertain.** Real wrapper may use custom convention or pack extra context into args. Verify by setting a breakpoint at `0x2DDB2` in the real `a.dll` and observing stack / register state on entry.
- **Parameters to `d` are inferred.** The real signature may include additional args (platform handle, console callback, etc.). Minimum viable is `(wchar_t* exe, wchar_t* cmdline)` based on the typical `CreateProcess` convention.
- **Server-side gate still rejects.** Pre-flight bypass means the game launches; it does not mean the game's EOS session completes. See `docs/62_protocol_recreation.md` Part 13.
- **EAC_LAUNCHERDIR env var is byte-verified** — set it to the directory the launcher was launched from so the agent finds `EasyAntiCheat\Certificates\` etc.

## See also

- `docs/62_protocol_recreation.md` — complete recreation dossier
- `docs/36_launcher_and_easy_services.md` — launcher-side control flow
- `docs/59_cheat_architectures.md` — complete tool blacklist + error code taxonomy
- `../eac-emu-stub/` — agent DLL replacement (`b.dll`)
- `../eac-service-emu/` - service emulator (`EasyAntiCheat_EOS` user-mode service)
