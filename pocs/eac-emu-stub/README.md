# eac-emu-stub — EAC client-side **mock** DLL

> **Status: mock, not a verified EOS/EAC replacement.**
> This directory produces a `EasyAntiCheat_x64.dll` with the public
> EOS AntiCheat Client interface + classic EAC client export names
> present. Every function returns success without performing the
> expected operation — `EOS_Platform_GetAntiCheatClientInterface`
> returns a dummy opaque pointer; `EOS_AntiCheatClient_PollStatus`
> and the rest of the SDK verbs are no-ops.
>
> Export **names and ordinals** are byte-verified against the
> export table of the current pinned `b.dll` (for the ordinal-only
> stub) and against the public EOS SDK header layout (for the named
> exports). SDK **structure sizes, field offsets, enum values,
> and ABI contracts** are not independently validated against a
> pinned official EOS SDK header set — the stub defines its own types
> rather than demonstrating compatibility with a specific SDK version.
> ABI-faithful behaviour requires pinning the exact target EOS SDK
> release first.
>
> Interface mock: loading and exporting the expected names does not
> implement the EAC contract.

Single-source **mock** replacement for `EasyAntiCheat_x64.dll`. Satisfies the *shape* of a game's EAC integration contract (loads, exposes the right names, returns success) without running anti-cheat checks or demonstrating runtime compatibility.

**Full context + architecture + limits:** [`../../docs/60_eac_emulation_reality.md`](../../docs/60_eac_emulation_reality.md).

---

## Files

| File | Purpose |
|-|-|
| [`eac_emu_stub.c`](eac_emu_stub.c) | The stub itself. ~200 lines of C. Implements the public EOS AntiCheat Client interface + classic EAC client exports. All functions return success. |
| [`eac_emu_stub.def`](eac_emu_stub.def) | Module definition — exports with placeholder ordinals. Replace classic-EAC ordinals with ones lifted from the target build's real `EasyAntiCheat_x64.dll`. |
| [`b_dll_ordinals.c`](b_dll_ordinals.c) | **Byte-verified ordinal-only stub**. Source-level RVA constants currently pin the **Nov 17 2026** `b.dll` (PE TDS 2026-11-17 13:40:14 UTC, 24,245,760 B). The **Dec 2026 drop** (`b.dll` PE TDS 2026-12-07, 24,872,960 B) rotated all five ordinal RVAs to: ord 1 `0x13AB2E`, ord 2 `0x2483C0`, ord 3 `0x325060`, ord 4 `0x13A97C`, ord 5 `0x308510` (see `docs/64_dec_2026_update_delta.md` §7). The five `NONAME` ordinal **shape** is invariant Feb → Nov → Dec; RVA values rotate every drop — re-derive against the target sample before trusting any address. Build standalone to produce a `b.dll` replacement. |
| [`b_dll_ordinals.def`](b_dll_ordinals.def) | `.def` for the ordinal-only stub — produces a DLL with 5 `NONAME` exports exactly matching the real agent's export table layout. |
| [`build.bat`](build.bat) | MSVC build script. |

## Companion PoCs

The stub in this directory replaces the client-side EOS SDK DLL. For complete on-host emulation:

- [`../eac-service-emu/`](../eac-service-emu/) — service emulator (user-mode SCM name `EasyAntiCheat_EOS`), pipe server with synthetic 4-field wire format (not the `EACP` historical frame), named events, shared memory, 30× `ErrRpt_*` registry values (25 byte-confirmed + 5 inferred — see STATUS.md G.4), 6× setup CLI subcommands.
- [`../eac-launcher-wrapper/`](../eac-launcher-wrapper/) — replacement for `a.dll` (launcher wrapper) with 5 named exports `a,b,c,d,e`. Export names + ordinals byte-verified across Nov and Dec drops; RVAs rotate per build (Dec primary pin: PE TDS 2026-12-07, 37,152,184 B — see `docs/64` §6).

All three PoCs together recreate the on-host stack. Server-side gate (Epic + EAC backend) still rejects — see [`../../docs/62_protocol_recreation.md`](../../docs/62_protocol_recreation.md) Part 13 for the hard limit.

---

## Build

### Requirements

- Windows + Visual Studio (or VS Build Tools) 2019 or newer.
- Open a **Developer Command Prompt for VS** so `cl.exe`, `link.exe`, `dumpbin.exe` are on `PATH`.

### Run

```bat
cd pocs\eac-emu-stub
build.bat
```

Output: `EasyAntiCheat_x64.dll` in the same directory.

### Manual build

```bat
cl /nologo /LD /O2 /W3 /DWIN32_LEAN_AND_MEAN ^
   eac_emu_stub.c ^
   /Fe:EasyAntiCheat_x64.dll ^
   /link /DEF:eac_emu_stub.def
```

Verify exports:

```bat
dumpbin /exports EasyAntiCheat_x64.dll
```

---

## Install

Does not enable playing on Epic's live Fortnite servers.

1. Back up the real DLL:
   ```
   cd FortniteGame\Binaries\Win64\EasyAntiCheat
   ren EasyAntiCheat_x64.dll EasyAntiCheat_x64.dll.bak
   ```
2. Copy the stub in:
   ```
   copy <path>\pocs\eac-emu-stub\EasyAntiCheat_x64.dll .
   ```
3. Launch via `FortniteClient-Win64-Shipping.exe` **directly**, **not** `FortniteClient-Win64-Shipping_EAC.exe`.

---

## Customizing for a target build

Per-build ordinal matching:

1. Open the real `EasyAntiCheat_x64.dll` for the target Fortnite build in CFF Explorer.
2. Dump its export table (sorted by ordinal).
3. Open the target Fortnite's `FortniteClient-Win64-Shipping.exe`'s IAT.
4. Find the imports from `EasyAntiCheat_x64.dll` — positional with the exports above.
5. Update [`eac_emu_stub.def`](eac_emu_stub.def) ordinals to match.
6. If the game uses functions not in this stub, add thin wrappers to [`eac_emu_stub.c`](eac_emu_stub.c) returning success.
7. Rebuild.

---

## Known limits

- Current-build Fortnite (2026) verifies an RSA signature on EAC's init callback. A stub cannot produce that signature. Fortnite exits at startup. Bypass requires patching the shipping exe's verification function (RSA, not Ed25519 — see `FORTNITE_EAC_COMPLETE.md` §25).
- Any live-server session is rejected regardless because Epic's backend verifies session signatures the stub cannot produce.
- The kernel driver still loads if the EAC service is running. The stub operates at the DLL layer only.

See [`../../docs/60_eac_emulation_reality.md`](../../docs/60_eac_emulation_reality.md) for the full private-server stack that works around these.
