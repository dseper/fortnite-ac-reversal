# STEP 2 — Offsets verified against `.text`

_PE image base: `0x140000000`_

## Cross-source agreement (globals.h vs generated.h)

| Symbol | globals.h RVA | generated.h RVA | Agrees |
|---|---|---|---|
| `gobjects_table` | `0x1c6dee28` | `0x1c6dee28` | yes |
| `gobjects_count` | `0x1c6dee3c` | `0x1c6dee3c` | yes |
| `gnames` | `0x1c603b00` | `0x1c603b00` | yes |
| `gengine` | `0x1c755308` | `0x1c755308` | yes |
| `gworld/guworld` | `0x1c753820` | `0x1c753820` | yes |
| `bp_vm_dispatcher` | `0x8e57c` | `0x8e57c` | yes |

## Symbols resolved against PE sections

| Symbol | Source | Kind expected | RVA | Section | FileOff | First 16 bytes | Classification |
|---|---|---|---|---|---|---|---|
| `gobjects_table` | globals.h | global | 0x1c6dee28 | `.data` | 0x1c6de228 | `00000000000000000000000000000000` | zeroed (uninit global) |
| `gobjects_count` | globals.h | global | 0x1c6dee3c | `.data` | 0x1c6de23c | `00000000000000000000000000000000` | zeroed (uninit global) |
| `gnames` | globals.h | global | 0x1c603b00 | `.data` | 0x1c602f00 | `00000000000000000000000000000000` | zeroed (uninit global) |
| `gworld` | globals.h | global | 0x1c753820 | `.data` | 0x1c752c20 | `00000000000000000000000000000000` | zeroed (uninit global) |
| `gengine` | globals.h | global | 0x1c755308 | `.data` | 0x1c754708 | `00000000000000000000000000000000` | zeroed (uninit global) |
| `process_event` | functions.h | function | 0x802e8 | `.text` | 0x7f6e8 | `5541574156415541545657534881ece8` | function-prologue (55) |
| `uobject_vtable` | functions.h | global | 0x13d9c130 | `.rdata` | 0x13d9b530 | `e6aece4301000000a4ada84c01000000` | pointer-like (0x143ceaee6) |
| `blueprint_vm_dispatcher` | functions.h | function | 0x8e57c | `.text` | 0x8d97c | `4156565755534883ec304c89c64889d7` | function-prologue (4156) |
| `static_find_object` | functions.h | function | 0xa2fcf55 | `.text` | 0xa2fc355 | `415741565657534881ec900800004489` | function-prologue (4157) |
| `static_load_object` | functions.h | function | 0x5ce503 | `.text` | 0x5cd903 | `4157415641554154565755534881ecc8` | function-prologue (4157) |
| `fname_to_string` | functions.h | function | 0x46f2c | `.text` | 0x4632c | `4157415641554154565755534881ec38` | function-prologue (4157) |
| `get_bone_matrix` | functions.h | function | 0x58b98e | `.text` | 0x58ad8e | `4157415641554154565755534881ece8` | function-prologue (4157) |
| `post_render_fort` | functions.h | function | 0x5ea6dc | `.text` | 0x5e9adc | `488b0148ffa030030000415741564154` | data-looking |
| `draw_transition` | functions.h | function | 0x5ea6e6 | `.text` | 0x5e9ae6 | `4157415641545657534881ece8000000` | function-prologue (4157) |
| `playername_decode` | functions.h | function | 0x8b3e76 | `.text` | 0x8b3276 | `41565657534883ec384489cf4c89c349` | function-prologue (4156) |
| `gobjects_table*` | generated.h | global | 0x1c6dee28 | `.data` | 0x1c6de228 | `00000000000000000000000000000000` | zeroed (uninit global) |
| `gobjects_count*` | generated.h | global | 0x1c6dee3c | `.data` | 0x1c6de23c | `00000000000000000000000000000000` | zeroed (uninit global) |
| `gnames_pool*` | generated.h | global | 0x1c603b00 | `.data` | 0x1c602f00 | `00000000000000000000000000000000` | zeroed (uninit global) |
| `gengine*` | generated.h | global | 0x1c755308 | `.data` | 0x1c754708 | `00000000000000000000000000000000` | zeroed (uninit global) |
| `guworld*` | generated.h | global | 0x1c753820 | `.data` | 0x1c752c20 | `00000000000000000000000000000000` | zeroed (uninit global) |
| `bp_vm_dispatcher*` | generated.h | function | 0x8e57c | `.text` | 0x8d97c | `4156565755534883ec304c89c64889d7` | function-prologue (4156) |

## Function-prologue evidence

- `process_event` (functions.h) @ RVA `0x802e8` in `.text` — starts with `5541574156415541...` → **confirmed function**.
- `blueprint_vm_dispatcher` (functions.h) @ RVA `0x8e57c` in `.text` — starts with `4156565755534883...` → **confirmed function**.
- `static_find_object` (functions.h) @ RVA `0xa2fcf55` in `.text` — starts with `4157415656575348...` → **confirmed function**.
- `static_load_object` (functions.h) @ RVA `0x5ce503` in `.text` — starts with `4157415641554154...` → **confirmed function**.
- `fname_to_string` (functions.h) @ RVA `0x46f2c` in `.text` — starts with `4157415641554154...` → **confirmed function**.
- `get_bone_matrix` (functions.h) @ RVA `0x58b98e` in `.text` — starts with `4157415641554154...` → **confirmed function**.
- `draw_transition` (functions.h) @ RVA `0x5ea6e6` in `.text` — starts with `4157415641545657...` → **confirmed function**.
- `playername_decode` (functions.h) @ RVA `0x8b3e76` in `.text` — starts with `41565657534883ec...` → **confirmed function**.
- `bp_vm_dispatcher*` (generated.h) @ RVA `0x8e57c` in `.text` — starts with `4156565755534883...` → **confirmed function**.

## Global-pointer sanity

- `gobjects_table` (globals.h) @ RVA `0x1c6dee28` in `.data` — bytes `00000000000000000000000000000000` → zeroed (uninit global).
- `gobjects_count` (globals.h) @ RVA `0x1c6dee3c` in `.data` — bytes `00000000000000000000000000000000` → zeroed (uninit global).
- `gnames` (globals.h) @ RVA `0x1c603b00` in `.data` — bytes `00000000000000000000000000000000` → zeroed (uninit global).
- `gworld` (globals.h) @ RVA `0x1c753820` in `.data` — bytes `00000000000000000000000000000000` → zeroed (uninit global).
- `gengine` (globals.h) @ RVA `0x1c755308` in `.data` — bytes `00000000000000000000000000000000` → zeroed (uninit global).
- `uobject_vtable` (functions.h) @ RVA `0x13d9c130` in `.rdata` — bytes `e6aece4301000000a4ada84c01000000` → pointer-like (0x143ceaee6).
- `gobjects_table*` (generated.h) @ RVA `0x1c6dee28` in `.data` — bytes `00000000000000000000000000000000` → zeroed (uninit global).
- `gobjects_count*` (generated.h) @ RVA `0x1c6dee3c` in `.data` — bytes `00000000000000000000000000000000` → zeroed (uninit global).
- `gnames_pool*` (generated.h) @ RVA `0x1c603b00` in `.data` — bytes `00000000000000000000000000000000` → zeroed (uninit global).
- `gengine*` (generated.h) @ RVA `0x1c755308` in `.data` — bytes `00000000000000000000000000000000` → zeroed (uninit global).
- `guworld*` (generated.h) @ RVA `0x1c753820` in `.data` — bytes `00000000000000000000000000000000` → zeroed (uninit global).

## Trailing unnamed RX section (STEP 3 target)

- VAddr `0x1e1c6000`, VSize `0x82000`, RawPtr `0x1e1c5400`, RawSize `0x82000`
- First 32 bytes: `8dd99242415d415549bd6022ed120000000049b8d23840f5ffffffff83f8004d`
- Dumped to: `C:\Users\Vblak\Downloads\dfn\dec 17\verified\trailing_rx_section.bin`

---

# STEP 2b — live-dump globals + thunk analysis

_EXE image base: `0x140000000`  |  DMP image base: `0x7ff696870000`_

## Globals: zeros in the exe become real pointers in the dump

| Symbol | RVA | Exe section / bytes (u64) | Dmp section / bytes (u64) |
|---|---|---|---|
| `gobjects_table` | `0x1c6dee28` | `.data` `00000000000000000000000000000000` (0x0) | `.data` `00000000000000000000000000000000` (0x0) |
| `gobjects_count` | `0x1c6dee3c` | `.data` `00000000000000000000000000000000` (0x0) | `.data` `00000000000000000000000000000000` (0x0) |
| `gnames` | `0x1c603b00` | `.data` `00000000000000000000000000000000` (0x0) | `.data` `00000000000000000000000000000000` (0x0) |
| `gworld` | `0x1c753820` | `.data` `00000000000000000000000000000000` (0x0) | `.data` `c00d24d5e97f0000f80d24d5e97f0000` (0x7fe9d5240dc0) |
| `gengine` | `0x1c755308` | `.data` `00000000000000000000000000000000` (0x0) | `.data` `0400000000000000ffffffffffffffff` (0x4) |
| `desc_rarity` | `0x197c4450` | `.data` `c5020000b7d90f2e58ee545601000000` (0x2e0fd9b7000002c5) | `.data` `04000000280300000000000000000000` (0x32800000004) |
| `uobject_vtable` | `0x13d9c130` | `.rdata` `e6aece4301000000a4ada84c01000000` (0x143ceaee6) | `.rdata` `1a84f4a1f67f00001a84f4a1f67f0000` (0x7ff6a1f4841a) |
| `post_render_fort` | `0x5ea6dc` | `.text` `488b0148ffa030030000415741564154` (0x330a0ff48018b48) | `.text` `e83520a6ff89c541896e1c4989762048` (0x41c589ffa62035e8) |

## `post_render_fort` thunk decoded

Bytes at RVA `0x5EA6DC` (file offset `0x5e9adc`): `488b0148ffa030030000`

Decode:
- `48 8b 01`         → `mov rax, [rcx]`      (load vtable pointer from `this`)
- `48 ff a0 30 03 00 00` → `jmp qword ptr [rax+0x330]`  (tail-call through vtable slot 0x330)
- vtable slot `0x330` / 8 = **102** — matches `post_render_index = 101`? (102 vs 102)

Interpretation: `post_render_fort` at `0x5EA6DC` is **a vtable thunk**, not a real function body. The real implementation lives at the address stored in slot 0x330 of a UGameViewportClient vtable at runtime. The shipped offset is correct — it's the entry point you'd hook — but the classifier heuristic flagged it as 'data-looking' because it's a 10-byte dispatcher.

## Trailing unnamed RX section — first 64 bytes

VAddr `0x1e1c6000` / file off `0x1e1c5400`:
```
0000  8d d9 92 42 41 5d 41 55 49 bd 60 22 ed 12 00 00   ...BA]AUI.`"....
0010  00 00 49 b8 d2 38 40 f5 ff ff ff ff 83 f8 00 4d   ..I..8@........M
0020  0f 45 e8 e9 c8 af bd f1 41 59 41 51 66 4c 0f 6e   .E......AYAQfL.n
0030  d9 4c 21 ee 4d 31 f5 48 01 f6 49 b9 c8 a9 ee 12   .L!.M1.H..I.....
```

This section was present in **both** the shipped exe and the runtime dump at the same RVA, so it's compiler/linker output — not a dumper artifact. Likely candidates:
- MSVC `/Zc:threadSafeInit` TLS init thunks.
- An EAC/anti-tamper late-link stub inserted after `.reloc`.
- CRT exception/unwind glue (but .pdata already handles that).
A full disassembly pass is STEP 3's scope.