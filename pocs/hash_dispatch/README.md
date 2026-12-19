# `hash_dispatch` — hash-dispatch site inventories

Call-site inventories for the EAC fmix64-style dispatch surfaces.
The per-site 64-bit `imm64` constants are **per-site salts**, not hash
outputs (see `docs/24_murmur_fmix64_dispatch_catalog.md`).

## Files

| File | Pin | What |
|---|---|---|
| `m1_site_catalog.json` | Nov 17 2026 | Driver 1,176 sites, constant `0xFF51AFD7ED558CCD`; section counts, salt histogram, VA examples |
| `hash_table_summary.json` | Nov 17 2026 | Summary over all scanned binaries (108,546 sites; b.dll splitmix64-M2 1,973 etc.) |
| `dec_2026_m1_catalog.json` | **Dec 7 2026** | Driver **1,200**, a.dll **561** (560 `.text` + 1 `.data`), b.dll **2,002** (`.text`), service 0; constant `0xE56C1A3F52D83A47` — same schema as the Nov catalog |
| `dec_2026_m1_sites.json` | **Dec 7 2026** | Full 3,763-site inventory: VA, RVA, file offset, section, per-site salts |
| `reemit_dec2026.py` | — | Regenerates the two `dec_2026_*` files from a directory holding the four Dec samples |

## Method (`reemit_dec2026.py`)

1. Search each image for little-endian `47 3A D8 52 3F 1A 6C E5`
   (`0xE56C1A3F52D83A47`).
2. Map each hit to section + VA via the PE section table.
3. Salts: every `movabs r64, imm64` (`48/49 B8..BF`) immediate within
   ±`0x40` bytes of the hit, excluding the two finalizer constants.
   Validated against all 15 example entries in the Nov catalog
   (15/15 reproduced exactly).

## Usage

```
python reemit_dec2026.py <dir-with-dec-samples>
```

Sample file names looked for: `EasyAntiCheat_EOS.sys`,
`EasyAntiCheat.packed.dll`, `EasyAntiCheat_EOS.dll`,
`EasyAntiCheat_EOS.exe`.

## Companion docs

- [`docs/64_dec_2026_update_delta.md`](../../docs/64_dec_2026_update_delta.md) §3 (constant rotation + counts) and §12 item 7 (re-emission ask — closed by this directory).
- [`docs/24_murmur_fmix64_dispatch_catalog.md`](../../docs/24_murmur_fmix64_dispatch_catalog.md) — site anatomy and per-site salt explanation.
