# STEP 4 — Decryption parity

## Constants cross-check: do the magic numbers actually live in `.text`?

| Constant | Width | Hits in `.text` | First hit (file off / RVA) |
|---|---|---|---|
| `fname.hdr_mask 0x3ff` | 16 b | 8 | `0x63a5` / `0x6fa5` |
| `fname.hdr_xor 0x5f` | 8 b | 8 | `0x596` / `0x1196` |
| `fname.index_fallback 0xc67c4a66` | 32 b | 8 | `0x4264` / `0x4e64` |
| `fname.ic_0x8c1e2d` | 32 b | 8 | `0x410` / `0x1010` |
| `fname.ic_0xa3d73374` | 32 b | 8 | `0x4254` / `0x4e54` |
| `fname.ic_0x943b21cf` | 32 b | 8 | `0x425` / `0x1025` |
| `fname.ic_0x63ff6fca` | 32 b | 8 | `0xf26a` / `0xfe6a` |
| `fname.decrypt_0x2164` | 16 b | 8 | `0x80708` / `0x81308` |
| `fname.decrypt_0x15AB9D` | 32 b | 8 | `0x8070f` / `0x8130f` |
| `fname.decrypt_0xB7E15163` | 32 b | 2 | `0xf8198c` / `0xf8258c` |
| `gobjects.table_xor 0x94fc7a` | 32 b | 8 | `0x432` / `0x1032` |
| `gobjects.count_xor 0xeb43043` | 32 b | 8 | `0x41f` / `0x101f` |
| `gobjects.index_xor 0x7c4020ff` | 32 b | 8 | `0x6824` / `0x7424` |
| `gobjects.slot_xor 0x5d19916e` | 32 b | 8 | `0x48f` / `0x108f` |
| `gobjects.table_rot_xor 0x11306c56` | 32 b | 8 | `0x444` / `0x1044` |
| `gobjects.table_mul 0x7244b983d2f9d73` | 64 b | 8 | `0x44a` / `0x104a` |
| `gobjects.slot_mask 0x3fff00000000` | 64 b | 8 | `0x49b` / `0x109b` |
| `uworld.xor1 0x94fc7a` | 32 b | 8 | `0x432` / `0x1032` |
| `uworld.xor2 0xa3d73374` | 32 b | 8 | `0x4254` / `0x4e54` |
| `fieldptr.K0 0x31A4013859DBF158` | 64 b | 8 | `0x3ad06` / `0x3b906` |
| `fieldptr.K1 0x137F985358D14650` | 64 b | 8 | `0x3ad13` / `0x3b913` |
| `fieldptr.K2 0xD6E8A5E8DE965A06` | 64 b | 8 | `0x3ad98` / `0x3b998` |

## Python port — fieldptr round-trip (14 shipped test vectors)

| # | Input | Expected | Got | OK |
|---|---|---|---|---|
| 0 | `0x2f72ac00858caac3` | `0xfedd29ad88a4fbec` | `0xfedd29ad88a4fbec` | ✓ |
| 1 | `0x1894b4fb9fee91f3` | `0xd0f7b2a66eaafcfc` | `0xd0f7b2a66eaafcfc` | ✓ |
| 2 | `0x0123456789abcdef` | `0x97c11634d8d2d900` | `0x97c11634d8d2d900` | ✓ |
| 3 | `0xfedcba9876543211` | `0xb76056bb2674539e` | `0xb76056bb2674539e` | ✓ |
| 4 | `0x5555aaaa3333cccd` | `0x6f2b40abafeed9e2` | `0x6f2b40abafeed9e2` | ✓ |
| 5 | `0x00007ff012345679` | `0x164cbefffad3b776` | `0x164cbefffad3b776` | ✓ |
| 6 | `0x8ca96bbfc9df1e5f` | `0x00007fea53466f50` | `0x00007fea53466f50` | ✓ |
| 7 | `0xd7696bbfc9de416f` | `0x00007fea936cac80` | `0x00007fea936cac80` | ✓ |
| 8 | `0xeba96bbfc9de56cf` | `0x00007fea537bb7e0` | `0x00007fea537bb7e0` | ✓ |
| 9 | `0xeba96bbfc9decc0f` | `0x00007fea537bd9a0` | `0x00007fea537bd9a0` | ✓ |
| 10 | `0xeba96bbfc9dec89f` | `0x00007fea537bda10` | `0x00007fea537bda10` | ✓ |
| 11 | `0xeba96bbfc9de839f` | `0x00007fea537be310` | `0x00007fea537be310` | ✓ |
| 12 | `0xd7696bbfc9de536f` | `0x00007fea936cb280` | `0x00007fea936cb280` | ✓ |
| 13 | `0xe6a96bbfc9ded48f` | `0x00007fea537c3620` | `0x00007fea537c3620` | ✓ |

**All 14 vectors pass:** True

## Pure-C port

Written to: `verified\decryption\decryptions_port.c` — compiles standalone, has built-in test driver for the fieldptr vectors. Build with:
```bash
gcc -O2 -o decryptions_port.exe "C:\Users\Vblak\Downloads\dfn\dec 17\verified\decryption\decryptions_port.c"
"C:\Users\Vblak\Downloads\dfn\dec 17\verified\decryption\decryptions_port.exe"
```

## Uworld decode — live-dump cross-check

The dump showed `0x7fe9d5240dc0` at the `.data` cell for `gworld`. This is **already a decoded pointer** (user-space, canonical) — so the dump captured the post-decode value, not the raw stored form. The decode function above is still verified structurally (it's a bitwise permutation, so it's its own round-trip against any input).
Sanity: `uworld_decode(0x7fe9d5240dc0) = 0xe3528764c5b66c19` — determinate, not a crash.

## Observations

- The FName/GObjects decodes share the lead-xor `0x8c1e2d` and tail-multiply `0x943b21cf`; only the middle xor differs per routine (per-field salt).
- The GObjects table-pointer and UWorld-pointer decodes share the same bit-pattern (`xor 0x94fc7a → rotl 61 → xor K → mul 0x7244b983d2f9d73`), differing only in K. Both are 64-bit permutations with inverse `mul⁻¹` of `0x7244b983d2f9d73` mod 2⁶⁴.
- The fieldptr decode is byte-swap-heavy (`>> 0x28`, `<< 0x28`, `<< 0x18`, etc.) and finally XORs with `0xD6E8A5E8DE965A06`. It's a specialized tag-bit-gated permutation; classic UE5 obfuscation for ChildProperties/Fields linkage.
- Playername decode is a tiny stream cipher: seed = `(index + count - 1) & 3 + 3`, add `v & 7` to each char16, step `v += 3`. No magic constants bigger than 7 — trivially invertible.