# signatures.md — Gap G4 keystone AOB signatures

Generated 2026-12-17 from `44.10.exe` by `scratchpad\make_sigs.py`.

## How to use (scanner pseudo-code)

```cpp
// 1. Map .text once (ReadProcessMemory or section walk).
// 2. For each keystone:
//      byte* hit = scan(text_base, text_size, kKeystones[i].pattern);
//      assert(hit != nullptr);
// 3. For function keystones, hit IS the function start.
// 4. For global xrefs, hit is a lea/mov rip-rel instr; read the disp32
//    at hit+disp_offset (see per-row note) and compute:
//        global_rva = (hit - image_base) + instr_len + (int32)disp32
// 5. post_render @ 0x5EA6DC is a virtual-dispatch thunk:
//        mov rax, [rcx]        ; load UGameViewportClient vtable
//        jmp [rax+0x330]       ; slot 102 (0x330/8) — real body
//    The sig matches the thunk; to reach the real body read the vtable
//    at [UGameViewportClient*].vtable[102] at runtime.

// Pattern grammar: whitespace-separated hex bytes, '?' = any byte.
inline const uint8_t* scan(const uint8_t* base, size_t len, const char* pat) {
    std::vector<int> p; // -1 == wildcard
    for (const char* c = pat; *c;) {
        while (*c == ' ') ++c;
        if (!*c) break;
        if (*c == '?') { p.push_back(-1); c += (c[1]=='?')?2:1; }
        else { p.push_back(std::stoi(std::string(c,2), nullptr, 16)); c += 2; }
    }
    for (size_t i = 0; i + p.size() <= len; ++i) {
        bool ok = true;
        for (size_t j = 0; j < p.size(); ++j)
            if (p[j] >= 0 && base[i+j] != (uint8_t)p[j]) { ok = false; break; }
        if (ok) return base + i;
    }
    return nullptr;
}
```

## Signatures

| Name | RVA | Sig RVA | Len | Matches | Kind |
|---|---|---|---|---|---|
| `process_event` | `0x802e8` | `0x802e8` | 34 | 1 | function |
| `static_find_object` | `0xa2fcf55` | `0xa2fcf55` | 38 | 1 | function |
| `static_load_object` | `0x5ce503` | `0x5ce503` | 33 | 1 | function |
| `fname_to_string` | `0x46f2c` | `0x46f2c` | 32 | 1 | function |
| `get_bone_matrix` | `0x58b98e` | `0x58b98e` | 77 | 1 | function |
| `post_render` | `0x5ea6dc` | `0x5ea6dc` | 29 | 1 | function |
| `draw_transition` | `0x5ea6e6` | `0x5ea6e6` | 41 | 1 | function |
| `blueprint_vm_dispatcher` | `0x8e57c` | `0x8e57c` | 32 | 1 | function |
| `playername_decode` | `0x8b3e76` | `0x8b3e76` | 33 | 1 | function |
| `gobjects_table` | `0x1c6dee28` | `0x123dc` | 25 | 1 | global_via_rip_rel_xref |
| `gnames` | `0x1c603b00` | `0xc9e6216` | 24 | 1 | global_via_rip_rel_xref |
| `gworld` | `0x1c753820` | `0xa55c1e` | 25 | 1 | global_via_rip_rel_xref |
| `gengine` | `0x1c755308` | `0x2bfc0` | 24 | 1 | global_via_rip_rel_xref |
| `uobject_vtable` | `0x13d9c130` | `0x6e0f4` | 26 | 1 | global_via_lea_xref |

## Patterns (IDA-style)

### `process_event` — RVA `0x802e8`
- sig-rva: `0x802e8`
- length: 34 bytes, matches in .text: 1
- pattern: `55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC E8 00 00 00 48 8D AC 24 80 00 00 00 4C 89 45 A0 49 89 D6`
- mask: `xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`
- bytes: `\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53\x48\x81\xEC\xE8\x00\x00\x00\x48\x8D\xAC\x24\x80\x00\x00\x00\x4C\x89\x45\xA0\x49\x89\xD6`

### `static_find_object` — RVA `0xa2fcf55`
- sig-rva: `0xa2fcf55`
- length: 38 bytes, matches in .text: 1
- pattern: `41 57 41 56 56 57 53 48 81 EC 90 08 00 00 44 89 CE 48 89 CF 48 8B 05 ? ? ? ? 48 31 E0 48 89 84 24 88 08 00 00`
- mask: `xxxxxxxxxxxxxxxxxxxxxxx????xxxxxxxxxxx`
- bytes: `\x41\x57\x41\x56\x56\x57\x53\x48\x81\xEC\x90\x08\x00\x00\x44\x89\xCE\x48\x89\xCF\x48\x8B\x05\x00\x00\x00\x00\x48\x31\xE0\x48\x89\x84\x24\x88\x08\x00\x00`

### `static_load_object` — RVA `0x5ce503`
- sig-rva: `0x5ce503`
- length: 33 bytes, matches in .text: 1
- pattern: `41 57 41 56 41 55 41 54 56 57 55 53 48 81 EC C8 08 00 00 0F 29 B4 24 B0 08 00 00 4D 89 C6 48 89 CB`
- mask: `xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`
- bytes: `\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x55\x53\x48\x81\xEC\xC8\x08\x00\x00\x0F\x29\xB4\x24\xB0\x08\x00\x00\x4D\x89\xC6\x48\x89\xCB`

### `fname_to_string` — RVA `0x46f2c`
- sig-rva: `0x46f2c`
- length: 32 bytes, matches in .text: 1
- pattern: `41 57 41 56 41 55 41 54 56 57 55 53 48 81 EC 38 08 00 00 48 89 D6 48 8B 05 ? ? ? ? 48 31 E0`
- mask: `xxxxxxxxxxxxxxxxxxxxxxxxx????xxx`
- bytes: `\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x55\x53\x48\x81\xEC\x38\x08\x00\x00\x48\x89\xD6\x48\x8B\x05\x00\x00\x00\x00\x48\x31\xE0`

### `get_bone_matrix` — RVA `0x58b98e`
- sig-rva: `0x58b98e`
- length: 77 bytes, matches in .text: 1
- pattern: `41 57 41 56 41 55 41 54 56 57 55 53 48 81 EC E8 03 00 00 66 44 0F 29 9C 24 D0 03 00 00 66 44 0F 29 94 24 C0 03 00 00 66 44 0F 29 8C 24 B0 03 00 00 66 44 0F 29 84 24 A0 03 00 00 66 0F 29 BC 24 90 03 00 00 66 0F 29 B4 24 80 03 00 00`
- mask: `xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`
- bytes: `\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x55\x53\x48\x81\xEC\xE8\x03\x00\x00\x66\x44\x0F\x29\x9C\x24\xD0\x03\x00\x00\x66\x44\x0F\x29\x94\x24\xC0\x03\x00\x00\x66\x44\x0F\x29\x8C\x24\xB0\x03\x00\x00\x66\x44\x0F\x29\x84\x24\xA0\x03\x00\x00\x66\x0F\x29\xBC\x24\x90\x03\x00\x00\x66\x0F\x29\xB4\x24\x80\x03\x00\x00`

### `post_render` — RVA `0x5ea6dc`
- sig-rva: `0x5ea6dc`
- length: 29 bytes, matches in .text: 1
- pattern: `48 8B 01 48 FF A0 30 03 00 00 41 57 41 56 41 54 56 57 53 48 81 EC E8 00 00 00 48 8B 05`
- mask: `xxxxxxxxxxxxxxxxxxxxxxxxxxxxx`
- bytes: `\x48\x8B\x01\x48\xFF\xA0\x30\x03\x00\x00\x41\x57\x41\x56\x41\x54\x56\x57\x53\x48\x81\xEC\xE8\x00\x00\x00\x48\x8B\x05`

### `draw_transition` — RVA `0x5ea6e6`
- sig-rva: `0x5ea6e6`
- length: 41 bytes, matches in .text: 1
- pattern: `41 57 41 56 41 54 56 57 53 48 81 EC E8 00 00 00 48 8B 05 ? ? ? ? 48 31 E0 48 89 84 24 E0 00 00 00 80 B9 88 00 00 00 00`
- mask: `xxxxxxxxxxxxxxxxxxx????xxxxxxxxxxxxxxxxxx`
- bytes: `\x41\x57\x41\x56\x41\x54\x56\x57\x53\x48\x81\xEC\xE8\x00\x00\x00\x48\x8B\x05\x00\x00\x00\x00\x48\x31\xE0\x48\x89\x84\x24\xE0\x00\x00\x00\x80\xB9\x88\x00\x00\x00\x00`

### `blueprint_vm_dispatcher` — RVA `0x8e57c`
- sig-rva: `0x8e57c`
- length: 32 bytes, matches in .text: 1
- pattern: `41 56 56 57 55 53 48 83 EC 30 4C 89 C6 48 89 D7 49 89 CE 48 8B 5A 10 48 8B 01 48 89 DA 45 31 C0`
- mask: `xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`
- bytes: `\x41\x56\x56\x57\x55\x53\x48\x83\xEC\x30\x4C\x89\xC6\x48\x89\xD7\x49\x89\xCE\x48\x8B\x5A\x10\x48\x8B\x01\x48\x89\xDA\x45\x31\xC0`

### `playername_decode` — RVA `0x8b3e76`
- sig-rva: `0x8b3e76`
- length: 33 bytes, matches in .text: 1
- pattern: `41 56 56 57 53 48 83 EC 38 44 89 CF 4C 89 C3 49 89 D6 48 89 CE 0F 57 C0 0F 11 01 45 8B 40 08 31 C0`
- mask: `xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`
- bytes: `\x41\x56\x56\x57\x53\x48\x83\xEC\x38\x44\x89\xCF\x4C\x89\xC3\x49\x89\xD6\x48\x89\xCE\x0F\x57\xC0\x0F\x11\x01\x45\x8B\x40\x08\x31\xC0`

### `gobjects_table` — RVA `0x1c6dee28`
- sig-rva: `0x123dc`
- length: 25 bytes, matches in .text: 1
- pattern: `4C 8B 1D ? ? ? ? 4D 31 E3 49 C1 C3 3D 45 0F B7 D1 49 81 F3 56 6C 30 11`
- mask: `xxx????xxxxxxxxxxxxxxxxxx`
- bytes: `\x4C\x8B\x1D\x00\x00\x00\x00\x4D\x31\xE3\x49\xC1\xC3\x3D\x45\x0F\xB7\xD1\x49\x81\xF3\x56\x6C\x30\x11`
- note: the first `? ? ? ?` run inside the pattern is the rip-rel disp32; add instr_end_rva to decode the global RVA.

### `gnames` — RVA `0x1c603b00`
- sig-rva: `0xc9e6216`
- length: 24 bytes, matches in .text: 1
- pattern: `48 8D 0D ? ? ? ? FF 15 ? ? ? ? 83 3D ? ? ? ? 00 75 ? 31 C0`
- mask: `xxx????xx????xx????xx?xx`
- bytes: `\x48\x8D\x0D\x00\x00\x00\x00\xFF\x15\x00\x00\x00\x00\x83\x3D\x00\x00\x00\x00\x00\x75\x00\x31\xC0`
- note: the first `? ? ? ?` run inside the pattern is the rip-rel disp32; add instr_end_rva to decode the global RVA.

### `gworld` — RVA `0x1c753820`
- sig-rva: `0xa55c1e`
- length: 25 bytes, matches in .text: 1
- pattern: `48 8B 05 ? ? ? ? 48 B9 DA 67 2D 1E 05 00 00 00 48 39 C8 75 ? 0F 57 C0`
- mask: `xxx????xxxxxxxxxxxxxx?xxx`
- bytes: `\x48\x8B\x05\x00\x00\x00\x00\x48\xB9\xDA\x67\x2D\x1E\x05\x00\x00\x00\x48\x39\xC8\x75\x00\x0F\x57\xC0`
- note: the first `? ? ? ?` run inside the pattern is the rip-rel disp32; add instr_end_rva to decode the global RVA.

### `gengine` — RVA `0x1c755308`
- sig-rva: `0x2bfc0`
- length: 24 bytes, matches in .text: 1
- pattern: `48 8B 1D ? ? ? ? 48 8B BB 78 02 00 00 48 85 FF 74 ? 48 8D 54 24 2C`
- mask: `xxx????xxxxxxxxxxx?xxxxx`
- bytes: `\x48\x8B\x1D\x00\x00\x00\x00\x48\x8B\xBB\x78\x02\x00\x00\x48\x85\xFF\x74\x00\x48\x8D\x54\x24\x2C`
- note: the first `? ? ? ?` run inside the pattern is the rip-rel disp32; add instr_end_rva to decode the global RVA.

### `uobject_vtable` — RVA `0x13d9c130`
- sig-rva: `0x6e0f4`
- length: 26 bytes, matches in .text: 1
- pattern: `48 8D 05 ? ? ? ? 48 89 01 48 8B 02 48 85 C0 74 ? 48 39 F0 74 ? 48 8D 15`
- mask: `xxx????xxxxxxxxxx?xxxx?xxx`
- bytes: `\x48\x8D\x05\x00\x00\x00\x00\x48\x89\x01\x48\x8B\x02\x48\x85\xC0\x74\x00\x48\x39\xF0\x74\x00\x48\x8D\x15`
- note: the first `? ? ? ?` run inside the pattern is the rip-rel disp32; add instr_end_rva to decode the global RVA.
