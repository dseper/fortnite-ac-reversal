// signatures.hpp — Gap G4 keystone AOB signatures
// Generated 2026-12-17 from 44.10.exe
// '?' = any byte. Use with any IDA-style scanner.
#pragma once

namespace fn4410::sigs {

struct Keystone {
    const char* name;
    const char* pattern;   // IDA-style, space-separated hex, '?' wildcard
    const char* mask;      // 'x' = match, '?' = wildcard
    unsigned    length;
    unsigned    rva_at_build;  // expected RVA on 44.10, for drift checks
    const char* kind;      // 'function' | 'global_via_rip_rel_xref' | 'global_via_lea_xref'
};

inline constexpr Keystone kKeystones[] = {
    { "process_event",
      "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC E8 00 00 00 48 8D AC 24 80 00 00 00 4C 89 45 A0 49 89 D6",
      "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
      34, 0x802E8u, "function" },
    { "static_find_object",
      "41 57 41 56 56 57 53 48 81 EC 90 08 00 00 44 89 CE 48 89 CF 48 8B 05 ? ? ? ? 48 31 E0 48 89 84 24 88 08 00 00",
      "xxxxxxxxxxxxxxxxxxxxxxx????xxxxxxxxxxx",
      38, 0xA2FCF55u, "function" },
    { "static_load_object",
      "41 57 41 56 41 55 41 54 56 57 55 53 48 81 EC C8 08 00 00 0F 29 B4 24 B0 08 00 00 4D 89 C6 48 89 CB",
      "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
      33, 0x5CE503u, "function" },
    { "fname_to_string",
      "41 57 41 56 41 55 41 54 56 57 55 53 48 81 EC 38 08 00 00 48 89 D6 48 8B 05 ? ? ? ? 48 31 E0",
      "xxxxxxxxxxxxxxxxxxxxxxxxx????xxx",
      32, 0x46F2Cu, "function" },
    { "get_bone_matrix",
      "41 57 41 56 41 55 41 54 56 57 55 53 48 81 EC E8 03 00 00 66 44 0F 29 9C 24 D0 03 00 00 66 44 0F 29 94 24 C0 03 00 00 66 44 0F 29 8C 24 B0 03 00 00 66 44 0F 29 84 24 A0 03 00 00 66 0F 29 BC 24 90 03 00 00 66 0F 29 B4 24 80 03 00 00",
      "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
      77, 0x58B98Eu, "function" },
    { "post_render",
      "48 8B 01 48 FF A0 30 03 00 00 41 57 41 56 41 54 56 57 53 48 81 EC E8 00 00 00 48 8B 05",
      "xxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
      29, 0x5EA6DCu, "function" },
    { "draw_transition",
      "41 57 41 56 41 54 56 57 53 48 81 EC E8 00 00 00 48 8B 05 ? ? ? ? 48 31 E0 48 89 84 24 E0 00 00 00 80 B9 88 00 00 00 00",
      "xxxxxxxxxxxxxxxxxxx????xxxxxxxxxxxxxxxxxx",
      41, 0x5EA6E6u, "function" },
    { "blueprint_vm_dispatcher",
      "41 56 56 57 55 53 48 83 EC 30 4C 89 C6 48 89 D7 49 89 CE 48 8B 5A 10 48 8B 01 48 89 DA 45 31 C0",
      "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
      32, 0x8E57Cu, "function" },
    { "playername_decode",
      "41 56 56 57 53 48 83 EC 38 44 89 CF 4C 89 C3 49 89 D6 48 89 CE 0F 57 C0 0F 11 01 45 8B 40 08 31 C0",
      "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
      33, 0x8B3E76u, "function" },
    { "gobjects_table",
      "4C 8B 1D ? ? ? ? 4D 31 E3 49 C1 C3 3D 45 0F B7 D1 49 81 F3 56 6C 30 11",
      "xxx????xxxxxxxxxxxxxxxxxx",
      25, 0x1C6DEE28u, "global_via_rip_rel_xref" },
    { "gnames",
      "48 8D 0D ? ? ? ? FF 15 ? ? ? ? 83 3D ? ? ? ? 00 75 ? 31 C0",
      "xxx????xx????xx????xx?xx",
      24, 0x1C603B00u, "global_via_rip_rel_xref" },
    { "gworld",
      "48 8B 05 ? ? ? ? 48 B9 DA 67 2D 1E 05 00 00 00 48 39 C8 75 ? 0F 57 C0",
      "xxx????xxxxxxxxxxxxxx?xxx",
      25, 0x1C753820u, "global_via_rip_rel_xref" },
    { "gengine",
      "48 8B 1D ? ? ? ? 48 8B BB 78 02 00 00 48 85 FF 74 ? 48 8D 54 24 2C",
      "xxx????xxxxxxxxxxx?xxxxx",
      24, 0x1C755308u, "global_via_rip_rel_xref" },
    { "uobject_vtable",
      "48 8D 05 ? ? ? ? 48 89 01 48 8B 02 48 85 C0 74 ? 48 39 F0 74 ? 48 8D 15",
      "xxx????xxxxxxxxxx?xxxx?xxx",
      26, 0x13D9C130u, "global_via_lea_xref" },
};

inline constexpr unsigned kKeystoneCount = sizeof(kKeystones)/sizeof(kKeystones[0]);

} // namespace fn4410::sigs