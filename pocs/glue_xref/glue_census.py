#!/usr/bin/env python3
# glue_census.py - byte-check the doc-65 section-2 claims about the
# unnamed trailing RX glue section in Fortnite 44.10
# (RVA 0x1E1C6000, ~520 KB, 3,529 xrefs claimed by a full disassembly
# pass in the original dump analysis).
#
# Method: the glue section is a SINGLE .pdata function (0x1E1C6000,
# 0x81200 bytes - mutated bodies rewired so control re-enters past
# checks, doc 65 section 2), so per-function sweeps are meaningless.
# Instead sweep the whole section linearly with Capstone skipdata
# (resync after undecodable bytes) and collect every outgoing
# reference that leaves the section:
#   - E8/E9 rel32 targets
#   - RIP-relative memory operands (lea/mov/etc: target = next-IP + disp)
# Then count, per keystone target, how many glue references land on it.
# Doc 65 section 2/6 claim: ProcessEvent (0x802E8) has ZERO glue
# references; the virtual-dispatch surface carries no glue xrefs.
#
# Usage: python glue_census.py [path-to-FortniteClient-Win64-Shipping.exe]
# Deps: capstone.

from __future__ import annotations

import struct
import sys
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

GLUE_RVA = 0x1E1C6000
GLUE_SIZE = 0x82000  # raw size observed in the 44.10 PE

# Keystone RVAs from corpus/fortnite_side/44.10_CL-61568780/signatures.hpp
# (functions: target = function entry; globals: target = the global).
KEYSTONES = {
    "process_event": 0x802E8,
    "static_find_object": 0xA2FCF55,
    "static_load_object": 0x5CE503,
    "fname_to_string": 0x46F2C,
    "get_bone_matrix": 0x58B98E,
    "post_render": 0x5EA6DC,
    "draw_transition": 0x5EA6E6,
    "blueprint_vm_dispatcher": 0x8E57C,
    "playername_decode": 0x8B3E76,
    "gobjects_table": 0x1C6DEE28,
    "gnames": 0x1C603B00,
    "gworld": 0x1C753820,
    "gengine": 0x1C755308,
    "uobject_vtable": 0x13D9C130,
}


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: python glue_census.py <FortniteClient-Win64-Shipping.exe>")
        return 2
    path = Path(sys.argv[1])
    if not path.exists():
        print(f"[FATAL] not found: {path}")
        return 2
    data = path.read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    optsz = struct.unpack_from("<H", data, pe + 20)[0]
    sect_off = pe + 24 + optsz
    sections = []
    for i in range(nsec):
        off = sect_off + i * 40
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((va, vsize, raw_ptr, raw_size))

    def rva2off(rva: int) -> int | None:
        for va, vsize, raw_ptr, raw_size in sections:
            if va <= rva < va + max(vsize, raw_size):
                return raw_ptr + (rva - va)
        return None

    glue_lo, glue_hi = GLUE_RVA, GLUE_RVA + GLUE_SIZE

    def in_glue(rva: int) -> bool:
        return glue_lo <= rva < glue_hi

    dirs = pe + 24 + 112
    ex_rva, ex_sz = struct.unpack_from("<II", data, dirs + 3 * 8)
    ex_off = rva2off(ex_rva)

    glue_fns = []
    for i in range(ex_sz // 12):
        begin, end, _u = struct.unpack_from("<III", data, ex_off + i * 12)
        if in_glue(begin) and end > begin:
            glue_fns.append((begin, end))
    print(f"[+] {path.name}: {len(glue_fns)} .pdata function(s) inside glue "
          f"section 0x{GLUE_RVA:X}..0x{glue_hi:X} "
          f"(sweeping the whole section with skipdata resync)")

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    md.skipdata = True

    targets: set[int] = set()          # distinct outgoing targets
    per_keystone = {name: [] for name in KEYSTONES}
    total_refs = 0
    glue_off = rva2off(GLUE_RVA)
    code = data[glue_off:glue_off + GLUE_SIZE]
    if True:
        for insn in md.disasm(code, GLUE_RVA):
            if insn.id == 0 or insn.mnemonic == ".byte":  # skipdata placeholder
                continue
            nxt = insn.address + insn.size
            found: list[int] = []
            if insn.mnemonic in ("call", "jmp") and insn.bytes[:1] in (b"\xe8", b"\xe9"):
                found.append(insn.operands[0].imm)
            for op in insn.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    found.append(nxt + op.mem.disp)
            for t in found:
                if not in_glue(t):
                    total_refs += 1
                    targets.add(t & 0xFFFFFFFF)
                    for name, krva in KEYSTONES.items():
                        if t == krva:
                            per_keystone[name].append(insn.address)

    print(f"[+] outgoing references from glue section: {total_refs} "
          f"({len(targets)} distinct targets outside the section)")
    print("[+] references landing on each keystone:")
    for name, sites in per_keystone.items():
        flag = ""
        if name == "process_event":
            flag = "  <- doc 65 claim: ZERO"
        print(f"    {name:<26} 0x{KEYSTONES[name]:<9X} refs={len(sites)}{flag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
