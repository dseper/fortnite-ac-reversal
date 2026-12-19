#!/usr/bin/env python3
# pool_scan.py - re-derive the doc-66 section-3 stack-spoof frame pool
# from a FortniteClient-Win64-Shipping.exe image (44.10 CL-61568780).
#
# Doc 66 section 3 records a working spoofed-ProcessEvent trampoline
# whose 80-frame synthetic caller chain is built entirely from REAL
# return addresses inside simple-unwind functions of the game image.
# This script independently reproduces the *pool selection* half of
# that claim from the raw PE (.pdata + UNWIND_INFO + disassembly):
#
#   eligible function  : UNWIND_INFO flags == 0, every unwind code is
#                        PUSH_NONVOL or ALLOC_SMALL (no frame pointer,
#                        no saved-register area, no large alloc),
#                        unwind delta in {0x28,0x38,0x48,0x58} and
#                        delta % 16 == 8 (every chain slot keeps
#                        RSP == 8 mod 16 at the call boundary).
#   return site        : address immediately after a real E8 (call
#                        rel32) inside an eligible function.
#   G0 candidates      : `jmp rbx` (FF E3) inside an eligible function
#                        - the trampoline's tail-jump frame 0.
#
# It then assembles one 80-frame chain (G0 + 79 region-spread return
# sites) and checks the per-frame criteria. NOTE: this verifies the
# pool exists with the documented properties; it does not execute the
# chain inside the game. Runtime validation against the loader is the
# remaining open item (docs/66 "Known Bypass Surface" #2).
#
# Usage: python pool_scan.py [path-to-FortniteClient-Win64-Shipping.exe]
# Deps: capstone (pip install capstone). Falls back to a byte scan for
# E8 sites if capstone is missing (more false positives - reported).

from __future__ import annotations

import struct
import sys
from pathlib import Path

try:
    import capstone
    HAVE_CAPSTONE = True
except ImportError:
    HAVE_CAPSTONE = False

ELIGIBLE_DELTAS = {0x28, 0x38, 0x48, 0x58}
UWOP_PUSH_NONVOL = 0
UWOP_ALLOC_SMALL = 2
CHAIN_LEN = 80
REGION = 1 << 24  # 16 MiB buckets for spread


# ------------------------------------------------------------------ PE

def load_pe(path: Path):
    data = path.read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not a PE file")
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    optsz = struct.unpack_from("<H", data, pe + 20)[0]
    sect_off = pe + 24 + optsz
    sections = []
    for i in range(nsec):
        off = sect_off + i * 40
        name = data[off:off + 8].rstrip(b"\0").decode("latin-1")
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((name, va, vsize, raw_ptr, raw_size))
    # Exception directory = DataDirectory[3] in the optional header.
    dirs = pe + 24 + 112
    ex_rva, ex_sz = struct.unpack_from("<II", data, dirs + 3 * 8)
    return data, sections, ex_rva, ex_sz


def rva2off(sections, rva: int) -> int | None:
    for _name, va, vsize, raw_ptr, raw_size in sections:
        if va <= rva < va + max(vsize, raw_size):
            return raw_ptr + (rva - va)
    return None


# -------------------------------------------------------------- unwind

def unwind_delta(data: bytes, sections, unwind_rva: int) -> int | None:
    """Stack delta of a function from its UNWIND_INFO, or None if the
    function is not simple-eligible (flags != 0, or any code that is
    not PUSH_NONVOL / ALLOC_SMALL)."""
    off = rva2off(sections, unwind_rva)
    if off is None:
        return None
    ver_flags = data[off]
    flags = ver_flags >> 3
    if flags != 0:  # UNW_FLAG_EHANDLER/UHANDLER/CHAININFO: not simple
        return None
    count = data[off + 2]
    if data[off + 3] != 0:  # frame register set: not eligible
        return None
    delta = 8  # return-address slot
    i = 0
    while i < count:
        code_off, op_byte = data[off + 4 + i * 2], data[off + 4 + i * 2 + 1]
        op = op_byte & 0x0F
        opinfo = op_byte >> 4
        if op == UWOP_PUSH_NONVOL:
            delta += 8
        elif op == UWOP_ALLOC_SMALL:
            delta += opinfo * 16 + 8
        else:
            return None  # ALLOC_LARGE / SET_FPREG / SAVE_* / ... : skip
        i += 1
    return delta


# ----------------------------------------------------------------- dis

def call_sites_and_jmp_rbx(data, sections, begin: int, end: int):
    """(return-site RVAs after real E8 calls, has `jmp rbx`)."""
    off = rva2off(sections, begin)
    if off is None:
        return [], False
    code = data[off:off + (end - begin)]
    sites: list[int] = []
    jmp_rbx = False
    if HAVE_CAPSTONE:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        for insn in md.disasm(code, begin):
            if insn.mnemonic == "call" and insn.bytes and insn.bytes[0] == 0xE8:
                sites.append(insn.address + insn.size)
            elif insn.mnemonic == "jmp" and insn.op_str == "rbx":
                jmp_rbx = True
    else:
        i = 0
        while i + 5 <= len(code):
            if code[i] == 0xE8:
                sites.append(begin + i + 5)
            if code[i] == 0xFF and code[i + 1] == 0xE3:
                jmp_rbx = True
            i += 1
    return sites, jmp_rbx


# ---------------------------------------------------------------- main

def main() -> int:
    if len(sys.argv) < 2:
        print("usage: python pool_scan.py <FortniteClient-Win64-Shipping.exe>")
        return 2
    path = Path(sys.argv[1])
    if not path.exists():
        print(f"[FATAL] not found: {path}")
        return 2
    data, sections, ex_rva, ex_sz = load_pe(path)
    ex_off = rva2off(sections, ex_rva)
    print(f"[+] {path.name}: .pdata RVA 0x{ex_rva:X} size 0x{ex_sz:X} "
          f"({ex_sz // 12} RUNTIME_FUNCTION entries)")
    print(f"[+] disassembler: {'capstone' if HAVE_CAPSTONE else 'byte-scan fallback (noisier)'}")

    nfn = ex_sz // 12
    eligible = []          # (begin, end, delta)
    for i in range(nfn):
        begin, end, uinfo = struct.unpack_from("<III", data, ex_off + i * 12)
        if end <= begin:
            continue
        delta = unwind_delta(data, sections, uinfo)
        if delta is None or delta not in ELIGIBLE_DELTAS or delta % 16 != 8:
            continue
        eligible.append((begin, end, delta))
    print(f"[+] simple-unwind eligible functions (delta in "
          f"{sorted(hex(d) for d in ELIGIBLE_DELTAS)}): {len(eligible)}")

    sites: list[tuple[int, int]] = []   # (return RVA, delta)
    g0: list[int] = []
    for begin, end, delta in eligible:
        fn_sites, has_jmp_rbx = call_sites_and_jmp_rbx(data, sections, begin, end)
        sites.extend((s, delta) for s in fn_sites)
        if has_jmp_rbx:
            g0.append(begin)
    print(f"[+] return sites after real E8 calls in eligible functions: {len(sites)}")
    print(f"[+] G0 candidates (`jmp rbx` in eligible function): {len(g0)}")
    if g0:
        print("    first G0s: " + ", ".join(hex(g) for g in g0[:8]))

    if not g0 or len(sites) < CHAIN_LEN - 1:
        print("[!] pool too small to assemble an 80-frame chain on this image")
        return 1

    # Assemble: G0 + 79 return sites spread across 16 MiB region buckets.
    by_region: dict[int, list[int]] = {}
    for s, _d in sites:
        by_region.setdefault(s // REGION, []).append(s)
    chain = [g0[0]]
    regions = sorted(by_region)
    ri = 0
    while len(chain) < CHAIN_LEN:
        bucket = by_region[regions[ri % len(regions)]]
        chain.append(bucket[(ri // len(regions)) % len(bucket)])
        ri += 1

    img_end = max(va + vsize for _n, va, vsize, _rp, _rs in sections)
    ok = all(0x1000 <= a < img_end for a in chain)
    print(f"[+] assembled {len(chain)}-frame chain: frame0 (G0) = 0x{chain[0]:X}, "
          f"frames 1..{len(chain)-1} in-exe = {ok}")
    print(f"    head: {', '.join(hex(a) for a in chain[:6])} ... "
          f"tail: {', '.join(hex(a) for a in chain[-3:])}")
    print("[*] pool criteria independently reproduced on this image "
          "(runtime execution remains the loader's problem - docs/66 #2).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
