#!/usr/bin/env python3
# adll_namedobj_decrypt.py — Unicorn-emulate adll (EasyAntiCheat_EOS.dll)
# across the function containing the 4 named-object probe sites to recover
# the decrypted LPWSTR names passed to OpenEventW / OpenFileMappingW.
#
# Target sites (from prior dossiers, re-verified this session):
#   adll @ 0x18009bd6d .. 0x18009bea2 (4 call sites embedded in function
#   starting at ~0x18009b4d9 with `sub rsp, 0x138`)
#
# Approach:
#   1) Map .text + .rdata + .data from adll into Unicorn memory
#   2) Allocate a scratch stack
#   3) Start emulation at the function entry (auto-detected via
#      `sub rsp, imm` bytes preceding the target region)
#   4) Intercept IAT-indirect calls — when an IAT slot for OpenEventW
#      or OpenFileMappingW is hit, read rcx (first arg = lpName LPWSTR)
#      and log the decrypted Unicode string. Then step past the call.
#   5) After all 4 names captured, stop. Dump results.
#
# Expected output: 3 event names + 1 file-mapping name — EAC's internal
# cheat-detection probe inventory.

from __future__ import annotations

import sys
from pathlib import Path

try:
    import pefile
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UcError
    from unicorn.x86_const import (
        UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RIP,
        UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9,
        UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R14,
        UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RSI, UC_X86_REG_RDI,
    )
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED
except ImportError as e:
    print(f"[FATAL] missing dep: {e}  (pip install pefile unicorn)")
    sys.exit(2)

BINARY   = Path(r"./EasyAntiCheat_EOS.dll")
IMG_BASE = 0x180000000

# Function entry — the `sub rsp, 0x138` at 0x18009b4d9 is inside the
# function (prolog preceded by `push` instructions). Entry is a few
# bytes before. Scan backwards for `48 83 ec` or `48 81 ec` + prolog.
FN_ENTRY_HINT = 0x18009b4d9

# Stack
STACK_BASE = 0x7FFFFFFF0000
STACK_SIZE = 0x40000

# Scratch for detected strings
STR_HEAP_BASE = 0x4000000000
STR_HEAP_SIZE = 0x10000

# Max instructions to emulate before giving up
MAX_INSNS = 2_000_000

# Known IAT slots for OpenEventW + OpenFileMappingW (resolved from PE)
KERNEL32_IAT_NAMES = {"OpenEventW", "OpenFileMappingW"}


def align_up(x: int, a: int) -> int:
    return (x + a - 1) & ~(a - 1)


def find_fn_entry(data: bytes, pe, hint_va: int) -> int:
    """Scan backward from hint_va for `push rbp` / `push rsi` / `push rbx`
    sequence typical of x64 fn prolog. Return the first push's VA."""
    text = next(s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text")
    file_off = text.PointerToRawData + (hint_va - IMG_BASE - text.VirtualAddress)
    # scan up to 64 bytes back for 0x55 (push rbp) / 0x56 (push rsi)
    # / 0x57 (push rdi) / 0x53 (push rbx)
    for i in range(1, 64):
        b = data[file_off - i]
        if b in (0x55, 0x56, 0x57, 0x53):
            # check that the preceding byte is int3 (0xCC) or ret (0xC3)
            prev = data[file_off - i - 1]
            if prev in (0xCC, 0xC3, 0x90):
                return hint_va - i
    return hint_va  # fallback


def load_iat_map(pe) -> dict[int, str]:
    """Build RVA → name map for IAT entries we care about."""
    want_api = set(KERNEL32_IAT_NAMES)
    iat: dict[int, str] = {}
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return iat
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("ascii", "replace").lower()
        if "kernel32" not in dll:
            continue
        for imp in entry.imports:
            if not imp.name:
                continue
            nm = imp.name.decode("ascii", "replace")
            if nm in want_api:
                iat[imp.address] = nm  # imp.address is already a VA
    return iat


def read_wstring(uc: Uc, addr: int, max_chars: int = 256) -> str:
    """Read a null-terminated UTF-16LE string from emulator memory."""
    buf = bytearray()
    for i in range(max_chars):
        try:
            b = bytes(uc.mem_read(addr + i * 2, 2))
        except UcError:
            break
        if b == b"\x00\x00":
            break
        buf.extend(b)
    try:
        return buf.decode("utf-16-le", errors="replace")
    except Exception:
        return buf.hex()


def main() -> int:
    # Optional path argument: python adll_namedobj_decrypt.py [path-to-EasyAntiCheat_EOS.dll]
    binary = Path(sys.argv[1]) if len(sys.argv) > 1 else BINARY
    if not binary.exists():
        print(f"[FATAL] binary not found: {binary}")
        print("        copy the pinned a.dll (EasyAntiCheat_EOS.dll) next to this script,")
        print("        or pass its path: python adll_namedobj_decrypt.py <path>")
        return 2
    globals()["BINARY"] = binary
    print(f"[+] loading {BINARY}")
    pe = pefile.PE(str(BINARY), fast_load=False)
    data = BINARY.read_bytes()

    iat_map = load_iat_map(pe)
    print(f"[+] IAT map ({len(iat_map)} entries of interest):")
    for va, nm in iat_map.items():
        print(f"    0x{va:x}  {nm}")

    fn_entry = find_fn_entry(data, pe, FN_ENTRY_HINT)
    print(f"[+] inferred fn entry: 0x{fn_entry:x}")

    uc = Uc(UC_ARCH_X86, UC_MODE_64)

    # Map the full PE image at IMG_BASE
    img_size = align_up(pe.OPTIONAL_HEADER.SizeOfImage, 0x1000)
    uc.mem_map(IMG_BASE, img_size)
    # Lay out section bytes at their RVAs
    for s in pe.sections:
        va = IMG_BASE + s.VirtualAddress
        size = min(s.SizeOfRawData, s.Misc_VirtualSize)
        if size <= 0:
            continue
        bytes_ = data[s.PointerToRawData:s.PointerToRawData + size]
        bytes_padded = bytes_ + b"\x00" * (align_up(s.Misc_VirtualSize, 0x1000) - len(bytes_))
        uc.mem_write(va, bytes_padded[:align_up(s.Misc_VirtualSize, 0x1000)])

    # Also ensure PE header bytes are present
    uc.mem_write(IMG_BASE, data[:pe.OPTIONAL_HEADER.SizeOfHeaders])

    # Scratch stack
    uc.mem_map(STACK_BASE, STACK_SIZE)
    uc.reg_write(UC_X86_REG_RSP, STACK_BASE + STACK_SIZE - 0x1000)
    uc.reg_write(UC_X86_REG_RBP, STACK_BASE + STACK_SIZE - 0x2000)

    # Scratch heap for anything the function might deref
    uc.mem_map(STR_HEAP_BASE, STR_HEAP_SIZE)

    # Pre-set the "persistent seed" r11 to the adll image base. This is
    # a plausible guess (EAC frequently keys obfuscation off module
    # base). If wrong, decrypted strings will be gibberish and we'll
    # need to try alternates (0, 1, PEB-derived).
    seed_candidates = [
        ("module_base",      IMG_BASE),
        ("zero",             0),
        ("one",              1),
        ("imagebase_hi_xor", IMG_BASE ^ 0xFFFFFFFFFFFFFFFF),
    ]
    # Also seed callsite argument registers to reasonable defaults.
    uc.reg_write(UC_X86_REG_RCX, 0)
    uc.reg_write(UC_X86_REG_RDX, 0)
    uc.reg_write(UC_X86_REG_R8,  0)
    uc.reg_write(UC_X86_REG_R9,  0)

    captured: list[str] = []

    def hook_code(uc, address, size, user):
        # Detect `call [rip+disp32]` to an IAT slot of interest
        if size in (6, 7):
            op = bytes(uc.mem_read(address, size))
            if len(op) >= 6 and op[0] == 0xFF and op[1] == 0x15:
                disp = int.from_bytes(op[2:6], "little", signed=True)
                target = address + size + disp
                if target in iat_map:
                    rcx = uc.reg_read(UC_X86_REG_RCX)
                    wstr = read_wstring(uc, rcx)
                    print(f"[CALL] 0x{address:x}  {iat_map[target]}(rcx=0x{rcx:x}) "
                          f"=> {wstr!r}")
                    captured.append({
                        "call_site": f"0x{address:x}",
                        "api":       iat_map[target],
                        "lpname_va": f"0x{rcx:x}",
                        "decoded":   wstr,
                    })
                    # Skip the call — write a fake return value and bump rip
                    uc.reg_write(UC_X86_REG_RAX, 0)
                    uc.reg_write(UC_X86_REG_RIP, address + size)
                    return

    def hook_mem_err(uc, access, addr, size, value, user):
        # Lazy-map any touched page outside what we've prepared.
        # Refuse absurd addresses (wild computed pointers the
        # obfuscated code derives from a wrong seed): mapping them
        # either fails in uc_mem_map or poisons the run. Stop cleanly
        # and let the caller see the faulting RIP.
        page = addr & ~0xFFF
        if addr >= 0x7FFFFFFFFFFF:
            print(f"    [fault] access={access} addr=0x{addr:x} size={size} "
                  f"rip=0x{uc.reg_read(UC_X86_REG_RIP):x} (wild pointer - seed/state wrong)")
            return False
        try:
            uc.mem_map(page, 0x1000)
            uc.mem_write(page, b"\x00" * 0x1000)
            return True  # continue
        except UcError:
            return False

    uc.hook_add(UC_HOOK_CODE, hook_code)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, hook_mem_err)

    # Try each seed until decrypted strings look sensible
    for label, seed in seed_candidates:
        if captured:
            # already found
            break
        print(f"\n=== attempt with r11 = {label} (0x{seed:x}) ===")
        # reset seed-affected regs
        uc.reg_write(UC_X86_REG_R11, seed)
        uc.reg_write(UC_X86_REG_R10, 0)
        uc.reg_write(UC_X86_REG_R9, 0)
        uc.reg_write(UC_X86_REG_RSI, 0)
        uc.reg_write(UC_X86_REG_RDI, 0)
        uc.reg_write(UC_X86_REG_RAX, 0)
        uc.reg_write(UC_X86_REG_RBX, 0)
        # reset rsp
        uc.reg_write(UC_X86_REG_RSP, STACK_BASE + STACK_SIZE - 0x1000)

        captured.clear()
        try:
            uc.emu_start(fn_entry, fn_entry + 0x800,
                         timeout=10_000_000, count=MAX_INSNS)
        except UcError as e:
            print(f"    emu stopped: {e} (rip=0x{uc.reg_read(UC_X86_REG_RIP):x})")

        # After emulation, sweep the stack for UTF-16LE strings that
        # look like named objects.
        stack_bytes = bytes(uc.mem_read(STACK_BASE, STACK_SIZE))
        wstrs = scan_utf16_strings(stack_bytes, STACK_BASE)
        named = [w for w in wstrs
                 if w["text"] and (w["text"].startswith(("Global\\",
                                                         "Local\\",
                                                         "\\BaseNamedObjects"))
                                   or all(0x20 <= ord(c) < 0x7f
                                          for c in w["text"][:6]))]
        print(f"    utf16 strings found: {len(wstrs)}  "
              f"named-object-shaped: {len(named)}")
        for n in named[:20]:
            print(f"      0x{n['va']:x}  {n['text']!r}")
        if named:
            captured.extend(named)
            break

    print("\n=== FINAL RESULTS ===")
    if not captured:
        print("[-] no named-object strings recovered.")
        print("    seed guess likely wrong, OR fn depends on caller-supplied")
        print("    state we didn't provide.")
        print("    Next step: Frida-hook adll @ 0x18009b98b to read r11 live,")
        print("    then re-run this script with --r11 <captured_hex>.")
        return 1
    for c in captured:
        src = c.get("source", "emu")
        print(f"  [{src}]  0x{c.get('va', 0):x}  {c.get('text', c.get('decoded'))!r}")
    import json
    out = Path(__file__).parent / "adll_namedobj_recovered.json"
    out.write_text(json.dumps(captured, indent=2))
    print(f"\n[+] wrote {out}")
    return 0


def scan_utf16_strings(buf: bytes, base_va: int,
                        min_chars: int = 4, max_chars: int = 128) -> list[dict]:
    """Scan a buffer for null-terminated printable UTF-16LE strings
    at 2-byte alignment."""
    out = []
    i = 0
    n = len(buf) - 2
    while i < n:
        if 0x20 <= buf[i] < 0x7f and buf[i + 1] == 0:
            j = i
            chars = []
            while j < n - 1 and buf[j + 1] == 0 and (
                0x20 <= buf[j] < 0x7f or buf[j] == 0x5c
            ) and len(chars) < max_chars:
                chars.append(chr(buf[j]))
                j += 2
                if j < n - 1 and buf[j] == 0 and buf[j + 1] == 0:
                    break
            if len(chars) >= min_chars:
                out.append({
                    "va":     base_va + i,
                    "text":   "".join(chars),
                    "source": "stack-sweep",
                })
            i = max(j + 2, i + 2)
        else:
            i += 2
    return out


if __name__ == "__main__":
    sys.exit(main())
