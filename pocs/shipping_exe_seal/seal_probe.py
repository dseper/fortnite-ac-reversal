#!/usr/bin/env python3
# file: seal_probe.py
# Static + live probe for the Fortnite 44.10 shipping-EXE on-disk seal (docs/67).
# Requires: Python 3.11, pefile, capstone.
#
# Usage:
#   python seal_probe.py C:\...\FortniteClient-Win64-Shipping.exe
#   python seal_probe.py C:\...\FortniteClient-Win64-Shipping.exe --live <pid>
#
# Static part reproduces: PE header + section table, per-chunk entropy,
# ciphertext statistics (chi-square, ECB duplicate-block test, repeating-XOR
# test), the TLS exit-gate stub at the callback RVA (stack-built strings).
# Live part (optional) reproduces: MEM_IMAGE protection totals for a running
# FortniteClient-Win64-Shipping.exe and a ReadProcessMemory probe.

import collections
import ctypes
import ctypes.wintypes as wt
import math
import re
import struct
import sys

try:
    import pefile
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
except ImportError as exc:  # pragma: no cover
    sys.exit(f"missing dependency: {exc}; pip install pefile capstone")


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum((v / n) * math.log2(v / n) for v in counts.values())


# --------------------------------------------------------------------------
# static
# --------------------------------------------------------------------------

def pe_report(pe, path):
    oh = pe.OPTIONAL_HEADER
    print("== PE header ==")
    print(f"path            {path}")
    print(f"machine         0x{pe.FILE_HEADER.Machine:04x}  "
          f"timestamp 0x{pe.FILE_HEADER.TimeDateStamp:08x}  "
          f"characteristics 0x{pe.FILE_HEADER.Characteristics:04x}")
    print(f"ImageBase       0x{oh.ImageBase:x}")
    print(f"EntryPoint RVA  0x{oh.AddressOfEntryPoint:x}")
    print(f"SizeOfImage     0x{oh.SizeOfImage:x}")
    print(f"DllCharacteristics 0x{oh.DllCharacteristics:x}  "
          f"Subsystem {oh.Subsystem}")
    print()
    print("== sections ==")
    print(f"{'#':>2}  {'VA':>10} {'VSize':>10} {'RAWptr':>10} {'chars':>10}  {'entropy':>7}  name")
    for i, s in enumerate(pe.sections):
        print(f"{i:>2}  0x{s.VirtualAddress:08x} 0x{s.Misc_VirtualSize:08x} "
              f"0x{s.PointerToRawData:08x} 0x{s.Characteristics:08x}  "
              f"{s.get_entropy():8.3f}  {s.Name!r}")
    print()
    print("== data directories ==")
    found = False
    for dd in oh.DATA_DIRECTORY:
        if dd.VirtualAddress or dd.Size:
            print(f"  {dd.name:<36} VA 0x{dd.VirtualAddress:x}  size 0x{dd.Size:x}")
            found = True
    if not found:
        print("  (none)")


def cipher_stats(d):
    print()
    print("== ciphertext statistics ==")
    # 8 MiB chunk entropy map, only state transitions printed
    step = 8 * 1024 * 1024
    state = None
    print("8 MiB chunk entropy (transitions):")
    for off in range(0, len(d), step):
        e = entropy(d[off:off + step])
        cur = "cipher" if e > 7.95 else "plain"
        if cur != state:
            print(f"  0x{off:08x}  ent={e:.3f}  -> {cur}")
            state = cur
    # uniform histogram sample
    sample = d[0x400000:0x500000]
    counts = collections.Counter(sample)
    vals = [counts.get(i, 0) for i in range(256)]
    mean = sum(vals) / 256
    chi2 = sum((v - mean) ** 2 / mean for v in vals)
    print(f"1 MiB @0x400000: byte count min={min(vals)} max={max(vals)} "
          f"mean={mean:.1f} chi2={chi2:.1f} (255 dof)")
    # ECB duplicate-block test
    for off in (0x1000, 0x10000000, 0x1cb8a000):
        blk = d[off:off + 0x200000]
        blocks = [blk[i:i + 16] for i in range(0, len(blk) - 15, 16)]
        uniq = len(set(blocks))
        print(f"dup-16B test @0x{off:x}: {len(blocks)} blocks, {uniq} unique, "
              f"{len(blocks) - uniq} duplicated")
    # repeating-XOR test
    for shift in (16, 32, 256):
        same = sum(1 for i in range(len(sample) - shift) if sample[i] == sample[i + shift])
        print(f"equal-byte rate at shift {shift:>3}: {same / len(sample) * 100:.3f}% "
              f"(random baseline {100 / 256:.3f}%)")
    # embedded PE scan (cheap: only MZ with a valid e_lfanew -> PE\0\0)
    hits = []
    pos = 0
    while True:
        pos = d.find(b"MZ", pos)
        if pos < 0:
            break
        if pos + 64 <= len(d):
            lf = struct.unpack_from("<I", d, pos + 0x3C)[0]
            if 0 < lf < 0x1000 and pos + lf + 4 <= len(d) and d[pos + lf:pos + lf + 4] == b"PE\0\0":
                hits.append(pos)
        pos += 1
    print(f"embedded PE images: {len(hits)} at {[hex(h) for h in hits]}")


def tls_stub(pe, d):
    print()
    print("== TLS directory / callback stub ==")
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[9]  # IMAGE_DIRECTORY_ENTRY_TLS
    if not dd.VirtualAddress:
        print("no TLS directory")
        return
    # every section is VA == RAW offset in this file; tolerate a normal PE too
    def read(rva, n):
        for s in pe.sections:
            if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
                off = s.PointerToRawData + (rva - s.VirtualAddress)
                return d[off:off + n]
        return d[rva:rva + n]

    start, end, idx, cbs, zf, ch = struct.unpack("<QQQQII", read(dd.VirtualAddress, 0x28))
    print(f"TLS dir @0x{dd.VirtualAddress:x}: StartRaw 0x{start:x} EndRaw 0x{end:x} "
          f"Index 0x{idx:x} Callbacks 0x{cbs:x} ZeroFill {zf} Chars 0x{ch:x}")
    arr = struct.unpack("<4Q", read(cbs - pe.OPTIONAL_HEADER.ImageBase, 32))
    cb_vas = [v for v in arr if v][:2]
    print("callback array:", [hex(v) for v in arr])
    for va in cb_vas:
        rva = va - pe.OPTIONAL_HEADER.ImageBase
        code = read(rva, 0x1000)
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        insns = list(md.disasm(code, va))
        print(f"callback 0x{va:x} (rva 0x{rva:x}): {len(insns)} instructions decoded in 0x1000 B window")
        # rebuild byte/word immediates stored to [rsp + X] as stack-built strings
        buf = {}
        for ins in insns:
            op = ins.op_str
            if ins.mnemonic == "mov" and "ptr [rsp" in op and ", 0x" in op:
                left, imm = op.rsplit(", 0x", 1)
                try:
                    val = int(imm, 16)
                except ValueError:
                    continue
                if "byte ptr" in left and val < 256:
                    try:
                        off = int(left.split("[rsp + 0x")[1].split("]")[0], 16)
                    except (IndexError, ValueError):
                        continue
                    buf[off] = val
                elif "word ptr" in left and val < 65536:
                    try:
                        off = int(left.split("[rsp + 0x")[1].split("]")[0], 16)
                    except (IndexError, ValueError):
                        continue
                    buf[off] = val & 0xFF
                    buf[off + 1] = val >> 8
        if buf:
            raw = bytes(buf.get(i, 0) for i in range(max(buf) + 1))
            seen = set()
            for part in raw.split(b"\x00"):
                if len(part) >= 4 and all(32 <= b < 127 for b in part):
                    s = part.decode("ascii")
                    if s not in seen:
                        seen.add(s)
                        print("  stack string:", s)
            for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", raw):
                s = m.group().decode("utf-16le")
                if s not in seen:
                    seen.add(s)
                    print("  stack string (utf-16le):", s)
        # control-flow census
        branches = [i for i in insns if i.mnemonic.startswith("j") or i.mnemonic in ("call", "ret")]
        print(f"  branch/call/ret instructions: {len(branches)}")
        for i in insns:
            if i.mnemonic == "call":
                print(f"  call at rva 0x{i.address - pe.OPTIONAL_HEADER.ImageBase:x}: {i.op_str}")


# --------------------------------------------------------------------------
# live
# --------------------------------------------------------------------------

def live(pid):
    print()
    print(f"== live process {pid} ==")
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class MBI(ctypes.Structure):
        _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                    ("AllocationProtect", wt.DWORD), ("PartitionId", wt.WORD),
                    ("RegionSize", ctypes.c_size_t), ("State", wt.DWORD),
                    ("Protect", wt.DWORD), ("Type", wt.DWORD)]

    k32.OpenProcess.restype = wt.HANDLE
    k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
    k32.ReadProcessMemory.restype = wt.BOOL
    k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                       ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    k32.CloseHandle.argtypes = [wt.HANDLE]

    h = k32.OpenProcess(0x0010 | 0x0400, False, pid)  # PROCESS_VM_READ | QUERY_INFORMATION
    if not h:
        print("OpenProcess(VM_READ|QUERY) failed:", ctypes.get_last_error())
        return
    print(f"OpenProcess(VM_READ|QUERY) -> handle 0x{h:x}")

    regions = []
    mbi = MBI()
    addr = 0
    while k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        regions.append((mbi.BaseAddress or 0, mbi.RegionSize, mbi.State, mbi.Protect, mbi.Type))
        addr = (mbi.BaseAddress or 0) + mbi.RegionSize
        if len(regions) > 80000:
            break
    print("regions:", len(regions))

    totals = collections.Counter()
    imgs = []
    for base, size, state, prot, typ in regions:
        if state == 0x1000 and typ == 0x1000000:  # MEM_COMMIT + MEM_IMAGE
            totals[prot] += size
            imgs.append((base, size, prot))
    names = {0x02: "R", 0x04: "RW", 0x08: "WC", 0x10: "X", 0x20: "RX", 0x40: "RWX", 0x80: "WCX"}
    print("MEM_IMAGE committed totals:")
    for prot, tot in sorted(totals.items(), key=lambda x: -x[1]):
        print(f"  prot 0x{prot:x} {names.get(prot, '?'):<4} {tot / 1048576:9.2f} MB")

    buf = ctypes.create_string_buffer(0x1000)
    got = ctypes.c_size_t()
    ok = fail = 0
    for base, size, prot in sorted(imgs, key=lambda x: -x[1])[:10]:
        r = k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, 0x1000, ctypes.byref(got))
        if r and got.value == 0x1000:
            ok += 1
            print(f"  {base:#x} prot 0x{prot:x}: readable")
        else:
            fail += 1
            print(f"  {base:#x} prot 0x{prot:x}: ReadProcessMemory -> err {ctypes.get_last_error()}")
    print(f"probe result: ok={ok} fail={fail}")
    k32.CloseHandle(h)


def main():
    args = sys.argv[1:]
    if not args:
        sys.exit("usage: seal_probe.py <FortniteClient-Win64-Shipping.exe> [--live <pid>]")
    path = args[0]
    pid = None
    if "--live" in args:
        pid = int(args[args.index("--live") + 1])

    with open(path, "rb") as f:
        d = f.read()
    pe = pefile.PE(data=d, fast_load=True)
    pe_report(pe, path)
    print()
    print("file size:", len(d), f"(0x{len(d):x})")
    cipher_stats(d)
    tls_stub(pe, d)
    if pid is not None:
        live(pid)


if __name__ == "__main__":
    main()
