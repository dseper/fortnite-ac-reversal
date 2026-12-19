#!/usr/bin/env python3
# reemit_dec2026.py - Dec 2026 pin hash-dispatch catalog re-emission.
#
# Doc 64 section 3 rotated the per-site fmix64-style finalizer constant
# from 0xFF51AFD7ED558CCD (Nov) to 0xE56C1A3F52D83A47 (Dec) and
# extended the dispatch surface into a.dll and b.dll. Section 12 item 7
# asked for the new inventory (VAs + salts). This script produces it:
#
#   driver (EasyAntiCheat_EOS.sys)   1,200 sites
#   a.dll  (EasyAntiCheat.packed.dll)  561 occurrences
#   b.dll  (EasyAntiCheat_EOS.dll)  2,002 occurrences
#   service (EasyAntiCheat_EOS.exe)      0
#
# Per-site salt extraction mirrors the Nov catalog method (validated
# against all 15 m1_site_catalog.json examples): within +/-0x40 bytes
# of the constant, collect every `movabs r64, imm64` (48/49 B8..BF)
# immediate that is not one of the two known finalizer constants.
#
# Usage:
#   python reemit_dec2026.py [dir-containing-dec-samples]
# Outputs (next to this script):
#   dec_2026_m1_catalog.json  - summary, same shape as m1_site_catalog.json
#   dec_2026_m1_sites.json    - full 3,763-site inventory (VA/RVA/off/salts)

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

CONST_DEC = 0xE56C1A3F52D83A47
CONST_NOV = 0xFF51AFD7ED558CCD
NEEDLE = struct.pack("<Q", CONST_DEC)
SALT_WINDOW = 0x40

HERE = Path(__file__).resolve().parent
DEFAULT_DIR = HERE.parent.parent / "corpus" / "binaries" / "extra"

# Logical bin name -> candidate file names to look for in the sample dir.
BIN_FILES = {
    "driver": ["EasyAntiCheat_EOS.sys"],
    "adll":   ["EasyAntiCheat.packed.dll", "EasyAntiCheat.packed (1).dll"],
    "bdll":   ["EasyAntiCheat_EOS.dll"],
    "svc":    ["EasyAntiCheat_EOS.exe", "EasyAntiCheat_EOS (1).exe"],
}


def parse_pe(data: bytes):
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not a PE file")
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    optsz = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    base = struct.unpack_from("<Q", data, opt + 24)[0] if magic == 0x20B else struct.unpack_from("<I", data, opt + 28)[0]
    size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
    sect_off = opt + optsz
    sections = []
    for i in range(nsec):
        o = sect_off + i * 40
        name = data[o:o + 8].rstrip(b"\0").decode("latin-1")
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, o + 8)
        sections.append({"name": name, "va": va, "vsize": vsize,
                         "raw_ptr": raw_ptr, "raw_size": raw_size})
    return base, size_of_image, sections


def extract_salts(data: bytes, off: int) -> list[str]:
    out = []
    lo = max(0, off - SALT_WINDOW)
    hi = min(len(data) - 10, off + SALT_WINDOW)
    for j in range(lo, hi):
        if data[j] in (0x48, 0x49) and 0xB8 <= data[j + 1] <= 0xBF:
            imm = struct.unpack_from("<Q", data, j + 2)[0]
            if imm not in (CONST_DEC, CONST_NOV):
                out.append(f"0x{imm:016x}")
    return out


def scan_bin(data: bytes, bin_name: str) -> dict:
    base, size_of_image, sections = parse_pe(data)
    hits = []
    start = 0
    while True:
        i = data.find(NEEDLE, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1

    sec_stats = {}
    for s in sections:
        key = s["name"]
        # disambiguate duplicate empty/unnamed section names by VA
        if key in sec_stats:
            key = f"{key}@{s['va']:X}"
        sec_stats[key] = {"va": base + s["va"], "size": s["vsize"], "m1_hits": 0}

    sites = []
    for off in hits:
        sec_name = "?"
        rva = None
        sec_key = None
        for s in sections:
            if s["raw_ptr"] <= off < s["raw_ptr"] + s["raw_size"]:
                sec_name = s["name"]
                rva = s["va"] + (off - s["raw_ptr"])
                # locate this section's stats key (handles duplicate names)
                for k, v in sec_stats.items():
                    if v["va"] == base + s["va"] and v["size"] == s["vsize"]:
                        sec_key = k
                        break
                break
        va = base + rva if rva is not None else None
        if sec_key is not None:
            sec_stats[sec_key]["m1_hits"] += 1
        sites.append({
            "bin": bin_name,
            "va": va,
            "rva": rva,
            "file_off": off,
            "section": sec_name,
            "salts": extract_salts(data, off),
        })

    salt_hist: dict[str, int] = {}
    for s in sites:
        for salt in s["salts"]:
            salt_hist[salt] = salt_hist.get(salt, 0) + 1
    top30 = sorted(salt_hist.items(), key=lambda kv: (-kv[1], kv[0]))[:30]

    return {
        "bin": bin_name,
        "base": base,
        "size_of_image": size_of_image,
        "sections": sec_stats,
        "unique_salts": len(salt_hist),
        "salt_hist_top_30": [{"salt_hex": k, "count": v} for k, v in top30],
        "m1_site_examples_first_10": [
            {"va": s["va"], "file_off": s["file_off"], "salts": s["salts"]}
            for s in sites[:10]
        ],
        "m1_site_examples_last_5": [
            {"va": s["va"], "file_off": s["file_off"], "salts": s["salts"]}
            for s in sites[-5:]
        ],
        "m1_site_count_text": len(sites),
    }, sites


def main() -> int:
    sample_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_DIR
    if not sample_dir.exists():
        print(f"[FATAL] sample dir not found: {sample_dir}")
        return 2

    bins_out = []
    all_sites = []
    for bin_name, candidates in BIN_FILES.items():
        path = None
        for c in candidates:
            cand = sample_dir / c
            if cand.exists():
                path = cand
                break
        if path is None:
            print(f"[!] {bin_name}: no sample found in {sample_dir} (skipped)")
            continue
        data = path.read_bytes()
        summary, sites = scan_bin(data, bin_name)
        bins_out.append(summary)
        all_sites.extend(sites)
        print(f"[+] {bin_name:<6} {path.name:<28} sites={summary['m1_site_count_text']:<5} "
              f"unique_salts={summary['unique_salts']}")

    catalog = {"constant": f"0x{CONST_DEC:016x}", "bins": bins_out}
    (HERE / "dec_2026_m1_catalog.json").write_text(json.dumps(catalog, indent=2), encoding="utf-8")
    inventory = {
        "constant": f"0x{CONST_DEC:016x}",
        "bytes_le": " ".join(f"{b:02X}" for b in NEEDLE),
        "total_sites": len(all_sites),
        "sites": [
            {k: (f"0x{v:X}" if k == "va" and v is not None else v) for k, v in s.items()}
            for s in all_sites
        ],
    }
    (HERE / "dec_2026_m1_sites.json").write_text(json.dumps(inventory), encoding="utf-8")
    print(f"[+] wrote dec_2026_m1_catalog.json + dec_2026_m1_sites.json "
          f"({len(all_sites)} sites total)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
