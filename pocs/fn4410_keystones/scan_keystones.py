#!/usr/bin/env python3
# scan_keystones.py - verify the Fortnite 44.10 (CL-61568780) keystone
# AOB signatures in ../../corpus/fortnite_side/44.10_CL-61568780/signatures.hpp
# against a FortniteClient-Win64-Shipping.exe image.
#
# For each of the 14 keystones this scans the file image for the
# IDA-style pattern ('?' = any byte), reports every hit RVA, and checks
# whether rva_at_build (the RVA recorded when the pattern was mined)
# is among the hits. A keystone that hits exactly once, at the recorded
# RVA, is VERIFIED for this image. Zero hits = pattern broken (or wrong
# image). Multiple hits = ambiguous, needs a longer pattern.
#
# Exit code: 0 = all 14 keystones verified, 1 = at least one failed.
#
# Usage:
#   python scan_keystones.py [path-to-FortniteClient-Win64-Shipping.exe]
# Default path resolution order:
#   1. argv[1]
#   2. FORTNITE_EXE env var
#   3. ./FortniteClient-Win64-Shipping.exe next to this script
#   4. ../../corpus/fortnite_side/44.10_CL-61568780/FortniteClient-Win64-Shipping.exe
#
# No third-party deps: pure stdlib PE section walk + masked scan.

from __future__ import annotations

import os
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIGNATURES_HPP = HERE.parent.parent / "corpus" / "fortnite_side" / "44.10_CL-61568780" / "signatures.hpp"

IMAGE_SCN_MEM_EXECUTE = 0x20000000


# ---------------------------------------------------------------- parsing

def parse_signatures_hpp(path: Path) -> list[dict]:
    """Extract the Keystone entries from signatures.hpp.

    Each entry is:
        { "name", "pattern", "mask", "length", rva_at_build, "kind" }
    The pattern string is space-separated hex with '?' wildcards; the
    separate mask string marks matches ('x') vs wildcards ('?').
    """
    text = path.read_text(encoding="utf-8", errors="replace")
    # Each Keystone row: { "name", "pattern", "mask", len, rva, "kind" }
    entry_re = re.compile(
        r'\{\s*"(?P<name>[^"]+)"\s*,\s*"(?P<pattern>[^"]+)"\s*,\s*'
        r'"(?P<mask>[^"]*)"\s*,\s*(?P<length>\d+)\s*,\s*0x(?P<rva>[0-9A-Fa-f]+)u?\s*,\s*'
        r'"(?P<kind>[^"]+)"\s*\}'
    )
    entries = []
    for m in entry_re.finditer(text):
        pat_tokens = m.group("pattern").split()
        mask = m.group("mask")
        if len(pat_tokens) != int(m.group("length")) or len(mask) != len(pat_tokens):
            raise ValueError(
                f"{m.group('name')}: pattern/mask/length disagree "
                f"({len(pat_tokens)} tokens, mask {len(mask)}, stated {m.group('length')})"
            )
        pattern = bytes(0 if t == "?" else int(t, 16) for t in pat_tokens)
        eff_mask = bytes(0 if ch == "?" else 0xFF for ch in mask)
        # If the mask says 'x' the token must be a concrete byte, and
        # vice versa: catch transcription drift between the two fields.
        for tok, bit in zip(pat_tokens, eff_mask):
            if (tok == "?") != (bit == 0):
                raise ValueError(f"{m.group('name')}: pattern token {tok!r} disagrees with mask")
        entries.append({
            "name": m.group("name"),
            "pattern": pattern,
            "mask": eff_mask,
            "length": int(m.group("length")),
            "rva_at_build": int(m.group("rva"), 16),
            "kind": m.group("kind"),
        })
    if not entries:
        raise ValueError(f"no Keystone entries parsed from {path}")
    return entries


# ------------------------------------------------------------------- PE

def executable_sections(data: bytes) -> list[tuple[int, int, int, int]]:
    """Return (name_rva, virtual_size, raw_ptr, raw_size) for RX sections."""
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        raise ValueError("not a PE file (no PE\\0\\0 signature)")
    nsec = struct.unpack_from("<H", data, pe_off + 6)[0]
    optsz = struct.unpack_from("<H", data, pe_off + 20)[0]
    sect_off = pe_off + 24 + optsz
    out = []
    for i in range(nsec):
        off = sect_off + i * 40
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        if chars & IMAGE_SCN_MEM_EXECUTE and raw_size:
            out.append((va, vsize, raw_ptr, raw_size))
    return out


def rva_to_file_off(sections, rva: int) -> int | None:
    for va, vsize, raw_ptr, raw_size in sections:
        span = max(vsize, raw_size)
        if va <= rva < va + span:
            return raw_ptr + (rva - va)
    return None


# ----------------------------------------------------------------- scan

def scan_all(data: bytes, pattern: bytes, mask: bytes,
             ranges: list[tuple[int, int]]) -> list[int]:
    """All file offsets inside `ranges` where (data & mask) == (pattern & mask).

    Anchors on the longest run of concrete bytes at the pattern start
    (usually several bytes), which skips almost every false candidate
    instantly via bytes.find. Ranges are (start, end) file offsets of
    the executable sections — keystones live in RX code by definition,
    and restricting the search there makes the whole-file scan finish
    in seconds instead of minutes.
    """
    hits = []
    n = len(pattern)
    # Anchor: longest leading run of non-wildcard bytes.
    anchor_len = 0
    while anchor_len < n and mask[anchor_len]:
        anchor_len += 1
    if anchor_len == 0:
        # Pattern starts with a wildcard (does not occur in the corpus);
        # fall back to the first concrete byte wherever it sits.
        anchor_len = n
        for j in range(n):
            if mask[j]:
                anchor_len = j
                break
    # Build the anchor as the concrete prefix; verification covers the rest.
    anchor = pattern[:anchor_len] if mask[0] else None
    for lo, hi in ranges:
        if anchor is not None:
            start = lo
            while True:
                idx = data.find(anchor, start, hi)
                if idx < 0 or idx + n > hi:
                    break
                if _matches(data, idx, pattern, mask):
                    hits.append(idx)
                start = idx + 1
        else:
            for idx in range(lo, hi - n + 1):
                if _matches(data, idx, pattern, mask):
                    hits.append(idx)
    return hits


def _matches(data: bytes, off: int, pattern: bytes, mask: bytes) -> bool:
    for j in range(len(pattern)):
        if mask[j] and data[off + j] != pattern[j]:
            return False
    return True


def find_binary() -> Path | None:
    if len(sys.argv) > 1:
        return Path(sys.argv[1])
    env = os.environ.get("FORTNITE_EXE")
    if env:
        return Path(env)
    for cand in (HERE / "FortniteClient-Win64-Shipping.exe",
                 HERE.parent.parent / "corpus" / "fortnite_side" / "44.10_CL-61568780" / "FortniteClient-Win64-Shipping.exe"):
        if cand.exists():
            return cand
    return None


def main() -> int:
    binary = find_binary()
    if binary is None or not binary.exists():
        print("[FATAL] FortniteClient-Win64-Shipping.exe not found.")
        print("        pass its path: python scan_keystones.py <path>")
        print("        or set FORTNITE_EXE.")
        return 2
    if not SIGNATURES_HPP.exists():
        print(f"[FATAL] signatures.hpp not found: {SIGNATURES_HPP}")
        return 2

    entries = parse_signatures_hpp(SIGNATURES_HPP)
    print(f"[+] {len(entries)} keystones from {SIGNATURES_HPP.name}")
    print(f"[+] image: {binary}")

    data = binary.read_bytes()
    sections = executable_sections(data)
    print(f"[+] {len(sections)} executable section(s): "
          + ", ".join(f"RVA 0x{va:X} (+0x{rs:X})" for va, _, _, rs in sections))

    ranges = [(raw_ptr, raw_ptr + raw_size) for _, _, raw_ptr, raw_size in sections]

    def off_to_rva(off: int) -> int | None:
        for va, _vs, raw_ptr, raw_size in sections:
            if raw_ptr <= off < raw_ptr + raw_size:
                return va + (off - raw_ptr)
        return None

    def resolve_global(hit_off: int, hit_rva: int) -> int:
        """Resolve the RIP-relative disp32 at hit+3 of a 7-byte
        `REX.W 8B/8D mod=00 r/m=101` instruction (all global_via_*
        keystones in this corpus use that shape): target =
        instruction_rva + 7 + disp32 (signed)."""
        disp = struct.unpack_from("<i", data, hit_off + 3)[0]
        return hit_rva + 7 + disp

    failures = 0
    for e in entries:
        hits_off = scan_all(data, e["pattern"], e["mask"], ranges)
        hit_rvas = [off_to_rva(o) for o in hits_off]
        expected = e["rva_at_build"]
        is_global = e["kind"].startswith("global_")
        if is_global:
            # rva_at_build is the global's own RVA; the pattern matches
            # the referencing instruction, so resolve its displacement.
            resolved = [resolve_global(o, r) for o, r in zip(hits_off, hit_rvas)]
            if expected in resolved and len(resolved) == 1:
                status = f"VERIFIED (xref @0x{hit_rvas[0]:X} -> global 0x{expected:X})"
            elif expected in resolved:
                status = f"AMBIGUOUS ({len(resolved)} hits resolve to recorded global)"
                failures += 1
            elif resolved:
                status = (f"DRIFT (hits at {', '.join(hex(h) for h in hit_rvas)} resolve to "
                          f"{', '.join(hex(h) for h in resolved)}, recorded global 0x{expected:X})")
                failures += 1
            else:
                status = "NO HIT (pattern broken or wrong image)"
                failures += 1
        else:
            if expected in hit_rvas and len(hit_rvas) == 1:
                status = "VERIFIED"
            elif expected in hit_rvas:
                status = f"AMBIGUOUS ({len(hit_rvas)} hits, recorded RVA among them)"
                failures += 1
            elif hit_rvas:
                status = f"DRIFT (hits at {', '.join(hex(h) for h in hit_rvas)}, recorded 0x{expected:X})"
                failures += 1
            else:
                status = "NO HIT (pattern broken or wrong image)"
                failures += 1
        print(f"  {e['name']:<26} kind={e['kind']:<22} len={e['length']:>2}  {status}")

    print()
    if failures == 0:
        print(f"[*] ALL {len(entries)} KEYSTONES VERIFIED against this image.")
        return 0
    print(f"[!] {failures}/{len(entries)} keystones failed verification (see above).")
    return 1


if __name__ == "__main__":
    sys.exit(main())
