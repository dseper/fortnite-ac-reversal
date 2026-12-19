#!/usr/bin/env python3
"""
Static analyzer: locate the TLS pin wrapper in EasyAntiCheat_EOS_Setup.exe,
enumerate its callers, and classify each caller's pin-arg source.

Anchors (from passive OSINT sweep):
  Curl_pin_peer_pubkey  @ 0x42a900
  known wrapper CALL    @ 0x43f885
  pin-arg PUSH          @ 0x43f87e   (sources [ebp-0x110])
  pin-arg slot WRITE    @ 0x43f7ac   (dword ptr [ebp-0x110], eax ; eax = [ebp+0x10])

In cdecl 32-bit: [ebp+0x08]=arg0, [ebp+0x0C]=arg1, [ebp+0x10]=arg2.
The round2 anchor says the pin slot is written from eax=[ebp+0x10], so
the wrapper's pin-arg is its own ARG2 (the 3rd argument).
In each caller we want the THIRD-from-last PUSH before the CALL
(pushes[0]=arg0, pushes[1]=arg1, pushes[2]=arg2 in most-recent-first order).
We also derive each caller's arg-count from the `add esp, N` cleanup after
the CALL (N/4 == arg count) and flag any divergence from 3.
"""

import json
import os
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BIN = r"./dynamic_capture\collected\b8f03456397d455a63ac36593acc5463fe99287b4088a141b3cb59be54c901f6\EasyAntiCheat_EOS_Setup.exe"
OUT_JSON = r"./scratchpad/setup_wrapper_callers.json"

KNOWN_WRAPPER_CALL_VA = 0x43f885
PIN_FN_VA             = 0x42a900

# ---- helpers --------------------------------------------------------------

def load_pe(path):
    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories()
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", errors="replace")
        va   = image_base + s.VirtualAddress
        data = s.get_data()
        vsize = s.Misc_VirtualSize
        sections.append({"name": name, "va": va, "vsize": vsize, "data": data})
    return pe, image_base, sections

def sec_for_va(sections, va):
    for s in sections:
        if s["va"] <= va < s["va"] + max(s["vsize"], len(s["data"])):
            return s
    return None

def read_va(sections, va, n):
    s = sec_for_va(sections, va)
    if not s:
        return b""
    off = va - s["va"]
    return s["data"][off:off+n]

def get_text(sections):
    for s in sections:
        if s["name"] == ".text":
            return s
    return None

# ---- step 1: find wrapper entry ------------------------------------------

def find_function_entry(text_sec, probe_va, look_back=0x2000):
    """Scan backward from probe_va for a canonical function prolog
    (55 8B EC = push ebp; mov ebp,esp)  or
    (55 89 E5 = push ebp; mov ebp,esp — AT&T-ish encoding).
    Returns the HIGHEST (closest) prolog VA at/below probe_va.
    """
    base = text_sec["va"]
    data = text_sec["data"]
    off  = probe_va - base
    start = max(0, off - look_back)
    best = None
    # Walk from (probe_va - look_back) up to probe_va, record every prolog hit.
    i = start
    while i <= off - 3:
        b0, b1, b2 = data[i], data[i+1], data[i+2]
        if b0 == 0x55 and ((b1 == 0x8B and b2 == 0xEC) or (b1 == 0x89 and b2 == 0xE5)):
            best = base + i
        i += 1
    return best

# ---- step 2: build xref index --------------------------------------------

def byte_scan_callers(text_sec, target_va):
    """Find E8-rel32 call sites whose destination is `target_va`, by scanning
    bytes. This avoids capstone linear-sweep sync loss when .text contains
    inline data or jump tables.

    Returns [{va, bytes, text}].
    Limitation: byte-scan can false-positive if the bytes `E8 ?? ?? ?? ??`
    happen to appear inside a non-call instruction or inline data. We filter
    by ensuring the preceding byte is NOT itself part of a 2+ byte opcode
    sequence that would consume our E8 (rare in practice for this check).
    """
    base = text_sec["va"]
    data = text_sec["data"]
    hits = []
    n = len(data)
    i = 0
    while i < n - 4:
        if data[i] == 0xE8:
            rel = int.from_bytes(data[i+1:i+5], "little", signed=True)
            dst = (base + i + 5 + rel) & 0xFFFFFFFF
            if dst == target_va:
                hits.append({
                    "va": base + i,
                    "bytes": data[i:i+5].hex(),
                    "text": f"call 0x{dst:x}",
                })
        i += 1
    return hits

def disasm_window(text_sec, start_va, size):
    """Disassemble a window starting at start_va for `size` bytes.
    Returns list of capstone Insn objects."""
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    off = start_va - text_sec["va"]
    data = text_sec["data"][off:off+size]
    return list(md.disasm(data, start_va))

# ---- step 3: classify each caller's pin-arg ------------------------------

def classify_caller(text_sec, call_va, sections, pin_fn_va, wrapper_entry):
    """At call_va is the CALL to wrapper. Disassemble a window BEFORE the
    call, walk PUSH instructions backward until we have 4 (so we can see
    arg3), or we hit another CALL. x86 is variable-length — to get clean
    boundaries we disassemble FORWARD from a candidate start and keep only
    insns whose end <= call_va. We try a few back-offsets and pick the one
    that lands cleanly on the call.
    """
    # Try back-offsets: linear sweep at (call_va - back) and see which
    # sweep passes through call_va as the terminating CALL.
    best = None
    for back in (0x40, 0x60, 0x80, 0xA0, 0xC0, 0x100, 0x140):
        start = call_va - back
        wins = disasm_window(text_sec, start, back + 8)
        # confirm the last instruction before any disasm gap ends at call_va
        ok = any(ins.address == call_va and ins.mnemonic == "call" for ins in wins)
        if ok:
            # trim to insns strictly before call_va
            trimmed = [ins for ins in wins if ins.address < call_va]
            if best is None or len(trimmed) > len(best):
                best = trimmed
    insns_window = best or []

    pushes = []
    hit_stop = False
    for ins in reversed(insns_window):
        m = ins.mnemonic
        if m == "call":
            hit_stop = True
            break
        if m == "push":
            pushes.append(ins)
            if len(pushes) >= 8:
                break
    idx_of_va = None  # kept for signature parity

    # cdecl: arg0 is pushed LAST (most-recent push = pushes[0]).
    # The wrapper's pin arg is its ARG2 ([ebp+0x10]) -> pushes[2].
    pin_push = pushes[2] if len(pushes) >= 3 else None

    # Derive the caller's actual arg-count from the stack-cleanup right
    # after the CALL: look for `add esp, N` within 8 bytes after call_va.
    cleanup_insns = disasm_window(text_sec, call_va, 16)
    stack_cleanup_bytes = None
    arg_count_from_cleanup = None
    for ins in cleanup_insns:
        if ins.address <= call_va:
            continue
        if ins.mnemonic == "add" and ins.op_str.startswith("esp,"):
            try:
                imm = int(ins.op_str.split(",")[1].strip(), 0)
                arg_count_from_cleanup = imm // 4
                stack_cleanup_bytes = ins.bytes.hex()
            except Exception:
                pass
            break
        # stdcall / __fastcall wrapper would have NO cleanup — then first
        # non-cleanup insn tells us: break.
        if ins.mnemonic not in ("nop",):
            break

    classification = {
        "pushes_collected": len(pushes),
        "stopped_on_prior_call": hit_stop,
        "arg_count_from_cleanup": arg_count_from_cleanup,
        "stack_cleanup_bytes": stack_cleanup_bytes,
        "pin_arg_index": 2,
        "pin_arg_present": pin_push is not None,
    }

    if pin_push is None:
        classification["kind"] = "indeterminate"
        classification["reason"] = f"only {len(pushes)} pushes found before CALL; need 3"
        return classification, pushes

    op_str = pin_push.op_str
    classification["pin_push_va"] = pin_push.address
    classification["pin_push_bytes"] = pin_push.bytes.hex()
    classification["pin_push_text"] = f"push {op_str}"
    # keep legacy field name for continuity in the summary printer
    classification["arg3_text"] = classification["pin_push_text"]

    # Decide kind.
    op = pin_push.operands[0]
    if op.type == 2:  # immediate -> literal
        imm = op.imm & 0xFFFFFFFF
        s = sec_for_va(sections, imm)
        if s and s["name"] in (".rdata", ".data"):
            raw = read_va(sections, imm, 64)
            classification["kind"] = "literal"
            classification["literal_va"] = imm
            classification["literal_section"] = s["name"]
            classification["literal_hex_48"] = raw[:48].hex()
            # printable rendering
            printable = "".join(chr(b) if 32 <= b < 127 else "." for b in raw[:48])
            classification["literal_printable_48"] = printable
            # pin heuristics
            txt = raw.split(b"\x00", 1)[0]
            looks_pin = False
            if b"sha256//" in raw[:48]:
                looks_pin = True
                classification["pin_format"] = "sha256//<base64> HPKP-style"
            elif raw[:2] == b"\x30\x82" or raw[:2] == b"\x30\x81":
                # DER SEQUENCE
                looks_pin = True
                classification["pin_format"] = "DER-encoded (likely SubjectPublicKeyInfo)"
            elif raw.startswith(b"-----BEGIN"):
                looks_pin = True
                classification["pin_format"] = "PEM-encoded"
            classification["looks_like_pin"] = looks_pin
            classification["literal_cstr_prefix"] = txt[:48].decode("latin-1", errors="replace")
        else:
            classification["kind"] = "literal_nondata"
            classification["literal_va"] = imm
            classification["literal_section"] = s["name"] if s else "<unmapped>"
    elif op.type == 3:  # memory
        # Could be [ebp+X] (stack arg / local) or [absolute] (global).
        disp = op.mem.disp
        base_reg = pin_push.reg_name(op.mem.base) if op.mem.base else None
        idx_reg  = pin_push.reg_name(op.mem.index) if op.mem.index else None
        classification["kind"] = "memory"
        classification["mem_base"] = base_reg
        classification["mem_index"] = idx_reg
        classification["mem_disp"] = hex(disp & 0xFFFFFFFF)
        if base_reg in ("ebp", "esp") and idx_reg is None:
            classification["kind"] = "stack-local"
            # Check if any instruction in this function writes to the same slot
            # — mirror of passive OSINT sweep analysis but too costly to do globally here;
            # we flag it for human follow-up.
            classification["stack_slot"] = f"[{base_reg}{'+' if disp>=0 else ''}{hex(disp)}]"
        elif base_reg is None and idx_reg is None:
            # absolute [disp]
            classification["kind"] = "global"
            classification["global_va"] = hex(disp & 0xFFFFFFFF)
    elif op.type == 1:  # register
        classification["kind"] = "register-passed"
        classification["register"] = pin_push.reg_name(op.reg)
        # Scan the prior instructions for the last writer of `register`
        # (the push's source), so we can trace back further.
        reg = classification["register"]
        writers = []
        for prev in reversed(insns_window):
            if prev.address >= pin_push.address:
                continue
            # cheap writer heuristic: insn mnemonic that produces into reg
            # either as first operand (mov/lea/xor/or/and/add/sub/cmovcc/pop)
            # or an implicit write (not covered here).
            if prev.mnemonic in ("mov", "lea", "pop", "xor", "or", "and",
                                 "add", "sub", "cmovne", "cmove", "cmovs",
                                 "cmovns", "cmovz", "cmovnz") and \
               prev.op_str.startswith(reg + ","):
                writers.append({
                    "va": hex(prev.address),
                    "bytes": prev.bytes.hex(),
                    "text": f"{prev.mnemonic} {prev.op_str}",
                })
                if len(writers) >= 4:
                    break
        classification["recent_register_writers"] = writers

        # Look for a prior CALL within the window — alt source
        for prev in reversed(insns_window):
            if prev.address >= pin_push.address:
                continue
            if prev.mnemonic == "call":
                classification["prior_call_va"] = prev.address
                classification["prior_call_text"] = f"call {prev.op_str}"
                break
    else:
        classification["kind"] = "unknown-operand-type"

    return classification, pushes

# ---- main ----------------------------------------------------------------

def main():
    import os
    import sys
    # Optional path argument (or FORTNITE_SETUP_EXE env var). The
    # default BIN above is a path from the original author's capture
    # tree and will not exist on other machines.
    bin_path = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("FORTNITE_SETUP_EXE", BIN)
    if not os.path.exists(bin_path):
        print(f"[FATAL] binary not found: {bin_path}")
        print("        pass the path: python setup_wrapper_callers.py <path-to-EasyAntiCheat_EOS_Setup.exe>")
        print("        or set FORTNITE_SETUP_EXE.")
        return 2
    pe, image_base, sections = load_pe(bin_path)
    text = get_text(sections)
    assert text is not None, ".text not found"

    # 1. Find wrapper entry by scanning backward from the known CALL at 0x43f885.
    wrapper_entry = find_function_entry(text, KNOWN_WRAPPER_CALL_VA, look_back=0x4000)
    # Also record bytes of prolog for evidence.
    prolog_bytes = read_va(sections, wrapper_entry, 4).hex() if wrapper_entry else None

    # 2. Find callers by byte-scan (robust to disasm sync loss).
    callers = byte_scan_callers(text, wrapper_entry)

    # Sanity-check: confirm the known CALL at 0x43f885 goes to pin_fn_va.
    # Byte pattern: E8 rel32 with (0x43f885 + 5 + rel32) == 0x42a900.
    off = KNOWN_WRAPPER_CALL_VA - text["va"]
    b = text["data"][off:off+5]
    wrapper_calls_pinfn = False
    if len(b) == 5 and b[0] == 0xE8:
        rel = int.from_bytes(b[1:5], "little", signed=True)
        dst = (KNOWN_WRAPPER_CALL_VA + 5 + rel) & 0xFFFFFFFF
        wrapper_calls_pinfn = (dst == PIN_FN_VA)

    # 3. Classify each caller.
    caller_details = []
    for c in callers:
        cls, pushes = classify_caller(text, c["va"], sections, PIN_FN_VA, wrapper_entry)
        caller_details.append({
            **c,
            "va_hex": hex(c["va"]),
            "classification": cls,
            "push_window": [
                {"va": hex(p.address), "bytes": p.bytes.hex(),
                 "text": f"{p.mnemonic} {p.op_str}"}
                for p in pushes[:8]
            ],
        })

    # 4b. Look for ANY write to the candidate struct-fields ([reg+0x9c0] /
    # [reg+0x9c4]) across .text — if nothing writes them, the pin pointer
    # is guaranteed to stay NULL at runtime and the pin wrapper is never
    # invoked (because of the `test eax, eax; je` gate at 0x440b9d).
    #
    # Byte-scan heuristic: look at every 4-byte window and check if it
    # equals 0xc0 0x09 0x00 0x00 or 0xc4 0x09 0x00 0x00 — a disp32 of
    # 0x000009c0 or 0x000009c4. Then capstone-disasm backwards 6 bytes
    # to see the full instruction and keep only MOV/STOS/XCHG/etc. writes
    # with that disp as the dest (i.e. the first operand is memory).
    md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
    tdata = text["data"]; tbase = text["va"]
    disp_candidates = [0x9c0, 0x9c4]
    field_writes = {hex(d): [] for d in disp_candidates}
    field_reads  = {hex(d): [] for d in disp_candidates}

    def encode_disp(d):
        return d.to_bytes(4, "little")

    for d in disp_candidates:
        needle = encode_disp(d)
        start = 0
        while True:
            i = tdata.find(needle, start)
            if i < 0:
                break
            start = i + 1
            # Try decoding 1..6 bytes backward from i.
            for k in range(1, 7):
                decode_from = i - k
                if decode_from < 0:
                    continue
                insns_here = list(md.disasm(tdata[decode_from:decode_from+16], tbase + decode_from))
                if not insns_here:
                    continue
                first = insns_here[0]
                # Must consume exactly to or past (i+4): the disp must be inside the first instruction
                if first.address + first.size < i + 4 + tbase - tbase:
                    continue
                # Only accept if the instruction is a mem operand with
                # that disp (the first mem operand's displacement must match d)
                if hex(d) not in first.op_str.replace("0x0", "0x"):
                    # Skip quick — but the disp may be rendered as 0x9c0 or 0x9C0
                    continue
                m = first.mnemonic
                opstr = first.op_str
                # Split first operand vs rest
                try:
                    dest, rest = opstr.split(",", 1)
                except ValueError:
                    dest, rest = opstr, ""
                dest = dest.strip()
                rest = rest.strip()
                disp_hex = f"0x{d:x}"
                dest_is_field = dest.startswith("dword ptr [") and disp_hex in dest
                src_is_field  = ("ptr [" in rest and disp_hex in rest) or \
                                 (f"+ {disp_hex}" in opstr and not dest_is_field)
                # Writes: dest operand is a memory reference WITH disp == d
                if dest_is_field and m in ("mov", "and", "or", "xor", "add",
                                           "sub", "stos", "lea"):
                    field_writes[hex(d)].append({
                        "va": hex(first.address),
                        "bytes": first.bytes.hex(),
                        "text": f"{m} {opstr}",
                    })
                # Reads: source operand references [...+disp]
                elif src_is_field:
                    field_reads[hex(d)].append({
                        "va": hex(first.address),
                        "bytes": first.bytes.hex(),
                        "text": f"{m} {opstr}",
                    })
                break  # stop trying different back-offsets once one decoded cleanly
    # dedupe
    for d in disp_candidates:
        seen = set()
        uniq = []
        for e in field_writes[hex(d)]:
            if e["va"] in seen: continue
            seen.add(e["va"]); uniq.append(e)
        field_writes[hex(d)] = uniq
        seen = set(); uniq = []
        for e in field_reads[hex(d)]:
            if e["va"] in seen: continue
            seen.add(e["va"]); uniq.append(e)
        field_reads[hex(d)] = uniq

    # 4. Byte evidence at 0x43f7ac, 0x43f87e, 0x43f885 via a local window.
    ev = {}
    for va, label in [(0x43f7ac, "slot_write"), (0x43f87e, "pin_arg_push"),
                      (KNOWN_WRAPPER_CALL_VA, "wrapper_call")]:
        win = disasm_window(text, va, 8)
        if win:
            ins = win[0]
            if ins.address == va:
                ev[label] = {
                    "va": hex(va),
                    "bytes": ins.bytes.hex(),
                    "text": f"{ins.mnemonic} {ins.op_str}",
                }

    result = {
        "binary": BIN,
        "image_base": hex(image_base),
        "text_section": {"va": hex(text["va"]), "vsize": hex(text["vsize"])},
        "anchors": {
            "pin_fn_va": hex(PIN_FN_VA),
            "known_wrapper_call_va": hex(KNOWN_WRAPPER_CALL_VA),
        },
        "wrapper_entry_va": hex(wrapper_entry) if wrapper_entry else None,
        "wrapper_entry_prolog_bytes": prolog_bytes,
        "wrapper_calls_pin_fn_confirmed": wrapper_calls_pinfn,
        "caller_count": len(callers),
        "callers": caller_details,
        "byte_evidence_at_known_sites": ev,
        "struct_field_scan": {
            "note": "Writes/reads of [reg+0x9c0] and [reg+0x9c4] across .text."
                    " The caller 0x440ba2 loads the pin pointer from one of"
                    " these fields of struct [ebp-0x12c], guarded by"
                    " `test eax, eax; je 0x440bde`. If NO writer stores a"
                    " non-NULL pointer, the pin wrapper is unreachable at"
                    " runtime.",
            "writes": field_writes,
            "reads":  field_reads,
        },
    }

    os.makedirs(os.path.dirname(OUT_JSON), exist_ok=True)
    with open(OUT_JSON, "w") as f:
        json.dump(result, f, indent=2)

    # Also stdout summary.
    print(f"wrapper_entry = {hex(wrapper_entry) if wrapper_entry else None}  prolog={prolog_bytes}")
    print(f"wrapper->pin_fn confirmed at 0x43f885: {wrapper_calls_pinfn}")
    print(f"caller_count = {len(callers)}")
    for c in caller_details:
        cls = c["classification"]
        print(f"  CALLER {hex(c['va'])}  kind={cls.get('kind')}  arg3_text={cls.get('arg3_text')!r}")
        if cls.get("kind") == "literal":
            print(f"    literal_va={hex(cls['literal_va'])} section={cls['literal_section']}")
            print(f"    hex48={cls['literal_hex_48']}")
            print(f"    txt48={cls['literal_printable_48']!r}")
            print(f"    looks_like_pin={cls.get('looks_like_pin')} format={cls.get('pin_format')}")

    return result

if __name__ == "__main__":
    import sys
    rc = main()
    sys.exit(rc if isinstance(rc, int) else 0)
