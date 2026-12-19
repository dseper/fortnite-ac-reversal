# `stackspoof_pool` — .pdata stack-spoof frame-pool census (44.10)

> **Status: runnable, verified against the Dec 17 `44.10.exe` dump.**
> Independently re-derives the frame pool behind doc 66 §3's
> stack-spoofed `ProcessEvent` trampoline from the raw PE.

## What it proves

Doc 66 §3 records a working 80-frame synthetic caller chain built
from real return addresses in simple-unwind functions, with
independent reproduction listed as an open item. This scanner
reproduces the *pool* half of that claim:

```
[+] 801003 RUNTIME_FUNCTION entries
[+] simple-unwind eligible functions (delta in {0x28,0x38,0x48,0x58}): 136834
[+] return sites after real E8 calls in eligible functions: 286290
[+] G0 candidates (`jmp rbx` in eligible function): 6
[+] assembled 80-frame chain: frame0 (G0) = 0x3242820, frames 1..79 in-exe = True
```

Eligibility mirrors doc 66 §3 exactly: `UNWIND_INFO` flags == 0, every
unwind code is `PUSH_NONVOL`/`ALLOC_SMALL` (no frame pointer, no
saved-register spills, no large allocs), stack delta in
`{0x28,0x38,0x48,0x58}` with `delta % 16 == 8` so every chain slot
keeps `RSP ≡ 8 (mod 16)` at the call boundary. Return sites are taken
after real `call rel32` instructions found by disassembly (Capstone;
byte-scan fallback included). G0 = an in-function `jmp rbx` whose
function passes the same filter — exactly 6 exist in the 44.10 image.

## What it does not prove

The chain is assembled, not executed. Runtime validation (the
`RtlVirtualUnwind` walk against a live thread stack inside the game,
doc 66 §3's original check) remains the loader-side open item. This
PoC closes the "does such a pool even exist on 44.10" half.

## Usage

```
pip install capstone
python pool_scan.py [path-to-FortniteClient-Win64-Shipping.exe]
```

## Companion docs

- [`docs/66_internal_observations_44_10.md`](../../docs/66_internal_observations_44_10.md) §3 — the observed trampoline this census reproduces the pool for.
- [`docs/59_cheat_architectures.md`](../../docs/59_cheat_architectures.md) Part 2.5 — call-chain/frame-counting detection requirements.
