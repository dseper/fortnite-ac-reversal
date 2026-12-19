# `glue_xref` — glue-section xref census (44.10)

> **Status: runnable, verified against the Dec 17 `44.10.exe` dump.**
> Byte-checks doc 65 §2's claims about the unnamed trailing RX glue
> section (`0x1E1C6000`, 520 KB).

## What it found

```
[+] 1 .pdata function(s) inside glue section (sweeping whole section, skipdata resync)
[+] outgoing references from glue section: 3692 (1342 distinct targets)
    process_event       refs=0   <- doc 65 claim: ZERO  ✔
    fname_to_string     refs=7   <- only active keystone  ✔
    (all other 12 keystones) refs=0  ✔
```

Doc 65's full-disassembly pass counted 3,529 xrefs; this independent
skipdata sweep counts 3,692 — same order, small method delta
(desync/resync behaviour on mutated bodies), same conclusion: the
glue section talks to ~1.3k distinct targets but **never to
`ProcessEvent`**, and `FName::ToString` is the only keystone with
in-window glue activity. That matches doc 65 §2 ("keystones with zero
glue references …") and §6's watch-list note exactly.

Structural fact worth knowing: the entire glue section is **one**
`.pdata` function (`0x1E1C6000..0x1E247200`) — mutated bodies rewired
so control re-enters past the checks, not thousands of small
functions. Any tooling that assumes per-function boundaries inside
the glue section will misread it.

## Method / limits

Linear sweep with Capstone skipdata resync over the section's raw
bytes; outgoing `call/jmp rel32` and RIP-relative operands that land
outside the section are counted. Mutated-byte regions desync and
resync heuristically — counts are ±few percent, keystone-zero results
are exact. To rebuild an exact census, drive the sweep from known
entry points (recursive descent) instead.

## Usage

```
pip install capstone
python glue_census.py [path-to-FortniteClient-Win64-Shipping.exe]
```

## Companion docs

- [`docs/65_fortnite_44_10_client_surface.md`](../../docs/65_fortnite_44_10_client_surface.md) §2/§6 — glue-section xref claims under test.
- [`pocs/fn4410_keystones/`](../fn4410_keystones/) — the 14 keystone RVAs counted here.
