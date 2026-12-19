# `fn4410_keystones` — 44.10 keystone signature verifier

> **Status: runnable, stdlib-only.** Verifies the 14 AOB keystone
> signatures in [`corpus/fortnite_side/44.10_CL-61568780/signatures.hpp`](../../corpus/fortnite_side/44.10_CL-61568780/signatures.hpp)
> against a real `FortniteClient-Win64-Shipping.exe` (CL-61568780)
> image. Each pattern is scanned; a keystone is **VERIFIED** only when
> it hits exactly once, at the RVA recorded when the pattern was mined.

## Why this exists

`signatures.hpp` carries the patterns *and* the expected RVAs, but a
pattern file alone proves nothing — patterns can be stale, mistyped,
or hit multiple sites. This harness turns the file into a checkable
claim: run it against the dump and every keystone reports one of

| Result | Meaning |
|---|---|
| `VERIFIED` | exactly one hit, at the recorded RVA |
| `AMBIGUOUS` | recorded RVA hits, but the pattern also matches elsewhere — lengthen the pattern |
| `DRIFT` | pattern hits, but not at the recorded RVA — binary moved; update `rva_at_build` |
| `NO HIT` | pattern broken, or wrong image |

Exit code is `0` only when all 14 verify, so it drops into a
re-verification workflow after every client patch: rebuild the dump,
run the scan, fix whichever keystones rotated.

The parser also cross-checks each entry's three redundant fields
(pattern tokens, mask string, stated length) and fails loudly if they
disagree — pattern/mask drift is exactly the transcription error this
harness exists to catch.

## Usage

```
python scan_keystones.py [path-to-FortniteClient-Win64-Shipping.exe]
```

Path resolution: argv → `FORTNITE_EXE` env var → script directory →
`corpus/fortnite_side/44.10_CL-61568780/`. No third-party deps.

## Keystones covered

9 function prologues (`process_event` `0x802E8`,
`static_find_object` `0xA2FCF55`, `static_load_object`, `fname_to_string`,
`get_bone_matrix`, `post_render`, `draw_transition` `0x5EA6E6`,
`blueprint_vm_dispatcher`, `playername_decode`) and 5 RIP-relative
global references (`gobjects_table`, `gnames`, `gworld`, `gengine`,
`uobject_vtable`). For the globals the pattern matches the
*referencing instruction*; the scanner resolves its disp32 in
`REX.W 8B/8D /r` (mod=00, r/m=101) form — target = insn RVA + 7 +
disp — and verifies against the global's recorded RVA.

**Verified 2026-12-19** against the Dec 17 `44.10.exe` dump: all 14
keystones report `VERIFIED`, exit 0 (globals resolved from their xref
sites, e.g. `gobjects_table` via xref `0x123DC` → global `0x1C6DEE28`).

## Companion docs

- [`docs/65_fortnite_44_10_client_surface.md`](../../docs/65_fortnite_44_10_client_surface.md) §6 — keystone RVA table and glue-section xref analysis behind these patterns.
- [`docs/66_internal_observations_44_10.md`](../../docs/66_internal_observations_44_10.md) §3 — the `process_event` trampoline this verifier anchors.
