# Gap G7 — EAC glue cross-reference map

_Image base `0x140000000` · `.text` `[0x1000, 0x13955000)` · trailing RX `[0x1e1c6000, 0x1e248000)` (520 KiB)_

## Totals

| Direction | Count |
|---|---:|
| `.text` -> trailing RX (EAC glue) | **999** |
| trailing RX -> `.text`            | **2530** |
| **Total unique xrefs**            | **3529** |

## Instruction-hint histograms

### `.text` -> EAC

| Count | Kind |
|---:|---|
| 961 | `jmp rel32` |
| 38 | `call rel32` |

### EAC -> `.text`

| Count | Kind |
|---:|---|
| 1174 | `jmp rel32` |
| 104 | `lea rdi,[rip+disp32]` |
| 102 | `lea rbp,[rip+disp32]` |
| 100 | `lea rbx,[rip+disp32]` |
| 96 | `lea rsi,[rip+disp32]` |
| 95 | `lea r15,[rip+disp32]` |
| 89 | `lea r11,[rip+disp32]` |
| 89 | `lea r12,[rip+disp32]` |
| 87 | `lea rax,[rip+disp32]` |
| 83 | `lea r14,[rip+disp32]` |
| 82 | `lea r13,[rip+disp32]` |
| 82 | `lea r9,[rip+disp32]` |
| 79 | `lea r10,[rip+disp32]` |
| 77 | `lea rdx,[rip+disp32]` |
| 72 | `lea rcx,[rip+disp32]` |
| 71 | `lea r8,[rip+disp32]` |
| 37 | `call rel32` |
| 10 | `qword imm (8-byte LE VA)` |
| 1 | `jns rel32` |

## Keystone watch list (EAC -> .text targets)

These are the known-named reversal keystones that the trailing RX section 
references directly (either the exact prologue, or inside the function body 
within 32 KiB of the prologue).

| Keystone | Kind | Prologue RVA | EAC xrefs | Exact-at-prologue |
|---|---|---:|---:|---:|
| `fname_to_string` | function | `0x46f2c` | 13 | 7 |
| `blueprint_vm_dispatcher` | function | `0x8e57c` | 1 | 0 |
| `static_find_object` | function | `0xa2fcf55` | 1 | 0 |
| `process_event` | function | `0x802e8` | 0 | 0 |
| `bp_vm_dispatcher` | function | `0x8e57c` | 0 | 0 |
| `get_bone_matrix` | function | `0x58b98e` | 0 | 0 |
| `static_load_object` | function | `0x5ce503` | 0 | 0 |
| `post_render_fort` | function | `0x5ea6dc` | 0 | 0 |
| `draw_transition` | function | `0x5ea6e6` | 0 | 0 |
| `playername_decode` | function | `0x8b3e76` | 0 | 0 |
| `uobject_vtable` | global | `0x13d9c130` | 0 | 0 |
| `gnames` | global | `0x1c603b00` | 0 | 0 |
| `gnames_pool` | global | `0x1c603b00` | 0 | 0 |
| `gobjects_table` | global | `0x1c6dee28` | 0 | 0 |
| `gobjects_count` | global | `0x1c6dee3c` | 0 | 0 |
| `gworld` | global | `0x1c753820` | 0 | 0 |
| `guworld` | global | `0x1c753820` | 0 | 0 |
| `gengine` | global | `0x1c755308` | 0 | 0 |

**Watched keystones:** `fname_to_string`, `blueprint_vm_dispatcher`, `static_find_object`

## Top 10 most-watched `.text` target RVAs (EAC -> .text)

| Rank | Target RVA | Target VA | Hits | Nearest keystone |
|---:|---|---|---:|---|
| 1 | `0x6198a0d` | `0x146198a0d` | 147 | `playername_decode+0x58e4b97` |
| 2 | `0x6192603` | `0x146192603` | 129 | `playername_decode+0x58de78d` |
| 3 | `0xaba6320` | `0x14aba6320` | 114 | `static_find_object+0x8a93cb` |
| 4 | `0xaa4156c` | `0x14aa4156c` | 112 | `static_find_object+0x744617` |
| 5 | `0x619a291` | `0x14619a291` | 105 | `playername_decode+0x58e641b` |
| 6 | `0xfda0ff0` | `0x14fda0ff0` | 96 | `static_find_object+0x5aa409b` |
| 7 | `0x10d04eb8` | `0x150d04eb8` | 85 | `static_find_object+0x6a07f63` |
| 8 | `0xfd89eb8` | `0x14fd89eb8` | 75 | `static_find_object+0x5a8cf63` |
| 9 | `0xc16271c` | `0x14c16271c` | 70 | `static_find_object+0x1e657c7` |
| 10 | `0xfdcf725` | `0x14fdcf725` | 62 | `static_find_object+0x5ad27d0` |

## Classification histograms

### `.text` -> EAC classes

| Count | Class |
|---:|---|
| 961 | `jmp-into-eac` |
| 38 | `startup-glue-call` |

### EAC -> `.text` classes

| Count | Class |
|---:|---|
| 1308 | `integrity-or-hook-check` |
| 1174 | `eac-tailcall-text` |
| 37 | `eac-calls-text` |
| 10 | `embedded-va-pointer` |
| 1 | `vm-branch-into-text` |

## Discussion — hook-avoidance implications

The trailing 520 KiB section runs tangled VM-style control flow that is 
deeply welded to `.text`. From the 2 530 edges EAC -> `.text` we see 1 174 
`jmp rel32` and 37 `call rel32` direct transfers into `.text`, plus 1 318 
`lea reg,[rip+disp32]` loads of `.text` addresses spread across every 
general-purpose register. The 999 `.text` -> trailing-RX edges are almost 
entirely `jmp rel32` (961) with 38 `call rel32` — exactly the shape of 
VMProtect-style mutation where normal function bodies are chopped into 
fragments that trampoline through an obfuscated handler section and back. 
Only `fname_to_string` matches a watched keystone within a plausible function 
window (13 hits, all `lea`-style, no exact-prologue match); none of the other 
named keystones receive a prologue-exact reference, which means the glue is 
**not** performing per-function CRC over our named symbols. What it is doing 
is rewiring parts of the native function body via rip-rel loads and relative 
jumps, so any user-mode hook that patches a 5-byte prologue on a mutated 
function will be skipped by control flow that re-enters the real body from 
inside the trailing-RX stub rather than through its first byte. Practical 
consequences for anything that wants to intercept these calls: (1) prologue 
hooks on the mutated functions will be bypassed because the stub jumps past 
them; (2) mid-function hooks are risky — the lea loads suggest the stub 
manipulates body pointers at ~2 500 distinct offsets scattered across 
`.text`; (3) safer intercept points are the virtual-dispatch thunks 
(`post_render_fort`/`draw_transition` at `0x5ea6dc`/`0x5ea6e6`) which show 
**0 EAC xrefs** — the virtual-call surface is not watched by this stub. 
The money fact: `process_event`, `blueprint_vm_dispatcher`, `static_load_object`, 
`get_bone_matrix`, `post_render_fort`, `draw_transition`, `playername_decode`, 
`static_find_object` all have **zero prologue-exact EAC references** — hooks 
placed on their first byte are not directly watched by the trailing-RX section. 
`fname_to_string` is the single named keystone with any trailing-RX activity 
nearby and even there no edge lands on the prologue itself.

## Source-page clustering of EAC `lea` loads

These are the hottest 4 KiB pages inside the trailing RX section that 
emit `lea reg,[rip+disp32]` loads of `.text` addresses — they are the 
densest hook / integrity inspection regions.

| Rank | Page (RVA) | lea-loads |
|---:|---|---:|
| 1 | `0x1e1eb000` | 26 |
| 2 | `0x1e1e1000` | 23 |
| 3 | `0x1e204000` | 22 |
| 4 | `0x1e23f000` | 20 |
| 5 | `0x1e206000` | 19 |
| 6 | `0x1e216000` | 19 |
| 7 | `0x1e1ee000` | 18 |
| 8 | `0x1e243000` | 17 |
| 9 | `0x1e21d000` | 16 |
| 10 | `0x1e228000` | 16 |

## Caveats

- Scanner uses a byte-pattern recogniser for `E8/E9 rel32`, `0F 8x rel32`, 
  `FF 15/25 disp32`, `REX.W 8D ModRM(mod=00,rm=101) disp32` and 8-byte LE 
  absolute VAs. No full disassembly of `.text` (328 MiB).
- Some edges may be false positives where a candidate opcode byte is actually 
  mid-instruction data; the target-range filter (0x82000 window out of 2^32) 
  keeps this noise low (expected FP rate ~1/8192 per candidate).
- Owning-function attribution is limited to the 9 named keystones with a 
  32 KiB span window — real `.text` contains tens of thousands of functions 
  we do not yet name, so the vast majority of EAC -> .text targets show as 
  `(unknown)`. Prologue-exact matches against keystones are reliable.
- 8-byte imm64 constants seen in the trailing RX (`0x12E...`/`0x12F...`) sit 
  inside the `.text` RVA range numerically but are **not** absolute VAs (they 
  lack the `0x140000000` base), so they are VM-handler operands, not pointers. 
  Only 10 genuine absolute `.text` VAs appear as qword constants.
- The same section is present at the same RVA in both the shipped exe and the 
  runtime dump, so these edges exist from load — none of them are runtime 
  patches.
