# Setup.exe TLS pin wrapper — caller trace

Target: `EasyAntiCheat_EOS_Setup.exe` (PE32, ImageBase 0x400000)
Binary: `./dynamic_capture\collected\b8f03456397d455a63ac36593acc5463fe99287b4088a141b3cb59be54c901f6\EasyAntiCheat_EOS_Setup.exe`
Analyzer: `./pocs\tls_pin\setup_wrapper_callers.py`
JSON:  `./scratchpad/setup_wrapper_callers.json`

## Anchors (byte-verified)

| site                         | VA         | bytes             | decode                              |
|------------------------------|------------|-------------------|-------------------------------------|
| Curl_pin_peer_pubkey         | 0x42a900   | —                 | prior anchor                        |
| wrapper function entry       | **0x43f790** | `55 8b ec 81`   | `push ebp; mov ebp, esp; sub esp, 0x200` |
| wrapper -> pin_fn CALL       | 0x43f885   | `e8 76 b0 fe ff` | `call 0x42a900`                     |
| pin-slot WRITE (`[ebp-0x110]`) | 0x43f7ac | `89 85 f0 fe ff ff` | `mov [ebp-0x110], eax`           |
| pin-arg PUSH                 | 0x43f87e   | `ff b5 f0 fe ff ff` | `push dword ptr [ebp-0x110]`     |

The wrapper is a 3-arg cdecl (caller cleanup is `add esp, 0xc`), so `[ebp+0x10]` is **arg2**, not arg3. Arg2 is the pin-pointer argument.

## Callers

**Exactly one direct caller** of 0x43f790 in `.text`. Byte-scan of `E8 rel32` across all 0x401000..0x4a39ca found exactly one site targeting the wrapper:

```
0x440ba2  e8 e9 eb ff ff   call 0x43f790
```

### Caller 0x440ba2 pin-arg source

Push window (last three pushes before the CALL, cdecl right-to-left):

```
0x440b9f   50             push eax      ; -> arg2  (pin pointer)
0x440ba0   56             push esi      ; -> arg1
0x440ba1   57             push edi      ; -> arg0  (this/context)
0x440ba2   e8 e9 eb ff ff call 0x43f790
0x440ba7   83 c4 0c       add esp, 0xc  ; cleans 3 args  => wrapper is 3-arg cdecl
```

Trace of `eax` (= the pin pointer) over the preceding ~30 bytes:

```
0x440b61  cmp dword ptr [edi + 0x424], -1      ; selector
0x440b68  mov eax, 0x480
0x440b6d  mov ecx, 0x490
0x440b72  cmovne eax, ecx                      ; pick 0x480 or 0x490 (unused offset)
0x440b75  cmp dword ptr [eax + edi], 2         ; another selector
0x440b79  je  0x440b89                         ; branch A
0x440b7b  mov eax, dword ptr [ebp - 0x12c]     ; branch B: load ctx
0x440b81  mov eax, dword ptr [eax + 0x9c4]     ; branch B: pin ptr from +0x9c4
0x440b87  jmp 0x440b95
0x440b89  mov eax, dword ptr [ebp - 0x12c]     ; branch A: load ctx
0x440b8f  mov eax, dword ptr [eax + 0x9c0]     ; branch A: pin ptr from +0x9c0
0x440b95  mov esi, dword ptr [ebp - 0x138]
0x440b9b  test eax, eax
0x440b9d  je  0x440bde                         ; **skip call if ptr is NULL**
```

Classification: **register-passed, from a struct field dereference.** The pin pointer is `ctx->field_0x9c0` or `ctx->field_0x9c4` depending on `cmp dword ptr [eax+edi], 2`. It is **not** a literal `.rdata` address, so no embedded pin bytes to recover.

## Struct-field writer scan — the dead-code proof

Byte-scan of `.text` for every instruction whose destination memory operand is `[reg + 0x9c0]` or `[reg + 0x9c4]` (disp > 0x7f forces disp32 encoding, so a direct `mov [reg+disp], ...` is the only encoding; the scan is complete for direct stores):

| field       | writes | reads |
|-------------|-------:|------:|
| `[reg+0x9c0]` | **0** | 2 (`0x43622e`, `0x440b8f`)  |
| `[reg+0x9c4]` | **0** | 2 (`0x43623a`, `0x440b81`)  |

Zero writers anywhere in `.text`. Both pin-pointer fields are only ever read. On a heap-allocated/zero-initialized struct they stay NULL for the entire process lifetime, so:

```
0x440b9b  test eax, eax     ; eax == 0
0x440b9d  je  0x440bde      ; ALWAYS taken
```

→ **The wrapper 0x43f790 is never invoked at runtime.** Curl_pin_peer_pubkey never runs. Same functional outcome as service.exe's `[ebp-0x110]`-with-zero-writes pattern — Setup.exe just reaches the dead state through a struct-field gate rather than a dead stack slot.

Caveats on the scan:
- Missed only if a non-direct writer initialises either field: `rep stosd` block init (writes zero, keeps it NULL — doesn't change the conclusion), a `memcpy`/`memset` through a runtime function pointer that stages the pin pointer, or a loader reloc. None are visible via static disasm here.
- Both fields live well past typical struct sizes (0x9c0 = 2496 bytes in). The reader at 0x43622e/0x43623a references them off `ebx`, suggesting the same struct type is handled by two code paths — both only read.

## Conclusion (byte-confidence)

1. Setup.exe embeds the CA-pinning plumbing (`Curl_pin_peer_pubkey` + a 3-arg wrapper at 0x43f790) but **does not populate the pin pointer in either of its two candidate struct slots**.
2. The one caller is gated by `test eax, eax; je`, and because no instruction writes to `+0x9c0` or `+0x9c4` anywhere in `.text`, that branch is unconditionally taken.
3. **Setup.exe's TLS public-key pin is dead code.** Matches the service.exe finding (passive OSINT sweep). No literal pin bytes to extract because none are embedded.
