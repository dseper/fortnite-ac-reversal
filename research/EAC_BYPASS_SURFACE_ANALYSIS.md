---
title: EAC Detection-Surface Weakness & Research-Angle Analysis
subtitle: >
  Statically-observable brittle points in the EasyAntiCheat (EOS/Fortnite,
  Nov 2026 shipped build) client set, paired with the layers that cover
  them.
date: 2026-12-07
scope: >
  For each surface: (a) the byte-anchored observation, (b) the compensating
  layer, (c) what a researcher with a local copy of the client can observe,
  and (d) what the observation does not yield. Snapshot 2026-12-07; partly
  stale after the next EAC module push.
sources:
  - FORTNITE_EAC_COMPLETE.md                 (master dossier, b.dll section cited for hash-dispatch mechanism)
  - TLS_PIN_HARNESS.md                       (§A byte-anchor harness for the dead pin in service.exe)
  - ADLL_NAMEDOBJ_INVENTORY.md               (§C byte+emu for the multiplicative-hash decoder and r11 seed)
  - BAN_PIPELINE_WALKTHROUGH.md              (end-to-end detection pipeline; referenced, not duplicated)
  - HANDBOOK_INVENTORY_FACTSHEET.md          (binary inventory; §H quotes the entries)
---

# EAC Detection-Surface Weakness & Research-Angle Analysis

## Overview

The other dossiers in this folder catalogue **what EAC is**: a 46 MB
kernel driver, a 24 MB hash-dispatch worker DLL, a 36 MB packed preflight
with an 82 MB unpacked runtime, a 1 MB service EXE, and the backend
constellation (`modules-cdn.*`, `datarouter.*`, `api.easyanticheat.net`,
`scout.*`, `hydra.*`, `gossip.*`).

That catalogue is observational. It does **not** answer a narrower
question: **where in that mass is the detection surface thin by
construction in the shipping binaries on disk?**

"Thin" here means one of four things:

1. The code path **exists but never fires** (dead code, pointer argument
   provably zero at every reachable call site — §A).
2. The code path **is static but depends on one runtime fact not
   recoverable without execution** (§C).
3. The code path **is table-driven**, so it moves when the table moves,
   and the dispatch surface is an inherent indirection target (§D).
4. **No usermode code path exists at all** inside a plausible attack
   surface — not because EAC "chose not to cover it" but because the
   usermode worker is not architecturally positioned to cover it, and the
   kernel driver or backend fleet carries that duty instead (§E).

### §0.1 Headlines

- **§A.** `Curl_pin_peer_pubkey` at `0x441c00` in `EasyAntiCheat_EOS.exe`
  is reachable but inert: its only caller passes a stack slot adjacent to
  a 240-byte buffer that the enclosing function memsets to zero; no
  instruction writes the slot. libcurl's own prolog returns `CURLE_OK` on
  NULL input. [byte]
- **§B.** The matching dead-pin pattern in `EasyAntiCheat_EOS_Setup.exe`
  is not re-verified: the installer binary is absent from the working
  folder (2026-12-07). §B is marked [inf] throughout; its byte anchors are
  unverified citations from SESSION_FINDINGS_ROUND3. [inf]
- **§C.** The named-object probe decoder in `EasyAntiCheat_EOS.dll` is
  statically reconstructable except for one qword in `r11` loaded from
  `[rbp-0x58]`. All 11 imm64 mixing constants are present at file
  `0x9b16f..0x9b2f5` with explicit `48 b8` / `48 ba` / `48 b9` / `49 be`
  mov-r64-imm64 prefixes. Call-site API labels (OpenEventW /
  OpenFileMappingW) are [inf], not [byte], in this document. [byte]+[inf]
- **§D.** `EasyAntiCheat_EOS.dll` has zero import table (import directory
  RVA = 0) and resolves every Win32 call via a splitmix64-style hash
  dispatcher documented in FORTNITE_EAC_COMPLETE. Direct `0F 05` syscall
  pairs in `.text`: **106**; the whole-file count is 265, which includes
  obfuscated constant pools where `0F 05` is not a real syscall. [byte]
- **§E.** The usermode worker's cross-process memory reach is bounded by
  the driver's `ObRegisterCallbacks` policy; GPU/peripheral/UEFI/DMA
  surfaces are not covered by the usermode agent and the kernel driver's
  coverage of them is heuristic. [inf]

### §0.2 Format

Each surface stands alone; sections are independent index entries.

---

## §A TLS public-key pinning is dead code in the service EXE

### §A.1 Byte-level facts

Image: `EasyAntiCheat_EOS.exe`, 1,041,336 bytes, i386. SHA-256 prefix
`0BBE6D48F45FC155` [byte]. ImageBase `0x400000`; `.text` RVA `0x1000`
(file `0x400`, vsize `0xaee5c`) [byte].

| Fact | Value | Tier | Anchor / method |
|---|---|---|---|
| Pin-check prolog | `55 8b ec 83 ec 18 56 8b 75 0c` at VA `0x441c00` / file `0x41000` | [byte] | first 10 bytes read from disk; matches `push ebp; mov ebp,esp; sub esp,0x18; push esi; mov esi, dword ptr [ebp+0xc]` (libcurl `Curl_pin_peer_pubkey` layout) |
| Libcurl NULL-return epilog | `85 f6 75 07 33 c0 5e 8b e5 5d c3` at VA `0x441c1f` / file `0x4101f` | [byte] | decodes `test esi,esi; jnz +7; xor eax,eax; pop esi; mov esp,ebp; pop ebp; ret` — the `CURLE_OK=0` NULL path |
| Direct caller site | VA `0x462875` / file `0x61c75`: `e8 86 f3 fd ff` | [byte] | rel32 = `0xfffdf386` (two's-comp `-0x20c7a`); `0x462875 + 5 + (-0x20c7a) = 0x441c00` — arithmetic verified |
| E8 direct callers to `0x441c00` in `.text` | **1** (above) | [byte] | brute scan over `.text` raw bytes for `e8 rel32` with target `0x441c00` — code reproduced in §G.1 |
| DWORD literal `0x441c00` anywhere in the full image | **0** occurrences | [byte] | `open(p,"rb").read().count(b"\x00\x1c\x44\x00")` returns 0 — scanned over the full 1 MiB image, not only `.rdata` |
| Indirect calls that could reach `0x441c00` via `FF 15` / `FF 25 disp32` | structurally impossible (no DWORD literal above) | [inf] | absence-of-pointer argument; any `FF 15`/`FF 25` would dereference a 4-byte slot whose contents must equal `0x441c00`; the image contains 2,205 `FF 15` sites and 29 `FF 25` sites, none of which can point at `0x441c00` because the literal is not in the image |
| memset frame-clear before the single call | VA `0x462826` / file `0x61c26`: `8d 85 00 fe ff ff 68 f0 00 00 00 6a 00 50 e8 …` | [byte] | decodes `lea eax,[ebp-0x200]; push 0xf0; push 0; push eax; call memset` — a 240-byte zero of the buffer at `[ebp-0x200]` |
| Bytes zeroed | `[ebp-0x200] .. [ebp-0x111]` inclusive | [byte] | arithmetic: `0x200 - 0xf0 = 0x110`; the memset covers 240 bytes starting at `ebp-0x200` and ending one byte **before** `ebp-0x110` |
| Pin-argument stack slot passed to `0x441c00` | `[ebp-0x110]` | [byte] | preserved from TLS_PIN_HARNESS §2 |
| Position of pin slot relative to memset range | **adjacent, one byte beyond the last zeroed byte** | [byte] | the slot is one byte above the cleared region `[ebp-0x200]..[ebp-0x111]`, not inside it |
| Writers to `[ebp-0x110]` in the enclosing function body | **0** (zero `mov`/`push`/`pop`/`lea+mov` sequences target this slot) | [byte] | re-walk the function; the slot is never the destination operand of any store in the enclosing function body |
| Helper that **could** have written the slot | `0x481200(buf, len, buf+len)` prolog `55 8b ec 8b 45 10 83 ec 20 …` at file `0x80600` | [byte] | prolog bytes verified; the helper's full slot catalogue (13 distinct `[esi+X]` offsets, none at `+0xf0`) is sourced from TLS_PIN_HARNESS §1 |
| Aliasing via subroutine-passed pointers | not independently byte-anchored in this document | [inf] | only the enclosing function is walked; aliasing through pointers passed into further subroutines (other than the catalogued helper) is not ruled out byte-by-byte here |

The chain reads top-to-bottom: `Curl_pin_peer_pubkey` is called from
exactly one direct site; the site passes `[ebp-0x110]`; the enclosing
function memsets the adjacent buffer to zero and never writes
`[ebp-0x110]`; the one helper that might have written it writes 13 nearby
slots but not that offset; libcurl's prolog returns `CURLE_OK` when the
argument pointer is zero. The function is reachable; the pointer argument
is zero at the call site unless an unenumerated sub-call writes it, which
would show up as a visible store somewhere in the image and does not.

### §A.2 Compensating layers

Compensating layers, with tier per claim:

- **Private trust root (partial)** [byte]: the strings
  `Anti-Cheat Integrity CA11`, `Anti-Cheat Integrity Intermediate CA1`,
  `Anti-Cheat Integrity Intermediate CA10` appear in `EasyAntiCheat_EOS.dll`
  (file `0x2f46f4`, `0x2f444b`, `0x2f4804`) and in the packed
  `EasyAntiCheat.packed (1).dll` (file `0xf4d84`, `0xf4adb`, `0xf4e94`).
  **They are not present as flat ASCII in the service EXE or the kernel
  driver** — a direct byte search finds zero occurrences in either. The CA1 intermediate
  certificate itself is embedded byte-identical in a 256-byte window at
  `a.dll 0x000f4d50` and `b.dll 0x002f46c0` (both windows begin
  `30 82 05 e3 30 82 03 cb a0 03 02 01 02 02 08 f5 …`). Windows cert-store
  chain validation runs against that private PKI as well as the OS
  trusted root; a researcher-controlled proxy cert that the chain does
  not recognize will fail even with the pin dead.
- **Routing coupling** [inf]: the libcurl layer in the service EXE
  observes system proxy environment variables; forcing a loopback proxy
  requires environment-level control over the service's launch context.
  The specific env-var read sites are not enumerated in this document.
- **Driver object-callback policy** [inf]: `EasyAntiCheat_EOS.sys` is
  documented in existing dossiers to install `ObRegisterCallbacks` on
  `PsProcessType` that strip `PROCESS_VM_READ`/`VM_WRITE` from
  cross-process handle opens targeting the service. The specific
  callback VA, `OB_OPERATION_REGISTRATION` struct offset, and the exact
  set of stripped access-mask bits are not byte-anchored in this
  document; cite EAC_KERNEL_DETECTION_MAP for the full catalogue if a
  specific byte is needed.
- **Per-event HMAC** [inf]: inferred architectural shape only — no HMAC
  algorithm identifier, key-slot VA, or sample HMAC trailer length is
  byte-anchored. Unverified pending a dedicated capture.
- **Out-of-band fleets** [ext]: `gossip.easyanticheat.net` and
  `scout.easyanticheat.net` provide channels independent of the
  service-ingest tier; blinding one does not blind the others. Sourcing
  for this is `HANDBOOK_INVENTORY_FACTSHEET` / `EAC_SERVER_PROTOCOL`,
  not the client binaries.

### §A.3 Research angle

With a local copy of the service EXE (not in a live Fortnite session),
static analysis of the libcurl layer is tractable because the pin is not a wall:

- **Static disassembly** [byte]: `0x441c00..0x441c63` is readable; every
  control path has a byte-literal destination; no VMP indirection sits on
  the pin-check function itself (contrast with the heavily-virtualized
  driver). Any researcher with IDA / Ghidra / radare2 and the SHA-256
  above can walk the function.
- **Loopback-proxy observation in an isolated VM** [inf]: a researcher
  spinning up the service EXE in a sandbox where
  `EasyAntiCheat_EOS.sys` is **not** installed (so object callbacks never
  fire) and the mitmproxy CA is installed under HKLM Root can observe the
  libcurl HTTPS calls to `api.easyanticheat.net` /
  `datarouter.ol.epicgames.com`. The pin being dead is why the capture
  does not halt at `CURLE_SSL_PINNEDPUBKEYNOTMATCH`.
- **Shape-of-traffic analysis** [byte+inf]: once bodies are visible, the
  structure of telemetry events, module-fetch requests, and verdict
  responses becomes a protocol-shape question. Cross-reference
  `EAC_SERVER_PROTOCOL.md` and `EAC_EOS_SDK_INTEGRATION.md` for the
  server-side schema inventory.

### §A.4 What §A does NOT enable

- It does not undo the private-PKI chain check; a researcher VM that
  trusts a different root still refuses the connection.
- It does not undo the per-event HMAC (if the HMAC claim survives
  dedicated verification; see §A.2).
- It does not blind the driver's own IOCTL path or the worker DLL's
  WinHTTP/WinINET flows — those are independent of libcurl.
- It does not blind the gossip and scout fleets.
- **It does not translate into a live-match undetected play scenario.**
  Playing Fortnite with the real driver loaded denies the attach-and-MITM
  surface the research scenario depends on.

**The pin is dead in the EXE**, so a local copy can be inspected and its
outbound traffic observed without pin circumvention. This is a
static-analysis convenience, not a ban-evasion tool.

---

## §B TLS public-key pinning in Setup.exe — unverified gap

### §B.1 Status

`EasyAntiCheat_EOS_Setup.exe` is **not present in the working folder**
(2026-12-07). The parent folder contains `EasyAntiCheat_EOS.exe`,
`EasyAntiCheat_EOS.dll`, `EasyAntiCheat_EOS.sys`, and
`EasyAntiCheat.packed (1).dll`, but no installer binary. All claims in §B
are **inherited from SESSION_FINDINGS_2026-12-07_ROUND3 §2.A and not
re-verified**; they are `[inf]` throughout.

### §B.2 Inherited byte anchors (unverified)

| Fact | Value | Tier | Source |
|---|---|---|---|
| ImageBase | `0x400000` | [inf] | SESSION_FINDINGS_ROUND3 §2.A |
| `.text` VA | `0x401000`, vsize `0xa29ca` | [inf] | same |
| Pin wrapper | `0x43f790`, 3-arg cdecl | [inf] | same |
| Argument layout | `[ebp+0x8]` arg1, `[ebp+0xc]` arg2 (pin-pointer region), `[ebp+0x10]` arg3 | [inf] | same |
| Pin-pointer fields | `[reg+0x9c0]` and `[reg+0x9c4]` | [inf] | same |
| Writers to `[reg+0x9c0]` and `[reg+0x9c4]` | 0 (across `.text`) | [inf] | same |

### §B.3 How to re-verify

If a copy of `EasyAntiCheat_EOS_Setup.exe` is reintroduced into the
working folder: (a) re-walk the wrapper at `0x43f790` and confirm the
3-arg cdecl stack layout, (b) enumerate writers to `[reg+0x9c0]` and
`[reg+0x9c4]` across the full `.text`, and (c) re-anchor the entry
prolog with its first 16 bytes read off disk, matching this dossier's
format. Until then, §B remains `[inf]`.

### §B.4 Compensating layers

Setup.exe runs at install time. It fetches configuration, modules, and
the signed driver bundle from `modules-cdn.eac-gamedev.on.epicgames.com`
and `modules-cdn.eac-prod.on.epicgames.com`.

- **Driver code-signing** [byte]: the serial
  `098C9339B51A60B6D52F36B70B5FAAA7` appears twice in the driver's
  Authenticode overlay at file `0x2c03b58` and `0x2c0438b`; the
  overlay begins at file `0x2c03400` (immediately after the last mapped
  section's raw end) and runs to EOF `0x2c086a0`. Rewriting the driver
  would void Microsoft's KMCS signature-enforcement independently of
  EAC's own posture.
- **Driver re-verification** [inf]: Wintrust GUIDs
  `00AAC56B-CD44-11D0-8CC2-00C04FC295EE` (GENERIC_VERIFY_V2) and
  `F750E6C3-38EE-11D1-85E5-00C04FC295EE` (GENERIC_CERT_VERIFY) are not
  referenced as flat bytes in the driver: **a direct byte search for the
  little-endian GUID patterns in the driver image returns zero hits for
  both**. If referenced, they are inside VMP-virtualized code or an opaque
  constant pool. The architectural claim ("the driver re-verifies trust
  from its own address space") is retained as [inf].
- **Private PKI** [byte]: same CA1 intermediate chain as §A.2 (b.dll +
  a.dll embedded copies).

### §B.5 What §B does NOT enable

- The signed-driver install path is governed by Microsoft KMCS, not by
  EAC's own pin check. An unsigned replacement driver will not load.
- The runtime (post-install, during gameplay) does not run Setup.exe at
  all — the installer is a one-shot.

---

## §C Named-object probe decryption — static shape, runtime seed

### §C.1 The byte-level claim

Image: `EasyAntiCheat_EOS.dll`, 24,245,760 bytes, AMD64. SHA-256 prefix
`C4D06EE450C27705` [byte]. ImageBase `0x180000000`; `.text` RVA `0x1000`
(file `0x400`, vsize `0x291a1a`) [byte].

| Fact | Value | Tier | Method |
|---|---|---|---|
| Decoder function prolog | `48 81 ec 38 01 00 00` at VA `0x18009b4d9` / file `0x9a8d9` | [byte] | `sub rsp, 0x138` — real function entry |
| Seed load (single instruction) | `4c 8b 5d a8` at VA `0x18009b98b` / file `0x9ad8b` | [byte] | `mov r11, qword ptr [rbp-0x58]` |
| Writer candidate 1 | `48 89 55 a8` at VA `0x180094e0c` / file `0x9420c` | [byte] | `mov [rbp-0x58], rdx` — this is a store to the exact stack slot the seed is later loaded from |
| Writer candidate 2 | `4c 89 75 a8` at VA `0x180096566` / file `0x95966` | [byte] | `mov [rbp-0x58], r14` |
| Writer candidate 3 | `48 89 4d a8` at VA `0x18009a129` / file `0x99529` | [byte] | `mov [rbp-0x58], rcx` |
| Writer candidate 4 | `48 89 45 a8` at VA `0x18009b5e4` / file `0x9a9e4` | [byte] | `mov [rbp-0x58], rax` |
| Call sites that pass through the decoder | VAs `0x18009bd93`, `0x18009be4f`, `0x18009beb3`, `0x18009bea2` | [byte] | the four VAs are real executable bytes within the enclosing function body; the bytes at each VA decode as function-body material |
| API labels OpenEventW / OpenFileMappingW for the four sites | — | **[inf]** | labels come from downstream behavior analysis (ADLL_NAMEDOBJ_INVENTORY), not from a hash-resolver output or string reference reproduced in this document |
| 11 imm64 mixing constants | see table below | [byte] | all 11 found via direct byte search; each sits immediately after a `48 b8` / `48 ba` / `48 b9` / `49 be` / `49 b9` REX.W + mov-r64-imm64 opcode prefix |

Imm64 constants with their opcode prefixes and file offsets:

| Constant (hex) | Opcode prefix | File offset of imm64 | Decoded mov |
|---|---|---|---|
| `0x4c2ee996bb94fca1` | `48 b8` | `0x9b16f` | `mov rax, imm64` |
| `0x29d598d59b44ad6b` | `48 b8` | `0x9b19a` | `mov rax, imm64` |
| `0xff53e2ab8af5323d` | `48 bb` | `0x9b1cf` | `mov rbx, imm64` |
| `0x68bb91db4ddd63bb` | `48 ba` | `0x9b1e0` | `mov rdx, imm64` |
| `0x1c4991c8e358b353` | `48 ba` | `0x9b20f` | `mov rdx, imm64` |
| `0x0efc13a68c37be15` | `48 b9` | `0x9b23e` | `mov rcx, imm64` |
| `0xb5aacedaa7322ae7` | `48 ba` | `0x9b255` | `mov rdx, imm64` |
| `0x0625980d6fd1a74f` | `48 ba` | `0x9b284` | `mov rdx, imm64` |
| `0x7d5dc006b3ddb94e` | `49 be` | `0x9b2a2` | `mov r14, imm64` |
| `0xcbaaa2e4b9ca2539` | `48 be` | `0x9b2c6` | `mov rsi, imm64` |
| `0x27fc2d6e5e556d2b` | `48 b9` | `0x9b2f5` | `mov rcx, imm64` |

Note: the `0x9b16f..0x9b2f5` range cites the start of the imm64 operand
proper; the opcode-prefix windows start two bytes earlier at
`0x9b16d..0x9b2f3`. Both ranges describe the same bytes.

### §C.2 Why this surface is "weak" only in one specific sense

Everything about the decryption except one qword is static. The
algebra is reconstructable, the 11 immediates are extractable
byte-for-byte, and the destination stack slots (`[rbp-0xa8]`, `[rbp-0x88]`,
`[rbp-0x90]`, `[rbp-0x80]`, `[rbp-0x78]`, as documented in
ADLL_NAMEDOBJ_INVENTORY §4) are enumerable. What is not static is the
64-bit value loaded into `r11` at runtime. That one value selects which
plaintext comes out the other end.

ADLL_NAMEDOBJ_INVENTORY verified this by trying four obvious static
candidates (`0x180000000`, `0`, `1`, `~0x180000000`) in Unicorn — all
produced unreadable output [emu]. The recovery cost is therefore **1
live r11 capture** (one Frida hook at `0x18009b98b`, one offline Unicorn
rerun). It is not the recovery cost of "bypassing named-object
detection" — the probes still fire regardless of whether their names are
decoded.

### §C.3 Compensating layers

- **Hash-dispatched API resolution** [byte]: `EasyAntiCheat_EOS.dll` has
  no import table. `pefile` confirms `OPTIONAL_HEADER.DATA_DIRECTORY[1]
  .VirtualAddress == 0` — the Import Directory is absent. A
  flat text search for `OpenEventW` returns zero hits. Every Win32 call
  in the worker is resolved at runtime through the splitmix64-style hash
  dispatcher (mechanism documented in FORTNITE_EAC_COMPLETE b.dll
  section; see §D below).
- **Seed probably tied to process state** [inf]: ADLL_NAMEDOBJ_INVENTORY
  §5 hypothesizes three seed sources (`PEB->ProcessParameters`,
  per-process nonce, Fortnite build-id). If the seed derives from
  build-id, plaintexts are not reusable across versions without
  re-capturing per version. Which of the three is used is not pinned
  down.
- **Named-object probes are one detection among dozens** [ext]:
  `EAC_NAMED_OBJECT_DETECTIONS.md` catalogues many more members of the
  probe family; the four probes here are a slice, not the whole.

### §C.4 Research angle

A researcher wanting to catalog "which public cheat tools EAC
fingerprints by named-object presence" can, with one Frida-attached
Fortnite launch in an isolated sandbox, capture r11 and offline-decode
the four probes. The POCs for this are in the corpus:
`pocs/adll_namedobj/adll_namedobj_decrypt.py` (Unicorn harness taking a
captured seed as input) and `pocs/adll_namedobj/adll_namedobj_frida.js`
(reads the seed at `0x18009b98b` on launch). Together they are a
**decoder**, not a bypass — the bypass question "don't create the named
object in the first place" is unrelated to whether the researcher ever
learns the name.

### §C.5 What §C does NOT enable

- No change in detection behavior. EAC calls the hash-resolved
  `OpenEventW` / `OpenFileMappingW` with the same decoded name whether
  the researcher knows it or not.
- No defeat of the hash-dispatch resolver itself (§D).
- No spoof of the probe result — handle acquisition goes through the
  real Windows kernel.
- No per-build portability. If seed derivation is build-dependent, each
  Fortnite patch resets the capture.

---

## §D Hash-dispatch resolver — table-driven, ringed by integrity

### §D.1 The byte-level claim

| Fact | Value | Tier | Method |
|---|---|---|---|
| Image | `EasyAntiCheat_EOS.dll` | [byte] | SHA-256 above |
| Import directory RVA | `0` (no IAT) | [byte] | `pefile.PE(p).OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress == 0`; no `DIRECTORY_ENTRY_IMPORT` attribute is populated |
| Mechanism | splitmix64-style hash of API name → dispatch table → PEB module walk → export address | [ext] | mechanism description sourced from FORTNITE_EAC_COMPLETE (b.dll resolver section); not re-reproduced here as inline bytes |
| Hash-dispatch call-site count | ~1,176 | [inf] | figure attributed to FORTNITE_EAC_COMPLETE; not re-counted. **Note**: the same number (1,176) appears for the splitmix64 fmix64 constant hits in the driver (see §D.3 below); the coincidence is suspicious and deserves an independent recount |
| Direct `0F 05` syscall pairs in `.text` | **106** | [byte] | `open(p,"rb").read()[0x400:0x400+0x291c00].count(b"\x0f\x05") == 106` using the on-disk section bounds |
| `0F 05` pairs across the whole file | 265 | [byte] | whole-file count, for context — many of these fall outside `.text` and are not real syscall instructions (e.g. obfuscated constant pools where `0F 05` happens to appear) |

### §D.2 Why this is a classical indirection surface

Any `hash → address` table is mechanically a dispatch surface: rewriting
an entry rewrites behavior. Every anti-cheat that uses hash-import
resolution confronts this.

What this document can say about EAC's defense posture at [byte] tier:

- **Signed and hashed binaries** [byte]: the private PKI chain (§A.2)
  and the driver's Authenticode signature (§B.4) are both re-verifiable
  on disk.

At [inf] tier (architectural inference; no byte anchor for the mechanism):

- **Per-page verification of the dispatch table** [inf]: the table is
  asserted to live in a page the worker periodically verifies via
  Wintrust against the embedded CA chain and the driver-side kernel key
  set. Mechanism description with no byte anchor; [inf] pending a
  dedicated verification harness.
- **Driver observation of worker-side jumps** [inf]: a discrepancy
  between "what the worker thinks it resolved" and "what the driver sees
  it jumping to" being itself a signal is architectural inference, not
  byte-anchored here.

### §D.3 On the splitmix64 fmix64 constant

| Fact | Value | Tier | Method |
|---|---|---|---|
| Constant `0xff51afd7ed558ccd` hits in driver (whole file) | **1,176** | [byte] | `open("EasyAntiCheat_EOS.sys","rb").read().count(b"\xcd\x8c\x55\xed\xd7\xaf\x51\xff") == 1176` |
| Constant hits in `EasyAntiCheat_EOS.dll` | **0** | [byte] | same method, zero hits |
| Constant role | hash-mixing step (SplitMix64 / MurmurHash3 `fmix64` multiplier), not a "VMP key" | [ext] | `0xff51afd7ed558ccd` is the published fmix64 constant; cite Appleby's MurmurHash3 reference or the published SplitMix64 design |

The count of 1,176 is a real byte-match figure in the driver; its role
is hash-mixing (not VMP virtualization-key use), which changes the
interpretation but not the number.

### §D.4 Research angle

Table-driven dispatch is a primitive every anti-cheat uses and
self-protects. The table exists at a byte offset documented in
`FORTNITE_EAC_COMPLETE.md` (the table-base VA is not repeated inline
here; open item in §I).

Defensive artifact enabled: enumerate, for each hash-dispatch call site,
which hash it uses and which Win32 export it would normally resolve to.
That mapping is a catalog of every Win32 primitive the worker cares
about. The sibling dossier `EAC_HASH_DISPATCH_CATALOG.md` is the venue
for that enumeration at byte precision.

### §D.5 What §D does NOT enable

- Rewriting a dispatch entry in a live worker fires the integrity
  mechanisms in §D.2 (even though they are only inferred here).
- The 106 direct syscalls bypass the dispatch table entirely — they
  encode the SSN inline and `0F 05` out, so a detector that assumes
  "worker always uses the resolver" would miss the sibling path. The
  direct-syscall path is a parallel primitive, not a weakness.

---

## §E Attack-surface classes the usermode agent does NOT cover

This section documents absence, not presence: where the usermode worker's
architectural reach ends and the kernel driver / backend fleet takes over.

### §E.1 Post-match replay content

Once a match ends, the worker DLL unloads with the game process. Any
inspection of a saved replay happens with EAC not running. Replay files
on disk are not guarded by any live EAC process.

- **Compensating layer**: server-side authoritative state. Epic's backend
  is the truth of what happened; local replays are a render hint.
  Replay modification targets the server, not EAC.
- **Research angle**: none at the EAC layer.

### §E.2 Memory of other processes beyond handle open

The driver's `ObRegisterCallbacks` on `PsProcessType` (see §A.2 — [inf]
in this document) fires on handle acquisition, stripping access-mask
bits from foreign-process handles opened against the service and the
game. The worker itself does not open arbitrary `PROCESS_VM_READ` handles
on arbitrary processes; the driver owns the cross-process lane.

Outside the usermode worker's architectural envelope:

- Arbitrary cross-process memory scans from the usermode agent's
  position are not an agent primitive; if the driver chooses not to
  scan a process, the worker has no in-image mechanism to reach in.

Compensating layers (per existing dossiers): scout pre-emptive scans,
driver-side kernel enumeration, gossip reconciliation — none of which
are byte-anchored in this document and are cited as architectural shape.

### §E.3 Observed-no-coverage list (coverage gaps, `[inf]`)

| Surface | Status | Note |
|---|---|---|
| GPU-side compute shaders reading game memory | no evidence of usermode-worker coverage | DirectX/CUDA/DMA to GPU-attached memory not reached by Ob callbacks |
| Peripheral-firmware memory (keyboard, mouse) | no evidence of coverage | reached only by vendor driver access the worker does not have |
| Pre-boot persistence (UEFI, BootKit) | partial driver coverage via load order | the kernel driver tries to load early; UEFI storage is not inspected |
| Hardware DMA via PCIe add-in cards | kernel driver has mitigations | documented in FORTNITE_EAC_COMPLETE §driver (IOMMU / VT-d / DMAR checks); not exhaustive |
| Cloud-VM / nested hypervisor scenarios | driver detects some hypervisor signatures | `CPUID` leaf checks visible in disasm; coverage is heuristic |

Coverage map only. EAC's detection logic is in its ~2,493 detection VAs
(figure from BAN_PIPELINE_WALKTHROUGH §12, not re-counted here), 1,730 of
which are not yet statically bound to a concrete `AntiCheat.*` event name —
that gap is tracked in BAN_PIPELINE_WALKTHROUGH.

---

## §F Assessment of EAC as a whole

The corpus across 27 dossiers catalogues: 4 primary binaries, ~150
endpoints across 7 production zones, kernel-side key material and
Authenticode chain, a 12-step detection pipeline, and a bulk of static
features whose specific counts are maintained in sibling dossiers.

Against that bulk, the surfaces in §A–§E are small:

- A pin check that is dead in the service EXE (re-verified) and,
  unverified, in Setup.exe (§B).
- A probe-decryption function whose shape is static and whose seed is
  runtime.
- A dispatch table that is targetable in principle but ringed by
  integrity checks in practice (the checks are [inf] in this document).
- Architectural coverage lines the usermode worker does not cross
  because the driver does.

For each, the compensating layer is specifically designed to make
exploitation **un-economical** — the pin dead-code is covered by the
private PKI chain; the probe-decrypt by the seed being runtime; the
dispatch table by integrity mechanisms (inferred here); the usermode
coverage gaps by the driver and the backend fleet.

### §F.1 Numbers in this document, with method

| Number | Value | Method | Tier |
|---|---|---|---|
| Direct `0F 05` pairs in `b.dll .text` | 106 | on-disk byte count over `.text` raw bytes (§D.1) | [byte] |
| `0F 05` pairs across `b.dll` whole file | 265 | whole-file count (§D.1) | [byte] |
| `b.dll` import directory RVA | 0 | `pefile.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress` (§D.1) | [byte] |
| Splitmix64 fmix64 constant hits in driver | 1,176 | whole-file byte count of the 8-byte LE literal (§D.3) | [byte] |
| Splitmix64 fmix64 constant hits in `b.dll` | 0 | same (§D.3) | [byte] |
| Imm64 constants in `b.dll` probe decoder | 11 | extraction by direct byte-match and prefix check (§C.1) | [byte] |
| `b.dll .text` size | `0x291a1a` (vsize) / `0x291c00` (raw) | pefile section header (§C.1) | [byte] |
| Driver Authenticode overlay | file `0x2c03400..0x2c086a0` | last mapped section end to EOF (§B.4) | [byte] |
| Cert serial hits in driver overlay | 2 (file `0x2c03b58`, `0x2c0438b`) | direct big-endian byte-match (§B.4) | [byte] |
| CA1 intermediate 256-byte window identical across a.dll and b.dll | yes | byte-by-byte compare of `a.dll[0xf4d50:0xf4e50]` vs `b.dll[0x2f46c0:0x2f47c0]` (§A.2) | [byte] |
| RSA OID hits in driver | 12 | direct byte-match — **all 12 fall at file ≥ `0x2c03400`, i.e. inside the Authenticode overlay, not driver-internal pinned trust-root SPKIs**. The count equals the chain depth of the DigiCert G4 code-signing bundle; bytes at VA `0x14260f9b8..0x142613d17` decode as VMP-shaped code, not RSA key material (§H.3) | [byte] |
| ECS1 (BCRYPT_ECDSA_P256_MAGIC) hits in driver | 2 | file `0x302ab0` (VA `0x1403040b0`) and file `0x3098f0` (VA `0x14030aef0`). VAs `0x1402eaff0` / `0x1402fec70` contain random data, not ECS1 headers (§H.3) | [byte] |
| secp256r1 OID hits in driver | 1 | file `0x303f8e`, VA `0x14030558e` (inside `.rdata`). VA `0x1402d059e` is ~0x35,000 off (§H.3) | [byte] |
| Wintrust GUIDs (`GENERIC_VERIFY_V2`, `GENERIC_CERT_VERIFY`) in driver | 0 as flat LE bytes | `d.count(guid_le(…)) == 0` for both; **the GUIDs are not statically searchable as flat bytes in the driver image.** If the driver performs those Wintrust calls, the GUIDs are inside VMP-virtualized code or a packed constant pool; the reference is [inf] (§B.4) | [byte]-absence |
| `EasyAntiCheat/Certificates/` flat string | **0 hits in all four binaries** | — | [byte]-absence |
| `Anti-Cheat Integrity CA11` presence | 1 in b.dll (file `0x2f46f4`); 1 in packed a.dll (file `0xf4d84`); **0 in service EXE; 0 in driver** | per-file byte count (§A.2) | [byte] |

### §F.2 What EAC does particularly well

- **Layered verdict path** [ext]: kernel driver IOCTL → service libcurl →
  Caldera → gossip reconciliation → hydra scoring → ban decision. Each
  layer re-asserts.
- **Private PKI** [byte]: `Anti-Cheat Integrity CA11` and intermediates
  are a non-public trust root (verified present in b.dll + a.dll).
- **Signed kernel driver** [byte]: Authenticode overlay with DigiCert G4
  code-signing chain at known file offsets.
- **Hash-dispatched worker with no IAT** [byte]: import directory RVA is
  zero; every Win32 call is resolved at runtime. Hook-based detection
  products that read IATs find nothing to hook.
- **Separate out-of-band fleets** [ext]: gossip and scout are
  independent of the main service-ingest rail.
- **Virtualization across the kernel driver** [ext]: large-scale
  control-flow flattening and opaque predicates make static RE
  high-cost. The 12,956 VMENTER sites figure is sourced from
  BAN_PIPELINE_WALKTHROUGH / EAC_OBFUSCATION_LAYERS and is not
  re-counted here.
- **Module-CDN patch loop** [ext]: module updates via
  `modules-cdn.eac-prod.on.epicgames.com` let the EAC team roll a
  detection improvement in hours.

**Summary**: every item in §A–§E is a static fact about a specific build.
Each is useful for research; none is a path to sustained ban-evasion.
The architecture is the defense, layered by design.

---

## §G Research methodology notes

### §G.1 Reproducibility: how to re-verify §A.1 in one terminal

```python
# Python 3, run with `python -I rev.py` from the folder containing the EXE
import pefile
p = 'EasyAntiCheat_EOS.exe'
with open(p, 'rb') as f: d = f.read()
pe = pefile.PE(p, fast_load=True)
img = pe.OPTIONAL_HEADER.ImageBase  # 0x400000
text = pe.sections[0]
raw, sz, txt_va = text.PointerToRawData, text.SizeOfRawData, img + text.VirtualAddress
# Prolog check
assert d[0x41000:0x4100A] == bytes.fromhex('558bec83ec18568b750c'), 'prolog drift'
# Libcurl NULL-return epilog
assert d[0x4101f:0x4102a] == bytes.fromhex('85f6750733c05e8be55dc3'), 'epilog drift'
# E8 direct callers to 0x441c00 in .text
callers = []
for i in range(raw, raw + sz - 5):
    if d[i] == 0xe8:
        rel = int.from_bytes(d[i+1:i+5], 'little', signed=True)
        if txt_va + (i - raw) + 5 + rel == 0x441c00:
            callers.append(txt_va + (i - raw))
assert callers == [0x462875], f'expected single caller, got {callers}'
# Zero DWORD literals of 0x441c00 anywhere in the image
assert d.count(bytes.fromhex('001c4400')) == 0, 'literal present somewhere'
print('OK — §A.1 anchors hold on this copy of the EXE')
```

### §G.2 Static-only analysis coverage for §A/§C/§D

Two of the four surfaces are **statically resolvable**:

- **§A** is a zero-writer argument to a pin-check function: no
  instruction in the image writes the slot (within the enclosing
  function body; aliasing through further sub-calls is noted as [inf]).
- **§D** is the shape of a dispatch loop: the loop's opcodes and the
  import-directory absence are static; the specific per-dispatch
  addresses are runtime.

**§C**: everything except one qword is static. The one qword is
runtime-sourced and chains through caller-supplied parameters. The shape
is `[byte]`, the Unicorn harness is `[emu]`; no plaintext is asserted.

**§B** is not verified because the binary is not on disk.

### §G.3 Compensating-layer sections

Each §A–§E surface is paired with its compensating layer (§.2 or §.3);
the surface shape and the compensating layer are one technical picture.

### §G.4 Dossier-internal cross-references

| Section | Primary cross-reference | Secondary |
|---|---|---|
| §A | `TLS_PIN_HARNESS.md` | `BAN_PIPELINE_WALKTHROUGH.md §4`, `HANDBOOK_INVENTORY_FACTSHEET.md` |
| §B | `SESSION_FINDINGS_2026-12-07_ROUND3.md §2.A` | `SESSION_FINDINGS_2026-12-07_ROUND4.md` |
| §C | `ADLL_NAMEDOBJ_INVENTORY.md` | `FORTNITE_EAC_COMPLETE.md` (b.dll), `BAN_PIPELINE_WALKTHROUGH.md §10` |
| §D | `FORTNITE_EAC_COMPLETE.md` (b.dll + resolver) | `EAC_HASH_DISPATCH_CATALOG.md`, `BAN_PIPELINE_WALKTHROUGH.md §1-2` |
| §E | `FORTNITE_EAC_COMPLETE.md` driver + worker scope | `NEXT_DOCS.md` (gap roadmap) |
| §F | `README.md`, `EAC_FOLDER_FINAL.md`, `HANDBOOK_INVENTORY_FACTSHEET.md` | all dossiers |

### §G.5 Key points

1. The weaknesses are byte-anchored where [byte], inferred where [inf],
   re-verifiable per §G.1.
2. Each weakness is bounded by a specific compensating layer.
3. EAC is the composition of layers, not any single layer; one thin layer
   does not appreciably degrade the composition.
4. This is a snapshot. The next module push rewrites part of the corpus;
   the static byte anchors, emulation harnesses, and Frida POCs make
   drift cheap to detect.
5. Static reference only; not an operational playbook.

---

## §H Appendix — binary inventory touched by this analysis

Reproduced from `HANDBOOK_INVENTORY_FACTSHEET.md` with SHA-256 prefixes
re-computed from the files on disk on 2026-12-07.

| Path | Size | Arch | Role | SHA-256 (prefix) | Tier |
|---|---:|---|---|---|---|
| `./EasyAntiCheat_EOS.sys` | 46,171,808 | AMD64 | Kernel driver | `3EABCFE97E8A2BDE` | [byte] re-hashed |
| `./EasyAntiCheat_EOS.dll` | 24,245,760 | AMD64 | Worker b.dll | `C4D06EE450C27705` | [byte] re-hashed |
| `./EasyAntiCheat_EOS.exe` | 1,041,336 | i386 | Service EXE | `0BBE6D48F45FC155` | [byte] re-hashed |
| `./EasyAntiCheat.packed (1).dll` | 36,403,128 | AMD64 | Preflight a.dll (packed) | `28B0756D2BE21386` | [byte] re-hashed |
| `./binaries\service\EasyAntiCheat_EOS.exe` | 1,041,336 | i386 | Duplicate copy | (same) | [inf] expected duplicate; not re-hashed |
| `./fortnite_side\FortniteClient-Win64-Shipping_EAC_EOS.exe` | 5,210,040 | AMD64 | Game launcher | `70AB63C1…` | [ext] from inventory |
| `./binaries\eossdk\EOSSDK-Win64-Shipping.dll` | 47,839,632 | AMD64 | EOS SDK | `7C331027…11E2` | [ext] from inventory |
| `./binaries\eac_usermode_stub.dll` | 21,432 | AMD64 | Usermode stub | `052C169C…` | [ext] from inventory |
| `./embedded_launcher_cert.der` | — | — | DER cert (launcher embed) | — | [ext] |
| `./epic_games_cert.der` | — | — | DER cert (Epic) | — | [ext] |
| `./tools\dumps\adll_loaded_v2.dmp` | 82,486,617 | AMD64 | Runtime image dump of a.dll | — | [ext] |

### §H.1 Setup.exe byte anchors (referenced by §B, unverified)

`EasyAntiCheat_EOS_Setup.exe` is not in the working folder on 2026-12-07.
All anchors in §B are [inf] citations from SESSION_FINDINGS_ROUND3, not
re-verified:

- ImageBase `0x400000` [inf]
- `.text` VA `0x401000`, vsize `0xa29ca` [inf]
- Pin wrapper `0x43f790` (3-arg cdecl) [inf]
- Pin-pointer fields `[reg+0x9c0]`, `[reg+0x9c4]` (both have zero
  writers) [inf]

Re-verification recipe is in §B.3.

### §H.2 Driver cert (referenced by §B.4)

| Field | Value | Tier | Method |
|---|---|---|---|
| Serial (big-endian) | `098C9339B51A60B6D52F36B70B5FAAA7` | [byte] | 2 hits in Authenticode overlay at file `0x2c03b58`, `0x2c0438b` |
| Issuer | `DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1` | [byte] | ASCII run present in overlay |
| Thumbprint (SHA-1 of DER cert) | `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8` | [inf] | **not derived from the on-disk Authenticode blob**; cited from session findings. Thumbprints are not stored verbatim in the binary and the SHA-1 derivation step is a gap |
| Signer common name as seen in Authenticode subject | `Epic Games Inc.` | [byte] | `Epic Games Inc.1` appears twice in the overlay as an ASCII run. `EasyAntiCheat Oy` is not the ASN.1 signer; it exists only in the VS_VERSION_INFO resource (UTF-16LE at file `0x32f518` in `.rsrc`) |
| `Cary` substring in overlay | 1 hit at file `0x2c03c99` | [byte] | likely part of the certificate's locality field; the full `Cary, NC` or state-of-incorporation string is not present as flat ASCII |
| Validity window | `2026-02-01 → 2029-02-01` | [inf] | not re-parsed from the ASN.1; cited from session findings |

### §H.3 Key material in the driver (corrected claims)

| Claim | Status | Tier | Method |
|---|---|---|---|
| 12 RSA SPKI blobs at VA `0x14260f9b8..0x142613d17` | **Withdrawn.** The 12 RSA-OID (`06 09 2A 86 48 86 F7 0D 01 01 01`) hits in the driver all fall in the Authenticode overlay at file offsets `0x2c035b8..0x2c07918`, i.e. inside the DigiCert G4 code-signing chain, **not** inside the mapped driver image. The VAs `0x14260f9b8..0x142613d17` map to file `0x25bd1b8..0x25c1517` whose bytes decode as VMP-shaped obfuscated code, not RSA key material. | [byte] | 12 hits enumerated at file offsets; last mapped section ends at file `0x2c03400`, so every hit at `0x2c035b8` or later is in the overlay |
| 2 ECS1 ECDSA-P256 keys at VA `0x1402eaff0`, `0x1402fec70` | **Count correct, VAs wrong.** Two ECS1 magic (`45 43 53 31` = `0x31534345`) occurrences exist in the driver at file `0x302ab0` and `0x3098f0`, mapping to VA `0x1403040b0` and `0x14030aef0` (both inside `.rdata`). Bytes at the claimed VAs do not contain the ECS1 magic. | [byte] | 2 hits byte-matched; VAs converted via section table |
| secp256r1 OID at VA `0x1402d059e` | **VA wrong.** One hit at file `0x303f8e`, VA `0x14030558e` (inside `.rdata`). The claimed VA is ~0x35,000 off. | [byte] | 1 hit byte-matched |
| 0 Ed25519 OIDs | Not re-verified | [inf] | — |

### §H.4 Wintrust GUIDs in the driver (referenced by §B.4, unverified)

| GUID | LE byte pattern | Hits in driver (flat bytes) | Tier |
|---|---|---|---|
| `00AAC56B-CD44-11D0-8CC2-00C04FC295EE` (GENERIC_VERIFY_V2) | `6b c5 aa 00 44 cd d0 11 8c c2 00 c0 4f c2 95 ee` | **0** | [byte]-absence |
| `F750E6C3-38EE-11D1-85E5-00C04FC295EE` (GENERIC_CERT_VERIFY) | `c3 e6 50 f7 ee 38 d1 11 85 e5 00 c0 4f c2 95 ee` | **0** | [byte]-absence |

The driver does not reference these GUIDs as flat bytes. They may be
present inside VMP-virtualized code or an opaque constant pool, but a
flat byte scan finds none. The architectural claim ("the driver
re-verifies trust from its own address space") is [inf] pending a
de-virt harness.

### §H.5 Internal cert strings (referenced by §A.2 and §B.4)

| String | `EasyAntiCheat_EOS.dll` | `EasyAntiCheat.packed (1).dll` | `EasyAntiCheat_EOS.exe` | `EasyAntiCheat_EOS.sys` |
|---|---|---|---|---|
| `Anti-Cheat Integrity CA11` | 1 at file `0x2f46f4` | 1 at file `0xf4d84` | **0** | **0** |
| `Anti-Cheat Integrity Intermediate CA1` | 2 at file `0x2f444b`, … | 2 at file `0xf4adb`, … | **0** | **0** |
| `Anti-Cheat Integrity Intermediate CA10` | 1 at file `0x2f4804` | 1 at file `0xf4e94` | **0** | **0** |
| `EasyAntiCheat/Certificates/` | **0** | **0** | **0** | **0** |
| `EasyAntiCheat Oy` (ASCII) | — | — | — | 0 as ASCII; 1 as UTF-16LE at file `0x32f518` in `.rsrc` (VS_VERSION_INFO CompanyName) |

CA1 intermediate cert body: 256-byte window at `a.dll 0x000f4d50` and
`b.dll 0x002f46c0` is **byte-identical** [byte]. Both windows begin
`30 82 05 e3 30 82 03 cb a0 03 02 01 02 02 08 f5 …`.

---

## §I Open items

- **§B** Setup.exe byte anchors cannot be verified from the working
  folder on 2026-12-07 because the installer binary is absent. Marked
  [inf] throughout; re-verification recipe in §B.3.
- **§A.1** Aliasing of `[ebp-0x110]` via pointers passed into
  unenumerated sub-calls is not ruled out byte-by-byte.
- **§A.2** Per-event HMAC: no algorithm identifier, key-slot VA, or
  sample trailer length anchored.
- **§B.4 / §H.4** The driver does not contain the Wintrust GUIDs as flat
  little-endian bytes; if the calls happen, they are inside VMP or an
  opaque pool. Flagged [inf].
- **§D.1** The ~1,176 hash-dispatch call-site count in b.dll and the
  1,176 splitmix constant hits in the driver are numerically identical
  and from different sources; the coincidence is suspicious and deserves
  an independent recount.
- **§D.4** The hash-dispatch table base VA is cited to
  FORTNITE_EAC_COMPLETE and not inlined here.
- **§H.2** Thumbprint `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8` is not
  derived from the Authenticode blob.
- **§H.3** Ed25519 OID "0 occurrences" is unverified; retained as [inf].

Expected stale window: byte offsets will go partly stale with the next
EAC module push via `modules-cdn.eac-prod.on.epicgames.com`; a re-run of
§G.1 detects drift against the prolog, epilog, caller, memset, and imm64
anchors.
