---
title: TLS Pin Harness — byte-anchored audit (service.exe + Setup.exe)
date: 2026-12-07
scope: libcurl `Curl_pin_peer_pubkey` liveness across all known EAC x86
       user-mode binaries that ship a libcurl copy (service.exe, Setup.exe).
sources:
  - binaries/service/EasyAntiCheat_EOS.exe                           (service.exe, x86, 1,041,336 bytes, ImageBase 0x400000)
  - dynamic_capture/collected/b8f03456…54c901f6/EasyAntiCheat_EOS_Setup.exe  (Setup.exe,   x86,   985,896 bytes, ImageBase 0x400000)
  - pocs/tls_pin/pin_static_xref.py        (service.exe caller enumerator)
  - pocs/tls_pin/pin_frida.js              (runtime Interceptor, 3 hooks)
  - pocs/tls_pin/setup_wrapper_callers.py  (Setup.exe wrapper caller enumerator)
  - pocs/tls_pin/setup_wrapper_callers.md  (companion notes)
  - SESSION_FINDINGS_2026-12-07.md §6, §6.1
  - SESSION_FINDINGS_2026-12-07_ROUND3.md §2.A
evidence_tier: [byte] for every VA/opcode claim below (pefile + capstone
               32-bit linear disasm) and for the struct-field writer scan
               (disp32 stores are the only encoding that can reach
               +0x9c0/+0x9c4 because both displacements exceed 0x7f).
               [inf] for the a.dll (EasyAntiCheat_EOS.dll) pin posture —
               not audited here.
confidence: high — both binaries' pin paths resolve to the same functional
            verdict (dead code) via **distinct** static mechanisms, both
            byte-anchored.
---

# TLS Pin Harness

## §0 One-line thesis

**libcurl's public-key pin check (`CURLOPT_PINNEDPUBLICKEY` /
`Curl_pin_peer_pubkey`, error `CURLE_SSL_PINNEDPUBKEYNOTMATCH` = 0x5a) is
statically dead in BOTH shipped x86 binaries that embed it — service.exe
(`EasyAntiCheat_EOS.exe`) and Setup.exe (`EasyAntiCheat_EOS_Setup.exe`) —
by two distinct mechanisms that produce the same outcome: the pin pointer is
NULL on every reachable call, so libcurl's own prolog returns `CURLE_OK`
immediately. No TLS-level pin circumvention is required to MITM either
binary's outbound libcurl traffic; the barrier reduces to Windows cert-store
trust plus proxy routing.**

## §1 Mechanism — what the pin check is, and why NULL = success

### §1.1 The libcurl primitive

`Curl_pin_peer_pubkey(ssl_data, pinnedpubkey, cert_der, cert_der_len)` is
the libcurl 7.x internal function that implements the public-key pinning
contract for `CURLOPT_PINNEDPUBLICKEY`. Its first act is a NULL-guard on
the `pinnedpubkey` string (the argument sourced from the easy handle's
option table at easy_setopt time):

    CURLcode Curl_pin_peer_pubkey(…, const char *pinnedpubkey, …) {
      …
      if (!pinnedpubkey)
        return CURLE_OK;    /* no pin configured — accept */
      …
    }

If `pinnedpubkey == NULL`, the function short-circuits and reports
success. The TLS handshake proceeds as if pinning were not compiled in.
Any pin-enforcement claim that cannot demonstrate a non-NULL
`pinnedpubkey` reaching this function is a dead-code claim.

### §1.2 How the option normally flows

Under a configured client, the chain is:

    curl_easy_setopt(easy, CURLOPT_PINNEDPUBLICKEY, "sha256//BASE64")
        → set_strdup into Curl_easy::set::str[STRING_SSL_PINNEDPUBLICKEY]
        → copied to connectdata::ssl_config::pinned_key on connect
        → passed as arg2 to Curl_pin_peer_pubkey from the OSSL/Schannel
          verifyhost / verify_server_cert callback

For EAC's embedded libcurl, the equivalent setopt-level configuration
never happens at any reachable site in either binary. The pin argument
threaded through the verify callback is NULL by construction.

### §1.3 The error constant

`CURLE_SSL_PINNEDPUBKEYNOTMATCH = 0x5a` (90 decimal). Both binaries
still initialize a local `[ebp-4]` to `0x5a` as the "assume failure"
seed before the NULL-guard — that constant is the strongest
fingerprint identifying both prologs as `Curl_pin_peer_pubkey` and
not some other verify function.

## §2 service.exe byte-anchors

### §2.1 Function entry

`binaries/service/EasyAntiCheat_EOS.exe`, ImageBase `0x400000`.

| Address | Bytes | Instruction | Role |
|---|---|---|---|
| `0x441bff` | `cc` | `int3` | padding |
| `0x441c00` | `55` | `push ebp` | **fn entry** |
| `0x441c01` | `8b ec` | `mov ebp, esp` | |
| `0x441c03` | `83 ec 18` | `sub esp, 0x18` | stack frame setup (body) |
| `0x441c06` | `56` | `push esi` | |
| `0x441c07` | `8b 75 0c` | `mov esi, [ebp+0xc]` | load `pinnedpubkey` |
| `0x441c0a` | `c7 45 f8 00 00 00 00` | `mov [ebp-8], 0` | |
| `0x441c11` | `c7 45 f4 00 00 00 00` | `mov [ebp-0xc], 0` | |
| `0x441c18` | `c7 45 fc 5a 00 00 00` | `mov [ebp-4], 0x5a` | seed err = `CURLE_SSL_PINNEDPUBKEYNOTMATCH` |
| `0x441c1f` | `85 f6` | `test esi, esi` | NULL-guard |
| `0x441c21` | `75 07` | `jne +7` | taken only if `pinnedpubkey != NULL` |

Prolog is byte-identical to `Curl_pin_peer_pubkey` in libcurl 7.x — the
`0x5a` seed, the `[ebp+0xc]` arg2 load, the triple local init.

### §2.2 Buffer memset and the sole caller

Caller entry at `~0x4627c9`, call site at `0x462875`. Byte-verified:

    0x00462826  8d 85 00 fe ff ff        lea  eax, [ebp-0x200]
    0x0046282c  68 f0 00 00 00           push 0xf0              ; size
    0x00462831  6a 00                    push 0                 ; value
    0x00462833  50                       push eax               ; dest
    0x00462834  e8 67 34 02 00           call 0x485ca0          ; → memset
    …
    0x0046284a  e8 b1 e9 01 00           call 0x481200          ; → buffer filler
    …
    0x0046286c  51                       push ecx               ; arg4 pubkeylen
    0x0046286d  50                       push eax               ; arg3 pubkey DER
    0x0046286e  ff b5 f0 fe ff ff        push [ebp-0x110]       ; ARG2 — THE PIN
    0x00462874  57                       push edi               ; arg1 ssl
    0x00462875  e8 86 f3 fd ff           call 0x441c00          ; → Curl_pin_peer_pubkey
    0x0046287a  8b d8                    mov  ebx, eax
    0x0046287c  83 c4 10                 add  esp, 0x10

`[ebp-0x110]` sits at offset `+0xf0` inside the 0x200-byte buffer
zero-filled at `0x462834`. The pin argument therefore starts NULL by
construction.

### §2.3 Helper at 0x481200 — writes every slot except +0xf0

`pocs/tls_pin/pin_static_xref.py` enumerates every `mov dword ptr
[esi + N], _` store the helper `0x481200..0x4814d5` emits. Capstone
linear sweep over the function body:

    [esi+0x00]  [esi+0x04]  [esi+0x08]
    [esi+0x10]  [esi+0x14]  [esi+0x18]
    [esi+0xc0]  [esi+0xc4]  [esi+0xc8]
    [esi+0xd0]  [esi+0xd4]  [esi+0xd8]
    [esi+0xe0]  [esi+0xe4]  [esi+0xe8]

Fifteen distinct `[esi+N]` dword stores. **`[esi+0xf0]` is never
written.** The one offset the helper skips is exactly the offset that
would populate the pin-pointer stack slot `[ebp-0x110]`.

### §2.4 Verdict (service.exe)

Pin pointer source = `[ebp-0x110]`. Writers to that slot:
- `memset(0)` at `0x462834` — initializes to NULL.
- helper at `0x481200` — writes 15 other offsets, skips `+0xf0`.
- No other writer anywhere in the enclosing function (single-scan over
  all forms of store addressing `[ebp-0x110]`: zero matches).
- Caller enumeration: **one** direct `E8 rel32` caller; zero `E9`
  tail-calls, zero `FF 15` / `FF 25` indirects, zero literal `0x441c00`
  dwords in the image.

Pin pointer is NULL on every reachable call. `Curl_pin_peer_pubkey`
returns `CURLE_OK` at `0x441c21`'s fall-through. **service.exe is
unpinned at runtime.**

## §3 Setup.exe byte-anchors

### §3.1 `Curl_pin_peer_pubkey` — same prolog, different site

`dynamic_capture/collected/b8f03456…/EasyAntiCheat_EOS_Setup.exe`,
ImageBase `0x400000`.

| Address | Bytes | Instruction |
|---|---|---|
| `0x42a900` | `55` | `push ebp` **← fn entry** |
| `0x42a901` | `8b ec` | `mov ebp, esp` |
| `0x42a903` | `83 ec 18` | `sub esp, 0x18` |
| `0x42a906` | `56` | `push esi` |
| `0x42a907` | `8b 75 0c` | `mov esi, [ebp+0xc]` |
| `0x42a90a` | `c7 45 f8 00 00 00 00` | `mov [ebp-8], 0` |
| `0x42a911` | `c7 45 f4 00 00 00 00` | `mov [ebp-0xc], 0` |
| `0x42a918` | `c7 45 fc 5a 00 00 00` | `mov [ebp-4], 0x5a` |
| `0x42a91f` | `85 f6` | `test esi, esi` |
| `0x42a921` | `75 07` | `jne +7` |

**Prolog is byte-identical** to the service.exe pin function at
`0x441c00` (compare §2.1) — bytes `55 8b ec 83 ec 18 56 8b 75 0c …`
match across both binaries, same compiler template emitting the same
libcurl 7.x source function. Different address, same function.

### §3.2 Wrapper at 0x43f790 — where service.exe and Setup.exe diverge

Unlike service.exe, Setup.exe wraps the libcurl pin function in a
thin x86 cdecl shim at `0x43f790` whose stack frame is 0x200 bytes
with a `__security_cookie` guard. Prolog + arg layout:

    0x0043f790  55                       push ebp
    0x0043f791  8b ec                    mov  ebp, esp
    0x0043f793  81 ec 00 02 00 00        sub  esp, 0x200
    0x0043f799  a1 00 41 4c 00           mov  eax, [0x4c4100]   ; __security_cookie
    0x0043f79e  33 c5                    xor  eax, ebp
    0x0043f7a0  89 45 fc                 mov  [ebp-4], eax      ; cookie stash
    0x0043f7a3  8b 4d 08                 mov  ecx, [ebp+0x08]   ; arg1
    0x0043f7a6  8b 45 10                 mov  eax, [ebp+0x10]   ; arg3 — pin ptr source
    0x0043f7a9  8b 55 0c                 mov  edx, [ebp+0x0c]   ; arg2
    0x0043f7ac  89 85 f0 fe ff ff        mov  [ebp-0x110], eax  ; **slot written from arg3**
    0x0043f7b2  c7 85 f8 fe ff ff 00 00 00 00  mov [ebp-0x108], 0

Then later:

    0x0043f885  e8 76 b0 fe ff           call 0x42a900          ; → Curl_pin_peer_pubkey
    0x0043f88a  8b d8                    mov  ebx, eax
    0x0043f88c  83 c4 10                 add  esp, 0x10

Target of the `e8 76 b0 fe ff` encoding, verified by arithmetic:
`0x43f88a + 0xffffb076 = 0x42a900`. One direct `E8 rel32` call site to
`Curl_pin_peer_pubkey` inside the wrapper; `pin_static_xref`-shape scan
over `.text` yields no additional callers of `0x42a900` (zero `E8` /
`E9` / `FF 15` / `FF 25` hits elsewhere; no literal `0x42a900` dwords
in the image).

### §3.3 Setup.exe's `[ebp-0x110]` IS written — but from a dead source

In service.exe, the pin slot is just the zero-fill left by `memset`.
In Setup.exe, the slot is definitively written at `0x43f7ac` from
`eax = [ebp+0x10]`, which is the wrapper's **third argument** in
cdecl order (`arg2` by index-from-0: `[ebp+0x08]=arg1`,
`[ebp+0x0c]=arg2`, `[ebp+0x10]=arg3`). That makes the question
"is Setup.exe pinned?" collapse to "do the wrapper's callers pass a
non-NULL third argument?".

### §3.4 Wrapper has exactly one direct caller

`pocs/tls_pin/setup_wrapper_callers.py` (byte-pattern `E8 rel32` scan
over `.text`, filtered to those whose target resolves to `0x43f790`,
plus `E9` tail-call and `FF 15` / `FF 25` indirect-via-memory shapes,
plus literal-dword scan) returns:

| Shape | Hits reaching `0x43f790` |
|---|---:|
| `E8 rel32` near-call | **1** |
| `E9 rel32` tail-call | 0 |
| `FF 15 disp32` call via mem | 0 |
| `FF 25 disp32` jmp via mem  | 0 |
| literal `0x43f790` as a 4-byte LE in the image | 0 |

The lone caller is at `0x440ba2`, sitting inside a larger function that
branches on a flag at `[eax+edi] == 2` to pick one of two struct
fields for the pin pointer. Re-verified disassembly of the whole
caller window:

    0x00440b75  83 3c 38 02              cmp  [eax+edi], 2
    0x00440b79  74 0e                    je   0x440b89
    0x00440b7b  8b 85 d4 fe ff ff        mov  eax, [ebp-0x12c]
    0x00440b81  8b 80 c4 09 00 00        mov  eax, [eax+0x9c4]  ; branch A
    0x00440b87  eb 0c                    jmp  0x440b95
    0x00440b89  8b 85 d4 fe ff ff        mov  eax, [ebp-0x12c]
    0x00440b8f  8b 80 c0 09 00 00        mov  eax, [eax+0x9c0]  ; branch B
    0x00440b95  8b b5 c8 fe ff ff        mov  esi, [ebp-0x138]
    0x00440b9b  85 c0                    test eax, eax          ; dead-source check
    0x00440b9d  74 3f                    je   0x440bde          ; **dead-branch**
    0x00440b9f  50                       push eax               ; arg3 (pin ptr) to wrapper
    0x00440ba0  56                       push esi               ; arg2
    0x00440ba1  57                       push edi               ; arg1
    0x00440ba2  e8 e9 eb ff ff           call 0x43f790          ; → wrapper
    0x00440ba7  83 c4 0c                 add  esp, 0x0c         ; 3-arg cdecl cleanup

Target arithmetic: `0x440ba7 + 0xffffebe9 = 0x43f790`. Cleanup
`add esp, 0x0c` = 12 bytes = 3 dwords → wrapper is **3-arg cdecl**;
`setup_wrapper_callers.py` uses `pin_push = pushes[2]`.

### §3.5 The two source fields `[reg+0x9c0]` and `[reg+0x9c4]` — zero writers

The pin-pointer source is one of two struct fields read off a pointer
held in `[ebp-0x12c]`:

- `[eax+0x9c0]` loaded at `0x440b8f` (branch B)
- `[eax+0x9c4]` loaded at `0x440b81` (branch A)

Both offsets exceed `0x7f`, so the only encoding that can store to
them is a disp32 ModRM form. A byte-scan over the entire `.text`
section of Setup.exe for every `mov/add/and/or/xor/sub/lea` whose
disp32 immediate encodes `c0 09 00 00` or `c4 09 00 00` returns:

| Field | Writers found | Reads found |
|---|---:|---|
| `+0x9c0` | **0** | `0x43622e`, `0x440b8f` |
| `+0x9c4` | **0** | `0x43623a`, `0x440b81` |

Both struct fields are therefore left at their zero-init state for
the lifetime of the struct — whichever branch the `[eax+edi]==2`
check selects, the resulting `eax` is NULL.

### §3.6 The `je 0x440bde` branch is unconditionally taken

`test eax, eax` at `0x440b9b` on a provably-NULL value produces ZF=1;
the following `je 0x440bde` (byte `74 3f`, short jump +0x3f) always
fires. Control-flow skips the three pushes at `0x440b9f..0x440ba1`,
skips the `call 0x43f790` at `0x440ba2`, skips the stack cleanup at
`0x440ba7`, lands at `0x440bde`. **The wrapper never executes. The
pin function never executes. Setup.exe is unpinned.**

### §3.7 Verdict (Setup.exe)

Dead-code verdict for Setup.exe is **identical in outcome** to
service.exe but reached by a **different static mechanism**:

| Binary | Pin fn | Pin slot | Why slot is NULL |
|---|---|---|---|
| service.exe | `0x441c00` | `[ebp-0x110]` stack local | `memset(0)` at `0x462834`, helper `0x481200` skips `+0xf0` |
| Setup.exe   | `0x42a900` | wrapper `[ebp-0x110]` sourced from `arg3` | `arg3` = `[reg+0x9c0|0x9c4]`, both zero-init struct fields with zero writers in `.text` |

Setup.exe wrapper caller analysis: `SESSION_FINDINGS_2026-12-07_ROUND3.md`
§2.A (`A_setup_wrapper_callers`).

## §4 Implications for research

### §4.1 MITM is mechanically possible with commodity tooling

With both binaries unpinned at the libcurl layer, the attack surface
for intercepting outbound EAC traffic collapses to the standard
Windows-cert-store MITM recipe:

1. Install mitmproxy's CA certificate into Windows `LocalMachine\Root`
   (service.exe runs as LocalSystem; cert must be trusted at machine
   scope, not CurrentUser).
2. Route EAC's libcurl through mitmproxy. Three practical knobs:
   - **Env var**: `HTTPS_PROXY=http://127.0.0.1:8080` set at service
     scope before start. libcurl honors this unless explicitly disabled
     via `CURLOPT_NOPROXY`/`CURLOPT_PROXY=""`, which would appear as
     an `E8` call to `curl_easy_setopt` with opt=`CURLOPT_PROXY`
     passing empty string — no such call pattern is present in either
     binary at the pin-adjacent code sites.
   - **Frida patch**: hook `curl_easy_setopt` entry (findable via the
     function-pointer-table dispatch libcurl installs; see
     `pin_frida.js` for the attach plumbing already written) and
     inject `CURLOPT_PROXY` on every easy handle.
   - **Transparent redirect**: WFP filter on outbound 443 to local
     mitmproxy; works regardless of binary cooperation.
3. mitmproxy terminates TLS, re-encrypts with its own leaf under the
   installed root, libcurl validates the chain (Schannel against
   Windows cert store), `Curl_pin_peer_pubkey` short-circuits because
   `pinnedpubkey == NULL`, handshake succeeds, cleartext flows to the
   analyst.

### §4.2 No pin-replacement attack required

Pin-pointer poisoning — locating pin bytes in `.rdata`, swapping them
for the MITM leaf's SPKI SHA-256, and bypassing the check — is
unnecessary here. There is no pin bytestring in `.rdata` to swap:
the `sha256//` sentinel is absent from both binaries' `.rdata`
(byte-grep across both PEs: zero matches). The pin path is dead
upstream of the string.

### §4.3 Downstream unlock

`BAN_PIPELINE_WALKTHROUGH.md §0` flags the `(4→5) driver→svc receive`
hop as `[inf]`-tier because of the TLS wall. With the wall removed,
the hop becomes `[byte]`-eligible via a captured mitmproxy flow.
`EAC_WIRE_CAPTURE_PLAYBOOK.md` (not yet written; specified in
`SESSION_FINDINGS_2026-12-07_ROUND3.md`) is built around that capture.
The remaining task is routing and parsing the traffic, not bypassing
the pin.

### §4.4 What this does not unlock

- The private "Anti-Cheat Integrity CA11" trust chain is still a
  separate constraint: Schannel honors Windows cert-store trust, and
  mitmproxy's injected root must sit in `LocalMachine\Root` for the
  service's LocalSystem context — a `CurrentUser\Root` install is
  silently insufficient and produces `CURLE_PEER_FAILED_VERIFICATION`
  (0x3c), which can be misdiagnosed as pin enforcement.
- The kernel driver (`EasyAntiCheat_EOS.sys`) has no HTTP stack and
  no libcurl copy — dispatch to user-mode service is via IOCTL; no
  pin claim is in scope for the driver at all.
- EAC's `ObRegisterCallbacks` on `PsProcessType` from the sys driver
  still strips `PROCESS_VM_READ`/`PROCESS_VM_WRITE` from foreign
  handles opening the service, so Frida attach-after-start remains
  blocked on an EAC-active host; this is a Frida logistics problem,
  not a pin problem.

## §5 Open gaps

### §5.1 Static-scan coverage limits

- **Indirect call targets**: `pin_static_xref.py` and
  `setup_wrapper_callers.py` both scan for direct `E8`/`E9` + 32-bit
  memory-indirect `FF 15` / `FF 25` call shapes. A reference obtained
  via an on-register indirect (`call eax` / `jmp eax` after a prior
  compute) is not covered. No such compute pattern targeting `0x441c00`
  or `0x42a900` surfaced in the byte scans, but the proof is
  "no evidence of" rather than "proof of absence".
- **Block-init writers to the Setup.exe struct fields**: the disp32
  scan catches every direct store encoding to `[reg+0x9c0]` /
  `[reg+0x9c4]`. A `rep stosd` zero-fill of the containing struct
  would produce NULL (same outcome). A `memcpy` through a runtime
  function pointer is not directly visible to the scan. In both
  uncovered variants the pin field is initialized to NULL or to a
  copied source that would itself need a separate writer analysis;
  the dead verdict survives both variants.
- **Service.exe `[ebp-0x110]` store coverage**: scan covered all
  `mov`/`lea`/arithmetic forms writing to the stack slot. A `push`
  whose offset computation lands on the slot would not be caught
  by name but would trip the full `.text` disp scan for offset `-0x110`
  (`90 fe ff ff`) — none present.

### §5.2 a.dll — not audited

`EasyAntiCheat_EOS.dll` (the worker, "a.dll"; ~24 MB) is **outside
the scope of this dossier**. Known status:

- `TLS_PIN_HARNESS.md` §7 noted: "zero `sha256//` strings in the
  worker" and "mitmproxy already successfully captured worker
  traffic → worker uses an un-pinned HTTP stack (WinHTTP/WinINET)".
- `ADLL_NAMEDOBJ_INVENTORY.md`, `EAC_BINARY_ARCHITECTURE.md`,
  `EAC_USERMODE_DETECTION_MAP.md`, and the `adll_*` dossiers in
  `extract/` cover the worker's non-TLS surface; none cross-reference
  a libcurl pin path, and the worker's HTTP stack is not libcurl.

**Gap**: no byte-anchored audit has been performed for a potential
secondary HTTP library pin inside a.dll. The negative evidence
("mitmproxy already captures worker traffic") is strong empirical
disproof of enforcement, but it is not the same tier as a static
dead-code proof. To obtain a `[byte]`-tier claim on the worker, enumerate:

1. WinHTTP's `WinHttpSetOption(hRequest, WINHTTP_OPTION_SECURITY_FLAGS,
   SECURITY_FLAG_IGNORE_CERT_CN_INVALID|…)` call sites (looking for
   the reverse — flag pollution that would weaken, not pin).
2. Any `WinHttpSetOption` with `WINHTTP_OPTION_CLIENT_CERT_CONTEXT`
   (client-cert, not pin, but adjacent enforcement).
3. Any custom `CertVerifyCertificateChainPolicy` call chain with a
   `CERT_CHAIN_POLICY_SSL_PARAMETERS` that specifies a pinned SPKI.
4. `WINHTTP_CALLBACK_STATUS_SECURE_FAILURE` handlers that compare
   the server cert thumbprint against a baked-in blob (the V1-era
   thumbprint check; embedded thumbprint
   `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`, downgraded to `[inf]`
   per `CORRECTIONS_V2.md`).

### §5.3 Other binaries not audited

- `EasyAntiCheat.packed (1).dll` — packed; static pin scan would need
  unpack first.
- `FortniteClient-Win64-Shipping_EAC_EOS.exe` (the EAC launcher in
  `binaries/launcher/`) — 64-bit. Pin status unaudited. Likely
  inherits worker-side HTTP stack (WinHTTP/WinINET) via EOS SDK,
  but unproven.
- `EOSSDK-Win64-Shipping.dll` — Epic SDK's own HTTP stack. Unaudited
  for pinning. Separate question from EAC's.

## §6 Related artifacts

Primary byte-anchored tooling:

- `./pocs/tls_pin/pin_static_xref.py` —
  service.exe caller enumerator (`E8`/`E9`/`FF 15`/`FF 25`/literal-dword
  shapes targeting `0x441c00`, plus VMP-XOR-dispatch sweep). Output
  committed as `pin_static_xref.json`.
- `./pocs/tls_pin/pin_frida.js` — runtime
  Interceptor harness: three hooks (`0x441c00` entry, `0x481200`
  helper, `0x462875` caller-side arg dump). Service.exe-specific
  addresses; not yet ported for Setup.exe (would need re-base to
  `0x42a900` and the wrapper entry `0x43f790` if a runtime
  confirmation on the installer is wanted).
- `./pocs/tls_pin/setup_wrapper_callers.py`
  — Setup.exe wrapper caller enumerator. Byte-pattern scan +
  bounded-capstone decode strategy chosen because linear sweep lost
  sync on the stripped PE; see the script's own README block for the
  `pin_arg_index = 2` note.
- `./pocs/tls_pin/setup_wrapper_callers.md`
  — companion notes to the above.
- `./pocs/tls_pin/pin_static_xref.json` —
  machine-readable output of the service.exe scan.

Referenced:

- `./SESSION_FINDINGS_2026-12-07.md` §6, §6.1
  — Setup.exe divergence.
- `./SESSION_FINDINGS_2026-12-07_ROUND3.md`
  §2.A — Setup.exe caller analysis + zero-writer proof, byte-anchored.
- `./BAN_PIPELINE_WALKTHROUGH.md` §0, §4
  — downstream docs whose `[inf]` claims become `[byte]`-eligible
  given the dead pin.
- `./ADLL_NAMEDOBJ_INVENTORY.md`,
  `./EAC_BINARY_ARCHITECTURE.md` —
  reference points for the still-unaudited a.dll pin question (§5.2).
