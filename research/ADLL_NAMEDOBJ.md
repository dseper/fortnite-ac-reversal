---
title: "ADLL named-object probe surface"
last_updated: 2026-12-08
---

# ADLL named-object probe surface

The launcher's four encrypted named-object probes, covered static (§A)
and dynamic (§B). The four sites sit at `adll @ 0x18009bd6d..0x18009bea2`
and open encrypted `\BaseNamedObjects\` paths at preflight time.


---

## A. Static inventory — the 4 encrypted probes at adll @ 0x18009bd6d..0x18009bea2

## §0 Summary

The 4 named-object probes in adll live inside a function at ~`0x18009b4d9`
that uses a **multiplicative-hash decryption** keyed off a persistent 64-bit
seed `r11`. The seed is loaded once from stack slot `[rbp - 0x58]` at
`0x18009b98b`, held across all 4 probe decryptions, and depends on
caller state that cannot be reproduced statically. **Static recovery of the
11 imm64 constants and the decryption shape is complete; full plaintext
recovery requires one runtime read of r11 from a live adll under Frida.**

## §1 The 4 call sites (byte-anchored)

| # | Site RVA | Site VA | API |
|---:|---|---|---|
| 1 | `0x9bd93` | `0x18009bd93` | `OpenEventW` |
| 2 | `0x9be4f` | `0x18009be4f` | `OpenEventW` |
| 3 | `0x9beb3` | `0x18009beb3` | `OpenEventW` |
| 4 | `0x9bea2` | `0x18009bea2` | `OpenFileMappingW` |

Note: API resolution is via adll's Murmur3-fmix64 hash-dispatch (the
1,176-site hash-resolver documented in `CROSS_VENDOR_BASELINE_V2.md`),
NOT the IAT. `pefile.DIRECTORY_ENTRY_IMPORT` therefore returns no match
for these APIs, and the runtime harness hooks by site VA, not by IAT.

## §2 Decryption pattern

Each 8-byte chunk of the UTF-16LE named-object string is decrypted
inline as a function of a per-chunk imm64 `K` and the persistent seed
`r11`:

    tmp0   = r11 XOR K
    tmp1   = tmp0 * K                  ; mul-low
    shift  = (tmp1 >> 60)              ; variable shift amount (0..15)
    tmp2   = tmp1 >> 32
    tmp3   = tmp2 >> shift             ; rotate-like op
    tmp4   = tmp3 XOR tmp1
    tmp5   = tmp4 * K
    out    = K XOR tmp5 XOR <prev_tmp5_or_rsi>

(Shape reconstructed from the x64 disasm at `0x18009bd98..0x18009bdc4`
and three nearly-identical blocks that follow, each cycling through a
fresh imm64 K.)

This is a bespoke multiplicative hash — not a standard algorithm like
RC4, XTEA, Speck. It is deterministic given `(r11, K_sequence)`.

## §3 The 11 imm64 constants (byte-recovered)

Collected at these sites in call order:

| Site | Imm64 K | Role |
|---|---|---|
| `0x18009bd6d` | `0x4c2ee996bb94fca1` | 1st qword, probe #1 |
| `0x18009bd98` | `0x29d598d59b44ad6b` | 2nd qword, probe #1 |
| `0x18009bdcd` | `0xff53e2ab8af5323d` | 3rd qword, probe #1 |
| `0x18009bdde` | `0x68bb91db4ddd63bb` | 4th qword, probe #1 |
| `0x18009be0d` | `0x1c4991c8e358b353` | 5th qword, probe #2 |
| `0x18009be3c` | `0xefc13a68c37be15`  | 6th qword, probe #2 |
| `0x18009be53` | `0xb5aacedaa7322ae7` | 7th qword, probe #2 |
| `0x18009be82` | `0x625980d6fd1a74f`  | 8th qword, probe #3 |
| `0x18009bea0` | `0x7d5dc006b3ddb94e` | 9th qword, probe #3 |
| `0x18009bec4` | `0xcbaaa2e4b9ca2539` | 10th qword, probe #4 |
| `0x18009bef3` | `0x27fc2d6e5e556d2b` | 11th qword, probe #4 |

Each probe string is 2-3 qwords (16-24 bytes = 8-12 UTF-16 chars),
typical for a `Global\…` style named-object.

## §4 Stack-local write sites (where decrypted qwords land)

After each decryption completes, the output qword is written to a
stack buffer forming the Unicode string:

| Site | Dest slot | Written reg |
|---|---|---|
| `0x18009bd7a` | `[rbp - 0xa8]` | `rax` |
| `0x18009be4c` | `[rbp - 0x88]` | `rcx` |
| `0x18009be8f` | `[rbp - 0x90]` | `rdx` |
| `0x18009beb0` | `[rbp - 0x80]` | `rcx` |
| `0x18009bf00` | `[rbp - 0x78]` | `rcx` |

The buffers are consecutive enough that each named-object string
likely occupies a single `[rbp - 0x??]` offset range (string #1 at
`-0xa8..-0x90`, etc).

## §5 The persistent seed problem

`r11` is loaded from `[rbp - 0x58]` at **exactly one** instruction:
`0x18009b98b  mov r11, qword ptr [rbp - 0x58]`.

Writes to `[rbp - 0x58]` in the 32 KB window preceding target:

| VA | Instr |
|---|---|
| `0x180094e0c` | `mov [rbp-0x58], rdx` |
| `0x180096566` | `mov [rbp-0x58], r14` |
| `0x18009a129` | `mov [rbp-0x58], rcx` |
| `0x18009b5e4` | `mov [rbp-0x58], rax`  ← most recent |

Each of those writes depends on caller-supplied state (parameters,
global reads, prior-computed values) that chain back indefinitely.

Candidate seeds tried (all failed):

| Candidate | Result |
|---|---|
| `r11 = 0x180000000` (adll image base) | 0 printable strings recovered |
| `r11 = 0` | emulation crashed on memory fault |
| `r11 = 1` | 0 printable strings recovered |
| `r11 = ~0x180000000` | 0 printable strings recovered |

The seed is **not** a trivial constant. Likely one of:

1. Derived from `PEB->ProcessParameters` or similar runtime-only
   structure (would explain why module-base guess fails)
2. Derived from a per-process random nonce computed at adll init
3. Derived from the game's Fortnite build-id (ties the string
   obfuscation to the shipping build — ban mitigation measure)

## §6 Harness artifacts

| File | Purpose |
|---|---|
| `pocs/adll_namedobj/adll_namedobj_decrypt.py` | Unicorn emulator; runs the function from `~0x18009b4d9` to `0x18009bf22`, stack-sweeps for UTF-16LE strings afterward. |
| `pocs/adll_namedobj/adll_namedobj_frida.js` | Live-attach hooks at the 4 call sites capturing lpName from R8 at each API resolve. |

The Unicorn script prints the raw state after emulation and writes
`adll_namedobj_recovered.json`. Neither script implements the r11 seed
capture or a `--r11` option; see §B.

## §7 Recovery procedure (two-step)

1. Launch Fortnite in a VM (or on a sandboxed machine) with Frida
   attached:

        frida -n FortniteClient-Win64-Shipping.exe \
              -l pocs/adll_namedobj/adll_namedobj_frida.js

   Wait for the scan tick at the probe sites. Not implemented: the
   `adll_namedobj_frida.js` script installs no hook at `0x18009b98b`
   and does not emit a `seed` message; the actual r11 load site is
   unverified (see §B §9).

2. Re-run the Unicorn harness with the captured seed:

        python pocs/adll_namedobj/adll_namedobj_decrypt.py \
               --r11 0x<captured>

   Not implemented: `adll_namedobj_decrypt.py` has no `--r11` option
   and tries a hard-coded candidate list instead (see §B §4). The
   stack-sweep would produce the 4 decrypted named-object names once a
   valid seed is supplied.

Expected format: `Global\…` strings whose values name specific public
cheat tools that EAC fingerprints by sync-object presence. Candidates
from the community-cheat corpus: Cheat Engine's canonical mutex names,
KdMapper / Mapper namespaces, specific bypass-DLL sync primitives.
Confirming any of these would:

- Byte-anchor the public-cheat blacklist carried by adll
- Give a 1:1 mapping: running tool X -> EAC sees
  `Global\<X-name>` and flags
- Let defensive research catalogue which bypasses adll currently knows

## §8 Why this matters for `BAN_PIPELINE_WALKTHROUGH.md`

If recovered, these 4 strings become byte-anchored entries in the
detection catalog:

- 3 flags under the `open_event_probe` detection class
- 1 flag under the `open_file_mapping_probe` detection class

Each maps through the §3 telemetry rail into the §4 event dispatcher
case table, likely producing distinct `errors.com.epicgames.*` names
or distinct case-IDs in the 23-case event-emitter at `0x00413440`.

The §10 gap item "adll named-object probe decrypt" closes to `[byte]`
once step 2 of §7 succeeds. Until then it stays `[inf]` with the shape
recovered.

## §9 Known limitations

- Full decryption blocked on runtime seed
- Registers `r10`, `r9`, `rsi`, `rdi` also referenced in
  the pattern are initialized earlier in the function — the harness
  initializes them to 0, which may be incorrect
- The function containing the probes may have multiple basic-block
  paths that alternate decryption variants; the current emulation
  runs a single linear path
- No alternate-build comparison (if the Nov-2022 adll has the same
  seed derivation, running the harness there would confirm consistency)

---

## B. Frida runtime harness

Status: **partial** — the harness captures `lpName` directly at the 4
call sites via R8 (Win64 ABI arg3). The r11 seed hook is **not present
in the script**, and the claimed seed-load site (0x18009b98b) is
refuted by the script's own header. Both the primary (live-hook) and
fallback (Unicorn emulation) paths are documented below.

---

## §0 Recovery path

Recovery requires **one live run of the Frida script against Fortnite
with EasyAntiCheat_EOS.dll loaded**. The 4 lpName values are read
directly from R8 at the CALL instructions — no seed, no Unicorn, no
decrypt step. The Unicorn harness is a fallback for the case where
Frida cannot attach (kernel EAC armed, sandbox-only, or offline
bytes-only analysis).

The r11-seed-then-Unicorn path is not wired:
- `adll_namedobj_frida.js` does **not** install a seed hook and does
  **not** emit `{tag:"seed", r11:"..."}`. The script's own comment
  (line 87-93) says the 0x18009b98b load site "did not reproduce from
  the bytes at that VA; the actual load site is not yet identified."
- `adll_namedobj_decrypt.py` does **not** accept a `--r11` argument.
  Seeds are a hard-coded candidate list (module_base, zero, one,
  imagebase_hi_xor) tried in order; see line 168-173.

Implementing the two source changes listed in §9 as remediation would
make the r11-seed-then-Unicorn path recoverable.

---

## §1 Prerequisites

### Host
- Windows 10/11 on x64. Admin shell (elevated) for process attach.
- Fortnite installed and launchable through Epic Games Launcher
  (EAC kernel service is what installs cross-PID OpenProcess
  protection once armed; see attach caveat in script header
  lines 26-31).

### Frida toolchain
Either option works; `pip` is simpler on Windows:
```powershell
# Option A: Python-managed (recommended on Windows)
pip install frida frida-tools

# Option B: Node-managed
npm install -g frida-tools
```

Verify:
```powershell
frida --version
# expect 16.x or newer
```

### Attach permissions on Windows
- Elevated PowerShell or Command Prompt (Run as administrator).
- `SeDebugPrivilege` is granted implicitly to admin tokens; Frida
  acquires it via `AdjustTokenPrivileges` on injection.
- If EAC kernel driver (`EasyAntiCheat_EOS.sys`) is already loaded
  and armed, `OpenProcess(PROCESS_ALL_ACCESS)` against
  `FortniteClient-Win64-Shipping.exe` returns `ACCESS_DENIED`
  regardless of token privilege. See §8 troubleshooting for the
  sandbox-VM workaround called out in the script header.

### Python toolchain (for fallback / post-processing)
```powershell
pip install pefile unicorn
```

---

## §2 Script locations

On-disk files in `./pocs/adll_namedobj/`:

| File | Absolute path | Size | Role |
|---|---|---|---|
| Frida hook | `./pocs/adll_namedobj/adll_namedobj_frida.js` | 3928 B | Live R8 capture at 4 CALL sites |
| Unicorn decrypt | `./pocs/adll_namedobj/adll_namedobj_decrypt.py` | 11683 B | Offline emulation fallback |

Both files exist. **Harness status: present but incomplete** —
no seed hook, no `--r11` CLI flag.

---

## §3 Attach procedure (primary path — live hooks)

### Step 1 — Launch Fortnite
Start Fortnite via the Epic Games Launcher. Wait for the
"Anti-cheat initializing..." splash to complete and the main menu
to appear. At this point `EasyAntiCheat_EOS.dll` (adll) is mapped
into the Fortnite process and the probe function containing the 4
named-object sites may fire during the periodic scan tick.

### Step 2 — Attach from an elevated terminal
```powershell
# From the repo root (./):
frida -n FortniteClient-Win64-Shipping.exe `
      -l pocs/adll_namedobj/adll_namedobj_frida.js
```

Note the backtick (`` ` ``) is PowerShell line-continuation. For
Command Prompt use `^` or a single line. For Git Bash use `\`.

The script's own header (line 29) also lists the spawn-mode variant
if attach-mode fails due to cross-PID lockdown:
```powershell
frida -f FortniteClient-Win64-Shipping.exe --no-pause `
      -l pocs/adll_namedobj/adll_namedobj_frida.js
```

### Step 3 — Wait for probe fire
On successful load the script emits:
- `{tag:"info", msg:"adll base: 0x<base>"}`
- `{tag:"info", msg:"all 4 hooks armed; waiting for probe fire"}`

The Frida script **does not emit a `{tag:"seed", r11:"..."}` message**;
there is no r11 hook in the script. On each probe tick it emits:
```
{tag:"named_object.arg", api:"OpenEventW"|"OpenFileMappingW",
 site:"0x9bd6d"|"0x9bd89"|"0x9bdc0"|"0x9bea2",
 r8:"0x<va>", lpname:"<decoded UTF-16>"}
{tag:"named_object.ret", api:..., site:..., handle:"0x<handle>"}
```

The `lpname` field is the fully-decrypted plaintext read from the
R8 pointer at each CALL site — this **is** the recovery. Record
all four. That is the complete capture.

### Step 4 — Record output
Tee to a file (the `-o` flag Frida CLI doesn't have — use shell
redirection):
```powershell
frida -n FortniteClient-Win64-Shipping.exe `
      -l pocs/adll_namedobj/adll_namedobj_frida.js `
      *> scratchpad\frida_adll_capture.log
```
Then grep the log for `named_object.arg` lines.

### Step 5 — Trigger cadence
The probe function runs as part of adll's periodic scan tick
(cadence not independently confirmed; community reports put it at
30-60 s during active play; see `EAC_SESSION_LIFECYCLE.md` §4 for
the dispatcher wiring). Enter a
match, play ~2 minutes, exit to lobby; the probe will fire during
session setup and teardown.

---

## §4 Post-capture — recover the 4 strings

### Primary path (live capture succeeded)
The 4 strings are already in the Frida output as the `lpname`
field of each `{tag:"named_object.arg"}` message. Extract:

```powershell
# PowerShell one-liner — pull lpname values from the log
Select-String -Path scratchpad\frida_adll_capture.log `
              -Pattern '"lpname":"([^"]+)"' |
    ForEach-Object { $_.Matches.Groups[1].Value }
```

Expected: 4 unique UTF-16 strings. Write to
`scratchpad\adll_namedobj_recovered.json` manually or via a small
extraction script.

### Fallback path (Frida attach refused — Unicorn harness)

`adll_namedobj_decrypt.py` **does not accept `--r11`** (argparse is
not wired); `python ... --r11 0x<captured>` fails with an argparse
error. The script runs with no arguments and tries its hard-coded
seed candidate list:

```python
# adll_namedobj_decrypt.py:168-173
seed_candidates = [
    ("module_base",      IMG_BASE),         # 0x180000000
    ("zero",             0),
    ("one",              1),
    ("imagebase_hi_xor", IMG_BASE ^ 0xFFFFFFFFFFFFFFFF),
]
```

To run the fallback:
```powershell
cd ./
python pocs\adll_namedobj\adll_namedobj_decrypt.py
```

Output lands at
`pocs/adll_namedobj/adll_namedobj_recovered.json` (relative to the
script, per line 272; the script writes to its own directory, not
the scratchpad dir).

If all 4 seed guesses produce garbage (current state — see the
script's own line 266 note), the Unicorn path is blocked until either:
1. A live r11 capture is wired into the Frida script (see §9), or
2. The `FN_ENTRY_HINT = 0x18009b4d9` entry point is confirmed to be
   the actual function prolog (the script scans backwards for
   `push` prolog bytes on lines 76-82; not independently verified).

---

## §5 Expected format of the 4 strings

Named-object canonical form is `Global\<name>` (session-0 global
namespace) or `Local\<name>` (per-session). The 4 EAC probes target
cheat-tool synchronization primitives (3 events, 1 file-mapping) —
these are the fingerprints a public cheat creates so multiple
instances of itself can coordinate.

Format heuristic (what the decoded UTF-16 should look like):
- Prefix: `Global\`, `Local\`, or bare name with `\BaseNamedObjects`
  implicit.
- Body: ASCII printable, 4-64 chars typical, no spaces.
- Suffix: often a version tag, instance id, or random-looking hex.

Examples of the shape (NOT the actual EAC targets — illustrative
only):
- `Global\CheatToolXYZ_MainMutex`
- `Local\injector_v3_sync_ev`
- `Global\{GUID-STRING}_fm`

---

## §6 Candidate list — community-knowledge match

Once the 4 plaintexts are captured, match each against the public
cheat-tool catalog. Start with these source families:

### Cheat Engine (dbvm / vmware / direct)
- Canonical mutex/event names shipped with public CE builds. Search
  unknowncheats via the MCP tool:
  ```
  search_index "Cheat Engine mutex detection"
  search_index "CE_LockName"
  search_forum  "Cheat Engine named object"
  ```
- CE's `dbvm` kernel component also creates events during init;
  worth cross-referencing.

### KdMapper / drvmap / manual-mapper family
- KdMapper's IOCTL open event (if any). Search:
  ```
  search_index "kdmapper event"
  search_forum  "manual mapper named object"
  ```
- `drvmap` by Zer0Mem0ry — check its sync primitives.

### Common injectors
- Extreme Injector, Xenos, GuidedHacking injector family.
- DLL side-load helpers.
- Search:
  ```
  search_forum "injector mutex detection"
  search_forum "DLL injector named event"
  ```

### Game-specific cheat loaders
- Any Fortnite-targeted public cheat (OwnedCore, UnknownCheats
  marketplace listings) that creates sync primitives. Search:
  ```
  search_forum "fortnite cheat mutex"
  find_latest_offsets "fortnite cheat named object"
  ```

Forum content is untrusted: cite thread URLs and dates, and
distinguish reports from verified facts.

---

## §7 What to do after recovery

Each recovered plaintext becomes a byte-anchored evidence row.
Thread it through the analysis chain:

1. **Byte-anchor in inventory** — add each plaintext to
   `./ADLL_NAMEDOBJ_INVENTORY.md` with:
   - call-site VA (one of 0x18009bd6d, 0x18009bd89, 0x18009bdc0,
     0x18009bea2),
   - API (OpenEventW or OpenFileMappingW),
   - Frida capture timestamp,
   - UTF-16 byte sequence of the plaintext.

2. **Trace the telemetry rail** — open
   `./BAN_PIPELINE_WALKTHROUGH.md` §3 and
   map each hit from "named-object probe returned non-NULL handle"
   through the evidence packaging path to the server POST.

3. **Trace the event dispatcher** — open
   `./EAC_SESSION_LIFECYCLE.md` §4 and
   document which dispatcher slot queues the detection into the
   outbound batch.

4. **Confirm cheat fingerprint in catalog** — update
   `./EAC_NAMED_OBJECT_DETECTIONS.md`
   with the matched public cheat name and the first-seen date from
   the unknowncheats cite.

---

## §8 Troubleshooting

### Frida fails to attach
- **Symptom:** `frida -n FortniteClient-Win64-Shipping.exe` returns
  `unable to find process with name` or `access denied`.
- **Cause 1 — not elevated:** reopen PowerShell as administrator.
- **Cause 2 — EAC kernel lockdown:** once `EasyAntiCheat_EOS.sys`
  arms cross-PID OpenProcess protection, Frida cannot attach from
  usermode. Use spawn mode (`-f` instead of `-n`) — attaches before
  the driver arms. If spawn also fails, Fortnite is checking parent
  PID; run Frida from the Epic Games Launcher process context (or
  use a Windows sandbox VM where the EAC driver service is
  disabled, per script header line 30-31).
- **Cause 3 — anti-tamper refuses injection even in spawn mode:**
  the dll's own TLS callback / entrypoint may self-check. Fall
  back to the Unicorn harness in §4.

### r11 message never fires
- **Expected** — the script does not install a seed hook. The
  `{tag:"seed", r11:"..."}` message is not emitted by the current
  script. See §0 and §9.

### Decrypt still produces garbage
- All 4 hard-coded seed candidates produced empty-named output in
  the dry run (script lines 261-267: "no named-object strings
  recovered").
- **Root cause:** the function depends on caller-supplied state
  (globals, thread-local storage, prior call results) the Unicorn
  harness doesn't provide. Specifically:
  - RSI/RDI/R14 may hold "this" / context pointers from the caller.
  - A global decryption key may live at a data-section VA that
    the emulator can read (lazy-mapped to zeros, per line 205-213)
    but that reads zero instead of the real key.
- **Fix:** capture r11 (and likely also r14 + a `this` pointer)
  live via Frida and feed them in. The script's line 266 notes the
  intended next step ("Frida-hook adll @ 0x18009b98b to read r11
  live, then re-run this script with --r11 <captured_hex>"), but
  neither the Frida hook nor the `--r11` CLI handler is implemented.
- **Diagnostic check:** byte-decode the 16 bytes at `IMG_BASE +
  0x9b98b` in the dll with a hex viewer. The script's header
  (lines 90-93) reports those bytes "did not reproduce" the claimed
  `mov r11, [rbp-0x58]` pattern, so the claimed VA for the seed
  load does not match. Walk the basic blocks from the function
  entry (`FN_ENTRY_HINT = 0x18009b4d9`) to the first CALL site
  (0x18009bd6d) in a disassembler and find the real r11 write.

---

## §9 Hook-site and seed-site byte check

### Hook site table — grepped from the script itself
Grep result in `adll_namedobj_frida.js` for the 4 RVAs:
```
50:        { rva: 0x9bd6d, api: "OpenEventW"       },
51:        { rva: 0x9bd89, api: "OpenEventW"       },
52:        { rva: 0x9bdc0, api: "OpenEventW"       },
53:        { rva: 0x9bea2, api: "OpenFileMappingW" },
```

Effective VAs (adll image base is 0x180000000 per `IMG_BASE` in
decrypt.py line 43):
- 0x18009bd6d — OpenEventW CALL site (probe #1)
- 0x18009bd89 — OpenEventW CALL site (probe #2)
- 0x18009bdc0 — OpenEventW CALL site (probe #3)
- 0x18009bea2 — OpenFileMappingW CALL site (probe #4)

The script's header (lines 19-24) names the 4 CALL sites
and the `mov r8, [rsp+...]` loads that precede each. Those
match the hook table above. **Call-site hook geometry: consistent.**

### Seed-site mismatch — claimed VA does not verify
Claimed seed-load site: 0x18009b98b (`mov r11, [rbp-0x58]`).

**The script does not hook 0x18009b98b.** Its header (lines 87-93)
states:
> "The persistent seed (r11) that drives the name-decryption
> primitive is loaded from a per-process stack slot earlier in
> the enclosing function (adll+0x9bb6e..0xa0b7d). The prior claim
> that the seed-load site is 0x18009b98b did not reproduce from
> the bytes at that VA this session; the actual load site
> is not yet identified; pending a clean basic-block walk."

**Conclusion:** the 0x18009b98b seed anchor is **UNVERIFIED** and
refuted by the script's own header; re-walk the basic blocks to find
the actual load site.

### Remediation: implement seed capture

Two source edits required:

1. **Add seed hook to `adll_namedobj_frida.js`:**
   ```javascript
   // After the SITES loop — once the real seed-load VA is found:
   Interceptor.attach(base.add(0x<REAL_SEED_LOAD_RVA>), {
       onEnter() {
           send({ tag: "seed",
                  r11: this.context.r11.toString() });
       }
   });
   ```
   The RVA has to be resolved by basic-block-walking from
   `0x18009b4d9` (`FN_ENTRY_HINT`) forward to the first use of r11
   in the function body, in a disassembler (Ghidra/IDA/Binja).

2. **Add `--r11` argparse handler to `adll_namedobj_decrypt.py`:**
   ```python
   import argparse
   ap = argparse.ArgumentParser()
   ap.add_argument("--r11", type=lambda x: int(x, 0),
                   default=None,
                   help="live-captured r11 seed from Frida")
   args = ap.parse_args()
   # ...
   if args.r11 is not None:
       seed_candidates = [("live", args.r11)]
   ```
   Then also widen the harness to also take `--r14` / `--rsi` /
   `--rdi` if the garbage-output investigation (§8) shows those
   are context pointers.

Once both edits land, one r11 capture + one Unicorn re-run yields
the recovered plaintexts. Until then, the primary path is live R8
capture (§3), and the Unicorn fallback is blocked by context
dependencies (§8).

---

## Appendix — status summary

| Item | Status |
|---|---|
| Frida script exists on disk | verified (3928 B) |
| Unicorn script exists on disk | verified (11683 B) |
| 4 CALL-site RVAs byte-anchored | verified (0x9bd6d / 0x9bd89 / 0x9bdc0 / 0x9bea2) |
| R8-reads-lpName geometry | verified (Win64 ABI arg3, script header lines 14-17) |
| Seed-site 0x18009b98b | **REFUTED** by script header 87-93 |
| Script emits `{tag:"seed", r11:"..."}` | **NO** (not wired) |
| decrypt.py accepts `--r11` CLI | **NO** (no argparse) |
| decrypt.py produces real strings with current seeds | **NO** (header line 261-267) |
| Primary recovery path (live Frida R8 capture) | **UNBLOCKED** — needs live Fortnite run |
| Fallback recovery path (Unicorn) | **BLOCKED** on seed + context captures |
