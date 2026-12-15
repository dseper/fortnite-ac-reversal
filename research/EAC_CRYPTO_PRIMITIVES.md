---
title: EAC Cryptographic / Hash Primitive Catalog — byte-anchored
date: 2026-12-07
scope: Every crypto / hash primitive detectable by byte-signature across
       the 4 shipping EAC binaries (`EasyAntiCheat_EOS.sys`,
       `EasyAntiCheat_EOS.dll`, `EasyAntiCheat_EOS.exe`,
       `EasyAntiCheat.packed (1).dll`). Per primitive: imm constant,
       count per binary, cited scan command, and representative VAs
       (file-offset → RVA → VA using the PE section layout in §0.1).
sources:
  - scratchpad/crypto_primitive_scan.py (primary scanner; 50 patterns)
  - scratchpad/sha256_table_verify.py   (K[0..7] + H[0..7] + SHA-1/MD5 IV
                                         sequence verification)
  - scratchpad/k_sanity_check.py        (named-object K context dumps)
  - scratchpad/misc_crypto_strings.py   (ASCII literal hunt + PE layouts)
  - scratchpad/f2_crypto_verify.py      (re-verifier — byte-authoritative
                                         offsets + VA translation for every
                                         row in §D..§D3, §G; writes
                                         scratchpad/f2_crypto_results.json)
  - EAC_HASH_DISPATCH_CATALOG.md (§A / §B sites; this file byte-anchors the
                                  finalizer constants + per-site counts)
  - ADLL_NAMEDOBJ_INVENTORY.md   (§G sites; this file adds the
                                  byte-anchored confirmation that 5 of
                                  the 11 K imm64s are re-used as generic
                                  dispatch salts elsewhere)
evidence_tier:
  [byte] every count in §A..§J is a `data.find()` loop over the raw file
         bytes; every VA cited resolves through the PE section table in
         §0.1 (file-off → RVA → VA).
  [inf]  the per-primitive "usage" cell is inferred from surrounding
         code shape (REX.W + movabs prefix, enclosing `.pdata` function,
         dossier attribution).
confidence: high for the counts (reproducible to the byte); medium for
            the usage inference (tracked as "[inf]" where only the
            constant is in evidence and no call site is attributed).
---

# EAC Cryptographic / Hash Primitive Catalog

## 0. Binaries + reproduction

### 0.1 PE section layout (for every file-off → VA reference in §A..§J)

Produced by `scratchpad/misc_crypto_strings.py`
(`pefile.PE(path, fast_load=True)` → `pe.sections`).

| Tag | File | Size | ImageBase | `.text` VA range | `.rdata` VA range | `.data` VA range |
|---|---|---:|---|---|---|---|
| `adll` | `EasyAntiCheat.packed (1).dll` | 36,403,128 | `0x180000000` | `0x180001000..0x1800e94ca` | `0x1800ea000..0x180102618` | `0x180103000..0x1822140c0` (incl. unnamed slab `0x18221a000..0x1822fd000`) |
| `bdll` | `EasyAntiCheat_EOS.dll`         | 24,245,760 | `0x180000000` | `0x180001000..0x180292a1a` | `0x180293000..0x180309fec` | `0x18030a000..0x180390000` (VMP blob `0x180390000..0x181791000`) |
| `svc`  | `EasyAntiCheat_EOS.exe`         |  1,041,336 | `0x000400000` | `0x000401000..0x0004afe5c` | `0x0004b0000..0x0004d10f4` | `0x0004d2000..0x0004d58e8` |
| `drv`  | `EasyAntiCheat_EOS.sys`         | 46,171,808 | `0x140000000` | `0x140001000..0x14027c464` | `0x14027d000..0x140326834` | `0x140327000..0x140377d30` (incl. unnamed VMP slab `0x14038d000..0x142c46000`) |

File-offset → VA mapping used throughout this doc:
`va = ImageBase + section_rva + (file_off − section_raw_off)`.

### 0.2 Reproducers (all in scratchpad)

```
python crypto_primitive_scan.py   # full 50-pattern byte-count matrix
python sha256_table_verify.py     # SHA-256 K[0..7] + H[0..7] 32-byte sequences
python k_sanity_check.py          # named-object K context dumps
python misc_crypto_strings.py     # ASCII literal hunt + PE layouts
```

Each is `pefile` + raw `open(..., 'rb').read()` + `bytes.find()` only. No
disassembler dependency.

### 0.3 Verdict

EAC's crypto stack is thin and is almost entirely shape-reused as
**hash-based control-flow obfuscation**, not confidentiality:

- One Murmur-finalizer (M1 `0xff51afd7ed558ccd`) powers 1,176 driver
  dispatch sites (§A).
- One SplitMix64 multiplier (`0x94d049bb133111eb`) powers 1,973 b.dll
  dispatch sites + 565 adll dispatch sites (§B).
- SHA-256 K + H tables are present as `.rdata` literals in adll + bdll
  + driver (§D), consistent with a windowed self-hash witness, not a
  user-facing crypto surface.
- **Zero** AES S-box, **zero** AES-NI opcodes, **zero** ChaCha20
  `expand 32-byte k` literal, **zero** long HMAC pad runs, **zero**
  SHA-1 K literal (§C / §F / §E / §D2).
- Only `svc.exe` imports Windows crypto (BCrypt/NCrypt/Schannel/CryptX)
  via the classic PE import table — the other 3 binaries carry **no**
  BCrypt string, **no** NCrypt string (§I / §J).

That is: **everything that looks like "crypto" inside the 3 obfuscated
binaries is hash-finalizer dispatch, not content encryption.** Content
encryption lives in svc.exe's static libcurl + Schannel + NCrypt/TPM
link, surfaced as plaintext ASCII strings in `.rdata`.

---

## §A Murmur3-fmix64 finalizer — API hash-dispatch (driver only)

### A.1 The two canonical fmix64 imm64s

Canonical MurmurHash3 `fmix64`:

```c
h ^= h >> 33;
h *= 0xff51afd7ed558ccd;   // M1
h ^= h >> 33;
h *= 0xc4ceb9fe1a85ec53;   // M2
h ^= h >> 33;
```

**EAC's variant (reproduced from `EAC_HASH_DISPATCH_CATALOG.md §2.2`):**
no pre-shift, variable `>> ((rdx>>60)&0x3f)` middle shift, **M1 reused
for the second multiply** instead of M2, final XOR with the input `x`
instead of with `(h >> 33)`. That is: **M1 appears, M2 does not.**

### A.2 Byte-anchored counts

| Constant | 8-byte LE pattern | adll | bdll | svc | drv |
|---|---|---:|---:|---:|---:|
| `0xff51afd7ed558ccd` (M1) | `CD 8C 55 ED D7 AF 51 FF` | **0** | **0** | **0** | **1,176** |
| `0xc4ceb9fe1a85ec53` (M2) | `53 EC 85 1A FE B9 CE C4` | **0** | **0** | **0** | **0** |

Scan command (crypto_primitive_scan.py pattern `A_fmix64`):

```
python -c "d=open(r'./EasyAntiCheat_EOS.sys','rb').read(); \
    print('M1:',d.count(bytes.fromhex('CD8C55EDD7AF51FF'))); \
    print('M2:',d.count(bytes.fromhex('53EC851AFEB9CEC4')))"
# M1: 1176
# M2: 0
```

### A.3 Representative VAs (first 5 of 1,176 M1 hits in driver)

File offsets printed by scanner: `0x9eb3, 0xa9bb, 0xaa87, 0xaebe, 0xaf31`.
Each is at `site_va + 2` where `site_va` is the `movabs rdx, imm64`
instruction start (REX.W prefix + opcode = 2 bytes).

| File off | VA of imm64 | VA of instruction | `.pdata` enclosing fn (per upstream catalog) |
|---|---|---|---|
| `0x09eb3` | `0x14000aab3` | `0x14000aab1` | `0x14000aa94` (first M1 site, prototype prologue) |
| `0x0a9bb` | `0x14000b5bb` | `0x14000b5b9` | `0x14000b5aa` |
| `0x0aa87` | `0x14000b687` | `0x14000b685` | `0x14000b67c` |
| `0x0aebe` | `0x14000babe` | `0x14000babc` | `0x14000b67c` |
| `0x0af31` | `0x14000bb31` | `0x14000bb2f` | `0x14000b67c` |

Full 1,176-row table + `.pdata` function attribution lives in
`EAC_HASH_DISPATCH_CATALOG.md §2.3` / `pocs/hash_dispatch/driver_m1_sites.csv`.

### A.4 Usage

Per-site hash-finalizer step of the driver's **ntoskrnl export-pointer
resolver** (§2.2 of upstream catalog). Replaces the driver's IAT: `rcx`
is a compile-time sub-hash of a kernel export name, the kernel of §A.1
spins it into a table index, the index resolves against a `.rdata`
function-pointer table loaded via `[rip+disp32]`. Pre-image on the
API-name space fails: 0 hits across 92,650 API-name × 10-hash-family
candidates (`§4.3` upstream).

**Note on the IRP_MJ_DEVICE_CONTROL site.** One of the 1,176 M1 sites
(`0x1400877c5`, byte-anchored prologue at file off `0x86bc5`) feeds the
packed `(DeviceObject << 28) | Irp` composite as input instead of an
export-name sub-hash, indexing into the 115-entry sparse jump table at
`VA 0x14031cb30`. See `EAC_HASH_DISPATCH_CATALOG.md §2.5`.

---

## §B SplitMix64-M2 finalizer — b.dll + adll dispatch

### B.1 Constants

SplitMix64 standard pair (Vigna):

```c
z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;   // m1 — does NOT appear
z = (z ^ (z >> 27)) * 0x94d049bb133111eb;   // m2
return z ^ (z >> 31);
```

EAC's b.dll resolver uses **only `m2 = 0x94d049bb133111eb`** and share-folds
the constant across a `mov r*, imm32 ; shl r*, 32 ; or r*, imm32'`
sequence so the 8-byte LE literal never appears contiguous. Only the
**high-32 half `BB 49 D0 94`** is directly byte-matchable.

*Note:* `source_mds/25_splitmix64_clustering_bdll.md` labels this
constant "SplitMix64 m1"; `0x94d049bb133111eb` is Vigna's **m2**.

### B.2 Byte-anchored counts

LE encoding of `0x94d049bb133111eb` is `EB 11 31 13 BB 49 D0
94` (not `EB 11 31 33 BB 49 D0 94`; byte 3 is `13`, not `33`).
Verified via `python -c "import struct;
print(struct.pack('<Q', 0x94d049bb133111eb).hex())"` →
`eb113113bb49d094`.

| Constant | Pattern (LE) | adll | bdll | svc | drv |
|---|---|---:|---:|---:|---:|
| Full 64-bit `0x94d049bb133111eb` | `EB 11 31 13 BB 49 D0 94` | **0** | **0** | **0** | **1** |
| High-32 half `0x94D049BB` | `BB 49 D0 94` | **565** | **1,973** | **0** | **1** |
| Low-32 half `0x133111EB` | `EB 11 31 13` | **0** | **0** | **0** | **1** |

Scan command (crypto_primitive_scan.py pattern `B_splitmix`):

```
python -c "d=open(r'./EasyAntiCheat_EOS.dll','rb').read(); \
    print('full64:',d.count(bytes.fromhex('EB113113BB49D094'))); \
    print('hi32:  ',d.count(bytes.fromhex('BB49D094')))"
# full64: 0
# hi32:   1973
```

Driver full64 one-liner (shows the lone hit location, the one that
proves full-64 encoding exists in the VMP slab):

```
python -c "d=open(r'./EasyAntiCheat_EOS.sys','rb').read(); \
    i=d.find(bytes.fromhex('EB113113BB49D094')); print(hex(i))"
# 0x265b972
```

### B.3 Representative VAs

**bdll** (first 5 of 1,973):

| File off | VA of imm32 | Section |
|---|---|---|
| `0x00417` | `0x180001017` | `.text` (one of bdll's early resolver stubs) |
| `0x00506` | `0x180001106` | `.text` |
| `0x005f6` | `0x1800011f6` | `.text` |
| `0x00673` | `0x180001273` | `.text` |
| `0x006dc` | `0x1800012dc` | `.text` |

Full 1,973-row table lives in `pocs/hash_dispatch/bdll_splitmix64_sites.csv`.

**adll** (first 5 of 565):

| File off | VA of imm32 | Section |
|---|---|---|
| `0x02b4d` | `0x18000374d` | `.text` |
| `0x02d7a` | `0x18000397a` | `.text` |
| `0x02e83` | `0x180003a83` | `.text` |
| `0x02f38` | `0x180003b38` | `.text` |
| `0x0387b` | `0x18000447b` | `.text` |

**Finding:** adll (the packed/launcher-side
EAC component) also ships the SplitMix64-M2 dispatcher. 565 high-32
occurrences in adll `.text` — scaled against bdll's 1,973 (~29%) —
suggests adll has a proportionally sized resolver layer, consistent
with adll being the preflight runtime host. This extends the upstream
catalog's b.dll-only splitmix scope to **b.dll + adll**.

**drv** (1 full-64 hit, co-located hi-32): full-64 at file off
`0x265b972`, hi-32 at file off `0x265b976` (= full-64 start + 4
bytes, which is byte 4 of the little-endian encoding — i.e. the
same literal counted twice, once by each pattern). That offset
falls in the unnamed VMP slab (file `[0x33a800..0x2bf2c00]`, VA
`0x14038d000..0x142c46000`). Specifically
`va = 0x14038d000 + (0x265b972 − 0x33a800) = 0x1406ad172`. Likely a
data-section literal inside VMP-encrypted data, not an instruction
immediate — see upstream catalog §2.1 which notes "the lone splitmix
hit in the VMP blob is a data-section literal, not an instruction
immediate". Verify: `xxd -s 0x265b972 -l 8 EasyAntiCheat_EOS.sys`
reads `eb 11 31 13 bb 49 d0 94`.

### B.4 Usage

Per-site hash-finalizer step of the b.dll/adll **ntdll+kernel32 syscall
resolver** chain: walk `_LDR_DATA_TABLE_ENTRY` via PEB, finalize a
compile-time name hash with the split-loaded `0x94d049bb133111eb`
multiplier, index a `.rdata` function-pointer bucket, `call rax` or
inline `syscall`. See `EAC_HASH_DISPATCH_CATALOG.md §3.3` for the full
per-site shape.

---

## §C AES — absent as a byte signature

### C.1 What was scanned

| Pattern | Hex | Semantics |
|---|---|---|
| Rijndael forward S-box first 4 bytes | `63 7C 77 7B` | Standard AES S-box table start |
| Rijndael forward S-box first 8 bytes | `63 7C 77 7B F2 6B 6F C5` | First row of S-box (tighter false-positive filter) |
| Rijndael inverse S-box first 4 bytes | `52 09 6A D5` | InvS-box table start |
| AES Rcon first 8 bytes | `01 00 00 00 02 00 00 00` | Round constants Rcon[1..2] |
| AES-NI AESENC opcode | `66 0F 38 DC` | `aesenc xmm, xmm` |
| AES-NI AESENCLAST opcode | `66 0F 38 DD` | `aesenclast xmm, xmm` |
| AES-NI AESKEYGENASSIST opcode | `66 0F 3A DF` | `aeskeygenassist xmm, xmm, imm8` |
| AES-GCM tag magic | `54 53 4D 2D` (`"TSM-"`) | Task-hint magic |
| ASCII "AES" | `41 45 53` | Literal library-name string |

### C.2 Counts

| Pattern | adll | bdll | svc | drv |
|---|---:|---:|---:|---:|
| S-box fwd (4B) | **0** | **0** | **0** | **0** |
| S-box fwd (8B) | **0** | **0** | **0** | **0** |
| InvS-box (4B) | **0** | **0** | **0** | **0** |
| Rcon (8B, weak signature) | 12 | 19 | 5 | 16 |
| AESENC | **0** | **0** | **0** | **0** |
| AESENCLAST | **0** | **0** | **0** | **0** |
| AESKEYGENASSIST | **0** | **0** | **0** | **0** |
| `"TSM-"` (0x54534d2d) | **0** | **0** | **0** | **0** |
| ASCII `"AES"` | 20 | 18 | 4 | 0 |

### C.3 Interpretation

- **Rijndael S-box: zero hits.** Both forward and inverse. There is no
  table-based AES implementation statically present in any of the 4
  binaries.
- **AES-NI opcodes: zero hits.** No hardware-accelerated AES either.
- **Rcon pattern is a false-positive signature.** `01 00 00 00 02 00 00 00`
  is a common two-u32 literal sequence (`{1,2}` as an array); the
  12/19/5/16 hits are generic data patterns, not AES Rcon tables. (A
  true AES Rcon literal would also show a S-box hit nearby; none do.)
- **ASCII `"AES"` hits** (20/18/4/0): these are substrings of the
  `"AES-128"` and `"AES-256"` library-name strings bundled in the
  mbedTLS / wolfSSL / libsodium-style algorithm registry blob in adll
  and bdll `.rdata` (adll first-hit `0xfda0a`, bdll first-hit
  `0x302d40`). The driver has **zero** `"AES"` substrings —
  consistent with the driver carrying no user-crypto surface.

The task-hint 0x54534d2d magic was scanned for explicitly — **0 hits
anywhere**. If EAC is doing AES-NI AES-GCM inside svc.exe's libcurl
glue it does so via Schannel (§J), not via a code path with that
magic literal.

### C.4 Open gap

The `"AES-128"` / `"AES-256"` strings in adll/bdll `.rdata` are
algorithm-registry labels, not evidence that AES is invoked at
runtime. No byte-anchored AES primitive site exists in this binary set.
Confirming whether a statically-linked AES implementation (table-less,
bit-sliced, or constant-time fused-multiply) is present would require
constant-time semantic recognition on the code — out of scope for this
byte-signature catalog.

---

## §D SHA-256 — present (K + H tables) in adll + bdll + driver, absent in svc

### D.1 Patterns

| Pattern | LE bytes | Meaning |
|---|---|---|
| K[0] = `0x428a2f98` | `98 2F 8A 42` | First round constant |
| K[1] = `0x71374491` | `91 44 37 71` | Second round constant |
| K[0..1] joined (8B) | `98 2F 8A 42 91 44 37 71` | K-table alignment anchor |
| K[0..3] joined (16B) | `98 2F 8A 42 91 44 37 71 CF FB C0 B5 A5 DB B5 E9` | Stronger anchor |
| K[0..7] joined (32B) | 32 bytes: `98 2F 8A 42 ... D5 5E 1C AB` | K-table witness |
| K[63] = `0xc67178f2` | `F2 78 71 C6` | Last K — K-table end witness |
| H[0] = `0x6a09e667` | `67 E6 09 6A` | IV first word |
| H[0..7] joined (32B) | `67 E6 09 6A ... 19 CD E0 5B` | Full IV witness |

### D.2 Counts

| Pattern | adll | bdll | svc | drv |
|---|---:|---:|---:|---:|
| K[0] 4B | 3 | 3 | **0** | 3 |
| K[1] 4B | 3 | 3 | **0** | 3 |
| K[0..1] 8B | 2 | 2 | **0** | 2 |
| K[0..3] 16B | 2 | 2 | **0** | 2 |
| K[0..7] 32B | **2** | **2** | **0** | **2** |
| K[63] 4B | 3 | 3 | **0** | 3 |
| H[0] 4B | 3 | 26 | **0** | 2 |
| H[0..3] 16B | 2 | 9 | **0** | 1 |
| H[0..7] 32B | **1** | **4** | **0** | **1** |

### D.3 Representative K/H locations (full K-table witness)

K[0..7] 32-byte witness — every byte-contiguous occurrence of the
prefix `98 2F 8A 42 91 44 37 71 CF FB C0 B5 A5 DB B5 E9 5B C2 56 39
F1 11 F1 59 A4 82 3F 92 D5 5E 1C AB`:

| Bin | File off | Section | VA | `xxd` verify |
|---|---|---|---|---|
| adll | `0x0f53c0` | `.rdata` | `0x1800f69c0` | `xxd -s 0xf53c0 -l 32 "EasyAntiCheat.packed (1).dll"` |
| adll | `0x17eab62` | `.data`  | `0x1817ec962` | `xxd -s 0x17eab62 -l 32 "EasyAntiCheat.packed (1).dll"` |
| bdll | `0x2e7120` | `.rdata` | `0x1802e8120` | `xxd -s 0x2e7120 -l 32 EasyAntiCheat_EOS.dll` |
| bdll | `0x2f2b40` | `.rdata` | `0x1802f3b40` | `xxd -s 0x2f2b40 -l 32 EasyAntiCheat_EOS.dll` |
| drv  | `0x2d94a0` | `.rdata` | `0x1402daaa0` | `xxd -s 0x2d94a0 -l 32 EasyAntiCheat_EOS.sys` |
| drv  | `0x311d00` | `.rdata` | `0x140313300` | `xxd -s 0x311d00 -l 32 EasyAntiCheat_EOS.sys` |

Driver has **exactly 2** K[0..7] hits: `0x2d94a0` and `0x311d00`.
Offset `0x3123c0` is 0x2C0 past the second hit and holds unrelated
`.rdata` bytes (`af2dc8a66965c915...`).

H[0..7] 32-byte witness — every byte-contiguous occurrence of
`67 E6 09 6A 85 AE 67 BB 72 F3 6E 3C 3A F5 4F A5 7F 52 0E 51 8C 68
05 9B AB D9 83 1F 19 CD E0 5B`:

| Bin | File off | Section | VA | `xxd` verify |
|---|---|---|---|---|
| adll | `0x0f2950` | `.rdata` | `0x1800f3f50` | `xxd -s 0xf2950 -l 32 "EasyAntiCheat.packed (1).dll"` |
| bdll | `0x293240` (1 of 4) | `.rdata` | `0x180294240` | `xxd -s 0x293240 -l 32 EasyAntiCheat_EOS.dll` |
| bdll | `0x2e55f0` (2 of 4) | `.rdata` | `0x1802e65f0` | `xxd -s 0x2e55f0 -l 32 EasyAntiCheat_EOS.dll` |
| bdll | `0x2e67a0` (3 of 4) | `.rdata` | `0x1802e77a0` | `xxd -s 0x2e67a0 -l 32 EasyAntiCheat_EOS.dll` |
| bdll | `0x2f09c0` (4 of 4) | `.rdata` | `0x1802f19c0` | `xxd -s 0x2f09c0 -l 32 EasyAntiCheat_EOS.dll` |
| drv  | `0x311bb8` | `.rdata` | `0x1403131b8` | `xxd -s 0x311bb8 -l 32 EasyAntiCheat_EOS.sys` |

bdll has **exactly 4** H[0..7] hits, confirming the §D.2 count.
Offset `0x2995c0` holds zero-run + relocation stubs (`00000000...000000
0897030898...`), not the table; bdll's first H[0..7] hit is `0x293240`.
Offset `0x3122b8` is 0x100 past the real driver hit at `0x311bb8`.

Scan command (see §X for the full one-liner set):

```
python -c "import struct; \
K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5]; \
pat=b''.join(struct.pack('<I',k) for k in K); \
d=open(r'./EasyAntiCheat_EOS.sys','rb').read(); \
i=0
while True:
    i=d.find(pat,i)
    if i<0: break
    print(hex(i)); i+=1"
# 0x2d94a0
# 0x311d00
```

### D.4 Usage

Two full K-table literals per binary (adll/bdll/drv) + one or more
full IV literals is the signature of a **table-based SHA-256
implementation** (one K + one `state[8]` IV per hash context). Likely
statically linked from the same SHA-256 library source in all three
binaries — the K-table byte-for-byte matches.

Attested usage in the dossier corpus:

- Driver uses SHA-256 for `.text` / module-integrity self-hashing at
  init — see `source_mds/22_kernel_module_integrity.md`. The witness
  VA cited there matches one of the two `.rdata` literal locations in
  this scan.
- bdll's 4 H[0..7] IV hits + 2 K-table hits is consistent with multiple
  parallel hash contexts (likely scan telemetry, module-walk witness,
  and ban-report signing — see `BAN_PIPELINE_WALKTHROUGH.md`).
- adll's hits likely feed the launcher's preflight integrity witness
  (adll re-hashes its own `.text` during the connect handshake — see
  `EAC_SESSION_LIFECYCLE.md`).

**svc.exe has zero SHA-256 byte witnesses.** If svc.exe does any
SHA-256 it does so via BCrypt/CNG (§I) rather than a statically-linked
table — consistent with svc.exe being the only binary with plaintext
PE imports (`CryptHashData`, `CertGetCertificateChain`).

---

## §D2 SHA-1 — IV literal present (byte-anchored), K constant absent as literal

### D2.1 Patterns

| Pattern | LE bytes | Meaning |
|---|---|---|
| SHA-1 IV H[0..4] 20B | `01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10 F0 E1 D2 C3` | Full IV witness |
| SHA-1 K0 = `0x5a827999` | `99 79 82 5A` | First K (rounds 0-19) |

*Note:* The first 16 bytes of the SHA-1 IV are byte-for-byte identical
to the MD5 IV (both use the same four 32-bit CRM constants). The 5th
word `0xC3D2E1F0` disambiguates — only SHA-1 has it. See §D3.

### D2.2 Counts

| Pattern | adll | bdll | svc | drv |
|---|---:|---:|---:|---:|
| SHA-1 IV H[0..4] 20B | **1** | **1** | **0** | **1** |
| SHA-1 K0 (0x5a827999) 4B | **0** | **0** | **0** | **0** |

### D2.3 Representative VAs

| Bin | File off | Section | VA | `xxd` verify |
|---|---|---|---|---|
| adll | `0x0f7140` | `.rdata` | `0x1800f8740` | `xxd -s 0xf7140 -l 20 "EasyAntiCheat.packed (1).dll"` |
| bdll | `0x2f4194` | `.rdata` | `0x1802f5194` | `xxd -s 0x2f4194 -l 20 EasyAntiCheat_EOS.dll` |
| drv  | `0x311b84` | `.rdata` | `0x140313184` | `xxd -s 0x311b84 -l 20 EasyAntiCheat_EOS.sys` |

Offset `0x0f7200` is 0xC0 past the adll IV hit (bytes there:
`806ae5b9dc0c57414cf7b282...`, not the IV). Offset `0x311cc4` is
0x140 past the drv IV hit (bytes there:
`1c29ad443ddb523c2175bbcb...`, not the IV).
Every row above was dumped and byte-matched `01 23 45 67 89 AB CD EF
FE DC BA 98 76 54 32 10 F0 E1 D2 C3`.

### D2.4 Usage

A full 20-byte SHA-1 IV literal is the standard byte-signature of a
SHA-1 hash-context initializer. **But no SHA-1 K literal is present**
(0 hits across every binary) — if SHA-1 is invoked at
runtime, it either:

- uses the inline-computed K values (SHA-1's 4 K values are small enough
  to be emitted as code immediates, not as a table literal), or
- the IV literal is a **dead** SHA-1 context initializer carried
  alongside SHA-256 for library-API completeness without being
  called at runtime.

The adll/bdll `"SHA1"` ASCII strings (1 hit each — hex `53 48 41 31` at
adll `0xfde70`, bdll `0x30321f`) are library-registry label strings
and do not prove runtime use.

**Open gap:** without a runtime trace, byte signatures alone cannot
resolve whether SHA-1 is live or dead-weight.

---

## §D3 MD5 — IV literal present, round-constant table absent

### D3.1 Patterns

| Pattern | LE bytes | Meaning |
|---|---|---|
| MD5 IV `{A,B,C,D}` 16B | `01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10` | Full IV witness (shared with SHA-1 first 16B!) |
| MD5 T[1] = `0xd76aa478` | `78 A4 6A D7` | First round T-constant |

### D3.2 Counts

| Pattern | adll | bdll | svc | drv |
|---|---:|---:|---:|---:|
| MD5 IV 16B | **2** | **2** | **0** | **2** |
| MD5 T[1] 4B | **0** | **0** | **0** | **0** |

### D3.3 Interpretation — shared-IV disambiguation

In every binary one of the two MD5 16B IV hits is at the **same**
offset as the SHA-1 20B IV hit (adll `0xf7140`, bdll `0x2f4194`, drv
`0x311b84`) — so that hit is SHA-1. The **second** MD5 IV hit is
at a different offset — the real MD5-only IV literal:

| Bin | Non-overlapping MD5 IV file off | Section | VA | `xxd` verify |
|---|---|---|---|---|
| adll | `0x0f2b10` | `.rdata` | `0x1800f4110` | `xxd -s 0xf2b10 -l 16 "EasyAntiCheat.packed (1).dll"` |
| bdll | `0x2e7060` | `.rdata` | `0x1802e8060` | `xxd -s 0x2e7060 -l 16 EasyAntiCheat_EOS.dll` |
| drv  | `0x2d9c30` | `.rdata` | `0x1402db230` | `xxd -s 0x2d9c30 -l 16 EasyAntiCheat_EOS.sys` |

Offsets `0x0f2c50`, `0x2e75e0`, `0x2d9bf0` read non-IV bytes
(adll: `58819d8c2e7d2600...`; bdll: all zeroes; drv:
`99cbcf6b8c70d719...`). Every row above was dumped and byte-matched
`01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10`.

**MD5 T[1] not found anywhere.** If MD5 is called, it is
**not** using a T-table literal — it would be using 64 inline-added
T constants as instruction immediates (common pattern). The IV hit
alone is weak evidence.

### D3.4 Open gap

Like SHA-1, byte-signature evidence for MD5 is weak (IV only, no
round-constant table literal). Confirming MD5 presence requires
instruction-immediate decoding or a runtime trace — tracked as an
open gap.

The adll/bdll `"MD5"` ASCII strings (6 adll / 1 bdll hits) are
library-registry labels, same caveat as SHA-1.

---

## §E HMAC — no long ipad/opad pad runs

### E.1 Patterns

| Pattern | Hex | Meaning |
|---|---|---|
| ipad run 32×`0x36` | `36 36 ... 36` (×32) | HMAC inner-pad witness |
| opad run 32×`0x5C` | `5C 5C ... 5C` (×32) | HMAC outer-pad witness |
| ipad short 8×`0x36` | `36 36 ... 36` (×8) | Weaker signature |
| opad short 8×`0x5C` | `5C 5C ... 5C` (×8) | Weaker signature |

### E.2 Counts

| Pattern | adll | bdll | svc | drv |
|---|---:|---:|---:|---:|
| ipad 32B | **0** | **0** | **0** | **0** |
| opad 32B | **0** | **0** | **0** | **0** |
| ipad 8B | 6 | **0** | **0** | 6 |
| opad 8B | **0** | **0** | **0** | **0** |

### E.3 Interpretation

**No long HMAC pad runs are present in any binary.** The 6 short-run
hits in adll (file offs `0xcafa0, 0xcafa1, 0xcafa2, 0xe1700, 0xe1701,
0xe1702`) and in driver (`0x2613e0, 0x2613e1, 0x2613e2, 0x274d00,
0x274d01, 0x274d02`) are overlapping starts of a longer `0x36 0x36
...` sequence — i.e. the same two run starts in each binary, each
counted 3× because the 8-byte window shifts by 1 byte over a 10-byte
run of `0x36`.

A true HMAC implementation XORs the key against the pad byte once per
block, so the pad byte is typically a single-byte immediate or a
`memset(buf, 0x36, 64)` call — **neither surfaces as a long literal
run**. Zero long-run witnesses is **not** evidence HMAC is absent; it
is evidence the pad is not stored as a table literal.

The one ASCII `"HMAC"` string hit in svc.exe (`0x000c2b8d`,
`VA 0x4c2b8d`, `.rdata`) is a library-registry label; svc's static
libcurl + BCrypt link almost certainly uses HMAC-SHA-256 for TLS PRF
and for the ban-report HMAC — but that is via BCrypt
(`BCryptCreateHash` with `BCRYPT_HMAC_SHA256_ALGORITHM`), not via a
pad-literal path.

### E.4 Open gap

HMAC usage cannot be confirmed from byte-signatures. The svc.exe
ASCII hit is suggestive but not sufficient; the only concrete anchor
in this binary set is the `HMAC` string at svc `0x4c2b8d`.

---

## §F ChaCha20 / Salsa20 — absent

### F.1 Pattern

The 16-byte ASCII constant `expand 32-byte k` is **the** defining
signature of ChaCha20 and Salsa20 (the "sigma" constant):

```
65 78 70 61 6E 64 20 33 32 2D 62 79 74 65 20 6B
```

Also scanned: `expand 16-byte k` (Salsa20's "tau" constant, used for
128-bit keys).

### F.2 Counts

| Pattern | adll | bdll | svc | drv |
|---|---:|---:|---:|---:|
| `"expand 32-byte k"` | **0** | **0** | **0** | **0** |
| `"expand 16-byte k"` | **0** | **0** | **0** | **0** |

### F.3 Interpretation

Neither ChaCha20 nor Salsa20 is statically present in **any** of the 4
EAC binaries. If TLS 1.3 ChaCha20-Poly1305 is negotiated, it is done
via Schannel (§J) — which handles the sigma constant inside
`ncrypt.dll` / `bcryptprimitives.dll`, not in EAC's own code.

---

## §G Mul-hash for a.dll named-object decryption — 11 imm64 K sequence

### G.1 Pattern

Full decryption recipe (reproduced from `ADLL_NAMEDOBJ_INVENTORY.md §2`):

```
tmp0 = r11 XOR K
tmp1 = tmp0 * K
shift = (tmp1 >> 60)
tmp2  = tmp1 >> 32
tmp3  = tmp2 >> shift
tmp4  = tmp3 XOR tmp1
tmp5  = tmp4 * K
out   = K XOR tmp5 XOR <prev>
```

Each per-chunk `K` is a distinct imm64 compile-time constant. The 11-K
sequence feeds the 4 named-object probes
(`OpenEventW ×3 + OpenFileMappingW ×1`) at adll `0x18009bd6d..0x18009bea2`.

### G.2 Counts of each K across every binary

Scan: byte-search 8-byte LE of each K.

| # | K imm64 | adll | bdll | svc | drv |
|---:|---|---:|---:|---:|---:|
| 1 | `0x4c2ee996bb94fca1` | **1** | **1** | **0** | **0** |
| 2 | `0x29d598d59b44ad6b` | **2** | **35** | **0** | **48** |
| 3 | `0xff53e2ab8af5323d` | **1** | **1** | **0** | **0** |
| 4 | `0x68bb91db4ddd63bb` | **4** | **17** | **0** | **43** |
| 5 | `0x1c4991c8e358b353` | **1** | **36** | **0** | **49** |
| 6 | `0x0efc13a68c37be15` | **1** | **1** | **0** | **0** |
| 7 | `0xb5aacedaa7322ae7` | **3** | **32** | **0** | **54** |
| 8 | `0x0625980d6fd1a74f` | **1** | **1** | **0** | **0** |
| 9 | `0x7d5dc006b3ddb94e` | **1** | **1** | **0** | **0** |
| 10 | `0xcbaaa2e4b9ca2539` | **4** | **21** | **0** | **47** |
| 11 | `0x27fc2d6e5e556d2b` | **1** | **1** | **0** | **0** |

### G.3 Finding — 5 of the 11 K are re-used as generic dispatch salts

`scratchpad/k_sanity_check.py` dumps the ±8-byte context around every
hit. The 6 K constants with exactly 1 hit in adll + 1 hit in bdll
(K1/K3/K6/K8/K9/K11) are **true per-probe named-object constants**:
in both files their single hit sits at the probe decryption site (adll
at `0x16f5c??` cluster near RVA `0x9bd??`; bdll at file off `0x9b1??`
near the matching probe decryption block).

The 5 K constants with 17–54 hits (K2/K4/K5/K7/K10) have exactly one
hit each at the named-object probe site plus **many additional hits
scattered across `.text`**. Context dumps reveal every extra hit is
preceded by a `48 BA` / `49 BA` / `48 BF` / `49 B*` byte pair (REX.W
+ `movabs r*, imm64` opcode encoding) and followed by `4D 89 **`
(a `mov r*, r*`) + `4D 31 **` or similar (an `xor r*, r*`). That is
**the same per-site hash-dispatch pattern** used by the 1,973 b.dll
splitmix sites and the 1,176 driver M1 sites.

Interpretation: K2/K4/K5/K7/K10 are **generic dispatch salts** that
happen to also be re-used in the named-object decryption. The named-
object probe inventory labels them "K imm64s" because that's what they
are **at the probe site**, but 5 of them are also compile-time salts
in the broader `movabs r*, imm64 ; mul-hash-folded` code idiom.

Consequences for `ADLL_NAMEDOBJ_INVENTORY.md`:

- 6 K's are probe-local (bytes K1/K3/K6/K8/K9/K11, byte-fingerprint
  for named-object probes alone).
- 5 K's are **shared across many dispatch sites** (K2/K4/K5/K7/K10).
  A bypass that patches the named-object probe chain cannot simply
  hunt-and-replace all 5 K's — doing so will also neutralize dozens
  of unrelated driver/b.dll dispatch sites.

### G.4 Representative K-table witness locations

The 11 K's appear as a byte-contiguous **data-table copy** in adll
`.data` at file-off cluster `0x16f5c8f..0x16f5d03` (RVA cluster
`0x16f7a8f..0x16f7b03`, VA `0x1816f7a8f..0x1816f7b03`). The **instruction
immediates** at the §G decryption call sites listed in
`ADLL_NAMEDOBJ_INVENTORY.md §3` (VAs `0x18009bd6d..0x18009bef3`) are
**not** byte-contiguous — a dump at file-off `0x9ad6d` (the file
offset for VA `0x18009bd6d`) reads
`09093ec1f2fa490fafc74c31e548...`, not K1 `a1fc94bb96e92e4c`. The
imm64s at the call sites are emitted split-loaded (two 32-bit movs
+ shl + or), so only the 32-bit halves are byte-anchorable at the
call sites; the only place the full 8-byte LE constant can be
byte-matched in adll is the `.data` table.

In bdll the K's **are** byte-contiguous at the probe cluster — the
11 bdll file-offsets `0x09b16f..0x09b2f5` (RVAs `0x9bd6f..0x9bef5`,
VAs `0x18009bd6f..0x18009bef5`) hold each K as a plain 8-byte LE
immediate, matching `ADLL_NAMEDOBJ_INVENTORY.md §3`'s adll-side
decryption-site VAs byte-for-byte.

| K# | K imm64 | adll `.data` table file off → VA | bdll probe-cluster file off → VA |
|---:|---|---|---|
| 1 | `0x4c2ee996bb94fca1` | `0x16f5c8f` → `0x1816f7a8f` | `0x09b16f` → `0x18009bd6f` |
| 2 | `0x29d598d59b44ad6b` | `0x16f5c9b` → `0x1816f7a9b` | `0x09b19a` → `0x18009bd9a` |
| 3 | `0xff53e2ab8af5323d` | `0x16f5ca8` → `0x1816f7aa8` | `0x09b1cf` → `0x18009bdcf` |
| 4 | `0x68bb91db4ddd63bb` | `0x16f5cb2` → `0x1816f7ab2` | `0x09b1e0` → `0x18009bde0` |
| 5 | `0x1c4991c8e358b353` | `0x16f5cbd` → `0x1816f7abd` | `0x09b20f` → `0x18009be0f` |
| 6 | `0x0efc13a68c37be15` | `0x16f5cc5` → `0x1816f7ac5` | `0x09b23e` → `0x18009be3e` |
| 7 | `0xb5aacedaa7322ae7` | `0x16f5cd2` → `0x1816f7ad2` | `0x09b255` → `0x18009be55` |
| 8 | `0x0625980d6fd1a74f` | `0x16f5cdb` → `0x1816f7adb` | `0x09b284` → `0x18009be84` |
| 9 | `0x7d5dc006b3ddb94e` | `0x16f5ce9` → `0x1816f7ae9` | `0x09b2a2` → `0x18009bea2` |
| 10 | `0xcbaaa2e4b9ca2539` | `0x16f5cfb` → `0x1816f7afb` | `0x09b2c6` → `0x18009bec6` |
| 11 | `0x27fc2d6e5e556d2b` | `0x16f5d03` → `0x1816f7b03` | `0x09b2f5` → `0x18009bef5` |

Every row verified by dumping 8 bytes at the file-off and byte-
matching the little-endian K literal (see §X for the per-row
`xxd` one-liners). The adll RVAs `0x171948f..0x171b503` are offset
by +0x23800; the correct file-off-to-RVA delta for adll `.data` is
+0x1E00 (section `raw_off 0x101200` ↔ `RVA 0x103000`).
Raw adll `.data` section geometry is verified in §X.

The same probe decryptor is compiled into **both** adll (split-load
immediates + `.data` K-table) and bdll (contiguous imm64s at the
call sites). i.e. the same 4 named-object sync primitives are probed
from two separate EAC runtime layers, not one.

### G.5 Open gap

The decryption recipe needs a runtime `r11` seed (`§5` of the
named-object inventory). Static bytes alone do not recover the 4
plaintext `Global\…` strings. See
`pocs/adll_namedobj/adll_namedobj_frida.js` for the one-shot
capture harness.

---

## §H Short-hash primitives: FNV-1a + CRC32 + DJB2

### H.1 FNV-1a 64-bit — present in bdll + adll + drv

| Constant | LE bytes | adll | bdll | svc | drv |
|---|---|---:|---:|---:|---:|
| FNV64 prime `0x100000001b3` | `B3 01 00 00 00 01 00 00` | **0** | **1** | **0** | **3** |
| FNV64 offset basis `0xcbf29ce484222325` | `25 23 22 84 E4 9C F2 CB` | **1** | **1** | **0** | **5** |

Representative VAs:

| Bin | Pattern | File off | Section | VA |
|---|---|---|---|---|
| bdll | prime | `0x824fb0` | `.data` (or unnamed VMP slab — depends on bdll layout; file off is past `.text/.rdata`) | `0x1808b5fb0` (approx; falls in unnamed section at VA `~0x180390000+`) |
| drv | prime | `0x00a619` | `.text` | `0x14000b219` |
| drv | prime | `0x1cee397` | VMP slab | `0x141d40b97` (approx) |
| drv | offset | `0x1b5c43` | `.text` | `0x1401b6843` |
| adll | offset | `0x1f227c8` | `.data` | `0x1801f33c8` (approx — falls in `.data`) |
| bdll | offset | `0x118d222` | VMP slab | `0x18120?222` |

### H.2 FNV-1a 32-bit — svc + drv only

| Constant | LE bytes | adll | bdll | svc | drv |
|---|---|---:|---:|---:|---:|
| FNV32 prime `0x01000193` | `93 01 00 01` | **0** | **0** | **1** | **1** |
| FNV32 offset `0x811c9dc5` | `C5 9D 1C 81` | **0** | **0** | **2** | **0** |

svc.exe representative VAs:

- FNV32 prime at `0x69d02` → `.text` VA `0x469d02`
- FNV32 offset at `0x6d511` → `.text` VA `0x46d511`
- FNV32 offset at `0x7893e` → `.text` VA `0x47893e`

### H.3 CRC32 — reflected poly only, driver only

| Constant | LE bytes | adll | bdll | svc | drv |
|---|---|---:|---:|---:|---:|
| CRC32 reflected poly `0xedb88320` | `20 83 B8 ED` | **0** | **0** | **0** | **1** |
| CRC32 normal poly `0x04c11db7` | `B7 1D C1 04` | **0** | **0** | **0** | **0** |
| CRC32C (Castagnoli) poly `0x1edc6f41` | `41 6F DC 1E` | **0** | **0** | **0** | **0** |

Driver CRC32 reflected hit: file off `0x2fce90` → `.rdata`
(`0x2fce90 − 0x27ba00 + 0x27d000 = 0x2fe490`) → **VA `0x1402fe490`**.
Single occurrence — consistent with a 256-entry CRC32 lookup table
constructed at init from the one `0xedb88320` seed, or a single
pass-through literal.

### H.4 DJB2 seed 5381

Not separately byte-scanned beyond a false-positive-prone 4-byte LE
(`05 15 00 00`). The 4-byte pattern is too short / common for a
meaningful count — open gap.

### H.5 Interpretation

- **FNV-1a 64** is the dominant short-hash primitive in the driver (3
  prime + 5 offset hits = at least 2 independent FNV-1a 64 hash tables
  or inline implementations). Likely used for **string hashing for
  kernel-side detection rules** (per-rule name hashing in
  `DRIVER_24_RULE_SIG_DB.md`'s rule tables).
- **FNV-1a 32** is user-mode-only (svc.exe only, 1 prime + 2 offset).
  Likely used in svc.exe's ban-report path-name or event-ID hashing.
- **CRC32 reflected** lives in the driver only (1 seed hit), consistent
  with a single CRC32 table compiled into the driver's integrity /
  checksum code path — see `EAC_MEMORY_INTEGRITY.md` for the integrity
  surface.

---

## §I Windows CNG / BCrypt — svc.exe only (via PE import table)

### I.1 String scan

| String (ASCII) | adll | bdll | svc | drv |
|---|---:|---:|---:|---:|
| `BCrypt` | **0** | **0** | 0 (not in free-string hit; but present in PE import name table per `EAC_HASH_DISPATCH_CATALOG §5`) | **0** |
| `BCryptHashData` | **0** | **0** | **0** | **0** |
| `BCryptOpen*` | **0** | **0** | **0** | **0** |
| `BCrypt` UTF-16LE | **0** | **0** | **0** | **0** |
| `CryptHashData` | **0** | **0** | **1** | **0** |
| `CertGetCertificateChain` | **0** | **0** | **8** | **0** |
| `NCryptOpenStorageProvider` | **0** | **0** | **1** | **0** |

### I.2 Interpretation

- **adll + bdll + drv:** no BCrypt / NCrypt / Cert* ASCII strings.
  These three binaries do not import Windows CNG. Any crypto they
  perform is statically linked (SHA-256 K-table literals in §D are the
  only strong signature).
- **svc.exe:** imports `bcrypt.dll`, `ncrypt.dll`, `crypt32.dll`, and
  `tbs.dll` (TPM Base Services) classically. ASCII strings found:
  - `CryptHashData` at file off `0xcc3a8` → `.rdata` VA `0x4cd3a8`
    (Wincrypt API for hashing a buffer; CryptAPI legacy surface).
  - `CertGetCertificateChain` ×8 at file off `0xbe95e..` → `.rdata`
    VA `0x4bf95e+` (certificate-chain validation for pinned-SPKI check).
  - `NCryptOpenStorageProvider` at file off `0xcc61c` → `.rdata`
    VA `0x4cd61c` (NCrypt / CNG storage-provider surface for TPM /
    Smart-card-backed keys — used with `tbs.dll` for TPM attestation
    per `CROSS_VENDOR_BASELINE_V2.md §3`).

Hash dispatch per `EAC_HASH_DISPATCH_CATALOG.md §5`: svc has **zero**
hash-dispatch sites; all crypto imports resolve via plaintext PE
import table. That is the designed high-trust boundary surface.

### I.3 Open gap

Only the ASCII literals are byte-anchored here; the actual import-
table entries (`DIRECTORY_ENTRY_IMPORT` rows) are cross-referenced
from `CROSS_VENDOR_BASELINE_V2.md §3` which byte-verifies them via
`pefile`. This catalog does not re-walk the import table.

---

## §J TLS — svc.exe Schannel + curl surface

### J.1 String scan

| String | adll | bdll | svc | drv |
|---|---:|---:|---:|---:|
| `CURLOPT_SSL` | 0 | 0 | **2** | 0 |
| `CURLOPT_PINNEDPUBLICKEY` | 0 | 0 | **0** | 0 |
| `CURLOPT_SSLVERSION` | 0 | 0 | **2** | 0 |
| `schannel` | 0 | 0 | **78** | 0 |
| `ncrypt` | **2** | 0 | **17** | 0 |
| `TLS 1` | — | — | — | — |
| `ECDSA` | — | — | — | — |
| `-----BEGIN` | 0 | 0 | **2** | 0 |
| `PUBLIC KEY` | 0 | 0 | **2** | 0 |
| `curl_easy_setopt` | 0 | 0 | **1** | 0 |

### J.2 Representative VAs

svc.exe:

- `schannel` first hit at `0xbe5dc` → `.rdata` VA `0x4bf5dc` (one of 78
  internal-string hits for Schannel in the static libcurl link).
- `CURLOPT_SSLVERSION` first hit at `0xc229a` → `.rdata` VA `0x4c329a`
  (libcurl string for `setopt(CURLOPT_SSLVERSION, ...)`).
- `-----BEGIN` + `PUBLIC KEY` cluster at `0xc3aec/0xc3af7` → `.rdata`
  VA `~0x4c4aec..0x4c4af7` — PEM-encoded public key material, likely
  used by `CURLOPT_PINNEDPUBLICKEY` on the Fortnite backend
  connection.
- `curl_easy_setopt` at `0xbb6fb` → `.rdata` VA `0x4bc6fb`.

adll:

- `ncrypt` at `0xf699e, 0xfd798` → `.rdata` VA `0x1800f859e,
  0x1800fe398`. Two ASCII `"ncrypt"` substrings; these are **library
  name references** (likely in an algorithm-registry string table),
  **not** import table entries — adll ships with the hash-dispatch
  resolver (§B), not with the ncrypt import.

### J.3 Interpretation

svc.exe is the only EAC binary with a TLS surface. The pattern is
Schannel-via-libcurl (classic Windows link): 78 `schannel` substrings
in `.rdata` indicates a full Schannel error-string / option-string
table statically compiled in.

Pinned-SPKI via `CURLOPT_PINNEDPUBLICKEY` is advertised as the
pinning mechanism per the dossier corpus, but the `CURLOPT_PINNEDPUBLICKEY`
ASCII string is **not** present in svc.exe — only `CURLOPT_SSL` (as a
substring of various opt names) and `CURLOPT_SSLVERSION`. See
`TLS_PIN_HARNESS.md` for the "dead pin pointer" finding (lone caller
at svc `0x462875` passes `NULL`).

Cipher suite list (`CURLOPT_SSL_CIPHER_LIST`): not scanned as a
specific literal but `CURLOPT_SSL` substring would match it if
present (only 2 hits total → likely just `CURLOPT_SSLVERSION`).

### J.4 Open gap

The actual PEM public-key bytes between the two `-----BEGIN…` /
`-----END…` sentinels at svc `0x4c4aec..` are not disassembled in this
catalog; `HANDBOOK_INVENTORY_FACTSHEET.md` cross-cutting facts cite
12 RSA SPKI blobs + 2 ECDSA-P256 keys at driver
`0x14260f9b8..0x142613d17` — those are per-binary keying material
that should be catalogued separately (they're not fmix/splitmix/SHA/
etc. **primitives**, they're key values, outside this catalog's scope).

---

## §K Cross-primitive summary matrix

One-page byte-anchored "is primitive X present?" reference. ✓ = ≥1
byte-anchored witness; · = 0 hits in that binary; ◇ = present only as
ASCII library-name literal (weak evidence); ⚠ = conflicting/ambiguous
witness (see note).

| Primitive | adll | bdll | svc | drv | Primary witness |
|---|:---:|:---:|:---:|:---:|---|
| Murmur3-M1 (0xff51afd7ed558ccd) | · | · | · | ✓ | 1,176 driver `.text` hits |
| Murmur3-M2 (0xc4ceb9fe1a85ec53) | · | · | · | · | 0 anywhere (EAC reuses M1) |
| SplitMix64-M2 (0x94d049bb133111eb) | ✓ | ✓ | · | ⚠ | 565 adll + 1,973 bdll `.text` hi-32 hits; drv has 1 VMP-slab literal |
| AES Rijndael S-box (fwd) | · | · | · | · | 0 anywhere |
| AES Rijndael S-box (inv) | · | · | · | · | 0 anywhere |
| AES-NI AESENC/ENCLAST/KEYGENASSIST | · | · | · | · | 0 anywhere |
| ASCII `"AES-128"` / `"AES-256"` | ◇ | ◇ | ◇ | · | library-registry label |
| SHA-256 K-table (K[0..7] 32B) | ✓ | ✓ | · | ✓ | 2 full K-table literals per binary |
| SHA-256 IV (H[0..7] 32B) | ✓ | ✓ | · | ✓ | 1–4 IV literals per binary |
| SHA-1 IV (20B) | ✓ | ✓ | · | ✓ | 1 full IV literal per binary (no K literal) |
| MD5 IV (16B, non-overlap with SHA-1) | ⚠ | ⚠ | · | ⚠ | 1 non-overlapping IV hit each; no T-table |
| HMAC pad-run (32B 0x36 / 0x5C) | · | · | · | · | 0 anywhere |
| ChaCha20 / Salsa20 sigma / tau | · | · | · | · | 0 anywhere |
| FNV-1a 64 (prime + offset) | ✓ (offset only) | ✓ | · | ✓ | drv 3 prime + 5 offset hits |
| FNV-1a 32 (prime + offset) | · | · | ✓ | ✓ | svc 1+2 hits; drv 1 prime hit |
| CRC32 reflected poly (0xedb88320) | · | · | · | ✓ | 1 drv `.rdata` hit at VA `0x1402fe490` |
| CRC32 normal / CRC32C polys | · | · | · | · | 0 anywhere |
| DJB2 seed | ? | ? | ? | ? | not usefully byte-scannable (4B too common) |
| BCrypt / NCrypt / Cert* ASCII | · | · | ✓ | · | svc only (classic imports) |
| Schannel ASCII | · | · | ✓ (×78) | · | svc static libcurl + Schannel link |
| curl `CURLOPT_*` ASCII | · | · | ✓ | · | svc static libcurl |
| PEM `-----BEGIN PUBLIC KEY-----` | · | · | ✓ (×2) | · | svc `.rdata` at VA `~0x4c4aec` |
| adll named-object mul-hash K's (§G) | ✓ (11/11 at probe site) | ✓ (11/11 at matching sites) | · | 5 of 11 shared as dispatch salts | §G.3 |

---

## §X Verifier commands — reproducible one-liners

Every row cited in §D, §D2, §D3, §G is reproducible with the
following `xxd` / `python` one-liners. All paths relative to
`./`.

### §X.1 SHA-256 K[0..7] (expected prefix `98 2F 8A 42 91 44 37 71`)

```bash
xxd -s 0xf53c0   -l 32 "EasyAntiCheat.packed (1).dll"   # adll .rdata   VA 0x1800f69c0
xxd -s 0x17eab62 -l 32 "EasyAntiCheat.packed (1).dll"   # adll .data    VA 0x1817ec962
xxd -s 0x2e7120  -l 32 EasyAntiCheat_EOS.dll            # bdll .rdata   VA 0x1802e8120
xxd -s 0x2f2b40  -l 32 EasyAntiCheat_EOS.dll            # bdll .rdata   VA 0x1802f3b40
xxd -s 0x2d94a0  -l 32 EasyAntiCheat_EOS.sys            # drv  .rdata   VA 0x1402daaa0
xxd -s 0x311d00  -l 32 EasyAntiCheat_EOS.sys            # drv  .rdata   VA 0x140313300
```

### §X.2 SHA-256 H[0..7] (expected prefix `67 E6 09 6A 85 AE 67 BB`)

```bash
xxd -s 0xf2950   -l 32 "EasyAntiCheat.packed (1).dll"   # adll .rdata   VA 0x1800f3f50
xxd -s 0x293240  -l 32 EasyAntiCheat_EOS.dll            # bdll .rdata   VA 0x180294240  (1 of 4)
xxd -s 0x2e55f0  -l 32 EasyAntiCheat_EOS.dll            # bdll .rdata   VA 0x1802e65f0  (2 of 4)
xxd -s 0x2e67a0  -l 32 EasyAntiCheat_EOS.dll            # bdll .rdata   VA 0x1802e77a0  (3 of 4)
xxd -s 0x2f09c0  -l 32 EasyAntiCheat_EOS.dll            # bdll .rdata   VA 0x1802f19c0  (4 of 4)
xxd -s 0x311bb8  -l 32 EasyAntiCheat_EOS.sys            # drv  .rdata   VA 0x1403131b8
```

### §X.3 SHA-1 IV (expected 20B `01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10 F0 E1 D2 C3`)

```bash
xxd -s 0xf7140   -l 20 "EasyAntiCheat.packed (1).dll"   # adll .rdata   VA 0x1800f8740
xxd -s 0x2f4194  -l 20 EasyAntiCheat_EOS.dll            # bdll .rdata   VA 0x1802f5194
xxd -s 0x311b84  -l 20 EasyAntiCheat_EOS.sys            # drv  .rdata   VA 0x140313184
```

### §X.4 MD5-only IV (expected 16B `01 23 45 67 89 AB CD EF FE DC BA 98 76 54 32 10`)

The non-SHA-1-overlapping MD5 IV literal per binary:

```bash
xxd -s 0xf2b10   -l 16 "EasyAntiCheat.packed (1).dll"   # adll .rdata   VA 0x1800f4110
xxd -s 0x2e7060  -l 16 EasyAntiCheat_EOS.dll            # bdll .rdata   VA 0x1802e8060
xxd -s 0x2d9c30  -l 16 EasyAntiCheat_EOS.sys            # drv  .rdata   VA 0x1402db230
```

### §X.5 fmix64 / SplitMix64 multiplier count sanity

```bash
python -c "d=open(r'EasyAntiCheat_EOS.sys','rb').read(); \
    print('fmix M1 (0xff51afd7ed558ccd):',d.count(bytes.fromhex('cd8c55edd7af51ff'))); \
    print('fmix M2 (0xc4ceb9fe1a85ec53):',d.count(bytes.fromhex('53ec851afeb9cec4'))); \
    print('smix m1 (0xbf58476d1ce4e5b9):',d.count(bytes.fromhex('b9e5e41c6d4758bf'))); \
    print('smix m2 (0x94d049bb133111eb) full64:',d.count(bytes.fromhex('eb113113bb49d094'))); \
    print('smix m2 hi32 (BB 49 D0 94):',d.count(bytes.fromhex('bb49d094')))"
# fmix M1 (0xff51afd7ed558ccd): 1176
# fmix M2 (0xc4ceb9fe1a85ec53): 0
# smix m1 (0xbf58476d1ce4e5b9): 1   <- single-literal hit in VMP slab
# smix m2 (0x94d049bb133111eb) full64: 1   <- single-literal hit in VMP slab
# smix m2 hi32 (BB 49 D0 94): 1
```

Per-binary summary (confirmed in `scratchpad/f2_crypto_results.json`):

| Constant | adll | bdll | svc | drv |
|---|---:|---:|---:|---:|
| fmix M1 `0xff51afd7ed558ccd` | 0 | 0 | 0 | **1,176** |
| fmix M2 `0xc4ceb9fe1a85ec53` | 0 | 0 | 0 | 0 |
| SplitMix64 m1 `0xbf58476d1ce4e5b9` | 0 | 0 | 0 | **1** |
| SplitMix64 m2 `0x94d049bb133111eb` full64 | 0 | 0 | 0 | **1** |
| SplitMix64 m2 hi32 | **565** | **1,973** | 0 | **1** |

The count distribution refutes the "VMP K0" attribution sometimes
given to fmix64 M1 (`0xff51afd7ed558ccd`): the constant is exclusive
to the driver (1,176 hits, all in `.text`) and has no occurrence in
adll/bdll/svc — consistent with the Murmur3-fmix64 hash-dispatch
role documented in §A, not with a VMP mixer (which would appear in
all packed binaries).

### §X.6 ADLL 11 K's (named-object decryption data table in adll `.data`)

```bash
xxd -s 0x16f5c8f -l 8 "EasyAntiCheat.packed (1).dll"   # K1  0x4c2ee996bb94fca1 -> a1fc94bb96e92e4c
xxd -s 0x16f5c9b -l 8 "EasyAntiCheat.packed (1).dll"   # K2  0x29d598d59b44ad6b
xxd -s 0x16f5ca8 -l 8 "EasyAntiCheat.packed (1).dll"   # K3  0xff53e2ab8af5323d
xxd -s 0x16f5cb2 -l 8 "EasyAntiCheat.packed (1).dll"   # K4  0x68bb91db4ddd63bb
xxd -s 0x16f5cbd -l 8 "EasyAntiCheat.packed (1).dll"   # K5  0x1c4991c8e358b353
xxd -s 0x16f5cc5 -l 8 "EasyAntiCheat.packed (1).dll"   # K6  0x0efc13a68c37be15
xxd -s 0x16f5cd2 -l 8 "EasyAntiCheat.packed (1).dll"   # K7  0xb5aacedaa7322ae7
xxd -s 0x16f5cdb -l 8 "EasyAntiCheat.packed (1).dll"   # K8  0x0625980d6fd1a74f
xxd -s 0x16f5ce9 -l 8 "EasyAntiCheat.packed (1).dll"   # K9  0x7d5dc006b3ddb94e
xxd -s 0x16f5cfb -l 8 "EasyAntiCheat.packed (1).dll"   # K10 0xcbaaa2e4b9ca2539
xxd -s 0x16f5d03 -l 8 "EasyAntiCheat.packed (1).dll"   # K11 0x27fc2d6e5e556d2b
```

These 11 reads prove the 11 K's are packed as a byte-contiguous
table at adll file-off `0x16f5c8f..0x16f5d0b`. The corresponding
instruction-site immediates in adll `.text` (VAs `0x18009bd6d..
0x18009bef3` per `ADLL_NAMEDOBJ_INVENTORY §3`) are split-loaded
and are **not** byte-contiguous — e.g.
`xxd -s 0x9ad6d -l 32 "EasyAntiCheat.packed (1).dll"` reads
unrelated code bytes `09 09 3E C1 F2 FA 49 0F AF C7 4C 31 E5 48 31
C5 41 69 C7 4C 83 C0 C0 35 8E 65 4C 7C 48 B9 FF FF`, not K1.

### §X.7 PE section geometry sanity (for file-off → VA translation)

```bash
python scratchpad/f2_crypto_verify.py --json scratchpad/f2_crypto_results.json
# writes: scratchpad/f2_crypto_results.json
# contents include a 'binaries' key with each PE section's
# (name, rva, vsize, raw_off, raw_size) — the file-off-to-VA
# translation used throughout §D..§G.
```

### §X.8 Non-matching offsets (verify they read non-matching bytes)

Each offset below reads non-matching bytes:

```bash
xxd -s 0xf7200 -l 20 "EasyAntiCheat.packed (1).dll"   # OLD SHA-1 IV adll -> 806ae5b9dc0c57414cf7b282... (no match)
xxd -s 0x311cc4 -l 20 EasyAntiCheat_EOS.sys           # OLD SHA-1 IV drv  -> 1c29ad443ddb523c2175bbcb... (no match)
xxd -s 0x3123c0 -l 32 EasyAntiCheat_EOS.sys           # OLD SHA-256 K drv hit2 -> af2dc8a66965c915... (no match)
xxd -s 0x2995c0 -l 32 EasyAntiCheat_EOS.dll           # OLD SHA-256 H bdll 1 of 4 -> 00000000000000... (no match)
xxd -s 0x3122b8 -l 32 EasyAntiCheat_EOS.sys           # OLD SHA-256 H drv -> 4fe4756b0b0e4ae8... (no match)
xxd -s 0xf2c50  -l 16 "EasyAntiCheat.packed (1).dll"  # OLD MD5 IV adll -> 58819d8c2e7d2600... (no match)
xxd -s 0x2e75e0 -l 16 EasyAntiCheat_EOS.dll           # OLD MD5 IV bdll -> 000000c0000000... (no match)
xxd -s 0x2d9bf0 -l 16 EasyAntiCheat_EOS.sys           # OLD MD5 IV drv  -> 99cbcf6b8c70d719... (no match)
```

All 8 offsets fail the byte-match test; the offsets in §D..§D3 are
byte-anchored.

---

## 11. Open gaps (what this catalog does not establish)

1. **AES implementation is absent, not provably unused.** Zero S-box
   and zero AES-NI opcode is strong evidence AES is not statically
   present, but a constant-time / bit-sliced / fused-multiply AES
   that avoids both would still slip through. No byte-signature exists
   for that case.
2. **MD5 presence** is ambiguous — IV literal present, T-table absent.
   Cannot be resolved without instruction-immediate analysis or runtime
   trace.
3. **SHA-1 presence** has the same ambiguity — IV present, K literal
   absent.
4. **HMAC presence** cannot be byte-signatured (pad is single-byte
   immediate, not a table literal). The one `"HMAC"` string in svc
   `.rdata` is weak evidence.
5. **ChaCha20 / Poly1305:** zero sigma literals = not statically
   linked. If used at runtime, it's via Schannel's own ChaCha20 in
   `ncrypt.dll` / `bcryptprimitives.dll`.
6. **Per-site API attribution** for the §A 1,176 + §B 1,973 + 565
   dispatch sites is **not** recovered in this catalog; see
   `EAC_HASH_DISPATCH_CATALOG.md §7.3` for the emulation path.
7. **Which `.rdata` SHA-256 literal feeds which runtime hash
   context** is not statically recoverable — would need runtime
   instrumentation + xref walk.
8. **Named-object K2/K4/K5/K7/K10 shared-salt attribution** (§G.3):
   this catalog proves they are used across many dispatch sites but
   does not enumerate those sites. Full attribution would need to
   grep each of the 17–54 occurrences and attribute each to its enclosing
   `.pdata` function.
9. **RSA / ECDSA key material** at driver `0x14260f9b8..0x142613d17`
   (12 RSA SPKI + 2 ECDSA-P256 per upstream) is not included here —
   this catalog covers **primitives**, not keying material.
10. **`CURLOPT_PINNEDPUBLICKEY`** ASCII string is not present in
    svc.exe even though the dossier describes SPKI pinning as the
    design. The 2 `-----BEGIN PUBLIC KEY-----` blocks at svc
    `0x4c4aec..0x4c4af7` cluster are the pinned SPKI material, but
    the `CURLOPT_PINNEDPUBLICKEY` opt-name string is missing. Either
    the opt is set numerically (opt-code `10230`) or the pin path is
    dead at runtime (lone caller `0x462875` passes NULL per upstream).

---

## 12. Cross-links

- `EAC_HASH_DISPATCH_CATALOG.md` — §A / §B / §G primary sites; this
  catalog adds the byte-anchored primitive classification.
- `ADLL_NAMEDOBJ_INVENTORY.md` — §G probe inventory; this catalog
  adds the shared-salt finding (K2/K4/K5/K7/K10 re-used across many
  dispatch sites).
- `CROSS_VENDOR_BASELINE_V2.md` — binary inventory, `pefile`
  verification, import table enumeration (svc.exe BCrypt/NCrypt/Cert*
  imports counted there).
- `TLS_PIN_HARNESS.md` — the dead-pin-pointer finding for svc.exe's
  `CURLOPT_PINNEDPUBLICKEY` surface.
- `EAC_MEMORY_INTEGRITY.md` — SHA-256 self-hash witness VA (driver
  `.text` integrity check).
- `source_mds/22_kernel_module_integrity.md` — driver module-integrity
  SHA-256 details.
- `HANDBOOK_INVENTORY_FACTSHEET.md` — cross-cutting facts incl. RSA
  SPKI / ECDSA key locations in driver.
- `BAN_PIPELINE_WALKTHROUGH.md` — svc.exe ban-report HMAC usage
  (inferred, not byte-anchored here).
- `scratchpad/crypto_primitive_scan.py` — the 50-pattern scanner.
- `scratchpad/sha256_table_verify.py` — SHA-256 / SHA-1 / MD5
  sequence witness.
- `scratchpad/k_sanity_check.py` — named-object K context dumps.
- `scratchpad/misc_crypto_strings.py` — ASCII literal hunt + PE
  section layouts.
