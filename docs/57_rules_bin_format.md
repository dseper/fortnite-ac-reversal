# 57 — `pbrules.bin` (current) / `rules.bin` (historical)

**Last audit:** 2026-12-05. Byte-verified against installed-Fortnite-on-reference-host corpus (cycles 1-3). The `pbrules.bin` / `rules.bin` file itself is still **not present** in the extracted artifact set (driver TDS `0x6AFBE7DD` = 2026-11-17 (PE TDS; file-system mtime ~2026-11-20), FortniteClient_EAC_EOS.exe latest signed 2026-11-26). Layout below is reconstructed from prior public RE + byte-level analysis of the crypto primitives present in the shipped PEs. Mark every unverified claim as such.

The one high-value asset you can extract in human-readable form. Most of what EAC "knows about" lives here.

> **Not the same file as `base.bin` (2026-12-14).** `corpus/binaries/eac_config/base.bin`
> is the **integrity hash catalogue** (magic `EAC\0`, version 5.0,
> 162-file manifest, readable with Epic's Anti-Cheat Integrity Tool
> v3.0.1 from the EAC-site SDK package) — it is *not* the encrypted
> `pbrules.bin` rules blob this doc describes. Vendor-confirmed
> catalogue facts live in `docs/62_protocol_recreation.md` Part 14 and
> `research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md` §11. This doc's
> reconstructed `pbrules.bin` layout remains WAITING on a real capture.

Loaded at agent init, decrypted, parsed into a series of sections indexed by rule type (modules by hash, processes by name, driver signer thumbprints, etc.). Every scanner looks at the relevant section when deciding whether to flag.

---

## Header (reconstructed — NOT byte-verified in current build)

```c
// APPROXIMATE / reconstructed from older RE + partial new-build analysis.
// Exact header layout in the current build (driver TDS 2026-11-17 (PE TDS; file-system mtime ~2026-11-20),
// FortniteClient_EAC_EOS.exe signed 2026-11-26) has NOT been byte-verified
// against a shipped pbrules.bin — no such file is present in the extracted
// artifact set.
//
// Fixed-size prefix = HEADER_FIXED = 40 bytes, followed by SIG_LEN bytes of
// RSA signature. SIG_LEN is tentatively 512 (RSA-4096). The Authenticode
// code-signing leaf ("Epic Games Inc.", THP 3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8,
// HSM-backed EV CS key — see doc 00) is a separate key; the rules-blob
// signing key is distinct and has not been fingerprinted here. Heuristic
// for verifying against a real capture: SIG_LEN = file_size - HEADER_FIXED
// - hdr.plainSize.
#define HEADER_FIXED 40
#define SIG_LEN      512      // RSA-4096; see doc 00 signing cert

struct eac_rules_hdr {
    uint32_t magic;          // 'EACR' — presence UNVERIFIED (byte-scan of the
                             //  extracted binaries found no 'EACR' literal;
                             //  may only appear in a shipped pbrules.bin we
                             //  don't yet have on disk)
    uint32_t version;
    uint8_t  iv[12];         // GCM nonce (ASSUMED — AES-GCM is used elsewhere
                             //  in agent, so GCM is plausible)
    uint32_t plainSize;
    uint32_t sectionCount;
    uint8_t  tag[16];        // GCM auth tag (if GCM)
    // -- HEADER_FIXED (40 bytes) ends here --
    uint8_t  sig[SIG_LEN];   // RSA-4096 signature (512 bytes). NOT Ed25519
                             //  (see correction below). If a future capture
                             //  shows 256-byte sigs, redefine SIG_LEN = 256
                             //  (RSA-2048) — the rest of the layout is stable.
};
```

Ciphertext follows immediately after the header, `plainSize` bytes.

### Crypto correction (current build, audited 2026-12-05)

Earlier revisions of this doc claimed Ed25519 signatures (64 bytes) for rules.bin. **Byte-scan across the 7 extracted Epic PEs (driver, agent DLL, service, launcher, EOSSDK, FortniteClient_EAC_EOS, usermode stub) found zero Ed25519 OID (`06 03 2B 65 70`) matches anywhere.** The signature algorithm is **RSA** (multiple RSA public-key OID matches in driver `.rdata`). Likely RSA-PSS with SHA256 or SHA384; concrete mode is still unverified against a real pbrules.bin.

| | Historical (reconstructed) | Current (audited 2026-12-05) |
|-|-|-|
| Cipher | AES-128-CBC | AES-GCM (128 or 256) — AES-GCM strings present in agent DLL. AES primitive in `a.dll` is behind VMP (unpacker at `0x18221a000`), not statically attributable. |
| IV / nonce | 16 bytes (CBC) | 12 bytes (GCM standard) |
| Signature algorithm | RSA-PSS | **RSA** (unknown mode; probably PSS with SHA256 or SHA384). **Not Ed25519** — correction landed. |
| Signature size | ~256 bytes | Likely 256 (RSA-2048) or 512 (RSA-4096) |
| Key derivation `info` string | `"EACRULES"` (unverified) | `"EACRULES2026"` (reconstruction — unverified against current build bytes) |

The `rules.bin` / `pbrules.bin` file itself is **not present in the extracted artifact set** (only the driver, agent DLL, service binary, launcher, EOSSDK, FortniteClient_EAC_EOS, and the usermode stub). The format description above is reconstructed from prior public RE + bit-level analysis of what's possible given the crypto primitives present in the current binaries.

---

## Key derivation (reconstructed — unverified)

```
rootKey = 32 bytes baked into agent DLL at a fixed RVA
key     = HKDF-SHA256(rootKey, salt=iv, info="EACRULES2026", 32)   // info string unverified
```

### Locating `rootKey` in the agent

1. Find the string `"pbrules.bin"` (or `"rules.bin"` on older) in the DLL.
2. Xref it — it's used in a `CreateFile` call.
3. The result flows into a function that reads, parses the header, calls into crypto.
4. The crypto function's first argument (via register on current MSVC) is a 32-byte constant.
5. That constant is `rootKey`.

Spot-check: the HKDF-SHA256 inside is recognizable from HMAC inner/outer pad constants (`0x36`, `0x5C`) and SHA256 state constants.

### Locating the RSA / ECDSA pubkey (corrected)

Previous revisions said "Locating the Ed25519 pubkey" — that was wrong. In the current build (driver TDS 2026-11-17 (PE TDS; file-system mtime ~2026-11-20)):

- Driver `.rdata` contains multiple RSA public-key OID (`06 09 2A 86 48 86 F7 0D 01 01 01`) matches. These are the Epic + Anti-Cheat Integrity CA pubkeys. (Exact in-file offsets historically reported — e.g. `0x2C035B6` — carry over from prior community notes and were not re-fingerprinted against the current driver image for this audit.)
- Driver also carries an `secp256r1` OID (`06 08 2A 86 48 CE 3D 03 01 07`) — ECDSA support present. (Offset `0x303F8E` is a legacy community-note anchor, not re-verified in this audit.)
- No Ed25519 OID (`06 03 2B 65 70`) found anywhere across the 7 extracted Epic PEs.

Note on nearby CA strings: a label of the form `CA11` has been observed in community notes; that is an **ASN.1 string-adjacency artifact** (the byte after a `CA1` CN is `0x31` = SET-OF tag, which renders as ASCII `'1'`). The real intermediate CN is **"Anti-Cheat Integrity Intermediate CA1"**.

To find the specific pubkey used for rules.bin verification: xref from the `"pbrules.bin"` string, trace into the verify path, identify which of the RSA pubkeys gets passed as a parameter to the RSA verify function.

---

## Section format

After decrypt, a series of sections. Each has a 12-byte header:

```c
struct eac_rules_section_hdr {
    uint32_t type;        // see table below
    uint32_t count;
    uint32_t entrySize;   // count * entrySize = payload size
};
```

Followed by `count * entrySize` bytes of entries.

---

## Section types (reconstructed — unverified against current blob)

The table below and the per-type entry shapes that follow it **are reconstructed** from prior public RE and community notes. They have **not** been re-fingerprinted against a current `pbrules.bin` (no such file is present in the extracted artifact set as of this audit). "New in current" should be read as "new relative to the historical doc"; whether each is actually present in the Nov-26-2026-build blob is **unverified against current corpus — carried over from prior community notes**.

| Type | Purpose | Notes |
|-|-|-|
| `0x01` | Modules by SHA256 | Primary module blacklist |
| `0x02` | Modules by path suffix | wide-string suffix match |
| `0x03` | Modules by byte pattern | IDA-style pattern + mask |
| `0x10` | Processes by name | wide-string |
| `0x11` | Processes by SHA256 | image hash |
| `0x20` | Windows by class name | overlay / cheat UI detection |
| `0x21` | Windows by title substring | |
| `0x30` | Drivers by SHA256 | kernel driver blacklist |
| `0x31` | Drivers by name | |
| `0x32` | Drivers by signer cert thumbprint | **New in current** — SHA1 of signer cert |
| `0x40` | Arbitrary string signatures | ASCII / UTF-16 substrings |
| `0x50` | Generic byte patterns with masks | |
| `0x60` | Cert signer whitelist | authenticode signer SHA256 |
| `0x70` | SMBIOS anomaly list | **New** — known-fake vendor/product/serial/UUID |
| `0x71` | Firmware version block list | **New** — bios_vendor / bios_version / bios_release |
| `0x80` | Mouse driver block list | **New** — for aimbot-related mouse drivers |

---

## Entry shapes per type

### `0x01` / `0x11` / `0x30` — by SHA256

```c
struct {
    uint8_t  sha256[32];
    uint32_t severity;
};
```

### `0x02` / `0x10` / `0x20` / `0x21` / `0x31` — by wide-string

```c
struct {
    uint16_t wcharLen;
    wchar_t  needle[wcharLen];   // not null-terminated
    uint32_t severity;
};
```

### `0x03` / `0x50` — by pattern

```c
struct {
    uint32_t len;
    uint8_t  pattern[len];
    uint8_t  mask[len];          // 0xFF = exact, 0x00 = wildcard
    uint32_t severity;
};
```

### `0x32` — driver signer thumbprint

```c
struct {
    uint8_t  sha1[20];
    uint32_t severity;
};
```

### `0x40` — string sigs

```c
struct {
    uint8_t  encoding;           // 0 ascii, 1 utf16
    uint16_t len;
    uint8_t  needle[len];        // ASCII or UTF-16 depending on encoding
    uint32_t severity;
};
```

### `0x60` — cert signer whitelist

```c
struct {
    uint8_t  sha256[32];
};
```

Unlike every other by-SHA256 section, `0x60` entries carry **no `severity` field**. This is intentional: `0x60` is a *whitelist* — a match short-circuits further evaluation (treated as trusted), so there is no severity to raise. Every other section is a *blocklist* and therefore needs a severity on hit.

### `0x70` — SMBIOS anomaly

```c
struct {
    uint32_t kind;        // 0=vendor 1=product 2=serial 3=uuid
    uint16_t needleLen;
    uint8_t  needle[needleLen];
    uint32_t severity;
};
```

### `0x71` — firmware version block

```c
struct {
    uint32_t kind;        // 0=bios_vendor 1=bios_version 2=bios_release
    uint16_t needleLen;
    uint8_t  needle[needleLen];
    uint32_t severity;
};
```

### `0x80` — mouse driver block

```c
struct {
    uint8_t  sha256[32];
    uint32_t severity;
};
```

---

## Python-ish decrypt skeleton

```python
# Fixed-prefix bytes before the RSA signature.
# magic(4) + version(4) + iv(12) + plainSize(4) + sectionCount(4) + tag(16) = 40
HEADER_FIXED = 40
SIG_LEN      = 512      # RSA-4096 per signing cert on doc 00.
                        # Set to 256 if a future capture shows RSA-2048.
HEADER_TOTAL = HEADER_FIXED + SIG_LEN

def decrypt_rules_bin(path, root_key, epic_pubkey):
    data = open(path, "rb").read()
    hdr  = parse_header(data[:HEADER_FIXED], data[HEADER_FIXED:HEADER_TOTAL])
    # fields: magic / version / iv / plainSize / sectionCount / tag / sig

    # Magic presence is UNVERIFIED against a real pbrules.bin (we don't have
    # one on disk — see "Crypto correction" above). Treat as a soft check:
    if hdr.magic != b"EACR":
        print(f"warn: magic {hdr.magic!r} != b'EACR' — "
              f"format assumption may be wrong")

    # 1. verify RSA signature over (fixed_header || ciphertext).
    #    The signature itself is NOT part of the signed region.
    body = data[:HEADER_FIXED] + data[HEADER_TOTAL:HEADER_TOTAL + hdr.plainSize]
    # Probable scheme: RSA-PSS with SHA384 (matches the signing cert).
    # Swap for pkcs1v15 if PSS fails.
    if not rsa_pss_verify(epic_pubkey, body, hdr.sig, hash_alg="sha384"):
        raise ValueError("rules.bin signature invalid")

    # 2. derive key
    key = hkdf_sha256(root_key, salt=hdr.iv,
                      info=b"EACRULES2026", length=32)

    # 3. AES-256-GCM decrypt
    aead = AESGCM(key)
    pt   = aead.decrypt(hdr.iv,
                        data[HEADER_TOTAL:HEADER_TOTAL + hdr.plainSize] + hdr.tag,
                        associated_data=None)

    # 4. parse sections
    sections = []
    off = 0
    for _ in range(hdr.sectionCount):
        type_, count, entrySize = struct.unpack(
            "<III", pt[off:off+12])
        off += 12
        entries = pt[off:off + count * entrySize]
        sections.append((type_, count, entrySize, entries))
        off += count * entrySize
    return sections
```

Everything after step 1 is a straightforward byte-shuffle. Step 1 requires `epic_pubkey` (one of the RSA pubkeys in driver `.rdata` — identify which via xref from `"pbrules.bin"` into the verify path), and step 2 requires `root_key`. Both are embedded in the agent DLL, and both rotate across versions.

---

## What you'll find in the plaintext

Reality check for what's expected in the file (**unverified against current corpus — carried over from prior community notes**; no `pbrules.bin` was available to dump for this audit):

- Several hundred to several thousand module hashes in `0x01`. Most are hashes of known cheat DLLs seen in the wild.
- Dozens of path suffixes in `0x02` — things like common cheat DLL names, Cheat Engine components, known-abused injectors.
- A hundred-plus patterns in `0x03`/`0x50` targeting manual-mapper boilerplate, reflective-loader stubs, common cheat UI framework constants.
- Process name section `0x10` lists debuggers (`x64dbg.exe`, `windbg.exe`, `ida64.exe`), memory tools (`cheatengine.exe`, `reclass.exe`), driver mappers (`kdmapper.exe`, `drvmap.exe`).
- Window class section `0x20` lists cheat UI classes (`DirectX Overlay`, `CheatEngine-MainForm`, `ReClass_MainForm`), plus numeric Cheat Engine dynamic classnames.
- Driver blacklist `0x30`/`0x31`/`0x32` lists known vulnerable BYOVD drivers (`RTCore64.sys`, `GDRV.sys`, `DBUTIL_2_3.sys`, etc.), known cheat kernel drivers, and the signer thumbprints of signing certs known to have been abused.
- SMBIOS anomaly list `0x70` lists common filler strings used by lazy spoofers (`"To be filled by O.E.M."`, `"Default string"`, `"System Manufacturer"`, specific leaked OEM strings known to be reused).
- Mouse driver block list `0x80` includes hashes of drivers used by kmbox-style hardware + known aimbot mouse drivers.

The list grows per `RULES_UPDATE`. Dump periodically and diff versions — seeing what EAC adds tells you what the community is actively using.

---

**Next:** [07 — Fortnite integrity layer](07-fortnite-integrity.md)
