# Fortnite 44.10 (CL-61568780) — client-side artifacts

Provenance: external dump of `FortniteClient-Win64-Shipping` build
**44.10 CL-61568780**, captured 2026-12-17. This directory holds the small,
byte-verified artifacts from that dump that bear on the anti-cheat surface.
Analysis and claim tiers: [`docs/65_fortnite_44_10_client_surface.md`](../../../docs/65_fortnite_44_10_client_surface.md).

## Files

| File | What |
|---|---|
| `pe_header.{md,json}` | PE walk of the shipping exe + runtime image dump (sections, image base `0x140000000`, entry RVA, PDB name). Identifies the unnamed trailing RX section. |
| `binary_hashes.{md,json}` | Whole-file SHA-256/SHA-1/MD5 for both binaries in the dump. |
| `trailing_rx_section.bin` | Raw bytes of the unnamed trailing RX section, RVA `0x1E1C6000`, 532,480 B. Present identically in the on-disk PE and the runtime dump. |
| `eac_xref.{md,json}` | Xref census between the trailing RX section and `.text` (3,529 edges), classified by instruction shape; keystone watch list. |
| `iat.{md,json}` | Full import reconstruction (53 normal + 23 delay-load DLLs, 2,240 imports). The EOS AntiCheatClient delay-load block is the client-side EAC entry surface. |
| `offsets_verified.{md,json}` | 14 keystone RVAs cross-checked against the PE bytes and the symbol table. |
| `signatures.{hpp,md,json}` | IDA-style AOB patterns for the 14 keystones, each verified unique in the 328 MB `.text`. |
| `decryption/` | FName/GObjects/UWorld/FieldPtr/PlayerName decode routines ported to pure C (`decryptions_port.c`), 14/14 shipped test vectors passing; `constants.json` is the magic-constant ledger with `.text` hit counts. |

## Deliberately not included

- `44.10.exe` (505,705,472 B) and the runtime image dump (506,843,368 B) —
  pinned by `binary_hashes.*`; reproduce from your own copy.
- The master query index (`reversed.sqlite`, ~840 MB: 2.46M fnames,
  467,680 gobjects, 247,311 symbols) and the 11,216-file SDK dump —
  size policy for this repo (see `../GITHUB_SIZE_LIMITED.md`); the facts
  doc 65 needs from them are extracted inline with their anchors.
- The cheat-feature RPC catalog from the same dump — off-topic for an
  anti-cheat dossier; the reflected AC classes it touches are documented
  in doc 65 §3 from the SDK/SQLite side.
