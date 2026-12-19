# Gap G1 — Binary Hashes

Whole-file cryptographic hashes for the Fortnite 44.10 binaries in this archive. Anyone rebuilding against this archive can verify their copy matches by reproducing the SHA256 below.

## Files

| File | Size (bytes) | SHA256 | SHA1 | MD5 |
|------|-------------:|--------|------|-----|
| `44.10.exe` | 505,705,472 | `74563ff63041fd1cd13cb4f5fd9dc143190ac52879a11ed0580ddabe35a697d8` | `58c928fb629e20c116c8295e378a7b140a0efbe7` | `19a863719ff15d92e3a4261b6ad2683b` |
| `FortniteClient-Win64-Shipping.dmp` | 506,843,368 | `33d6595556503537e1bdb0ef78f5d51fc8d8fb28b4d6b9f98ec868a03f3b8da5` | `04d442d5e1b6588b7af933c4f142e8caceadf540` | `f0b4d3db97189eeb49c9cfba52487619` |

## PE Image Base — context

| Binary | Image base |
|--------|-----------|
| `44.10.exe` (on-disk PE preferred base) | `0x140000000` |
| `FortniteClient-Win64-Shipping.dmp` (runtime load address captured in dump) | `0x7FF696870000` |

Address translation between the two: `rva = runtime_va - 0x7FF696870000`, `file_va = rva + 0x140000000`.

## Reproduction

### Git Bash (what was used to produce these hashes)

```bash
cd "/c/Users/Vblak/Downloads/dfn/dec 17"
sha256sum "44.10.exe" "FortniteClient-Win64-Shipping.dmp"
sha1sum   "44.10.exe" "FortniteClient-Win64-Shipping.dmp"
md5sum    "44.10.exe" "FortniteClient-Win64-Shipping.dmp"
```

### PowerShell

```powershell
Set-Location "C:\Users\Vblak\Downloads\dfn\dec 17"
Get-FileHash -Algorithm SHA256 "44.10.exe","FortniteClient-Win64-Shipping.dmp"
Get-FileHash -Algorithm SHA1   "44.10.exe","FortniteClient-Win64-Shipping.dmp"
Get-FileHash -Algorithm MD5    "44.10.exe","FortniteClient-Win64-Shipping.dmp"
```

PowerShell emits uppercase hex; compare case-insensitively against this table.
