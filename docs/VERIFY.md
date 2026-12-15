# Verifying claims in this repo

Claims marked `VERIFIED` in [`../STATUS.md`](../STATUS.md) are re-derivable
from the pinned binaries with the recipes below. Anything marked `PARTIAL`,
`RECONSTRUCTED`, `INFERRED`, `COMMUNITY`, `UNRESOLVED` or `WAITING` is not
fully reproducible from this repo alone.

Known gaps in what ships here:

- No live named-pipe tracer is included.
- `corpus/captures/` has no per-session captures.
- The encrypted `pbrules.bin` / rules blob is not in the corpus.
- Some findings depend on local chain dumps / devirt traces not shipped
  because of size. (`base.bin` is in the corpus and decodes with Epic's
  integrity tool - see §7.)

## 0. Prerequisites

Pin the sample (Dec 7 2026 drop):

- `EasyAntiCheat_EOS.sys` - TDS `0x6B16DF11` (2026-12-07 07:05:53 UTC),
  SHA-256 prefix `3a2527b3...`, 46,965,920 B.
- `a.dll` - TDS `0x6B16EC65` (2026-12-07 08:05:57 UTC), 37,152,184 B,
  SHA-256 prefix `6f8514ad...`.
- `b.dll` - TDS `0x6B16EC05` (2026-12-07 08:04:21 UTC), 24,872,960 B,
  SHA-256 prefix `f4a01cb1...`.
- `EasyAntiCheat_EOS.exe` - service v1.6.0, TDS `0x6B03D856`
  (2026-11-23 06:08:22 UTC), 1,043,896 B, SHA-256 prefix `8f4a4434...`.
- `EOSSDK-Win64-Shipping.dll` - Fortnite copy 47,839,632 B; stock vendor
  copy 19,926,968 B (SDK v1.20.1.2, CL 61032899).

Nov 17 samples (TDS `0x6AFBE7DD` driver, SHA prefix `3eabcfe9...`) are
retained only as delta reference in `docs/64_dec_2026_update_delta.md`.

Use the tool versions in [`../TOOLS.md`](../TOOLS.md).

## 1. Byte-level RVA claims

Example claim: `b.dll` fn `0x1801cf9c0` emits the suspicious-DLL list
(Nov pin).

```powershell
dumpbin /DISASM:NOBYTES b.dll > b.disasm.txt
Select-String -Path b.disasm.txt -Pattern "0x1801cf9c0"
```

Or in Ghidra: open the binary, go to the RVA, compare the function body.
If the RVA disagrees but the body matches, the sample rotated.

## 2. Hash-dispatch claims

Reproducible via [`../pocs/hash_dispatch/`](../pocs/hash_dispatch/):

```powershell
cd ..\pocs\hash_dispatch
python find_murmur_sites.py --target ..\..\sample\b.dll --constant 0xE56C1A3F52D83A47
```

The script emits a CSV of every site; the count is the line count minus the
header. Dec pin: 1,200 driver sites, 561 `a.dll`, 2,002 `b.dll`. The Nov
constant was `0xFF51AFD7ED558CCD` (1,176 driver sites).

## 3. Pipe-protocol claims

Not reproducible from this repo alone: no live tracer ships here.
[`../pocs/eac-service-emu/`](../pocs/eac-service-emu/) is a server-side
stub implementing its own four-u32 wire format against test clients; it is
not an EAC pipe tracer.

Reproducing a pipe-framing claim needs an out-of-tree tracer (RPCView /
IPC frame hook on `NtWriteFile` against the service pipe handle, or a
WinDbg kernel session logging `FltCreate`/`ZwWriteFile` on the pipe FO).
The authoritative pipe name for the current build is itself unresolved:

- `\\.\pipe\EasyAntiCheat_EOS` (service-emu default)
- `\\.\pipe\EasyAntiCheat_<session-guid>` (`docs/56`)
- `\\.\pipe\EOS_EAC_<session>` (`docs/62`)

Treat pipe-framing claims as `[inf]` / `[ext]`, not `[byte]`.

## 4. Backend endpoint claims

`curl -sI` against a CDN root proves DNS resolution, TLS handshake and an
HTTP status. It does not prove endpoint path semantics, auth requirements,
payload format, session scoping, rate limits or error codes. Keep
reachability claims separate from protocol claims.

```bash
curl -sI https://modules-cdn.eac-prod.on.epicgames.com/
```

Cert-chain details: `docs/19_driver_signature_and_cert_chain.md`,
`research/EAC_CRYPTO_PRIMITIVES.md`.

## 5. Driver IOCTL surface

The Nov-pin 15 IOCTLs at `0x22E007..0x22E06B` are enumerable with the
walker in `corpus/tools/`:

```powershell
python ioctl_walker.py --target EasyAntiCheat_EOS.sys
```

Cross-check against `docs/27_ioctl_handlers_full_walk.md`. For the Dec
driver the IOCTL set still needs live re-anchoring (static scan returns
zero aligned hits; `STATUS.md` B.4).

## 6. Vendor SDK claims (`[hdr]`, `[tool]`, `[pkg]`, `[pdb]`)

From `EOS-SDK-61032899-Release-v1.20.1.2.zip` (EAC-site package):

```powershell
# result codes / enums / caps / API versions: read SDK/Include/*.h directly
Select-String -Path SDK\Include\eos_result.h -Pattern 'EOS_AntiCheat_'
Select-String -Path SDK\Include\eos_anticheatcommon_types.h -Pattern 'EOS_ACCCSC_'

# stock DLL export count and AC export names
python -c "import pefile; pe=pefile.PE('SDK/Bin/EOSSDK-Win64-Shipping.dll', fast_load=True); pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']]); n=[s.name.decode() for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name]; print(len(n), len([x for x in n if x.startswith('EOS_AntiCheat')]))"
```

Full tables and command snippets: `research/EOS_SDK_1_20_1_2_VENDOR_BASELINE.md`.

## 7. Integrity catalogue (`base.bin`)

From `EOS_AntiCheatTools-win32-x64-2.4.2.zip` -> `devtools/anticheat_integritytool.exe`:

```powershell
anticheat_integritytool.exe list corpus/binaries/eac_config/base.bin
# -> Provided catalogue is version 5.0. / 162 files in catalogue:
anticheat_integritytool.exe list corpus/binaries/eac_config/runtime.conf
# -> Version: 1; max active instances: 1; crash reporter: N/A; anti-tamper: None
```

Manifest saved at `corpus/binaries/eac_config/base.bin.manifest.txt`.

## 8. Evidence tags

- `[byte]` - reproducible from the pinned sample.
- `[hdr]` - vendor SDK header text.
- `[tool]` - Epic SDK tool output.
- `[pkg]` / `[pdb]` - SDK package metadata / symbol file.
- `[inf]` - inferred from behaviour or structure.
- `[ext]` - external public source, cited inline.

If a `[byte]` claim does not reproduce with the pinned sample and tool
versions, open an issue tagged `repro:fail`. If the pin rotated, open an
issue tagged `pin:rotate` with the new TimeDateStamp + SHA-256.
