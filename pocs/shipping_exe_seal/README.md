# shipping_exe_seal

Probe for the Fortnite 44.10 shipping-EXE on-disk seal (doc 67).

`seal_probe.py` reproduces the static checks (PE header/section table,
ciphertext statistics, the TLS exit-gate stub) and, with `--live <pid>`,
the live-memory check (MEM_IMAGE protection totals, ReadProcessMemory).

```bash
python seal_probe.py "C:\Program Files\Epic Games\Fortnite\FortniteGame\Binaries\Win64\FortniteClient-Win64-Shipping.exe"
python seal_probe.py "C:\Program Files\Epic Games\Fortnite\FortniteGame\Binaries\Win64\FortniteClient-Win64-Shipping.exe" --live <pid>
```

Requirements: Python 3.11, `pefile`, `capstone`.

Expected against the doc 67 pin (`8cea92f1...`, 506,854,048 B):

- 4 unnamed sections; `EntryPoint 0x0`; `SizeOfImage 0x1e35d0e8`; data dirs
  RESOURCE / SECURITY / BASERELOC / TLS only.
- 8 MiB entropy 8.000 outside the `0x17aed000..0x1cb8a000` island;
  chi2 ≈ 233; 0 duplicate 16-byte blocks; equal-byte rate ≈ 0.39%.
- TLS callback `0x15e35c800`; stack strings incl. `MessageBoxA`,
  `ZwTerminateProcess`, `Please launch the game through the Epic Games
  launcher.`; calls via r10 / rbx only.
- `--live`: `OpenProcess(VM_READ|QUERY)` OK, committed `MEM_IMAGE` RX
  ≈ 326 MB, the largest regions fail `ReadProcessMemory` with error 5.
