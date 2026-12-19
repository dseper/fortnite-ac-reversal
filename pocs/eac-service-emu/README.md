# `eac-service-emu` — service-side emulator

Companion to [`eac-emu-stub`](../eac-emu-stub) (the agent DLL replacement). That one replaces the client-side scanner; this one stands up the on-host service stack that the agent and game expect to be present.

> **IPC DACL:**
>
> ```
> O:SYG:SYD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0xC0100000;;;IU)(A;;0xC0100000;;;AC)
> ```
>
> owner/group **LocalSystem**, GENERIC_ALL for **LocalSystem + Built-in Admins**, and the
> minimum bits an interactive-user game process (or an AppContainer-sandboxed agent)
> needs to open the shared memory/pipe and signal/wait on the events:
> `0xC0100000` = `GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE`. No `WRITE_DAC`, no
> `DELETE`, no world access. Outside a lab VM, replace the Interactive-user ACE with the
> specific service SID the game runs under.
>
> The earlier SDDL token `GRGWSYNC` was invalid — `ConvertStringSecurityDescriptorW`
> failed with 1336 `ERROR_INVALID_ACL`, so the service could never create its IPC
> objects. Fixed with the numeric mask. A non-elevated test run sets
> `EAC_EMU_LOCAL_NS=1`: `Local\` object names + an owner-less SD (the `O:SY` owner above
> fails 1307 `ERROR_INVALID_OWNER` without elevation).

## What it provides

| Surface | Object |
|-|-|
| Windows service | `EasyAntiCheat_EOS` (user-mode `WIN32_OWN_PROCESS`; the driver service `EasyAntiCheat_EOSSys` is transient — not registered by this emulator) |
| Pipe server | `\\.\pipe\EasyAntiCheat_EOS` — EACP frame model + handshake (see below) |
| Shared memory mapping | `Global\EasyAntiCheat_EOSBin` (96 MiB = `0x6000000`, matching svc's `CreateFileMappingW`) |
| Named event (driver → UM) | `Global\EasyAntiCheat_EOSEventDriver` — manual-reset; `SetEvent` after the section is ready |
| Named event (service → game) | `Global\EasyAntiCheat_EOSEventGame` — manual-reset |
| Named event (agent → service) | `Global\EasyAntiCheat_EOSEventModule` — manual-reset |
| Registry values | 30× `HKLM\Software\EasyAntiCheat_EOS\ErrRpt_*` (11 top-level + 5 `GameCrash*` + 14 `GameCrashInfo01..14`) |
| TPM status stubs | `HKLM\SYSTEM\...\EasyAntiCheat_EOS\Attestation\QuoteKey*` (`QuoteKeyStatus=2` = AIK provisioned, `QuoteKeyStatusCode=0`) |
| CLI subcommands | `install`, `uninstall`, `repair`, `verify-and-install`, `verify-installation`, `qa-factory-reset`, `serve` |

## Pipe protocol (EACP model, docs/56)

The frame grammar and handshake below are the structural model from
[`docs/56_pipe_protocol.md`](../../docs/56_pipe_protocol.md), implemented in full.
They are **not byte-anchored** to a current binary — the current EAC-EOS build's primary
IPC is the driver `DeviceIoControl` surface (15 IOCTLs `0x22E007..0x22E06B`, see
`docs/21_ioctl_surface.md`). This emulator speaks the model so a client (or test
harness) gets a real handshake instead of a blind echo.

```
'EACP'      u32  magic (memory bytes E A C P)
opcode      u16
flags       u16  (0x1 ENCRYPTED, 0x2 ACK_REQUIRED, 0x4 FRAGMENT)
payloadLen  u32
crc32       u32  CRC32C (Castagnoli) over the payload bytes
payload     u8[payloadLen]
```

### Handshake

| Step | Direction | Payload |
|-|-|-|
| `HELLO` | agent → svc | `protocolVer u16`, `agentBuild char[32]`, `processId u32`, `bootCookie u64` |
| `WELCOME` | svc → agent | `sessionId u8[16]`, `ephemeralKey u8[32]`, `serverTime u64` (FILETIME — model epoch) |
| `AUTH` | agent → svc | `sessionToken u8[...]` |
| `AUTH_OK` | svc → agent | `capsBitmap u32` (model `0x3`) |
| `CONFIG` | svc → agent | 5×`u16` scan intervals (`module_s, window_s, hook_s, integrity_s, input_s`), `enabled_modules u64`, `frame_capture_period_s u16`, `env_check_period_s u16` |

### Model opcode numbers

Real numbers rotate per build ("descriptions by behavior", docs/56). These are the
emulator's model numbering:

| Opcode | Name | Opcode | Name |
|-|-|-|-|
| `0x0001` | `HELLO` | `0x0101` | `WELCOME` |
| `0x0002` | `AUTH` | `0x0102` | `AUTH_OK` |
| `0x0003` | `HEARTBEAT` | `0x0103` | `AUTH_FAIL` |
| `0x0004` | `REPORT_FLAG` | `0x0104` | `CONFIG` |
| `0x0005` | `REPORT_MODULE_LIST` | `0x0105` | `RULES_UPDATE` |
| `0x0006` | `REPORT_VAD` | `0x0106` | `REQUEST_SCAN` |
| `0x0007` | `REPORT_DRIVERS` | `0x0107` | `REQUEST_SCREENSHOT` |
| `0x0008` | `REPORT_CALLBACKS` | `0x0108` | `KICK` |
| `0x0009` | `REPORT_SCREENSHOT` | `0x0109` | `HARD_KILL` |
| `0x000A` | `REPORT_INPUT_STATS` | `0x010A` | `REMOTE_MODULE_LOAD` |
| `0x000B` | `REPORT_ENV_DRIFT` | | |
| `0x000C` | `PIPE_LOG` | | |
| `0x000D` | `BAIL` | | |

### Behaviour

- `crc32` is validated on every EACP frame; CRC/length mismatch closes the connection (logged to stderr).
- `ACK_REQUIRED` frames get an empty reply with the same opcode; `HEARTBEAT` is echoed; `REPORT_*`/`PIPE_LOG` are logged.
- `BAIL` closes the connection. `ENCRYPTED` frames are refused (connection closed): the AEAD mode is provisional in docs/56 and no key schedule is byte-pinned; the documented handshake is plaintext until both sides agree on a key.
- Legacy compatibility: a frame not starting with the `EACP` magic is treated as the old pre-model echo probe `{ uint32 len, seq, opcode, flags }` and still answered with the old success envelope.

## What it does not provide

- Driver (`\Device\EasyAntiCheat_EOS` creation requires a kernel driver — see `docs/10_architecture_overview.md`)
- TPM attestation — only stubs the status values; a real TPM quote requires `Microsoft Platform Crypto Provider` + a provisioned AIK
- EventLog subscription — documented in `docs/62_protocol_recreation.md` Part 5; per docs/62 an emulator does not need to replicate the monitoring
- AEAD payload encryption on the pipe — the EACP codec, CRC32C and handshake are implemented; `ENCRYPTED` frames are refused
- Chain to EOS backend — see `docs/62_protocol_recreation.md` Part 13

## Build + install

```cmd
rem Build (open "x64 Native Tools Command Prompt for VS")
cl /O2 /DUNICODE /D_UNICODE eac_service_emu.c /Fe:EasyAntiCheat_EOS.exe ^
   /link advapi32.lib kernel32.lib user32.lib

rem Install as Windows service (requires Administrator)
sc create EasyAntiCheat_EOS binPath= "C:\path\to\EasyAntiCheat_EOS.exe" start= demand
sc description EasyAntiCheat_EOS "Provides security for online multiplayer games."

rem Also register install-time (writes registry baseline)
EasyAntiCheat_EOS.exe install 95e760e6a6a447c28dc50db3e78d060f

rem Start
sc start EasyAntiCheat_EOS

rem Foreground test mode — no SCM, no registry writes (one process, Ctrl+C stops).
rem From a non-elevated shell add the Local-namespace override:
set EAC_EMU_LOCAL_NS=1
EasyAntiCheat_EOS.exe serve
```

## Observability

When running as the service, use Process Explorer to verify:
- Service process has handles to all 3 named events (manual-reset)
- `Global\EasyAntiCheat_EOSBin` appears in `\BaseNamedObjects\Global` (96 MiB section)
- `\Device\NamedPipe\EasyAntiCheat_EOS` appears in Named Pipes
- `HKLM\Software\EasyAntiCheat_EOS` contains the 30 `ErrRpt_*` values

To probe the pipe from another process:

```c
HANDLE p = CreateFileW(L"\\\\.\\pipe\\EasyAntiCheat_EOS",
                      GENERIC_READ|GENERIC_WRITE, 0, NULL,
                      OPEN_EXISTING, 0, NULL);
/* EACP frame: write HELLO -> read WELCOME; AUTH -> AUTH_OK + CONFIG.
   (A frame that does not start with 'EACP' still gets the legacy echo reply.) */
```

Verified end-to-end against `serve`: HELLO → WELCOME (56-byte payload), AUTH → AUTH_OK (4) + CONFIG (22), HEARTBEAT echo, REPORT_FLAG ack, legacy echo.

## Known limits

- Shared memory header uses speculative magic (`'EACS'`). Real header layout/magic is not byte-verified. The byte-verified gate on the real consumer (adll `0x18009beef`) is `*(DWORD*)mapped ^ (low32(splitmix64((arg3<<41)|arg1)) * 0x88C94726) == 0x9B9BDCD5` — the seed is caller-supplied, so an emulator cannot precompute the first dword a real adll would accept; `'EACS'` is the model value for this PoC's own client. The 96 MiB size now matches svc's byte-verified `CreateFileMappingW` (`0x6000000`, corpus Stage 58/68).
- Pipe frame grammar and opcode numbers: the docs/56 EACP model is implemented (CRC32C, handshake, model opcode table above). The real build's pipe framing and opcode numbers are not byte-verified — and the current build's primary IPC is the driver IOCTL surface, not this pipe.
- `QuoteKeyStatus=2` (AIK provisioned) is seeded; server-side TPM attestation will still reject without a real quote.

## See also

- `docs/62_protocol_recreation.md` — complete recreation dossier (byte-verified service internals)
- `docs/10_architecture_overview.md` — IOCTL surface for the driver side
- `docs/56_pipe_protocol.md` — pipe frame format (EACP model)
- `../eac-emu-stub/` — client-side agent replacement (ordinals + EOS SDK)
- `../eac-launcher-wrapper/` — launcher wrapper replacement (`a.dll` exports)
