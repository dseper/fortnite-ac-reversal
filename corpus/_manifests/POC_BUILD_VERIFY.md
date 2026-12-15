# PoC build verification (2026-12-06)

Each of the 5 PoCs was rebuilt from source against the locally-installed
toolchain.

- Toolchain: Visual Studio 2026 Developer Command Prompt v18.10.3
  (MSVC `14.51.36231`) + Windows Driver Kit 10.0.26100.0
- Command used: `vcvars64.bat` from `C:\Program Files\Microsoft Visual
  Studio\18\Community\VC\Auxiliary\Build\`, then the PoC's `build.bat`
  (or an inlined variant of it that handles cmd.exe parentheses in
  `WindowsSdkDir`).
- Verification artifacts kept in a sandbox dir
  (`<scratchpad>/poc_build_out/`) so the repo tree stays source-only.

| PoC | Build output | Size | SHA256 (this session) |
|-|-|-:|-|
| `pocs/eac-emu-stub/` | `EasyAntiCheat_x64.dll` | 103,936 B | `58982f9d6ace856c637a375b03dcecad12058adc61f74eacd5fcfbd516e52472` |
| `pocs/eac-service-emu/` | `EasyAntiCheat_EOS.exe` | 154,624 B | `abfab671fe99fd05222496b196b4c4d2d3c42fdc241ab4e148d8e1bc2b312bdd` |
| `pocs/eac-launcher-wrapper/` | `EasyAntiCheat.dll` | 11,264 B | `186cec6205396f913e6cae77977e2fbb71e7e1592f3ce6896e82c077dcce7fdd` |
| `pocs/eac-kernel-blinder/` | `blinder.sys` | 22,528 B | `3f533ef6b2f35161d0ab2cbf9e0ab496bc59b3850b692e4e4c6e8aabf016eba2` |
| `pocs/eac-blinder-integrated/` | `blinder_integrated.sys` | 38,912 B | `e5b994e2353dd60f4b44de47ffdbb56312efda5a0b6c46b40317d8d8da601528` |

Reproducibility: these SHA256 values depend on MSVC version + CRT ABI
+ linker timestamp. A different toolchain produces a different hash
from the same source. The point of the table is that the build
succeeded this session, under this toolchain, and produced the
expected artifacts.

> **Compile vs. runtime.** A successful compile proves only that the
> source compiled in the environment above. It does **not** prove:
> - Correct runtime behaviour.
> - ABI compatibility with the real EAC product.
> - Successful communication with a live EAC service peer.
> - Safe kernel-driver load (and especially: safe unload).
> - Compatibility with the current Fortnite build.
>
> Treat the table as a build-sanity signal. Runtime-integration
> evidence is tracked separately in `STATUS.md` §K and is currently
> `NOT TESTED`.

> **Reproducibility.** The "command used" line above says the build was
> driven by the committed `build.bat` **or an inlined variant that handles
> cmd.exe parentheses in `WindowsSdkDir`**. That inlined variant is not
> committed, so the exact build is not reproducible from the checked-in
> script on every host. If `build.bat` fails because of a parenthesis in
> `WindowsSdkDir`, open an `x64 Native Tools Command Prompt` first or
> quote `%WindowsSdkDir%` on every reference.

> **Toolchain pin.** The supported toolchain for this manifest is
> **MSVC 14.51.36231 (Visual Studio 2026) + WDK 10.0.26100.0**. Some
> older `build.bat` comments reference Visual Studio 2022 paths; use the
> VS 2026 prompt. See `TOOLS.md`.

## Exports / ordinals (live verification)

`EasyAntiCheat_x64.dll` from `pocs/eac-emu-stub/`:

```
EOS_AntiCheatClient_AddNotifyClientIntegrityViolated      ord=9
EOS_AntiCheatClient_BeginSession                          ord=2
EOS_AntiCheatClient_EndSession                            ord=3
EOS_AntiCheatClient_PollStatus                            ord=4
EOS_AntiCheatClient_ReceiveMessageFromPeer                ord=8
EOS_AntiCheatClient_ReceiveMessageFromServer              ord=5
EOS_AntiCheatClient_RegisterPeer                          ord=6
EOS_AntiCheatClient_RemoveNotifyClientIntegrityViolated   ord=10
EOS_AntiCheatClient_UnregisterPeer                        ord=7
EOS_Platform_GetAntiCheatClientInterface                  ord=1
[NONAME ords 20..26]  -- the 7 b.dll-shape unnamed ordinals
```

`EasyAntiCheat.dll` from `pocs/eac-launcher-wrapper/` - exactly 5 named
exports `a,b,c,d,e` at ordinals 1..5, matching the byte-verified
Nov 2026 `a.dll` export layout.

## Build-environment corrections applied

- `pocs/eac-kernel-blinder/ob_callback.c` was missing `#ifndef`
  fallbacks for `PROCESS_VM_READ` / `PROCESS_VM_WRITE` /
  `PROCESS_VM_OPERATION` / `PROCESS_QUERY_INFORMATION`. Kernel-mode
  compile doesn't pull these from `winnt.h`. Added inline
  `#define` fallbacks with their Win32 API constant values
  (`0x0010` / `0x0020` / `0x0008` / `0x0400`). The sibling
  `pocs/eac-blinder-integrated/ob_callback.c` already had this
  guard - so the fix only touches the standalone kernel-blinder.
- `pocs/eac-launcher-wrapper/build.bat` needs
  `legacy_stdio_definitions.lib` on the link line for
  `_snwprintf_s` under UCRT; the fix lands in the shipped
  `build.bat` too.

## How to re-verify yourself

```
# 1. Open an "x64 Native Tools Command Prompt for VS 2022/2026"
# 2. cd to each poc/*/
cd pocs\eac-emu-stub && build.bat
cd ..\eac-service-emu && build.bat
cd ..\eac-launcher-wrapper && build.bat
cd ..\eac-kernel-blinder && build.bat
cd ..\eac-blinder-integrated && build.bat
```

Each `build.bat` is self-contained; if `WindowsSdkDir` isn't set or
you're not in a VS dev prompt, you'll see a clear error pointing to
the fix.
