# IAT reconstruction — 44.10.exe (Gap G9)

- Image base: `0x140000000`
- Import Directory: RVA `0x178DC8E8`, size `0x438` — 53 DLLs
- IAT: RVA `0x178DF890`, size `0x2B70`
- DelayImport Directory: RVA `0x178C9B78`, size `0x300` — 23 DLLs
- Total imports (normal + delay): **2240**

## Histogram by DLL

| DLL | kind | count |
|---|---|---:|
| `eossdk-win64-shipping.dll` | delay | 654 |
| `kernel32.dll` | normal | 335 |
| `msvcp140.dll` | normal | 176 |
| `user32.dll` | normal | 173 |
| `api-ms-win-crt-math-l1-1-0.dll` | normal | 73 |
| `ws2_32.dll` | normal | 55 |
| `api-ms-win-crt-string-l1-1-0.dll` | normal | 51 |
| `libcef.dll` | delay | 48 |
| `api-ms-win-crt-stdio-l1-1-0.dll` | normal | 47 |
| `advapi32.dll` | normal | 46 |
| `gdi32.dll` | normal | 36 |
| `api-ms-win-crt-runtime-l1-1-0.dll` | normal | 35 |
| `dvp.dll` | delay | 35 |
| `winmm.dll` | normal | 34 |
| `gfsdk_aftermath_lib.x64.dll` | delay | 29 |
| `vcruntime140.dll` | normal | 27 |
| `api-ms-win-crt-convert-l1-1-0.dll` | normal | 22 |
| `dbghelp.dll` | delay | 19 |
| `ole32.dll` | normal | 18 |
| `crypt32.dll` | normal | 17 |
| `api-ms-win-crt-time-l1-1-0.dll` | normal | 17 |
| `gfesdk.dll` | delay | 16 |
| `sg_com.dll` | delay | 16 |
| `mfplat.dll` | delay | 16 |
| `iphlpapi.dll` | normal | 12 |
| `imm32.dll` | normal | 12 |
| `hid.dll` | normal | 11 |
| `api-ms-win-crt-heap-l1-1-0.dll` | normal | 11 |
| `api-ms-win-crt-filesystem-l1-1-0.dll` | normal | 11 |
| `libogg_64.dll` | delay | 11 |
| `solstice.dll` | delay | 11 |
| `libvorbisfile_64.dll` | delay | 10 |
| `libxess.dll` | delay | 10 |
| `setupapi.dll` | normal | 9 |
| `bcrypt.dll` | normal | 8 |
| `mf.dll` | delay | 8 |
| `shell32.dll` | normal | 7 |
| `oleaut32.dll` | normal | 7 |
| `wininet.dll` | normal | 6 |
| `opengl32.dll` | normal | 6 |
| `dsound.dll` | normal | 6 |
| `api-ms-win-crt-environment-l1-1-0.dll` | normal | 6 |
| `api-ms-win-crt-utility-l1-1-0.dll` | normal | 6 |
| `uiautomationcore.dll` | normal | 5 |
| `pdh.dll` | normal | 5 |
| `ncrypt.dll` | normal | 5 |
| `secur32.dll` | normal | 5 |
| `api-ms-win-crt-locale-l1-1-0.dll` | normal | 5 |
| `dwmapi.dll` | normal | 4 |
| `discord-rpc.dll` | delay | 4 |
| `d3d12.dll` | delay | 4 |
| `api-ms-win-core-synch-l1-2-0.dll` | normal | 3 |
| `dxgi.dll` | normal | 3 |
| `api-ms-win-shcore-scaling-l1-1-1.dll` | normal | 3 |
| `wintrust.dll` | normal | 3 |
| `imagehlp.dll` | normal | 3 |
| `shlwapi.dll` | delay | 3 |
| `winhttp.dll` | normal | 2 |
| `xinput1_4.dll` | delay | 2 |
| `winpixeventruntime.dll` | delay | 2 |
| `api-ms-win-power-base-l1-1-0.dll` | normal | 1 |
| `api-ms-win-core-version-l1-1-1.dll` | normal | 1 |
| `api-ms-win-core-version-l1-1-0.dll` | normal | 1 |
| `api-ms-win-core-winrt-string-l1-1-0.dll` | normal | 1 |
| `api-ms-win-core-winrt-l1-1-0.dll` | normal | 1 |
| `version.dll` | normal | 1 |
| `tbs.dll` | normal | 1 |
| `uxtheme.dll` | normal | 1 |
| `vcruntime140_1.dll` | normal | 1 |
| `api-ms-win-crt-conio-l1-1-0.dll` | normal | 1 |
| `api-ms-win-crt-multibyte-l1-1-0.dll` | normal | 1 |
| `xaudio2_9redist.dll` | delay | 1 |
| `directml.dll` | delay | 1 |
| `d3d11.dll` | delay | 1 |
| `mfreadwrite.dll` | delay | 1 |
| `propsys.dll` | delay | 1 |

## High-interest imports (memory / thread / debug / loader)

| DLL | function | IAT slot RVA | IAT slot VA | delay? |
|---|---|---|---|---|
| `KERNEL32.dll` | `CreateProcessW` | `0x178DFC90` | `0x1578DFC90` | no |
| `KERNEL32.dll` | `CreateThread` | `0x178DFCA8` | `0x1578DFCA8` | no |
| `KERNEL32.dll` | `GetModuleHandleA` | `0x178DFF60` | `0x1578DFF60` | no |
| `KERNEL32.dll` | `GetModuleHandleExW` | `0x178DFF68` | `0x1578DFF68` | no |
| `KERNEL32.dll` | `GetModuleHandleW` | `0x178DFF70` | `0x1578DFF70` | no |
| `KERNEL32.dll` | `GetProcAddress` | `0x178DFFC8` | `0x1578DFFC8` | no |
| `KERNEL32.dll` | `GetThreadContext` | `0x178E0048` | `0x1578E0048` | no |
| `KERNEL32.dll` | `IsDebuggerPresent` | `0x178E0188` | `0x1578E0188` | no |
| `KERNEL32.dll` | `LoadLibraryA` | `0x178E01E0` | `0x1578E01E0` | no |
| `KERNEL32.dll` | `LoadLibraryExA` | `0x178E01E8` | `0x1578E01E8` | no |
| `KERNEL32.dll` | `LoadLibraryExW` | `0x178E01F0` | `0x1578E01F0` | no |
| `KERNEL32.dll` | `LoadLibraryW` | `0x178E01F8` | `0x1578E01F8` | no |
| `KERNEL32.dll` | `OpenProcess` | `0x178E0290` | `0x1578E0290` | no |
| `KERNEL32.dll` | `QueueUserAPC` | `0x178E0310` | `0x1578E0310` | no |
| `KERNEL32.dll` | `VirtualAlloc` | `0x178E0570` | `0x1578E0570` | no |
| `KERNEL32.dll` | `VirtualFree` | `0x178E0578` | `0x1578E0578` | no |
| `KERNEL32.dll` | `VirtualProtect` | `0x178E0580` | `0x1578E0580` | no |
| `KERNEL32.dll` | `VirtualQuery` | `0x178E0588` | `0x1578E0588` | no |
| `KERNEL32.dll` | `VirtualQueryEx` | `0x178E0590` | `0x1578E0590` | no |
| `ADVAPI32.dll` | `EventWriteTransfer` | `0x178E0D50` | `0x1578E0D50` | no |
| `ADVAPI32.dll` | `OpenProcessToken` | `0x178E0D70` | `0x1578E0D70` | no |

## ntdll.dll imports (direct-syscall surface check)

_No direct ntdll imports via IAT — syscalls, if any, are either fetched dynamically via `GetProcAddress` or issued inline (`syscall` instruction with hardcoded SSN). Investigate `.text` for `mov r10, rcx; mov eax, <imm>; syscall` sleds._


## EasyAntiCheat imports

_No `EasyAntiCheat.*` DLL in IAT — EAC integration is loaded dynamically (via `LoadLibrary`/`LoadLibraryEx`) rather than linked at build time. Hook surface for EAC lives elsewhere: EOS SDK, `EasyAntiCheat_EOS_*` exports, or EAC's own module once mapped._


## Full import table

| # | DLL | function/ord | hint | IAT slot RVA | IAT slot VA | delay |
|---:|---|---|---:|---|---|---|
| 0 | `WININET.dll` | `HttpQueryInfoW` | 126 | `0x178DF890` | `0x1578DF890` |  |
| 1 | `WININET.dll` | `InternetCloseHandle` | 149 | `0x178DF898` | `0x1578DF898` |  |
| 2 | `WININET.dll` | `InternetGetLastResponseInfoW` | 185 | `0x178DF8A0` | `0x1578DF8A0` |  |
| 3 | `WININET.dll` | `InternetOpenUrlW` | 200 | `0x178DF8A8` | `0x1578DF8A8` |  |
| 4 | `WININET.dll` | `InternetOpenW` | 201 | `0x178DF8B0` | `0x1578DF8B0` |  |
| 5 | `WININET.dll` | `InternetReadFile` | 206 | `0x178DF8B8` | `0x1578DF8B8` |  |
| 6 | `WS2_32.dll` | `InetNtopW` | 10 | `0x178DF8C8` | `0x1578DF8C8` |  |
| 7 | `WS2_32.dll` | `WSAAddressToStringW` | 20 | `0x178DF8D0` | `0x1578DF8D0` |  |
| 8 | `WS2_32.dll` | `#116` |  | `0x178DF8D8` | `0x1578DF8D8` |  |
| 9 | `WS2_32.dll` | `WSACloseEvent` | 32 | `0x178DF8E0` | `0x1578DF8E0` |  |
| 10 | `WS2_32.dll` | `WSAConnect` | 33 | `0x178DF8E8` | `0x1578DF8E8` |  |
| 11 | `WS2_32.dll` | `WSACreateEvent` | 37 | `0x178DF8F0` | `0x1578DF8F0` |  |
| 12 | `WS2_32.dll` | `WSAEnumNetworkEvents` | 44 | `0x178DF8F8` | `0x1578DF8F8` |  |
| 13 | `WS2_32.dll` | `WSAEventSelect` | 47 | `0x178DF900` | `0x1578DF900` |  |
| 14 | `WS2_32.dll` | `#111` |  | `0x178DF908` | `0x1578DF908` |  |
| 15 | `WS2_32.dll` | `WSAGetOverlappedResult` | 49 | `0x178DF910` | `0x1578DF910` |  |
| 16 | `WS2_32.dll` | `WSAIoctl` | 59 | `0x178DF918` | `0x1578DF918` |  |
| 17 | `WS2_32.dll` | `WSAPoll` | 70 | `0x178DF920` | `0x1578DF920` |  |
| 18 | `WS2_32.dll` | `WSARecv` | 73 | `0x178DF928` | `0x1578DF928` |  |
| 19 | `WS2_32.dll` | `WSARecvFrom` | 75 | `0x178DF930` | `0x1578DF930` |  |
| 20 | `WS2_32.dll` | `WSAResetEvent` | 77 | `0x178DF938` | `0x1578DF938` |  |
| 21 | `WS2_32.dll` | `WSASend` | 78 | `0x178DF940` | `0x1578DF940` |  |
| 22 | `WS2_32.dll` | `WSASetEvent` | 83 | `0x178DF948` | `0x1578DF948` |  |
| 23 | `WS2_32.dll` | `#112` |  | `0x178DF950` | `0x1578DF950` |  |
| 24 | `WS2_32.dll` | `WSASocketA` | 87 | `0x178DF958` | `0x1578DF958` |  |
| 25 | `WS2_32.dll` | `WSASocketW` | 88 | `0x178DF960` | `0x1578DF960` |  |
| 26 | `WS2_32.dll` | `#115` |  | `0x178DF968` | `0x1578DF968` |  |
| 27 | `WS2_32.dll` | `WSAStringToAddressW` | 91 | `0x178DF970` | `0x1578DF970` |  |
| 28 | `WS2_32.dll` | `WSAWaitForMultipleEvents` | 94 | `0x178DF978` | `0x1578DF978` |  |
| 29 | `WS2_32.dll` | `#151` |  | `0x178DF980` | `0x1578DF980` |  |
| 30 | `WS2_32.dll` | `#1` |  | `0x178DF988` | `0x1578DF988` |  |
| 31 | `WS2_32.dll` | `#2` |  | `0x178DF990` | `0x1578DF990` |  |
| 32 | `WS2_32.dll` | `#3` |  | `0x178DF998` | `0x1578DF998` |  |
| 33 | `WS2_32.dll` | `#4` |  | `0x178DF9A0` | `0x1578DF9A0` |  |
| 34 | `WS2_32.dll` | `freeaddrinfo` | 165 | `0x178DF9A8` | `0x1578DF9A8` |  |
| 35 | `WS2_32.dll` | `getaddrinfo` | 166 | `0x178DF9B0` | `0x1578DF9B0` |  |
| 36 | `WS2_32.dll` | `#52` |  | `0x178DF9B8` | `0x1578DF9B8` |  |
| 37 | `WS2_32.dll` | `#57` |  | `0x178DF9C0` | `0x1578DF9C0` |  |
| 38 | `WS2_32.dll` | `getnameinfo` | 170 | `0x178DF9C8` | `0x1578DF9C8` |  |
| 39 | `WS2_32.dll` | `#5` |  | `0x178DF9D0` | `0x1578DF9D0` |  |
| 40 | `WS2_32.dll` | `#53` |  | `0x178DF9D8` | `0x1578DF9D8` |  |
| 41 | `WS2_32.dll` | `#55` |  | `0x178DF9E0` | `0x1578DF9E0` |  |
| 42 | `WS2_32.dll` | `#6` |  | `0x178DF9E8` | `0x1578DF9E8` |  |
| 43 | `WS2_32.dll` | `#7` |  | `0x178DF9F0` | `0x1578DF9F0` |  |
| 44 | `WS2_32.dll` | `#8` |  | `0x178DF9F8` | `0x1578DF9F8` |  |
| 45 | `WS2_32.dll` | `#9` |  | `0x178DFA00` | `0x1578DFA00` |  |
| 46 | `WS2_32.dll` | `#11` |  | `0x178DFA08` | `0x1578DFA08` |  |
| 47 | `WS2_32.dll` | `inet_ntop` | 182 | `0x178DFA10` | `0x1578DFA10` |  |
| 48 | `WS2_32.dll` | `inet_pton` | 183 | `0x178DFA18` | `0x1578DFA18` |  |
| 49 | `WS2_32.dll` | `#10` |  | `0x178DFA20` | `0x1578DFA20` |  |
| 50 | `WS2_32.dll` | `#13` |  | `0x178DFA28` | `0x1578DFA28` |  |
| 51 | `WS2_32.dll` | `#14` |  | `0x178DFA30` | `0x1578DFA30` |  |
| 52 | `WS2_32.dll` | `#15` |  | `0x178DFA38` | `0x1578DFA38` |  |
| 53 | `WS2_32.dll` | `#16` |  | `0x178DFA40` | `0x1578DFA40` |  |
| 54 | `WS2_32.dll` | `#17` |  | `0x178DFA48` | `0x1578DFA48` |  |
| 55 | `WS2_32.dll` | `#18` |  | `0x178DFA50` | `0x1578DFA50` |  |
| 56 | `WS2_32.dll` | `#19` |  | `0x178DFA58` | `0x1578DFA58` |  |
| 57 | `WS2_32.dll` | `#20` |  | `0x178DFA60` | `0x1578DFA60` |  |
| 58 | `WS2_32.dll` | `#21` |  | `0x178DFA68` | `0x1578DFA68` |  |
| 59 | `WS2_32.dll` | `#22` |  | `0x178DFA70` | `0x1578DFA70` |  |
| 60 | `WS2_32.dll` | `#23` |  | `0x178DFA78` | `0x1578DFA78` |  |
| 61 | `WINMM.dll` | `midiInAddBuffer` | 49 | `0x178DFA88` | `0x1578DFA88` |  |
| 62 | `WINMM.dll` | `midiInClose` | 50 | `0x178DFA90` | `0x1578DFA90` |  |
| 63 | `WINMM.dll` | `midiInGetDevCapsA` | 51 | `0x178DFA98` | `0x1578DFA98` |  |
| 64 | `WINMM.dll` | `midiInGetErrorTextA` | 53 | `0x178DFAA0` | `0x1578DFAA0` |  |
| 65 | `WINMM.dll` | `midiInGetNumDevs` | 56 | `0x178DFAA8` | `0x1578DFAA8` |  |
| 66 | `WINMM.dll` | `midiInOpen` | 58 | `0x178DFAB0` | `0x1578DFAB0` |  |
| 67 | `WINMM.dll` | `midiInPrepareHeader` | 59 | `0x178DFAB8` | `0x1578DFAB8` |  |
| 68 | `WINMM.dll` | `midiInReset` | 60 | `0x178DFAC0` | `0x1578DFAC0` |  |
| 69 | `WINMM.dll` | `midiInStart` | 61 | `0x178DFAC8` | `0x1578DFAC8` |  |
| 70 | `WINMM.dll` | `midiInStop` | 62 | `0x178DFAD0` | `0x1578DFAD0` |  |
| 71 | `WINMM.dll` | `midiInUnprepareHeader` | 63 | `0x178DFAD8` | `0x1578DFAD8` |  |
| 72 | `WINMM.dll` | `midiOutClose` | 66 | `0x178DFAE0` | `0x1578DFAE0` |  |
| 73 | `WINMM.dll` | `midiOutGetDevCapsA` | 67 | `0x178DFAE8` | `0x1578DFAE8` |  |
| 74 | `WINMM.dll` | `midiOutGetErrorTextA` | 69 | `0x178DFAF0` | `0x1578DFAF0` |  |
| 75 | `WINMM.dll` | `midiOutGetNumDevs` | 72 | `0x178DFAF8` | `0x1578DFAF8` |  |
| 76 | `WINMM.dll` | `midiOutLongMsg` | 74 | `0x178DFB00` | `0x1578DFB00` |  |
| 77 | `WINMM.dll` | `midiOutOpen` | 76 | `0x178DFB08` | `0x1578DFB08` |  |
| 78 | `WINMM.dll` | `midiOutPrepareHeader` | 77 | `0x178DFB10` | `0x1578DFB10` |  |
| 79 | `WINMM.dll` | `midiOutShortMsg` | 80 | `0x178DFB18` | `0x1578DFB18` |  |
| 80 | `WINMM.dll` | `midiOutUnprepareHeader` | 81 | `0x178DFB20` | `0x1578DFB20` |  |
| 81 | `WINMM.dll` | `midiStreamClose` | 82 | `0x178DFB28` | `0x1578DFB28` |  |
| 82 | `WINMM.dll` | `midiStreamOpen` | 83 | `0x178DFB30` | `0x1578DFB30` |  |
| 83 | `WINMM.dll` | `midiStreamOut` | 84 | `0x178DFB38` | `0x1578DFB38` |  |
| 84 | `WINMM.dll` | `midiStreamPosition` | 86 | `0x178DFB40` | `0x1578DFB40` |  |
| 85 | `WINMM.dll` | `midiStreamProperty` | 87 | `0x178DFB48` | `0x1578DFB48` |  |
| 86 | `WINMM.dll` | `midiStreamRestart` | 88 | `0x178DFB50` | `0x1578DFB50` |  |
| 87 | `WINMM.dll` | `midiStreamStop` | 89 | `0x178DFB58` | `0x1578DFB58` |  |
| 88 | `WINMM.dll` | `timeBeginPeriod` | 134 | `0x178DFB60` | `0x1578DFB60` |  |
| 89 | `WINMM.dll` | `timeEndPeriod` | 135 | `0x178DFB68` | `0x1578DFB68` |  |
| 90 | `WINMM.dll` | `timeGetDevCaps` | 136 | `0x178DFB70` | `0x1578DFB70` |  |
| 91 | `WINMM.dll` | `timeGetTime` | 138 | `0x178DFB78` | `0x1578DFB78` |  |
| 92 | `WINMM.dll` | `timeKillEvent` | 139 | `0x178DFB80` | `0x1578DFB80` |  |
| 93 | `WINMM.dll` | `timeSetEvent` | 140 | `0x178DFB88` | `0x1578DFB88` |  |
| 94 | `WINMM.dll` | `waveOutGetNumDevs` | 164 | `0x178DFB90` | `0x1578DFB90` |  |
| 95 | `KERNEL32.dll` | `AcquireSRWLockExclusive` | 0 | `0x178DFBA0` | `0x1578DFBA0` |  |
| 96 | `KERNEL32.dll` | `AcquireSRWLockShared` | 1 | `0x178DFBA8` | `0x1578DFBA8` |  |
| 97 | `KERNEL32.dll` | `AddVectoredExceptionHandler` | 20 | `0x178DFBB0` | `0x1578DFBB0` |  |
| 98 | `KERNEL32.dll` | `AllocConsole` | 22 | `0x178DFBB8` | `0x1578DFBB8` |  |
| 99 | `KERNEL32.dll` | `AreFileApisANSI` | 37 | `0x178DFBC0` | `0x1578DFBC0` |  |
| 100 | `KERNEL32.dll` | `AssignProcessToJobObject` | 39 | `0x178DFBC8` | `0x1578DFBC8` |  |
| 101 | `KERNEL32.dll` | `AttachConsole` | 40 | `0x178DFBD0` | `0x1578DFBD0` |  |
| 102 | `KERNEL32.dll` | `CancelIoEx` | 136 | `0x178DFBD8` | `0x1578DFBD8` |  |
| 103 | `KERNEL32.dll` | `CloseHandle` | 156 | `0x178DFBE0` | `0x1578DFBE0` |  |
| 104 | `KERNEL32.dll` | `CompareFileTime` | 174 | `0x178DFBE8` | `0x1578DFBE8` |  |
| 105 | `KERNEL32.dll` | `ConnectNamedPipe` | 179 | `0x178DFBF0` | `0x1578DFBF0` |  |
| 106 | `KERNEL32.dll` | `ConvertFiberToThread` | 184 | `0x178DFBF8` | `0x1578DFBF8` |  |
| 107 | `KERNEL32.dll` | `ConvertThreadToFiber` | 187 | `0x178DFC00` | `0x1578DFC00` |  |
| 108 | `KERNEL32.dll` | `CreateDirectoryW` | 211 | `0x178DFC08` | `0x1578DFC08` |  |
| 109 | `KERNEL32.dll` | `CreateEventA` | 213 | `0x178DFC10` | `0x1578DFC10` |  |
| 110 | `KERNEL32.dll` | `CreateEventExW` | 215 | `0x178DFC18` | `0x1578DFC18` |  |
| 111 | `KERNEL32.dll` | `CreateEventW` | 216 | `0x178DFC20` | `0x1578DFC20` |  |
| 112 | `KERNEL32.dll` | `CreateFiber` | 217 | `0x178DFC28` | `0x1578DFC28` |  |
| 113 | `KERNEL32.dll` | `CreateFile2` | 219 | `0x178DFC30` | `0x1578DFC30` |  |
| 114 | `KERNEL32.dll` | `CreateFileA` | 221 | `0x178DFC38` | `0x1578DFC38` |  |
| 115 | `KERNEL32.dll` | `CreateFileMappingA` | 222 | `0x178DFC40` | `0x1578DFC40` |  |
| 116 | `KERNEL32.dll` | `CreateFileMappingW` | 226 | `0x178DFC48` | `0x1578DFC48` |  |
| 117 | `KERNEL32.dll` | `CreateFileW` | 229 | `0x178DFC50` | `0x1578DFC50` |  |
| 118 | `KERNEL32.dll` | `CreateIoCompletionPort` | 234 | `0x178DFC58` | `0x1578DFC58` |  |
| 119 | `KERNEL32.dll` | `CreateJobObjectW` | 237 | `0x178DFC60` | `0x1578DFC60` |  |
| 120 | `KERNEL32.dll` | `CreateMemoryResourceNotification` | 241 | `0x178DFC68` | `0x1578DFC68` |  |
| 121 | `KERNEL32.dll` | `CreateMutexA` | 242 | `0x178DFC70` | `0x1578DFC70` |  |
| 122 | `KERNEL32.dll` | `CreateMutexW` | 245 | `0x178DFC78` | `0x1578DFC78` |  |
| 123 | `KERNEL32.dll` | `CreateNamedPipeW` | 247 | `0x178DFC80` | `0x1578DFC80` |  |
| 124 | `KERNEL32.dll` | `CreatePipe` | 249 | `0x178DFC88` | `0x1578DFC88` |  |
| 125 | `KERNEL32.dll` | `CreateProcessW` | 257 | `0x178DFC90` | `0x1578DFC90` |  |
| 126 | `KERNEL32.dll` | `CreateSemaphoreA` | 261 | `0x178DFC98` | `0x1578DFC98` |  |
| 127 | `KERNEL32.dll` | `CreateSemaphoreW` | 264 | `0x178DFCA0` | `0x1578DFCA0` |  |
| 128 | `KERNEL32.dll` | `CreateThread` | 270 | `0x178DFCA8` | `0x1578DFCA8` |  |
| 129 | `KERNEL32.dll` | `CreateToolhelp32Snapshot` | 279 | `0x178DFCB0` | `0x1578DFCB0` |  |
| 130 | `KERNEL32.dll` | `CreateWaitableTimerExW` | 284 | `0x178DFCB8` | `0x1578DFCB8` |  |
| 131 | `KERNEL32.dll` | `CreateWaitableTimerW` | 285 | `0x178DFCC0` | `0x1578DFCC0` |  |
| 132 | `KERNEL32.dll` | `DebugBreak` | 292 | `0x178DFCC8` | `0x1578DFCC8` |  |
| 133 | `KERNEL32.dll` | `DeleteCriticalSection` | 302 | `0x178DFCD0` | `0x1578DFCD0` |  |
| 134 | `KERNEL32.dll` | `DeleteFiber` | 303 | `0x178DFCD8` | `0x1578DFCD8` |  |
| 135 | `KERNEL32.dll` | `DeleteFileA` | 306 | `0x178DFCE0` | `0x1578DFCE0` |  |
| 136 | `KERNEL32.dll` | `DeleteFileW` | 309 | `0x178DFCE8` | `0x1578DFCE8` |  |
| 137 | `KERNEL32.dll` | `DeleteProcThreadAttributeList` | 310 | `0x178DFCF0` | `0x1578DFCF0` |  |
| 138 | `KERNEL32.dll` | `DeviceIoControl` | 320 | `0x178DFCF8` | `0x1578DFCF8` |  |
| 139 | `KERNEL32.dll` | `DisconnectNamedPipe` | 325 | `0x178DFD00` | `0x1578DFD00` |  |
| 140 | `KERNEL32.dll` | `DuplicateHandle` | 334 | `0x178DFD08` | `0x1578DFD08` |  |
| 141 | `KERNEL32.dll` | `EnterCriticalSection` | 342 | `0x178DFD10` | `0x1578DFD10` |  |
| 142 | `KERNEL32.dll` | `ExitProcess` | 389 | `0x178DFD18` | `0x1578DFD18` |  |
| 143 | `KERNEL32.dll` | `ExpandEnvironmentStringsA` | 392 | `0x178DFD20` | `0x1578DFD20` |  |
| 144 | `KERNEL32.dll` | `FileTimeToSystemTime` | 401 | `0x178DFD28` | `0x1578DFD28` |  |
| 145 | `KERNEL32.dll` | `FindClose` | 412 | `0x178DFD30` | `0x1578DFD30` |  |
| 146 | `KERNEL32.dll` | `FindFirstFileA` | 416 | `0x178DFD38` | `0x1578DFD38` |  |
| 147 | `KERNEL32.dll` | `FindFirstFileExW` | 418 | `0x178DFD40` | `0x1578DFD40` |  |
| 148 | `KERNEL32.dll` | `FindFirstFileW` | 423 | `0x178DFD48` | `0x1578DFD48` |  |
| 149 | `KERNEL32.dll` | `FindNextFileA` | 433 | `0x178DFD50` | `0x1578DFD50` |  |
| 150 | `KERNEL32.dll` | `FindNextFileW` | 435 | `0x178DFD58` | `0x1578DFD58` |  |
| 151 | `KERNEL32.dll` | `FindResourceW` | 445 | `0x178DFD60` | `0x1578DFD60` |  |
| 152 | `KERNEL32.dll` | `FlsAlloc` | 449 | `0x178DFD68` | `0x1578DFD68` |  |
| 153 | `KERNEL32.dll` | `FlsFree` | 450 | `0x178DFD70` | `0x1578DFD70` |  |
| 154 | `KERNEL32.dll` | `FlsSetValue` | 453 | `0x178DFD78` | `0x1578DFD78` |  |
| 155 | `KERNEL32.dll` | `FlushFileBuffers` | 455 | `0x178DFD80` | `0x1578DFD80` |  |
| 156 | `KERNEL32.dll` | `FlushProcessWriteBuffers` | 457 | `0x178DFD88` | `0x1578DFD88` |  |
| 157 | `KERNEL32.dll` | `FlushViewOfFile` | 458 | `0x178DFD90` | `0x1578DFD90` |  |
| 158 | `KERNEL32.dll` | `FormatMessageA` | 462 | `0x178DFD98` | `0x1578DFD98` |  |
| 159 | `KERNEL32.dll` | `FormatMessageW` | 463 | `0x178DFDA0` | `0x1578DFDA0` |  |
| 160 | `KERNEL32.dll` | `FreeConsole` | 464 | `0x178DFDA8` | `0x1578DFDA8` |  |
| 161 | `KERNEL32.dll` | `FreeEnvironmentStringsW` | 466 | `0x178DFDB0` | `0x1578DFDB0` |  |
| 162 | `KERNEL32.dll` | `FreeLibrary` | 467 | `0x178DFDB8` | `0x1578DFDB8` |  |
| 163 | `KERNEL32.dll` | `GetACP` | 474 | `0x178DFDC0` | `0x1578DFDC0` |  |
| 164 | `KERNEL32.dll` | `GetActiveProcessorCount` | 475 | `0x178DFDC8` | `0x1578DFDC8` |  |
| 165 | `KERNEL32.dll` | `GetCommandLineW` | 511 | `0x178DFDD0` | `0x1578DFDD0` |  |
| 166 | `KERNEL32.dll` | `GetComputerNameExW` | 518 | `0x178DFDD8` | `0x1578DFDD8` |  |
| 167 | `KERNEL32.dll` | `GetComputerNameW` | 519 | `0x178DFDE0` | `0x1578DFDE0` |  |
| 168 | `KERNEL32.dll` | `GetConsoleCP` | 530 | `0x178DFDE8` | `0x1578DFDE8` |  |
| 169 | `KERNEL32.dll` | `GetConsoleMode` | 548 | `0x178DFDF0` | `0x1578DFDF0` |  |
| 170 | `KERNEL32.dll` | `GetConsoleOutputCP` | 552 | `0x178DFDF8` | `0x1578DFDF8` |  |
| 171 | `KERNEL32.dll` | `GetConsoleScreenBufferInfo` | 554 | `0x178DFE00` | `0x1578DFE00` |  |
| 172 | `KERNEL32.dll` | `GetConsoleWindow` | 559 | `0x178DFE08` | `0x1578DFE08` |  |
| 173 | `KERNEL32.dll` | `GetCurrencyFormatEx` | 561 | `0x178DFE10` | `0x1578DFE10` |  |
| 174 | `KERNEL32.dll` | `GetCurrentDirectoryW` | 569 | `0x178DFE18` | `0x1578DFE18` |  |
| 175 | `KERNEL32.dll` | `GetCurrentProcess` | 576 | `0x178DFE20` | `0x1578DFE20` |  |
| 176 | `KERNEL32.dll` | `GetCurrentProcessId` | 577 | `0x178DFE28` | `0x1578DFE28` |  |
| 177 | `KERNEL32.dll` | `GetCurrentProcessorNumber` | 578 | `0x178DFE30` | `0x1578DFE30` |  |
| 178 | `KERNEL32.dll` | `GetCurrentThread` | 580 | `0x178DFE38` | `0x1578DFE38` |  |
| 179 | `KERNEL32.dll` | `GetCurrentThreadId` | 581 | `0x178DFE40` | `0x1578DFE40` |  |
| 180 | `KERNEL32.dll` | `GetDateFormatEx` | 586 | `0x178DFE48` | `0x1578DFE48` |  |
| 181 | `KERNEL32.dll` | `GetDateFormatW` | 587 | `0x178DFE50` | `0x1578DFE50` |  |
| 182 | `KERNEL32.dll` | `GetDiskFreeSpaceA` | 592 | `0x178DFE58` | `0x1578DFE58` |  |
| 183 | `KERNEL32.dll` | `GetDiskFreeSpaceExW` | 594 | `0x178DFE60` | `0x1578DFE60` |  |
| 184 | `KERNEL32.dll` | `GetDiskFreeSpaceW` | 595 | `0x178DFE68` | `0x1578DFE68` |  |
| 185 | `KERNEL32.dll` | `GetDllDirectoryW` | 599 | `0x178DFE70` | `0x1578DFE70` |  |
| 186 | `KERNEL32.dll` | `GetDriveTypeW` | 601 | `0x178DFE78` | `0x1578DFE78` |  |
| 187 | `KERNEL32.dll` | `GetDynamicTimeZoneInformation` | 604 | `0x178DFE80` | `0x1578DFE80` |  |
| 188 | `KERNEL32.dll` | `GetEnvironmentStringsW` | 609 | `0x178DFE88` | `0x1578DFE88` |  |
| 189 | `KERNEL32.dll` | `GetEnvironmentVariableA` | 610 | `0x178DFE90` | `0x1578DFE90` |  |
| 190 | `KERNEL32.dll` | `GetEnvironmentVariableW` | 611 | `0x178DFE98` | `0x1578DFE98` |  |
| 191 | `KERNEL32.dll` | `GetExitCodeProcess` | 614 | `0x178DFEA0` | `0x1578DFEA0` |  |
| 192 | `KERNEL32.dll` | `GetFileAttributesA` | 618 | `0x178DFEA8` | `0x1578DFEA8` |  |
| 193 | `KERNEL32.dll` | `GetFileAttributesExW` | 620 | `0x178DFEB0` | `0x1578DFEB0` |  |
| 194 | `KERNEL32.dll` | `GetFileAttributesW` | 623 | `0x178DFEB8` | `0x1578DFEB8` |  |
| 195 | `KERNEL32.dll` | `GetFileInformationByHandleEx` | 626 | `0x178DFEC0` | `0x1578DFEC0` |  |
| 196 | `KERNEL32.dll` | `GetFileSize` | 630 | `0x178DFEC8` | `0x1578DFEC8` |  |
| 197 | `KERNEL32.dll` | `GetFileSizeEx` | 631 | `0x178DFED0` | `0x1578DFED0` |  |
| 198 | `KERNEL32.dll` | `GetFileTime` | 632 | `0x178DFED8` | `0x1578DFED8` |  |
| 199 | `KERNEL32.dll` | `GetFileType` | 633 | `0x178DFEE0` | `0x1578DFEE0` |  |
| 200 | `KERNEL32.dll` | `GetFinalPathNameByHandleW` | 635 | `0x178DFEE8` | `0x1578DFEE8` |  |
| 201 | `KERNEL32.dll` | `GetFullPathNameA` | 641 | `0x178DFEF0` | `0x1578DFEF0` |  |
| 202 | `KERNEL32.dll` | `GetFullPathNameW` | 644 | `0x178DFEF8` | `0x1578DFEF8` |  |
| 203 | `KERNEL32.dll` | `GetGeoInfoW` | 647 | `0x178DFF00` | `0x1578DFF00` |  |
| 204 | `KERNEL32.dll` | `GetHandleInformation` | 648 | `0x178DFF08` | `0x1578DFF08` |  |
| 205 | `KERNEL32.dll` | `GetLargePageMinimum` | 650 | `0x178DFF10` | `0x1578DFF10` |  |
| 206 | `KERNEL32.dll` | `GetLastError` | 652 | `0x178DFF18` | `0x1578DFF18` |  |
| 207 | `KERNEL32.dll` | `GetLocalTime` | 653 | `0x178DFF20` | `0x1578DFF20` |  |
| 208 | `KERNEL32.dll` | `GetLocaleInfoEx` | 655 | `0x178DFF28` | `0x1578DFF28` |  |
| 209 | `KERNEL32.dll` | `GetLocaleInfoW` | 656 | `0x178DFF30` | `0x1578DFF30` |  |
| 210 | `KERNEL32.dll` | `GetLogicalProcessorInformation` | 660 | `0x178DFF38` | `0x1578DFF38` |  |
| 211 | `KERNEL32.dll` | `GetLogicalProcessorInformationEx` | 661 | `0x178DFF40` | `0x1578DFF40` |  |
| 212 | `KERNEL32.dll` | `GetLongPathNameW` | 665 | `0x178DFF48` | `0x1578DFF48` |  |
| 213 | `KERNEL32.dll` | `GetModuleFileNameA` | 671 | `0x178DFF50` | `0x1578DFF50` |  |
| 214 | `KERNEL32.dll` | `GetModuleFileNameW` | 672 | `0x178DFF58` | `0x1578DFF58` |  |
| 215 | `KERNEL32.dll` | `GetModuleHandleA` | 673 | `0x178DFF60` | `0x1578DFF60` |  |
| 216 | `KERNEL32.dll` | `GetModuleHandleExW` | 675 | `0x178DFF68` | `0x1578DFF68` |  |
| 217 | `KERNEL32.dll` | `GetModuleHandleW` | 676 | `0x178DFF70` | `0x1578DFF70` |  |
| 218 | `KERNEL32.dll` | `GetNativeSystemInfo` | 689 | `0x178DFF78` | `0x1578DFF78` |  |
| 219 | `KERNEL32.dll` | `GetNumaHighestNodeNumber` | 694 | `0x178DFF80` | `0x1578DFF80` |  |
| 220 | `KERNEL32.dll` | `GetNumaNodeProcessorMask` | 696 | `0x178DFF88` | `0x1578DFF88` |  |
| 221 | `KERNEL32.dll` | `GetNumaProcessorNode` | 699 | `0x178DFF90` | `0x1578DFF90` |  |
| 222 | `KERNEL32.dll` | `GetNumberFormatEx` | 704 | `0x178DFF98` | `0x1578DFF98` |  |
| 223 | `KERNEL32.dll` | `GetOverlappedResult` | 710 | `0x178DFFA0` | `0x1578DFFA0` |  |
| 224 | `KERNEL32.dll` | `GetOverlappedResultEx` | 711 | `0x178DFFA8` | `0x1578DFFA8` |  |
| 225 | `KERNEL32.dll` | `GetPhysicallyInstalledSystemMemory` | 720 | `0x178DFFB0` | `0x1578DFFB0` |  |
| 226 | `KERNEL32.dll` | `GetPrivateProfileIntW` | 723 | `0x178DFFB8` | `0x1578DFFB8` |  |
| 227 | `KERNEL32.dll` | `GetPrivateProfileStringW` | 729 | `0x178DFFC0` | `0x1578DFFC0` |  |
| 228 | `KERNEL32.dll` | `GetProcAddress` | 732 | `0x178DFFC8` | `0x1578DFFC8` |  |
| 229 | `KERNEL32.dll` | `GetProcessHandleCount` | 738 | `0x178DFFD0` | `0x1578DFFD0` |  |
| 230 | `KERNEL32.dll` | `GetProcessHeap` | 739 | `0x178DFFD8` | `0x1578DFFD8` |  |
| 231 | `KERNEL32.dll` | `GetProcessId` | 741 | `0x178DFFE0` | `0x1578DFFE0` |  |
| 232 | `KERNEL32.dll` | `GetProcessTimes` | 749 | `0x178DFFE8` | `0x1578DFFE8` |  |
| 233 | `KERNEL32.dll` | `GetQueuedCompletionStatus` | 762 | `0x178DFFF0` | `0x1578DFFF0` |  |
| 234 | `KERNEL32.dll` | `GetStartupInfoW` | 768 | `0x178DFFF8` | `0x1578DFFF8` |  |
| 235 | `KERNEL32.dll` | `GetStdHandle` | 770 | `0x178E0000` | `0x1578E0000` |  |
| 236 | `KERNEL32.dll` | `GetSystemDefaultLCID` | 779 | `0x178E0008` | `0x1578E0008` |  |
| 237 | `KERNEL32.dll` | `GetSystemDirectoryW` | 784 | `0x178E0010` | `0x1578E0010` |  |
| 238 | `KERNEL32.dll` | `GetSystemInfo` | 787 | `0x178E0018` | `0x1578E0018` |  |
| 239 | `KERNEL32.dll` | `GetSystemPowerStatus` | 788 | `0x178E0020` | `0x1578E0020` |  |
| 240 | `KERNEL32.dll` | `GetSystemTime` | 791 | `0x178E0028` | `0x1578E0028` |  |
| 241 | `KERNEL32.dll` | `GetSystemTimeAsFileTime` | 793 | `0x178E0030` | `0x1578E0030` |  |
| 242 | `KERNEL32.dll` | `GetTempPathA` | 807 | `0x178E0038` | `0x1578E0038` |  |
| 243 | `KERNEL32.dll` | `GetTempPathW` | 808 | `0x178E0040` | `0x1578E0040` |  |
| 244 | `KERNEL32.dll` | `GetThreadContext` | 809 | `0x178E0048` | `0x1578E0048` |  |
| 245 | `KERNEL32.dll` | `GetThreadGroupAffinity` | 813 | `0x178E0050` | `0x1578E0050` |  |
| 246 | `KERNEL32.dll` | `GetThreadId` | 815 | `0x178E0058` | `0x1578E0058` |  |
| 247 | `KERNEL32.dll` | `GetThreadPriority` | 820 | `0x178E0060` | `0x1578E0060` |  |
| 248 | `KERNEL32.dll` | `GetThreadTimes` | 825 | `0x178E0068` | `0x1578E0068` |  |
| 249 | `KERNEL32.dll` | `GetTickCount` | 827 | `0x178E0070` | `0x1578E0070` |  |
| 250 | `KERNEL32.dll` | `GetTimeFormatEx` | 831 | `0x178E0078` | `0x1578E0078` |  |
| 251 | `KERNEL32.dll` | `GetTimeZoneInformation` | 834 | `0x178E0080` | `0x1578E0080` |  |
| 252 | `KERNEL32.dll` | `GetUserDefaultLocaleName` | 842 | `0x178E0088` | `0x1578E0088` |  |
| 253 | `KERNEL32.dll` | `GetUserGeoID` | 844 | `0x178E0090` | `0x1578E0090` |  |
| 254 | `KERNEL32.dll` | `GetUserPreferredUILanguages` | 845 | `0x178E0098` | `0x1578E0098` |  |
| 255 | `KERNEL32.dll` | `GetVersion` | 847 | `0x178E00A0` | `0x1578E00A0` |  |
| 256 | `KERNEL32.dll` | `GetVersionExA` | 848 | `0x178E00A8` | `0x1578E00A8` |  |
| 257 | `KERNEL32.dll` | `GetVersionExW` | 849 | `0x178E00B0` | `0x1578E00B0` |  |
| 258 | `KERNEL32.dll` | `GetVolumeInformationW` | 852 | `0x178E00B8` | `0x1578E00B8` |  |
| 259 | `KERNEL32.dll` | `GetWindowsDirectoryA` | 859 | `0x178E00C0` | `0x1578E00C0` |  |
| 260 | `KERNEL32.dll` | `GlobalAlloc` | 867 | `0x178E00C8` | `0x1578E00C8` |  |
| 261 | `KERNEL32.dll` | `GlobalFree` | 874 | `0x178E00D0` | `0x1578E00D0` |  |
| 262 | `KERNEL32.dll` | `GlobalLock` | 878 | `0x178E00D8` | `0x1578E00D8` |  |
| 263 | `KERNEL32.dll` | `GlobalMemoryStatusEx` | 880 | `0x178E00E0` | `0x1578E00E0` |  |
| 264 | `KERNEL32.dll` | `GlobalUnlock` | 885 | `0x178E00E8` | `0x1578E00E8` |  |
| 265 | `KERNEL32.dll` | `HeapAlloc` | 891 | `0x178E00F0` | `0x1578E00F0` |  |
| 266 | `KERNEL32.dll` | `HeapCompact` | 892 | `0x178E00F8` | `0x1578E00F8` |  |
| 267 | `KERNEL32.dll` | `HeapCreate` | 893 | `0x178E0100` | `0x1578E0100` |  |
| 268 | `KERNEL32.dll` | `HeapDestroy` | 894 | `0x178E0108` | `0x1578E0108` |  |
| 269 | `KERNEL32.dll` | `HeapFree` | 895 | `0x178E0110` | `0x1578E0110` |  |
| 270 | `KERNEL32.dll` | `HeapReAlloc` | 898 | `0x178E0118` | `0x1578E0118` |  |
| 271 | `KERNEL32.dll` | `HeapSetInformation` | 899 | `0x178E0120` | `0x1578E0120` |  |
| 272 | `KERNEL32.dll` | `HeapSize` | 900 | `0x178E0128` | `0x1578E0128` |  |
| 273 | `KERNEL32.dll` | `HeapValidate` | 903 | `0x178E0130` | `0x1578E0130` |  |
| 274 | `KERNEL32.dll` | `InitOnceBeginInitialize` | 909 | `0x178E0138` | `0x1578E0138` |  |
| 275 | `KERNEL32.dll` | `InitOnceComplete` | 910 | `0x178E0140` | `0x1578E0140` |  |
| 276 | `KERNEL32.dll` | `InitOnceExecuteOnce` | 911 | `0x178E0148` | `0x1578E0148` |  |
| 277 | `KERNEL32.dll` | `InitializeConditionVariable` | 913 | `0x178E0150` | `0x1578E0150` |  |
| 278 | `KERNEL32.dll` | `InitializeCriticalSection` | 916 | `0x178E0158` | `0x1578E0158` |  |
| 279 | `KERNEL32.dll` | `InitializeCriticalSectionAndSpinCount` | 917 | `0x178E0160` | `0x1578E0160` |  |
| 280 | `KERNEL32.dll` | `InitializeCriticalSectionEx` | 918 | `0x178E0168` | `0x1578E0168` |  |
| 281 | `KERNEL32.dll` | `InitializeProcThreadAttributeList` | 920 | `0x178E0170` | `0x1578E0170` |  |
| 282 | `KERNEL32.dll` | `InitializeSListHead` | 921 | `0x178E0178` | `0x1578E0178` |  |
| 283 | `KERNEL32.dll` | `InitializeSRWLock` | 922 | `0x178E0180` | `0x1578E0180` |  |
| 284 | `KERNEL32.dll` | `IsDebuggerPresent` | 943 | `0x178E0188` | `0x1578E0188` |  |
| 285 | `KERNEL32.dll` | `IsProcessInJob` | 950 | `0x178E0190` | `0x1578E0190` |  |
| 286 | `KERNEL32.dll` | `K32EnumDeviceDrivers` | 966 | `0x178E0198` | `0x1578E0198` |  |
| 287 | `KERNEL32.dll` | `K32EnumProcessModules` | 969 | `0x178E01A0` | `0x1578E01A0` |  |
| 288 | `KERNEL32.dll` | `K32EnumProcessModulesEx` | 970 | `0x178E01A8` | `0x1578E01A8` |  |
| 289 | `KERNEL32.dll` | `K32EnumProcesses` | 971 | `0x178E01B0` | `0x1578E01B0` |  |
| 290 | `KERNEL32.dll` | `K32GetDeviceDriverFileNameW` | 975 | `0x178E01B8` | `0x1578E01B8` |  |
| 291 | `KERNEL32.dll` | `K32GetModuleFileNameExW` | 981 | `0x178E01C0` | `0x1578E01C0` |  |
| 292 | `KERNEL32.dll` | `K32GetProcessMemoryInfo` | 986 | `0x178E01C8` | `0x1578E01C8` |  |
| 293 | `KERNEL32.dll` | `LCIDToLocaleName` | 992 | `0x178E01D0` | `0x1578E01D0` |  |
| 294 | `KERNEL32.dll` | `LeaveCriticalSection` | 1007 | `0x178E01D8` | `0x1578E01D8` |  |
| 295 | `KERNEL32.dll` | `LoadLibraryA` | 1011 | `0x178E01E0` | `0x1578E01E0` |  |
| 296 | `KERNEL32.dll` | `LoadLibraryExA` | 1012 | `0x178E01E8` | `0x1578E01E8` |  |
| 297 | `KERNEL32.dll` | `LoadLibraryExW` | 1013 | `0x178E01F0` | `0x1578E01F0` |  |
| 298 | `KERNEL32.dll` | `LoadLibraryW` | 1014 | `0x178E01F8` | `0x1578E01F8` |  |
| 299 | `KERNEL32.dll` | `LoadResource` | 1017 | `0x178E0200` | `0x1578E0200` |  |
| 300 | `KERNEL32.dll` | `LocalAlloc` | 1020 | `0x178E0208` | `0x1578E0208` |  |
| 301 | `KERNEL32.dll` | `LocalFree` | 1025 | `0x178E0210` | `0x1578E0210` |  |
| 302 | `KERNEL32.dll` | `LocaleNameToLCID` | 1033 | `0x178E0218` | `0x1578E0218` |  |
| 303 | `KERNEL32.dll` | `LockFile` | 1035 | `0x178E0220` | `0x1578E0220` |  |
| 304 | `KERNEL32.dll` | `LockFileEx` | 1036 | `0x178E0228` | `0x1578E0228` |  |
| 305 | `KERNEL32.dll` | `LockResource` | 1037 | `0x178E0230` | `0x1578E0230` |  |
| 306 | `KERNEL32.dll` | `MapViewOfFile` | 1041 | `0x178E0238` | `0x1578E0238` |  |
| 307 | `KERNEL32.dll` | `Module32FirstW` | 1046 | `0x178E0240` | `0x1578E0240` |  |
| 308 | `KERNEL32.dll` | `Module32NextW` | 1048 | `0x178E0248` | `0x1578E0248` |  |
| 309 | `KERNEL32.dll` | `MoveFileExA` | 1050 | `0x178E0250` | `0x1578E0250` |  |
| 310 | `KERNEL32.dll` | `MoveFileExW` | 1051 | `0x178E0258` | `0x1578E0258` |  |
| 311 | `KERNEL32.dll` | `MoveFileW` | 1054 | `0x178E0260` | `0x1578E0260` |  |
| 312 | `KERNEL32.dll` | `MulDiv` | 1057 | `0x178E0268` | `0x1578E0268` |  |
| 313 | `KERNEL32.dll` | `MultiByteToWideChar` | 1058 | `0x178E0270` | `0x1578E0270` |  |
| 314 | `KERNEL32.dll` | `OpenEventW` | 1074 | `0x178E0278` | `0x1578E0278` |  |
| 315 | `KERNEL32.dll` | `OpenFileMappingW` | 1078 | `0x178E0280` | `0x1578E0280` |  |
| 316 | `KERNEL32.dll` | `OpenMutexW` | 1082 | `0x178E0288` | `0x1578E0288` |  |
| 317 | `KERNEL32.dll` | `OpenProcess` | 1086 | `0x178E0290` | `0x1578E0290` |  |
| 318 | `KERNEL32.dll` | `OpenThread` | 1093 | `0x178E0298` | `0x1578E0298` |  |
| 319 | `KERNEL32.dll` | `OutputDebugStringA` | 1097 | `0x178E02A0` | `0x1578E02A0` |  |
| 320 | `KERNEL32.dll` | `OutputDebugStringW` | 1098 | `0x178E02A8` | `0x1578E02A8` |  |
| 321 | `KERNEL32.dll` | `PeekNamedPipe` | 1107 | `0x178E02B0` | `0x1578E02B0` |  |
| 322 | `KERNEL32.dll` | `PostQueuedCompletionStatus` | 1109 | `0x178E02B8` | `0x1578E02B8` |  |
| 323 | `KERNEL32.dll` | `Process32FirstW` | 1118 | `0x178E02C0` | `0x1578E02C0` |  |
| 324 | `KERNEL32.dll` | `Process32NextW` | 1120 | `0x178E02C8` | `0x1578E02C8` |  |
| 325 | `KERNEL32.dll` | `QueryDosDeviceA` | 1142 | `0x178E02D0` | `0x1578E02D0` |  |
| 326 | `KERNEL32.dll` | `QueryFullProcessImageNameA` | 1144 | `0x178E02D8` | `0x1578E02D8` |  |
| 327 | `KERNEL32.dll` | `QueryFullProcessImageNameW` | 1145 | `0x178E02E0` | `0x1578E02E0` |  |
| 328 | `KERNEL32.dll` | `QueryInformationJobObject` | 1148 | `0x178E02E8` | `0x1578E02E8` |  |
| 329 | `KERNEL32.dll` | `QueryMemoryResourceNotification` | 1151 | `0x178E02F0` | `0x1578E02F0` |  |
| 330 | `KERNEL32.dll` | `QueryPerformanceCounter` | 1152 | `0x178E02F8` | `0x1578E02F8` |  |
| 331 | `KERNEL32.dll` | `QueryPerformanceFrequency` | 1153 | `0x178E0300` | `0x1578E0300` |  |
| 332 | `KERNEL32.dll` | `QueryUnbiasedInterruptTime` | 1161 | `0x178E0308` | `0x1578E0308` |  |
| 333 | `KERNEL32.dll` | `QueueUserAPC` | 1162 | `0x178E0310` | `0x1578E0310` |  |
| 334 | `KERNEL32.dll` | `RaiseException` | 1175 | `0x178E0318` | `0x1578E0318` |  |
| 335 | `KERNEL32.dll` | `ReOpenFile` | 1178 | `0x178E0320` | `0x1578E0320` |  |
| 336 | `KERNEL32.dll` | `ReadConsoleA` | 1179 | `0x178E0328` | `0x1578E0328` |  |
| 337 | `KERNEL32.dll` | `ReadConsoleW` | 1189 | `0x178E0330` | `0x1578E0330` |  |
| 338 | `KERNEL32.dll` | `ReadFile` | 1192 | `0x178E0338` | `0x1578E0338` |  |
| 339 | `KERNEL32.dll` | `ReleaseMutex` | 1253 | `0x178E0340` | `0x1578E0340` |  |
| 340 | `KERNEL32.dll` | `ReleaseSRWLockExclusive` | 1257 | `0x178E0348` | `0x1578E0348` |  |
| 341 | `KERNEL32.dll` | `ReleaseSRWLockShared` | 1258 | `0x178E0350` | `0x1578E0350` |  |
| 342 | `KERNEL32.dll` | `ReleaseSemaphore` | 1259 | `0x178E0358` | `0x1578E0358` |  |
| 343 | `KERNEL32.dll` | `RemoveDirectoryW` | 1266 | `0x178E0360` | `0x1578E0360` |  |
| 344 | `KERNEL32.dll` | `RemoveVectoredExceptionHandler` | 1272 | `0x178E0368` | `0x1578E0368` |  |
| 345 | `KERNEL32.dll` | `ReplaceFileW` | 1275 | `0x178E0370` | `0x1578E0370` |  |
| 346 | `KERNEL32.dll` | `ResetEvent` | 1279 | `0x178E0378` | `0x1578E0378` |  |
| 347 | `KERNEL32.dll` | `ResolveLocaleName` | 1284 | `0x178E0380` | `0x1578E0380` |  |
| 348 | `KERNEL32.dll` | `ResumeThread` | 1286 | `0x178E0388` | `0x1578E0388` |  |
| 349 | `KERNEL32.dll` | `RtlCaptureStackBackTrace` | 1289 | `0x178E0390` | `0x1578E0390` |  |
| 350 | `KERNEL32.dll` | `RtlLookupFunctionEntry` | 1296 | `0x178E0398` | `0x1578E0398` |  |
| 351 | `KERNEL32.dll` | `RtlVirtualUnwind` | 1303 | `0x178E03A0` | `0x1578E03A0` |  |
| 352 | `KERNEL32.dll` | `SetConsoleCtrlHandler` | 1326 | `0x178E03A8` | `0x1578E03A8` |  |
| 353 | `KERNEL32.dll` | `SetConsoleMode` | 1342 | `0x178E03B0` | `0x1578E03B0` |  |
| 354 | `KERNEL32.dll` | `SetConsoleOutputCP` | 1347 | `0x178E03B8` | `0x1578E03B8` |  |
| 355 | `KERNEL32.dll` | `SetConsoleScreenBufferSize` | 1350 | `0x178E03C0` | `0x1578E03C0` |  |
| 356 | `KERNEL32.dll` | `SetConsoleTextAttribute` | 1351 | `0x178E03C8` | `0x1578E03C8` |  |
| 357 | `KERNEL32.dll` | `SetConsoleTitleA` | 1352 | `0x178E03D0` | `0x1578E03D0` |  |
| 358 | `KERNEL32.dll` | `SetConsoleTitleW` | 1353 | `0x178E03D8` | `0x1578E03D8` |  |
| 359 | `KERNEL32.dll` | `SetConsoleWindowInfo` | 1354 | `0x178E03E0` | `0x1578E03E0` |  |
| 360 | `KERNEL32.dll` | `SetCurrentDirectoryW` | 1358 | `0x178E03E8` | `0x1578E03E8` |  |
| 361 | `KERNEL32.dll` | `SetDllDirectoryW` | 1363 | `0x178E03F0` | `0x1578E03F0` |  |
| 362 | `KERNEL32.dll` | `SetEndOfFile` | 1365 | `0x178E03F8` | `0x1578E03F8` |  |
| 363 | `KERNEL32.dll` | `SetEnvironmentVariableW` | 1369 | `0x178E0400` | `0x1578E0400` |  |
| 364 | `KERNEL32.dll` | `SetErrorMode` | 1370 | `0x178E0408` | `0x1578E0408` |  |
| 365 | `KERNEL32.dll` | `SetEvent` | 1371 | `0x178E0410` | `0x1578E0410` |  |
| 366 | `KERNEL32.dll` | `SetFileAttributesW` | 1378 | `0x178E0418` | `0x1578E0418` |  |
| 367 | `KERNEL32.dll` | `SetFileInformationByHandle` | 1381 | `0x178E0420` | `0x1578E0420` |  |
| 368 | `KERNEL32.dll` | `SetFilePointer` | 1383 | `0x178E0428` | `0x1578E0428` |  |
| 369 | `KERNEL32.dll` | `SetFilePointerEx` | 1384 | `0x178E0430` | `0x1578E0430` |  |
| 370 | `KERNEL32.dll` | `SetFileTime` | 1387 | `0x178E0438` | `0x1578E0438` |  |
| 371 | `KERNEL32.dll` | `SetHandleInformation` | 1394 | `0x178E0440` | `0x1578E0440` |  |
| 372 | `KERNEL32.dll` | `SetInformationJobObject` | 1395 | `0x178E0448` | `0x1578E0448` |  |
| 373 | `KERNEL32.dll` | `SetLastError` | 1399 | `0x178E0450` | `0x1578E0450` |  |
| 374 | `KERNEL32.dll` | `SetProcessAffinityMask` | 1410 | `0x178E0458` | `0x1578E0458` |  |
| 375 | `KERNEL32.dll` | `SetThreadAffinityMask` | 1435 | `0x178E0460` | `0x1578E0460` |  |
| 376 | `KERNEL32.dll` | `SetThreadErrorMode` | 1438 | `0x178E0468` | `0x1578E0468` |  |
| 377 | `KERNEL32.dll` | `SetThreadGroupAffinity` | 1440 | `0x178E0470` | `0x1578E0470` |  |
| 378 | `KERNEL32.dll` | `SetThreadInformation` | 1443 | `0x178E0478` | `0x1578E0478` |  |
| 379 | `KERNEL32.dll` | `SetThreadPriority` | 1446 | `0x178E0480` | `0x1578E0480` |  |
| 380 | `KERNEL32.dll` | `SetUnhandledExceptionFilter` | 1463 | `0x178E0488` | `0x1578E0488` |  |
| 381 | `KERNEL32.dll` | `SetWaitableTimer` | 1472 | `0x178E0490` | `0x1578E0490` |  |
| 382 | `KERNEL32.dll` | `SizeofResource` | 1478 | `0x178E0498` | `0x1578E0498` |  |
| 383 | `KERNEL32.dll` | `Sleep` | 1479 | `0x178E04A0` | `0x1578E04A0` |  |
| 384 | `KERNEL32.dll` | `SleepConditionVariableCS` | 1480 | `0x178E04A8` | `0x1578E04A8` |  |
| 385 | `KERNEL32.dll` | `SleepConditionVariableSRW` | 1481 | `0x178E04B0` | `0x1578E04B0` |  |
| 386 | `KERNEL32.dll` | `SleepEx` | 1482 | `0x178E04B8` | `0x1578E04B8` |  |
| 387 | `KERNEL32.dll` | `SuspendThread` | 1488 | `0x178E04C0` | `0x1578E04C0` |  |
| 388 | `KERNEL32.dll` | `SwitchToFiber` | 1489 | `0x178E04C8` | `0x1578E04C8` |  |
| 389 | `KERNEL32.dll` | `SwitchToThread` | 1490 | `0x178E04D0` | `0x1578E04D0` |  |
| 390 | `KERNEL32.dll` | `SystemTimeToFileTime` | 1491 | `0x178E04D8` | `0x1578E04D8` |  |
| 391 | `KERNEL32.dll` | `SystemTimeToTzSpecificLocalTime` | 1492 | `0x178E04E0` | `0x1578E04E0` |  |
| 392 | `KERNEL32.dll` | `TerminateProcess` | 1495 | `0x178E04E8` | `0x1578E04E8` |  |
| 393 | `KERNEL32.dll` | `TerminateThread` | 1496 | `0x178E04F0` | `0x1578E04F0` |  |
| 394 | `KERNEL32.dll` | `Thread32First` | 1511 | `0x178E04F8` | `0x1578E04F8` |  |
| 395 | `KERNEL32.dll` | `Thread32Next` | 1512 | `0x178E0500` | `0x1578E0500` |  |
| 396 | `KERNEL32.dll` | `TlsAlloc` | 1513 | `0x178E0508` | `0x1578E0508` |  |
| 397 | `KERNEL32.dll` | `TlsFree` | 1514 | `0x178E0510` | `0x1578E0510` |  |
| 398 | `KERNEL32.dll` | `TlsGetValue` | 1515 | `0x178E0518` | `0x1578E0518` |  |
| 399 | `KERNEL32.dll` | `TlsSetValue` | 1517 | `0x178E0520` | `0x1578E0520` |  |
| 400 | `KERNEL32.dll` | `TryAcquireSRWLockExclusive` | 1521 | `0x178E0528` | `0x1578E0528` |  |
| 401 | `KERNEL32.dll` | `TryAcquireSRWLockShared` | 1522 | `0x178E0530` | `0x1578E0530` |  |
| 402 | `KERNEL32.dll` | `TryEnterCriticalSection` | 1523 | `0x178E0538` | `0x1578E0538` |  |
| 403 | `KERNEL32.dll` | `UnlockFile` | 1531 | `0x178E0540` | `0x1578E0540` |  |
| 404 | `KERNEL32.dll` | `UnlockFileEx` | 1532 | `0x178E0548` | `0x1578E0548` |  |
| 405 | `KERNEL32.dll` | `UnmapViewOfFile` | 1533 | `0x178E0550` | `0x1578E0550` |  |
| 406 | `KERNEL32.dll` | `UpdateProcThreadAttribute` | 1543 | `0x178E0558` | `0x1578E0558` |  |
| 407 | `KERNEL32.dll` | `VerSetConditionMask` | 1550 | `0x178E0560` | `0x1578E0560` |  |
| 408 | `KERNEL32.dll` | `VerifyVersionInfoW` | 1554 | `0x178E0568` | `0x1578E0568` |  |
| 409 | `KERNEL32.dll` | `VirtualAlloc` | 1555 | `0x178E0570` | `0x1578E0570` |  |
| 410 | `KERNEL32.dll` | `VirtualFree` | 1558 | `0x178E0578` | `0x1578E0578` |  |
| 411 | `KERNEL32.dll` | `VirtualProtect` | 1561 | `0x178E0580` | `0x1578E0580` |  |
| 412 | `KERNEL32.dll` | `VirtualQuery` | 1563 | `0x178E0588` | `0x1578E0588` |  |
| 413 | `KERNEL32.dll` | `VirtualQueryEx` | 1564 | `0x178E0590` | `0x1578E0590` |  |
| 414 | `KERNEL32.dll` | `VirtualUnlock` | 1565 | `0x178E0598` | `0x1578E0598` |  |
| 415 | `KERNEL32.dll` | `WaitForMultipleObjects` | 1570 | `0x178E05A0` | `0x1578E05A0` |  |
| 416 | `KERNEL32.dll` | `WaitForSingleObject` | 1572 | `0x178E05A8` | `0x1578E05A8` |  |
| 417 | `KERNEL32.dll` | `WaitForSingleObjectEx` | 1573 | `0x178E05B0` | `0x1578E05B0` |  |
| 418 | `KERNEL32.dll` | `WaitNamedPipeW` | 1579 | `0x178E05B8` | `0x1578E05B8` |  |
| 419 | `KERNEL32.dll` | `WakeAllConditionVariable` | 1580 | `0x178E05C0` | `0x1578E05C0` |  |
| 420 | `KERNEL32.dll` | `WakeConditionVariable` | 1581 | `0x178E05C8` | `0x1578E05C8` |  |
| 421 | `KERNEL32.dll` | `WideCharToMultiByte` | 1611 | `0x178E05D0` | `0x1578E05D0` |  |
| 422 | `KERNEL32.dll` | `WriteConsoleA` | 1620 | `0x178E05D8` | `0x1578E05D8` |  |
| 423 | `KERNEL32.dll` | `WriteConsoleW` | 1630 | `0x178E05E0` | `0x1578E05E0` |  |
| 424 | `KERNEL32.dll` | `WriteFile` | 1631 | `0x178E05E8` | `0x1578E05E8` |  |
| 425 | `KERNEL32.dll` | `WritePrivateProfileStringW` | 1637 | `0x178E05F0` | `0x1578E05F0` |  |
| 426 | `KERNEL32.dll` | `lstrcmpA` | 1664 | `0x178E05F8` | `0x1578E05F8` |  |
| 427 | `KERNEL32.dll` | `lstrcmpiA` | 1667 | `0x178E0600` | `0x1578E0600` |  |
| 428 | `KERNEL32.dll` | `lstrcpynW` | 1674 | `0x178E0608` | `0x1578E0608` |  |
| 429 | `KERNEL32.dll` | `lstrlenA` | 1676 | `0x178E0610` | `0x1578E0610` |  |
| 430 | `USER32.dll` | `ActivateKeyboardLayout` | 0 | `0x178E0620` | `0x1578E0620` |  |
| 431 | `USER32.dll` | `AddClipboardFormatListener` | 1 | `0x178E0628` | `0x1578E0628` |  |
| 432 | `USER32.dll` | `AdjustWindowRectEx` | 4 | `0x178E0630` | `0x1578E0630` |  |
| 433 | `USER32.dll` | `AllowSetForegroundWindow` | 8 | `0x178E0638` | `0x1578E0638` |  |
| 434 | `USER32.dll` | `BeginPaint` | 18 | `0x178E0640` | `0x1578E0640` |  |
| 435 | `USER32.dll` | `CallNextHookEx` | 32 | `0x178E0648` | `0x1578E0648` |  |
| 436 | `USER32.dll` | `ChangeDisplaySettingsExW` | 41 | `0x178E0650` | `0x1578E0650` |  |
| 437 | `USER32.dll` | `ChangeDisplaySettingsW` | 42 | `0x178E0658` | `0x1578E0658` |  |
| 438 | `USER32.dll` | `ClientToScreen` | 78 | `0x178E0660` | `0x1578E0660` |  |
| 439 | `USER32.dll` | `ClipCursor` | 79 | `0x178E0668` | `0x1578E0668` |  |
| 440 | `USER32.dll` | `CloseClipboard` | 80 | `0x178E0670` | `0x1578E0670` |  |
| 441 | `USER32.dll` | `CloseTouchInputHandle` | 83 | `0x178E0678` | `0x1578E0678` |  |
| 442 | `USER32.dll` | `CreateDialogParamW` | 108 | `0x178E0680` | `0x1578E0680` |  |
| 443 | `USER32.dll` | `CreateIconIndirect` | 112 | `0x178E0688` | `0x1578E0688` |  |
| 444 | `USER32.dll` | `CreatePopupMenu` | 116 | `0x178E0690` | `0x1578E0690` |  |
| 445 | `USER32.dll` | `CreateWindowExW` | 121 | `0x178E0698` | `0x1578E0698` |  |
| 446 | `USER32.dll` | `DefWindowProcW` | 170 | `0x178E06A0` | `0x1578E06A0` |  |
| 447 | `USER32.dll` | `DeleteMenu` | 174 | `0x178E06A8` | `0x1578E06A8` |  |
| 448 | `USER32.dll` | `DestroyAcceleratorTable` | 176 | `0x178E06B0` | `0x1578E06B0` |  |
| 449 | `USER32.dll` | `DestroyIcon` | 180 | `0x178E06B8` | `0x1578E06B8` |  |
| 450 | `USER32.dll` | `DestroyWindow` | 184 | `0x178E06C0` | `0x1578E06C0` |  |
| 451 | `USER32.dll` | `DisableProcessWindowsGhosting` | 190 | `0x178E06C8` | `0x1578E06C8` |  |
| 452 | `USER32.dll` | `DispatchMessageW` | 192 | `0x178E06D0` | `0x1578E06D0` |  |
| 453 | `USER32.dll` | `DisplayConfigGetDeviceInfo` | 193 | `0x178E06D8` | `0x1578E06D8` |  |
| 454 | `USER32.dll` | `DrawIconEx` | 217 | `0x178E06E0` | `0x1578E06E0` |  |
| 455 | `USER32.dll` | `DrawStateW` | 221 | `0x178E06E8` | `0x1578E06E8` |  |
| 456 | `USER32.dll` | `DrawTextW` | 225 | `0x178E06F0` | `0x1578E06F0` |  |
| 457 | `USER32.dll` | `EmptyClipboard` | 236 | `0x178E06F8` | `0x1578E06F8` |  |
| 458 | `USER32.dll` | `EnableMenuItem` | 237 | `0x178E0700` | `0x1578E0700` |  |
| 459 | `USER32.dll` | `EnableWindow` | 243 | `0x178E0708` | `0x1578E0708` |  |
| 460 | `USER32.dll` | `EndPaint` | 249 | `0x178E0710` | `0x1578E0710` |  |
| 461 | `USER32.dll` | `EnumChildWindows` | 253 | `0x178E0718` | `0x1578E0718` |  |
| 462 | `USER32.dll` | `EnumDisplayDevicesA` | 258 | `0x178E0720` | `0x1578E0720` |  |
| 463 | `USER32.dll` | `EnumDisplayDevicesW` | 259 | `0x178E0728` | `0x1578E0728` |  |
| 464 | `USER32.dll` | `EnumDisplayMonitors` | 260 | `0x178E0730` | `0x1578E0730` |  |
| 465 | `USER32.dll` | `EnumDisplaySettingsW` | 264 | `0x178E0738` | `0x1578E0738` |  |
| 466 | `USER32.dll` | `EnumThreadWindows` | 269 | `0x178E0740` | `0x1578E0740` |  |
| 467 | `USER32.dll` | `EnumWindows` | 272 | `0x178E0748` | `0x1578E0748` |  |
| 468 | `USER32.dll` | `FillRect` | 278 | `0x178E0750` | `0x1578E0750` |  |
| 469 | `USER32.dll` | `FlashWindowEx` | 284 | `0x178E0758` | `0x1578E0758` |  |
| 470 | `USER32.dll` | `GetActiveWindow` | 288 | `0x178E0760` | `0x1578E0760` |  |
| 471 | `USER32.dll` | `GetAsyncKeyState` | 295 | `0x178E0768` | `0x1578E0768` |  |
| 472 | `USER32.dll` | `GetAwarenessFromDpiAwarenessContext` | 297 | `0x178E0770` | `0x1578E0770` |  |
| 473 | `USER32.dll` | `GetCapture` | 299 | `0x178E0778` | `0x1578E0778` |  |
| 474 | `USER32.dll` | `GetClassLongPtrW` | 308 | `0x178E0780` | `0x1578E0780` |  |
| 475 | `USER32.dll` | `GetClassNameW` | 311 | `0x178E0788` | `0x1578E0788` |  |
| 476 | `USER32.dll` | `GetClientRect` | 313 | `0x178E0790` | `0x1578E0790` |  |
| 477 | `USER32.dll` | `GetClipboardData` | 316 | `0x178E0798` | `0x1578E0798` |  |
| 478 | `USER32.dll` | `GetCursorPos` | 329 | `0x178E07A0` | `0x1578E07A0` |  |
| 479 | `USER32.dll` | `GetDC` | 330 | `0x178E07A8` | `0x1578E07A8` |  |
| 480 | `USER32.dll` | `GetDCEx` | 331 | `0x178E07B0` | `0x1578E07B0` |  |
| 481 | `USER32.dll` | `GetDesktopWindow` | 334 | `0x178E07B8` | `0x1578E07B8` |  |
| 482 | `USER32.dll` | `GetDisplayConfigBufferSizes` | 339 | `0x178E07C0` | `0x1578E07C0` |  |
| 483 | `USER32.dll` | `GetDlgItem` | 341 | `0x178E07C8` | `0x1578E07C8` |  |
| 484 | `USER32.dll` | `GetDlgItemTextW` | 344 | `0x178E07D0` | `0x1578E07D0` |  |
| 485 | `USER32.dll` | `GetFocus` | 352 | `0x178E07D8` | `0x1578E07D8` |  |
| 486 | `USER32.dll` | `GetForegroundWindow` | 353 | `0x178E07E0` | `0x1578E07E0` |  |
| 487 | `USER32.dll` | `GetKeyState` | 369 | `0x178E07E8` | `0x1578E07E8` |  |
| 488 | `USER32.dll` | `GetKeyboardLayout` | 370 | `0x178E07F0` | `0x1578E07F0` |  |
| 489 | `USER32.dll` | `GetKeyboardLayoutList` | 371 | `0x178E07F8` | `0x1578E07F8` |  |
| 490 | `USER32.dll` | `GetKeyboardLayoutNameA` | 372 | `0x178E0800` | `0x1578E0800` |  |
| 491 | `USER32.dll` | `GetKeyboardLayoutNameW` | 373 | `0x178E0808` | `0x1578E0808` |  |
| 492 | `USER32.dll` | `GetMessageExtraInfo` | 399 | `0x178E0810` | `0x1578E0810` |  |
| 493 | `USER32.dll` | `GetMessagePos` | 400 | `0x178E0818` | `0x1578E0818` |  |
| 494 | `USER32.dll` | `GetMessageW` | 402 | `0x178E0820` | `0x1578E0820` |  |
| 495 | `USER32.dll` | `GetMonitorInfoW` | 404 | `0x178E0828` | `0x1578E0828` |  |
| 496 | `USER32.dll` | `GetParent` | 409 | `0x178E0830` | `0x1578E0830` |  |
| 497 | `USER32.dll` | `GetPointerPenInfo` | 432 | `0x178E0838` | `0x1578E0838` |  |
| 498 | `USER32.dll` | `GetPointerTouchInfo` | 434 | `0x178E0840` | `0x1578E0840` |  |
| 499 | `USER32.dll` | `GetPointerType` | 438 | `0x178E0848` | `0x1578E0848` |  |
| 500 | `USER32.dll` | `GetProcessWindowStation` | 443 | `0x178E0850` | `0x1578E0850` |  |
| 501 | `USER32.dll` | `GetRawInputData` | 449 | `0x178E0858` | `0x1578E0858` |  |
| 502 | `USER32.dll` | `GetRawInputDeviceInfoA` | 450 | `0x178E0860` | `0x1578E0860` |  |
| 503 | `USER32.dll` | `GetRawInputDeviceList` | 452 | `0x178E0868` | `0x1578E0868` |  |
| 504 | `USER32.dll` | `GetSysColor` | 464 | `0x178E0870` | `0x1578E0870` |  |
| 505 | `USER32.dll` | `GetSysColorBrush` | 465 | `0x178E0878` | `0x1578E0878` |  |
| 506 | `USER32.dll` | `GetSystemMenu` | 467 | `0x178E0880` | `0x1578E0880` |  |
| 507 | `USER32.dll` | `GetSystemMetrics` | 468 | `0x178E0888` | `0x1578E0888` |  |
| 508 | `USER32.dll` | `GetThreadDpiAwarenessContext` | 474 | `0x178E0890` | `0x1578E0890` |  |
| 509 | `USER32.dll` | `GetTopWindow` | 478 | `0x178E0898` | `0x1578E0898` |  |
| 510 | `USER32.dll` | `GetTouchInputInfo` | 479 | `0x178E08A0` | `0x1578E08A0` |  |
| 511 | `USER32.dll` | `GetUserObjectInformationW` | 485 | `0x178E08A8` | `0x1578E08A8` |  |
| 512 | `USER32.dll` | `GetWindow` | 488 | `0x178E08B0` | `0x1578E08B0` |  |
| 513 | `USER32.dll` | `GetWindowDisplayAffinity` | 494 | `0x178E08B8` | `0x1578E08B8` |  |
| 514 | `USER32.dll` | `GetWindowInfo` | 498 | `0x178E08C0` | `0x1578E08C0` |  |
| 515 | `USER32.dll` | `GetWindowLongPtrW` | 501 | `0x178E08C8` | `0x1578E08C8` |  |
| 516 | `USER32.dll` | `GetWindowLongW` | 502 | `0x178E08D0` | `0x1578E08D0` |  |
| 517 | `USER32.dll` | `GetWindowPlacement` | 507 | `0x178E08D8` | `0x1578E08D8` |  |
| 518 | `USER32.dll` | `GetWindowRect` | 509 | `0x178E08E0` | `0x1578E08E0` |  |
| 519 | `USER32.dll` | `GetWindowTextLengthW` | 515 | `0x178E08E8` | `0x1578E08E8` |  |
| 520 | `USER32.dll` | `GetWindowTextW` | 516 | `0x178E08F0` | `0x1578E08F0` |  |
| 521 | `USER32.dll` | `GetWindowThreadProcessId` | 517 | `0x178E08F8` | `0x1578E08F8` |  |
| 522 | `USER32.dll` | `InflateRect` | 535 | `0x178E0900` | `0x1578E0900` |  |
| 523 | `USER32.dll` | `InsertMenuItemW` | 554 | `0x178E0908` | `0x1578E0908` |  |
| 524 | `USER32.dll` | `InvalidateRect` | 559 | `0x178E0910` | `0x1578E0910` |  |
| 525 | `USER32.dll` | `IsChild` | 570 | `0x178E0918` | `0x1578E0918` |  |
| 526 | `USER32.dll` | `IsDialogMessageW` | 574 | `0x178E0920` | `0x1578E0920` |  |
| 527 | `USER32.dll` | `IsIconic` | 578 | `0x178E0928` | `0x1578E0928` |  |
| 528 | `USER32.dll` | `IsWindow` | 596 | `0x178E0930` | `0x1578E0930` |  |
| 529 | `USER32.dll` | `IsWindowEnabled` | 599 | `0x178E0938` | `0x1578E0938` |  |
| 530 | `USER32.dll` | `IsWindowVisible` | 603 | `0x178E0940` | `0x1578E0940` |  |
| 531 | `USER32.dll` | `IsZoomed` | 605 | `0x178E0948` | `0x1578E0948` |  |
| 532 | `USER32.dll` | `KillTimer` | 606 | `0x178E0950` | `0x1578E0950` |  |
| 533 | `USER32.dll` | `LoadAcceleratorsW` | 608 | `0x178E0958` | `0x1578E0958` |  |
| 534 | `USER32.dll` | `LoadCursorFromFileW` | 613 | `0x178E0960` | `0x1578E0960` |  |
| 535 | `USER32.dll` | `LoadCursorW` | 614 | `0x178E0968` | `0x1578E0968` |  |
| 536 | `USER32.dll` | `LoadIconW` | 616 | `0x178E0970` | `0x1578E0970` |  |
| 537 | `USER32.dll` | `LoadImageW` | 618 | `0x178E0978` | `0x1578E0978` |  |
| 538 | `USER32.dll` | `MapVirtualKeyExW` | 649 | `0x178E0980` | `0x1578E0980` |  |
| 539 | `USER32.dll` | `MapVirtualKeyW` | 650 | `0x178E0988` | `0x1578E0988` |  |
| 540 | `USER32.dll` | `MapWindowPoints` | 652 | `0x178E0990` | `0x1578E0990` |  |
| 541 | `USER32.dll` | `MessageBoxA` | 657 | `0x178E0998` | `0x1578E0998` |  |
| 542 | `USER32.dll` | `MessageBoxW` | 664 | `0x178E09A0` | `0x1578E09A0` |  |
| 543 | `USER32.dll` | `MonitorFromPoint` | 667 | `0x178E09A8` | `0x1578E09A8` |  |
| 544 | `USER32.dll` | `MonitorFromRect` | 668 | `0x178E09B0` | `0x1578E09B0` |  |
| 545 | `USER32.dll` | `MonitorFromWindow` | 669 | `0x178E09B8` | `0x1578E09B8` |  |
| 546 | `USER32.dll` | `MoveWindow` | 670 | `0x178E09C0` | `0x1578E09C0` |  |
| 547 | `USER32.dll` | `MsgWaitForMultipleObjects` | 671 | `0x178E09C8` | `0x1578E09C8` |  |
| 548 | `USER32.dll` | `MsgWaitForMultipleObjectsEx` | 672 | `0x178E09D0` | `0x1578E09D0` |  |
| 549 | `USER32.dll` | `OffsetRect` | 680 | `0x178E09D8` | `0x1578E09D8` |  |
| 550 | `USER32.dll` | `OpenClipboard` | 681 | `0x178E09E0` | `0x1578E09E0` |  |
| 551 | `USER32.dll` | `PeekMessageW` | 695 | `0x178E09E8` | `0x1578E09E8` |  |
| 552 | `USER32.dll` | `PostMessageW` | 699 | `0x178E09F0` | `0x1578E09F0` |  |
| 553 | `USER32.dll` | `PostQuitMessage` | 700 | `0x178E09F8` | `0x1578E09F8` |  |
| 554 | `USER32.dll` | `PostThreadMessageW` | 702 | `0x178E0A00` | `0x1578E0A00` |  |
| 555 | `USER32.dll` | `PrintWindow` | 703 | `0x178E0A08` | `0x1578E0A08` |  |
| 556 | `USER32.dll` | `PtInRect` | 709 | `0x178E0A10` | `0x1578E0A10` |  |
| 557 | `USER32.dll` | `QueryDisplayConfig` | 711 | `0x178E0A18` | `0x1578E0A18` |  |
| 558 | `USER32.dll` | `RedrawWindow` | 745 | `0x178E0A20` | `0x1578E0A20` |  |
| 559 | `USER32.dll` | `RegisterClassExW` | 749 | `0x178E0A28` | `0x1578E0A28` |  |
| 560 | `USER32.dll` | `RegisterClassW` | 750 | `0x178E0A30` | `0x1578E0A30` |  |
| 561 | `USER32.dll` | `RegisterPowerSettingNotification` | 768 | `0x178E0A38` | `0x1578E0A38` |  |
| 562 | `USER32.dll` | `RegisterRawInputDevices` | 769 | `0x178E0A40` | `0x1578E0A40` |  |
| 563 | `USER32.dll` | `RegisterTouchWindow` | 777 | `0x178E0A48` | `0x1578E0A48` |  |
| 564 | `USER32.dll` | `RegisterWindowMessageW` | 782 | `0x178E0A50` | `0x1578E0A50` |  |
| 565 | `USER32.dll` | `ReleaseCapture` | 783 | `0x178E0A58` | `0x1578E0A58` |  |
| 566 | `USER32.dll` | `ReleaseDC` | 784 | `0x178E0A60` | `0x1578E0A60` |  |
| 567 | `USER32.dll` | `ScreenToClient` | 797 | `0x178E0A68` | `0x1578E0A68` |  |
| 568 | `USER32.dll` | `SendInput` | 806 | `0x178E0A70` | `0x1578E0A70` |  |
| 569 | `USER32.dll` | `SendMessageW` | 812 | `0x178E0A78` | `0x1578E0A78` |  |
| 570 | `USER32.dll` | `SetActiveWindow` | 815 | `0x178E0A80` | `0x1578E0A80` |  |
| 571 | `USER32.dll` | `SetCapture` | 817 | `0x178E0A88` | `0x1578E0A88` |  |
| 572 | `USER32.dll` | `SetClipboardData` | 825 | `0x178E0A90` | `0x1578E0A90` |  |
| 573 | `USER32.dll` | `SetCursor` | 830 | `0x178E0A98` | `0x1578E0A98` |  |
| 574 | `USER32.dll` | `SetCursorPos` | 832 | `0x178E0AA0` | `0x1578E0AA0` |  |
| 575 | `USER32.dll` | `SetDlgItemTextW` | 842 | `0x178E0AA8` | `0x1578E0AA8` |  |
| 576 | `USER32.dll` | `SetFocus` | 845 | `0x178E0AB0` | `0x1578E0AB0` |  |
| 577 | `USER32.dll` | `SetForegroundWindow` | 847 | `0x178E0AB8` | `0x1578E0AB8` |  |
| 578 | `USER32.dll` | `SetLayeredWindowAttributes` | 853 | `0x178E0AC0` | `0x1578E0AC0` |  |
| 579 | `USER32.dll` | `SetParent` | 870 | `0x178E0AC8` | `0x1578E0AC8` |  |
| 580 | `USER32.dll` | `SetThreadDpiAwarenessContext` | 898 | `0x178E0AD0` | `0x1578E0AD0` |  |
| 581 | `USER32.dll` | `SetTimer` | 901 | `0x178E0AD8` | `0x1578E0AD8` |  |
| 582 | `USER32.dll` | `SetWindowDisplayAffinity` | 911 | `0x178E0AE0` | `0x1578E0AE0` |  |
| 583 | `USER32.dll` | `SetWindowLongPtrW` | 915 | `0x178E0AE8` | `0x1578E0AE8` |  |
| 584 | `USER32.dll` | `SetWindowLongW` | 916 | `0x178E0AF0` | `0x1578E0AF0` |  |
| 585 | `USER32.dll` | `SetWindowPlacement` | 918 | `0x178E0AF8` | `0x1578E0AF8` |  |
| 586 | `USER32.dll` | `SetWindowPos` | 919 | `0x178E0B00` | `0x1578E0B00` |  |
| 587 | `USER32.dll` | `SetWindowRgn` | 920 | `0x178E0B08` | `0x1578E0B08` |  |
| 588 | `USER32.dll` | `SetWindowTextW` | 924 | `0x178E0B10` | `0x1578E0B10` |  |
| 589 | `USER32.dll` | `SetWindowsHookExW` | 929 | `0x178E0B18` | `0x1578E0B18` |  |
| 590 | `USER32.dll` | `ShowCursor` | 939 | `0x178E0B20` | `0x1578E0B20` |  |
| 591 | `USER32.dll` | `ShowWindow` | 944 | `0x178E0B28` | `0x1578E0B28` |  |
| 592 | `USER32.dll` | `SystemParametersInfoW` | 961 | `0x178E0B30` | `0x1578E0B30` |  |
| 593 | `USER32.dll` | `TrackMouseEvent` | 970 | `0x178E0B38` | `0x1578E0B38` |  |
| 594 | `USER32.dll` | `TrackPopupMenu` | 971 | `0x178E0B40` | `0x1578E0B40` |  |
| 595 | `USER32.dll` | `TranslateAcceleratorW` | 975 | `0x178E0B48` | `0x1578E0B48` |  |
| 596 | `USER32.dll` | `TranslateMessage` | 977 | `0x178E0B50` | `0x1578E0B50` |  |
| 597 | `USER32.dll` | `UnhookWindowsHookEx` | 982 | `0x178E0B58` | `0x1578E0B58` |  |
| 598 | `USER32.dll` | `UnregisterClassW` | 988 | `0x178E0B60` | `0x1578E0B60` |  |
| 599 | `USER32.dll` | `UnregisterPowerSettingNotification` | 994 | `0x178E0B68` | `0x1578E0B68` |  |
| 600 | `USER32.dll` | `UpdateWindow` | 1003 | `0x178E0B70` | `0x1578E0B70` |  |
| 601 | `USER32.dll` | `VkKeyScanExW` | 1018 | `0x178E0B78` | `0x1578E0B78` |  |
| 602 | `USER32.dll` | `WindowFromPoint` | 1031 | `0x178E0B80` | `0x1578E0B80` |  |
| 603 | `GDI32.dll` | `ChoosePixelFormat` | 25 | `0x178E0B90` | `0x1578E0B90` |  |
| 604 | `GDI32.dll` | `CombineRgn` | 34 | `0x178E0B98` | `0x1578E0B98` |  |
| 605 | `GDI32.dll` | `CreateBitmap` | 41 | `0x178E0BA0` | `0x1578E0BA0` |  |
| 606 | `GDI32.dll` | `CreateCompatibleBitmap` | 48 | `0x178E0BA8` | `0x1578E0BA8` |  |
| 607 | `GDI32.dll` | `CreateCompatibleDC` | 49 | `0x178E0BB0` | `0x1578E0BB0` |  |
| 608 | `GDI32.dll` | `CreateDIBSection` | 55 | `0x178E0BB8` | `0x1578E0BB8` |  |
| 609 | `GDI32.dll` | `CreateFontIndirectW` | 67 | `0x178E0BC0` | `0x1578E0BC0` |  |
| 610 | `GDI32.dll` | `CreateFontW` | 68 | `0x178E0BC8` | `0x1578E0BC8` |  |
| 611 | `GDI32.dll` | `CreatePen` | 79 | `0x178E0BD0` | `0x1578E0BD0` |  |
| 612 | `GDI32.dll` | `CreateRectRgn` | 83 | `0x178E0BD8` | `0x1578E0BD8` |  |
| 613 | `GDI32.dll` | `CreateRoundRectRgn` | 85 | `0x178E0BE0` | `0x1578E0BE0` |  |
| 614 | `GDI32.dll` | `CreateSolidBrush` | 90 | `0x178E0BE8` | `0x1578E0BE8` |  |
| 615 | `GDI32.dll` | `DeleteDC` | 401 | `0x178E0BF0` | `0x1578E0BF0` |  |
| 616 | `GDI32.dll` | `DeleteObject` | 404 | `0x178E0BF8` | `0x1578E0BF8` |  |
| 617 | `GDI32.dll` | `Ellipse` | 412 | `0x178E0C00` | `0x1578E0C00` |  |
| 618 | `GDI32.dll` | `ExtTextOutW` | 487 | `0x178E0C08` | `0x1578E0C08` |  |
| 619 | `GDI32.dll` | `GetDIBits` | 656 | `0x178E0C10` | `0x1578E0C10` |  |
| 620 | `GDI32.dll` | `GetDeviceCaps` | 657 | `0x178E0C18` | `0x1578E0C18` |  |
| 621 | `GDI32.dll` | `GetObjectW` | 707 | `0x178E0C20` | `0x1578E0C20` |  |
| 622 | `GDI32.dll` | `GetPixel` | 715 | `0x178E0C28` | `0x1578E0C28` |  |
| 623 | `GDI32.dll` | `GetStockObject` | 725 | `0x178E0C30` | `0x1578E0C30` |  |
| 624 | `GDI32.dll` | `GetTextExtentPoint32W` | 742 | `0x178E0C38` | `0x1578E0C38` |  |
| 625 | `GDI32.dll` | `LineTo` | 768 | `0x178E0C40` | `0x1578E0C40` |  |
| 626 | `GDI32.dll` | `MoveToEx` | 788 | `0x178E0C48` | `0x1578E0C48` |  |
| 627 | `GDI32.dll` | `Polygon` | 816 | `0x178E0C50` | `0x1578E0C50` |  |
| 628 | `GDI32.dll` | `PtInRegion` | 819 | `0x178E0C58` | `0x1578E0C58` |  |
| 629 | `GDI32.dll` | `Rectangle` | 825 | `0x178E0C60` | `0x1578E0C60` |  |
| 630 | `GDI32.dll` | `RoundRect` | 836 | `0x178E0C68` | `0x1578E0C68` |  |
| 631 | `GDI32.dll` | `SelectObject` | 891 | `0x178E0C70` | `0x1578E0C70` |  |
| 632 | `GDI32.dll` | `SetBkColor` | 898 | `0x178E0C78` | `0x1578E0C78` |  |
| 633 | `GDI32.dll` | `SetBkMode` | 899 | `0x178E0C80` | `0x1578E0C80` |  |
| 634 | `GDI32.dll` | `SetPixelFormat` | 928 | `0x178E0C88` | `0x1578E0C88` |  |
| 635 | `GDI32.dll` | `SetTextAlign` | 936 | `0x178E0C90` | `0x1578E0C90` |  |
| 636 | `GDI32.dll` | `SetTextColor` | 938 | `0x178E0C98` | `0x1578E0C98` |  |
| 637 | `GDI32.dll` | `SwapBuffers` | 955 | `0x178E0CA0` | `0x1578E0CA0` |  |
| 638 | `GDI32.dll` | `TextOutW` | 957 | `0x178E0CA8` | `0x1578E0CA8` |  |
| 639 | `ADVAPI32.dll` | `AdjustTokenPrivileges` | 31 | `0x178E0CB8` | `0x1578E0CB8` |  |
| 640 | `ADVAPI32.dll` | `AllocateLocallyUniqueId` | 33 | `0x178E0CC0` | `0x1578E0CC0` |  |
| 641 | `ADVAPI32.dll` | `CloseServiceHandle` | 101 | `0x178E0CC8` | `0x1578E0CC8` |  |
| 642 | `ADVAPI32.dll` | `CryptAcquireContextW` | 194 | `0x178E0CD0` | `0x1578E0CD0` |  |
| 643 | `ADVAPI32.dll` | `CryptCreateHash` | 196 | `0x178E0CD8` | `0x1578E0CD8` |  |
| 644 | `ADVAPI32.dll` | `CryptDecrypt` | 197 | `0x178E0CE0` | `0x1578E0CE0` |  |
| 645 | `ADVAPI32.dll` | `CryptDestroyHash` | 199 | `0x178E0CE8` | `0x1578E0CE8` |  |
| 646 | `ADVAPI32.dll` | `CryptDestroyKey` | 200 | `0x178E0CF0` | `0x1578E0CF0` |  |
| 647 | `ADVAPI32.dll` | `CryptEnumProvidersW` | 207 | `0x178E0CF8` | `0x1578E0CF8` |  |
| 648 | `ADVAPI32.dll` | `CryptExportKey` | 208 | `0x178E0D00` | `0x1578E0D00` |  |
| 649 | `ADVAPI32.dll` | `CryptGetProvParam` | 215 | `0x178E0D08` | `0x1578E0D08` |  |
| 650 | `ADVAPI32.dll` | `CryptGetUserKey` | 216 | `0x178E0D10` | `0x1578E0D10` |  |
| 651 | `ADVAPI32.dll` | `CryptReleaseContext` | 220 | `0x178E0D18` | `0x1578E0D18` |  |
| 652 | `ADVAPI32.dll` | `CryptSetHashParam` | 221 | `0x178E0D20` | `0x1578E0D20` |  |
| 653 | `ADVAPI32.dll` | `CryptSignHashW` | 229 | `0x178E0D28` | `0x1578E0D28` |  |
| 654 | `ADVAPI32.dll` | `DeregisterEventSource` | 237 | `0x178E0D30` | `0x1578E0D30` |  |
| 655 | `ADVAPI32.dll` | `EventRegister` | 268 | `0x178E0D38` | `0x1578E0D38` |  |
| 656 | `ADVAPI32.dll` | `EventSetInformation` | 269 | `0x178E0D40` | `0x1578E0D40` |  |
| 657 | `ADVAPI32.dll` | `EventUnregister` | 270 | `0x178E0D48` | `0x1578E0D48` |  |
| 658 | `ADVAPI32.dll` | `EventWriteTransfer` | 276 | `0x178E0D50` | `0x1578E0D50` |  |
| 659 | `ADVAPI32.dll` | `GetUserNameW` | 358 | `0x178E0D58` | `0x1578E0D58` |  |
| 660 | `ADVAPI32.dll` | `LookupPrivilegeValueW` | 410 | `0x178E0D60` | `0x1578E0D60` |  |
| 661 | `ADVAPI32.dll` | `NotifyServiceStatusChangeW` | 511 | `0x178E0D68` | `0x1578E0D68` |  |
| 662 | `ADVAPI32.dll` | `OpenProcessToken` | 527 | `0x178E0D70` | `0x1578E0D70` |  |
| 663 | `ADVAPI32.dll` | `OpenSCManagerW` | 529 | `0x178E0D78` | `0x1578E0D78` |  |
| 664 | `ADVAPI32.dll` | `OpenServiceW` | 531 | `0x178E0D80` | `0x1578E0D80` |  |
| 665 | `ADVAPI32.dll` | `QueryServiceStatusEx` | 587 | `0x178E0D88` | `0x1578E0D88` |  |
| 666 | `ADVAPI32.dll` | `RegCloseKey` | 597 | `0x178E0D90` | `0x1578E0D90` |  |
| 667 | `ADVAPI32.dll` | `RegCreateKeyExW` | 606 | `0x178E0D98` | `0x1578E0D98` |  |
| 668 | `ADVAPI32.dll` | `RegDeleteKeyW` | 617 | `0x178E0DA0` | `0x1578E0DA0` |  |
| 669 | `ADVAPI32.dll` | `RegDeleteValueW` | 621 | `0x178E0DA8` | `0x1578E0DA8` |  |
| 670 | `ADVAPI32.dll` | `RegEnumKeyExA` | 627 | `0x178E0DB0` | `0x1578E0DB0` |  |
| 671 | `ADVAPI32.dll` | `RegEnumKeyExW` | 628 | `0x178E0DB8` | `0x1578E0DB8` |  |
| 672 | `ADVAPI32.dll` | `RegEnumValueW` | 631 | `0x178E0DC0` | `0x1578E0DC0` |  |
| 673 | `ADVAPI32.dll` | `RegGetValueA` | 634 | `0x178E0DC8` | `0x1578E0DC8` |  |
| 674 | `ADVAPI32.dll` | `RegGetValueW` | 635 | `0x178E0DD0` | `0x1578E0DD0` |  |
| 675 | `ADVAPI32.dll` | `RegOpenKeyExA` | 645 | `0x178E0DD8` | `0x1578E0DD8` |  |
| 676 | `ADVAPI32.dll` | `RegOpenKeyExW` | 646 | `0x178E0DE0` | `0x1578E0DE0` |  |
| 677 | `ADVAPI32.dll` | `RegQueryInfoKeyA` | 652 | `0x178E0DE8` | `0x1578E0DE8` |  |
| 678 | `ADVAPI32.dll` | `RegQueryInfoKeyW` | 653 | `0x178E0DF0` | `0x1578E0DF0` |  |
| 679 | `ADVAPI32.dll` | `RegQueryValueExA` | 658 | `0x178E0DF8` | `0x1578E0DF8` |  |
| 680 | `ADVAPI32.dll` | `RegQueryValueExW` | 659 | `0x178E0E00` | `0x1578E0E00` |  |
| 681 | `ADVAPI32.dll` | `RegSetValueExW` | 675 | `0x178E0E08` | `0x1578E0E08` |  |
| 682 | `ADVAPI32.dll` | `RegisterEventSourceW` | 680 | `0x178E0E10` | `0x1578E0E10` |  |
| 683 | `ADVAPI32.dll` | `ReportEventW` | 698 | `0x178E0E18` | `0x1578E0E18` |  |
| 684 | `ADVAPI32.dll` | `SystemFunction036` | 797 | `0x178E0E20` | `0x1578E0E20` |  |
| 685 | `SHELL32.dll` | `CommandLineToArgvW` | 9 | `0x178E0E30` | `0x1578E0E30` |  |
| 686 | `SHELL32.dll` | `SHCreateDirectoryExW` | 157 | `0x178E0E38` | `0x1578E0E38` |  |
| 687 | `SHELL32.dll` | `SHGetFolderPathW` | 336 | `0x178E0E40` | `0x1578E0E40` |  |
| 688 | `SHELL32.dll` | `SHGetKnownFolderPath` | 346 | `0x178E0E48` | `0x1578E0E48` |  |
| 689 | `SHELL32.dll` | `SHGetSpecialFolderPathW` | 366 | `0x178E0E50` | `0x1578E0E50` |  |
| 690 | `SHELL32.dll` | `ShellExecuteExW` | 431 | `0x178E0E58` | `0x1578E0E58` |  |
| 691 | `SHELL32.dll` | `ShellExecuteW` | 432 | `0x178E0E60` | `0x1578E0E60` |  |
| 692 | `ole32.dll` | `CoCreateGuid` | 42 | `0x178E0E70` | `0x1578E0E70` |  |
| 693 | `ole32.dll` | `CoCreateInstance` | 43 | `0x178E0E78` | `0x1578E0E78` |  |
| 694 | `ole32.dll` | `CoInitialize` | 96 | `0x178E0E80` | `0x1578E0E80` |  |
| 695 | `ole32.dll` | `CoInitializeEx` | 97 | `0x178E0E88` | `0x1578E0E88` |  |
| 696 | `ole32.dll` | `CoInitializeSecurity` | 98 | `0x178E0E90` | `0x1578E0E90` |  |
| 697 | `ole32.dll` | `CoSetProxyBlanket` | 135 | `0x178E0E98` | `0x1578E0E98` |  |
| 698 | `ole32.dll` | `CoTaskMemAlloc` | 139 | `0x178E0EA0` | `0x1578E0EA0` |  |
| 699 | `ole32.dll` | `CoTaskMemFree` | 140 | `0x178E0EA8` | `0x1578E0EA8` |  |
| 700 | `ole32.dll` | `CoUninitialize` | 145 | `0x178E0EB0` | `0x1578E0EB0` |  |
| 701 | `ole32.dll` | `IIDFromString` | 318 | `0x178E0EB8` | `0x1578E0EB8` |  |
| 702 | `ole32.dll` | `OleInitialize` | 430 | `0x178E0EC0` | `0x1578E0EC0` |  |
| 703 | `ole32.dll` | `OleUninitialize` | 459 | `0x178E0EC8` | `0x1578E0EC8` |  |
| 704 | `ole32.dll` | `PropVariantClear` | 466 | `0x178E0ED0` | `0x1578E0ED0` |  |
| 705 | `ole32.dll` | `PropVariantCopy` | 467 | `0x178E0ED8` | `0x1578E0ED8` |  |
| 706 | `ole32.dll` | `RegisterDragDrop` | 475 | `0x178E0EE0` | `0x1578E0EE0` |  |
| 707 | `ole32.dll` | `ReleaseStgMedium` | 476 | `0x178E0EE8` | `0x1578E0EE8` |  |
| 708 | `ole32.dll` | `RevokeDragDrop` | 478 | `0x178E0EF0` | `0x1578E0EF0` |  |
| 709 | `ole32.dll` | `StringFromGUID2` | 527 | `0x178E0EF8` | `0x1578E0EF8` |  |
| 710 | `OLEAUT32.dll` | `#200` |  | `0x178E0F08` | `0x1578E0F08` |  |
| 711 | `OLEAUT32.dll` | `#411` |  | `0x178E0F10` | `0x1578E0F10` |  |
| 712 | `OLEAUT32.dll` | `#26` |  | `0x178E0F18` | `0x1578E0F18` |  |
| 713 | `OLEAUT32.dll` | `#2` |  | `0x178E0F20` | `0x1578E0F20` |  |
| 714 | `OLEAUT32.dll` | `#6` |  | `0x178E0F28` | `0x1578E0F28` |  |
| 715 | `OLEAUT32.dll` | `#9` |  | `0x178E0F30` | `0x1578E0F30` |  |
| 716 | `OLEAUT32.dll` | `#10` |  | `0x178E0F38` | `0x1578E0F38` |  |
| 717 | `IPHLPAPI.DLL` | `ConvertInterfaceGuidToLuid` | 14 | `0x178E0F48` | `0x1578E0F48` |  |
| 718 | `IPHLPAPI.DLL` | `ConvertInterfaceLuidToIndex` | 18 | `0x178E0F50` | `0x1578E0F50` |  |
| 719 | `IPHLPAPI.DLL` | `FreeMibTable` | 66 | `0x178E0F58` | `0x1578E0F58` |  |
| 720 | `IPHLPAPI.DLL` | `GetAdaptersAddresses` | 69 | `0x178E0F60` | `0x1578E0F60` |  |
| 721 | `IPHLPAPI.DLL` | `GetAdaptersInfo` | 70 | `0x178E0F68` | `0x1578E0F68` |  |
| 722 | `IPHLPAPI.DLL` | `GetBestRoute2` | 76 | `0x178E0F70` | `0x1578E0F70` |  |
| 723 | `IPHLPAPI.DLL` | `GetIfEntry` | 88 | `0x178E0F78` | `0x1578E0F78` |  |
| 724 | `IPHLPAPI.DLL` | `GetUnicastIpAddressTable` | 153 | `0x178E0F80` | `0x1578E0F80` |  |
| 725 | `IPHLPAPI.DLL` | `IcmpCloseHandle` | 158 | `0x178E0F88` | `0x1578E0F88` |  |
| 726 | `IPHLPAPI.DLL` | `IcmpCreateFile` | 159 | `0x178E0F90` | `0x1578E0F90` |  |
| 727 | `IPHLPAPI.DLL` | `IcmpSendEcho` | 161 | `0x178E0F98` | `0x1578E0F98` |  |
| 728 | `IPHLPAPI.DLL` | `if_nametoindex` | 311 | `0x178E0FA0` | `0x1578E0FA0` |  |
| 729 | `SETUPAPI.dll` | `SetupDiDestroyDeviceInfoList` | 317 | `0x178E0FB0` | `0x1578E0FB0` |  |
| 730 | `SETUPAPI.dll` | `SetupDiEnumDeviceInfo` | 320 | `0x178E0FB8` | `0x1578E0FB8` |  |
| 731 | `SETUPAPI.dll` | `SetupDiEnumDeviceInterfaces` | 321 | `0x178E0FC0` | `0x1578E0FC0` |  |
| 732 | `SETUPAPI.dll` | `SetupDiGetClassDevsExW` | 339 | `0x178E0FC8` | `0x1578E0FC8` |  |
| 733 | `SETUPAPI.dll` | `SetupDiGetClassDevsW` | 340 | `0x178E0FD0` | `0x1578E0FD0` |  |
| 734 | `SETUPAPI.dll` | `SetupDiGetDeviceInterfaceDetailW` | 364 | `0x178E0FD8` | `0x1578E0FD8` |  |
| 735 | `SETUPAPI.dll` | `SetupDiGetDevicePropertyW` | 368 | `0x178E0FE0` | `0x1578E0FE0` |  |
| 736 | `SETUPAPI.dll` | `SetupDiGetDeviceRegistryPropertyW` | 370 | `0x178E0FE8` | `0x1578E0FE8` |  |
| 737 | `SETUPAPI.dll` | `SetupDiOpenDevRegKey` | 401 | `0x178E0FF0` | `0x1578E0FF0` |  |
| 738 | `api-ms-win-core-synch-l1-2-0.dll` | `WaitOnAddress` | 56 | `0x178E1000` | `0x1578E1000` |  |
| 739 | `api-ms-win-core-synch-l1-2-0.dll` | `WakeByAddressAll` | 58 | `0x178E1008` | `0x1578E1008` |  |
| 740 | `api-ms-win-core-synch-l1-2-0.dll` | `WakeByAddressSingle` | 59 | `0x178E1010` | `0x1578E1010` |  |
| 741 | `dwmapi.dll` | `DwmFlush` | 9 | `0x178E1020` | `0x1578E1020` |  |
| 742 | `dwmapi.dll` | `DwmGetCompositionTimingInfo` | 11 | `0x178E1028` | `0x1578E1028` |  |
| 743 | `dwmapi.dll` | `DwmIsCompositionEnabled` | 18 | `0x178E1030` | `0x1578E1030` |  |
| 744 | `dwmapi.dll` | `DwmSetWindowAttribute` | 27 | `0x178E1038` | `0x1578E1038` |  |
| 745 | `IMM32.dll` | `ImmAssociateContext` | 26 | `0x178E1048` | `0x1578E1048` |  |
| 746 | `IMM32.dll` | `ImmCreateContext` | 31 | `0x178E1050` | `0x1578E1050` |  |
| 747 | `IMM32.dll` | `ImmDestroyContext` | 34 | `0x178E1058` | `0x1578E1058` |  |
| 748 | `IMM32.dll` | `ImmGetCompositionStringW` | 57 | `0x178E1060` | `0x1578E1060` |  |
| 749 | `IMM32.dll` | `ImmGetContext` | 59 | `0x178E1068` | `0x1578E1068` |  |
| 750 | `IMM32.dll` | `ImmGetDescriptionW` | 65 | `0x178E1070` | `0x1578E1070` |  |
| 751 | `IMM32.dll` | `ImmGetIMEFileNameW` | 73 | `0x178E1078` | `0x1578E1078` |  |
| 752 | `IMM32.dll` | `ImmGetProperty` | 78 | `0x178E1080` | `0x1578E1080` |  |
| 753 | `IMM32.dll` | `ImmNotifyIME` | 100 | `0x178E1088` | `0x1578E1088` |  |
| 754 | `IMM32.dll` | `ImmReleaseContext` | 107 | `0x178E1090` | `0x1578E1090` |  |
| 755 | `IMM32.dll` | `ImmSetCandidateWindow` | 114 | `0x178E1098` | `0x1578E1098` |  |
| 756 | `IMM32.dll` | `ImmSetCompositionWindow` | 119 | `0x178E10A0` | `0x1578E10A0` |  |
| 757 | `CRYPT32.dll` | `CertCloseStore` | 18 | `0x178E10B0` | `0x1578E10B0` |  |
| 758 | `CRYPT32.dll` | `CertDuplicateCertificateContext` | 37 | `0x178E10B8` | `0x1578E10B8` |  |
| 759 | `CRYPT32.dll` | `CertEnumCertificatesInStore` | 44 | `0x178E10C0` | `0x1578E10C0` |  |
| 760 | `CRYPT32.dll` | `CertFindCertificateInStore` | 53 | `0x178E10C8` | `0x1578E10C8` |  |
| 761 | `CRYPT32.dll` | `CertFreeCertificateContext` | 64 | `0x178E10D0` | `0x1578E10D0` |  |
| 762 | `CRYPT32.dll` | `CertGetCertificateContextProperty` | 70 | `0x178E10D8` | `0x1578E10D8` |  |
| 763 | `CRYPT32.dll` | `CertGetEnhancedKeyUsage` | 71 | `0x178E10E0` | `0x1578E10E0` |  |
| 764 | `CRYPT32.dll` | `CertGetIntendedKeyUsage` | 72 | `0x178E10E8` | `0x1578E10E8` |  |
| 765 | `CRYPT32.dll` | `CertGetNameStringW` | 75 | `0x178E10F0` | `0x1578E10F0` |  |
| 766 | `CRYPT32.dll` | `CertOpenStore` | 89 | `0x178E10F8` | `0x1578E10F8` |  |
| 767 | `CRYPT32.dll` | `CertOpenSystemStoreA` | 90 | `0x178E1100` | `0x1578E1100` |  |
| 768 | `CRYPT32.dll` | `CertOpenSystemStoreW` | 91 | `0x178E1108` | `0x1578E1108` |  |
| 769 | `CRYPT32.dll` | `CryptBinaryToStringW` | 125 | `0x178E1110` | `0x1578E1110` |  |
| 770 | `CRYPT32.dll` | `CryptMsgClose` | 174 | `0x178E1118` | `0x1578E1118` |  |
| 771 | `CRYPT32.dll` | `CryptMsgGetParam` | 181 | `0x178E1120` | `0x1578E1120` |  |
| 772 | `CRYPT32.dll` | `CryptQueryObject` | 197 | `0x178E1128` | `0x1578E1128` |  |
| 773 | `CRYPT32.dll` | `CryptVerifyMessageSignature` | 236 | `0x178E1130` | `0x1578E1130` |  |
| 774 | `dxgi.dll` | `CreateDXGIFactory` | 3 | `0x178E1140` | `0x1578E1140` |  |
| 775 | `dxgi.dll` | `CreateDXGIFactory1` | 4 | `0x178E1148` | `0x1578E1148` |  |
| 776 | `dxgi.dll` | `CreateDXGIFactory2` | 5 | `0x178E1150` | `0x1578E1150` |  |
| 777 | `UIAutomationCore.DLL` | `UiaClientsAreListening` | 61 | `0x178E1160` | `0x1578E1160` |  |
| 778 | `UIAutomationCore.DLL` | `UiaHostProviderFromHwnd` | 79 | `0x178E1168` | `0x1578E1168` |  |
| 779 | `UIAutomationCore.DLL` | `UiaRaiseAutomationEvent` | 93 | `0x178E1170` | `0x1578E1170` |  |
| 780 | `UIAutomationCore.DLL` | `UiaRaiseAutomationPropertyChangedEvent` | 94 | `0x178E1178` | `0x1578E1178` |  |
| 781 | `UIAutomationCore.DLL` | `UiaReturnRawElementProvider` | 101 | `0x178E1180` | `0x1578E1180` |  |
| 782 | `api-ms-win-shcore-scaling-l1-1-1.dll` | `GetDpiForMonitor` | 0 | `0x178E1190` | `0x1578E1190` |  |
| 783 | `api-ms-win-shcore-scaling-l1-1-1.dll` | `GetProcessDpiAwareness` | 2 | `0x178E1198` | `0x1578E1198` |  |
| 784 | `api-ms-win-shcore-scaling-l1-1-1.dll` | `SetProcessDpiAwareness` | 8 | `0x178E11A0` | `0x1578E11A0` |  |
| 785 | `WINHTTP.dll` | `WinHttpGetDefaultProxyConfiguration` | 37 | `0x178E11B0` | `0x1578E11B0` |  |
| 786 | `WINHTTP.dll` | `WinHttpGetIEProxyConfigForCurrentUser` | 38 | `0x178E11B8` | `0x1578E11B8` |  |
| 787 | `OPENGL32.dll` | `wglCreateContext` | 345 | `0x178E11C8` | `0x1578E11C8` |  |
| 788 | `OPENGL32.dll` | `wglDeleteContext` | 347 | `0x178E11D0` | `0x1578E11D0` |  |
| 789 | `OPENGL32.dll` | `wglGetCurrentContext` | 350 | `0x178E11D8` | `0x1578E11D8` |  |
| 790 | `OPENGL32.dll` | `wglGetCurrentDC` | 351 | `0x178E11E0` | `0x1578E11E0` |  |
| 791 | `OPENGL32.dll` | `wglGetProcAddress` | 355 | `0x178E11E8` | `0x1578E11E8` |  |
| 792 | `OPENGL32.dll` | `wglMakeCurrent` | 356 | `0x178E11F0` | `0x1578E11F0` |  |
| 793 | `DSOUND.dll` | `#6` |  | `0x178E1200` | `0x1578E1200` |  |
| 794 | `DSOUND.dll` | `#12` |  | `0x178E1208` | `0x1578E1208` |  |
| 795 | `DSOUND.dll` | `#8` |  | `0x178E1210` | `0x1578E1210` |  |
| 796 | `DSOUND.dll` | `#1` |  | `0x178E1218` | `0x1578E1218` |  |
| 797 | `DSOUND.dll` | `#11` |  | `0x178E1220` | `0x1578E1220` |  |
| 798 | `DSOUND.dll` | `#3` |  | `0x178E1228` | `0x1578E1228` |  |
| 799 | `bcrypt.dll` | `BCryptCloseAlgorithmProvider` | 2 | `0x178E1238` | `0x1578E1238` |  |
| 800 | `bcrypt.dll` | `BCryptDecrypt` | 8 | `0x178E1240` | `0x1578E1240` |  |
| 801 | `bcrypt.dll` | `BCryptDeriveKeyPBKDF2` | 12 | `0x178E1248` | `0x1578E1248` |  |
| 802 | `bcrypt.dll` | `BCryptDestroyKey` | 14 | `0x178E1250` | `0x1578E1250` |  |
| 803 | `bcrypt.dll` | `BCryptGenRandom` | 29 | `0x178E1258` | `0x1578E1258` |  |
| 804 | `bcrypt.dll` | `BCryptGenerateSymmetricKey` | 31 | `0x178E1260` | `0x1578E1260` |  |
| 805 | `bcrypt.dll` | `BCryptOpenAlgorithmProvider` | 39 | `0x178E1268` | `0x1578E1268` |  |
| 806 | `bcrypt.dll` | `BCryptSetProperty` | 53 | `0x178E1270` | `0x1578E1270` |  |
| 807 | `api-ms-win-power-base-l1-1-0.dll` | `CallNtPowerInformation` | 0 | `0x178E1280` | `0x1578E1280` |  |
| 808 | `api-ms-win-core-version-l1-1-1.dll` | `GetFileVersionInfoW` | 3 | `0x178E1290` | `0x1578E1290` |  |
| 809 | `api-ms-win-core-version-l1-1-0.dll` | `VerQueryValueW` | 5 | `0x178E12A0` | `0x1578E12A0` |  |
| 810 | `WINTRUST.dll` | `WTHelperGetProvSignerFromChain` | 105 | `0x178E12B0` | `0x1578E12B0` |  |
| 811 | `WINTRUST.dll` | `WTHelperProvDataFromStateData` | 110 | `0x178E12B8` | `0x1578E12B8` |  |
| 812 | `WINTRUST.dll` | `WinVerifyTrust` | 0 | `0x178E12C0` | `0x1578E12C0` |  |
| 813 | `api-ms-win-core-winrt-string-l1-1-0.dll` | `WindowsCreateStringReference` | 11 | `0x178E12D0` | `0x1578E12D0` |  |
| 814 | `api-ms-win-core-winrt-l1-1-0.dll` | `RoGetActivationFactory` | 1 | `0x178E12E0` | `0x1578E12E0` |  |
| 815 | `MSVCP140.dll` | `??0?$basic_ios@DU?$char_traits@D@std@@@std@@IEAA@XZ` | 12 | `0x178E12F0` | `0x1578E12F0` |  |
| 816 | `MSVCP140.dll` | `??0?$basic_iostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@@Z` | 19 | `0x178E12F8` | `0x1578E12F8` |  |
| 817 | `MSVCP140.dll` | `??0?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z` | 26 | `0x178E1300` | `0x1578E1300` |  |
| 818 | `MSVCP140.dll` | `??0?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z` | 37 | `0x178E1308` | `0x1578E1308` |  |
| 819 | `MSVCP140.dll` | `??0?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAA@XZ` | 47 | `0x178E1310` | `0x1578E1310` |  |
| 820 | `MSVCP140.dll` | `??0_Locinfo@std@@QEAA@PEBD@Z` | 108 | `0x178E1318` | `0x1578E1318` |  |
| 821 | `MSVCP140.dll` | `??0_Lockit@std@@QEAA@H@Z` | 109 | `0x178E1320` | `0x1578E1320` |  |
| 822 | `MSVCP140.dll` | `??0facet@locale@std@@IEAA@_K@Z` | 117 | `0x178E1328` | `0x1578E1328` |  |
| 823 | `MSVCP140.dll` | `??0id@locale@std@@QEAA@_K@Z` | 118 | `0x178E1330` | `0x1578E1330` |  |
| 824 | `MSVCP140.dll` | `??0ios_base@std@@IEAA@XZ` | 119 | `0x178E1338` | `0x1578E1338` |  |
| 825 | `MSVCP140.dll` | `??1?$basic_ios@DU?$char_traits@D@std@@@std@@UEAA@XZ` | 125 | `0x178E1340` | `0x1578E1340` |  |
| 826 | `MSVCP140.dll` | `??1?$basic_iostream@DU?$char_traits@D@std@@@std@@UEAA@XZ` | 128 | `0x178E1348` | `0x1578E1348` |  |
| 827 | `MSVCP140.dll` | `??1?$basic_istream@DU?$char_traits@D@std@@@std@@UEAA@XZ` | 131 | `0x178E1350` | `0x1578E1350` |  |
| 828 | `MSVCP140.dll` | `??1?$basic_ostream@DU?$char_traits@D@std@@@std@@UEAA@XZ` | 134 | `0x178E1358` | `0x1578E1358` |  |
| 829 | `MSVCP140.dll` | `??1?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAA@XZ` | 137 | `0x178E1360` | `0x1578E1360` |  |
| 830 | `MSVCP140.dll` | `??1_Locinfo@std@@QEAA@XZ` | 164 | `0x178E1368` | `0x1578E1368` |  |
| 831 | `MSVCP140.dll` | `??1_Lockit@std@@QEAA@XZ` | 165 | `0x178E1370` | `0x1578E1370` |  |
| 832 | `MSVCP140.dll` | `??1facet@locale@std@@MEAA@XZ` | 171 | `0x178E1378` | `0x1578E1378` |  |
| 833 | `MSVCP140.dll` | `??1ios_base@std@@UEAA@XZ` | 172 | `0x178E1380` | `0x1578E1380` |  |
| 834 | `MSVCP140.dll` | `??5?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@AEAH@Z` | 204 | `0x178E1388` | `0x1578E1388` |  |
| 835 | `MSVCP140.dll` | `??5?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@AEAM@Z` | 208 | `0x178E1390` | `0x1578E1390` |  |
| 836 | `MSVCP140.dll` | `??5?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@AEAN@Z` | 209 | `0x178E1398` | `0x1578E1398` |  |
| 837 | `MSVCP140.dll` | `??5?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@AEA_K@Z` | 213 | `0x178E13A0` | `0x1578E13A0` |  |
| 838 | `MSVCP140.dll` | `??5?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@P6AAEAV01@AEAV01@@Z@Z` | 215 | `0x178E13A8` | `0x1578E13A8` |  |
| 839 | `MSVCP140.dll` | `??5?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@P6AAEAVios_base@1@AEAV21@@Z@Z` | 217 | `0x178E13B0` | `0x1578E13B0` |  |
| 840 | `MSVCP140.dll` | `??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@G@Z` | 254 | `0x178E13B8` | `0x1578E13B8` |  |
| 841 | `MSVCP140.dll` | `??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@H@Z` | 255 | `0x178E13C0` | `0x1578E13C0` |  |
| 842 | `MSVCP140.dll` | `??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@I@Z` | 256 | `0x178E13C8` | `0x1578E13C8` |  |
| 843 | `MSVCP140.dll` | `??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@K@Z` | 258 | `0x178E13D0` | `0x1578E13D0` |  |
| 844 | `MSVCP140.dll` | `??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@M@Z` | 259 | `0x178E13D8` | `0x1578E13D8` |  |
| 845 | `MSVCP140.dll` | `??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@N@Z` | 260 | `0x178E13E0` | `0x1578E13E0` |  |
| 846 | `MSVCP140.dll` | `??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@P6AAEAV01@AEAV01@@Z@Z` | 262 | `0x178E13E8` | `0x1578E13E8` |  |
| 847 | `MSVCP140.dll` | `??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@P6AAEAVios_base@1@AEAV21@@Z@Z` | 264 | `0x178E13F0` | `0x1578E13F0` |  |
| 848 | `MSVCP140.dll` | `??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@PEBX@Z` | 266 | `0x178E13F8` | `0x1578E13F8` |  |
| 849 | `MSVCP140.dll` | `??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_J@Z` | 267 | `0x178E1400` | `0x1578E1400` |  |
| 850 | `MSVCP140.dll` | `??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_K@Z` | 268 | `0x178E1408` | `0x1578E1408` |  |
| 851 | `MSVCP140.dll` | `??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@_N@Z` | 269 | `0x178E1410` | `0x1578E1410` |  |
| 852 | `MSVCP140.dll` | `??7ios_base@std@@QEBA_NXZ` | 304 | `0x178E1418` | `0x1578E1418` |  |
| 853 | `MSVCP140.dll` | `??Bid@locale@std@@QEAA_KXZ` | 305 | `0x178E1420` | `0x1578E1420` |  |
| 854 | `MSVCP140.dll` | `??Bios_base@std@@QEBA_NXZ` | 306 | `0x178E1428` | `0x1578E1428` |  |
| 855 | `MSVCP140.dll` | `??_D?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ` | 367 | `0x178E1430` | `0x1578E1430` |  |
| 856 | `MSVCP140.dll` | `?_Decref@facet@locale@std@@UEAAPEAV_Facet_base@3@XZ` | 414 | `0x178E1438` | `0x1578E1438` |  |
| 857 | `MSVCP140.dll` | `?_Fiopen@std@@YAPEAU_iobuf@@PEBDHH@Z` | 427 | `0x178E1440` | `0x1578E1440` |  |
| 858 | `MSVCP140.dll` | `?_Fiopen@std@@YAPEAU_iobuf@@PEB_WHH@Z` | 429 | `0x178E1448` | `0x1578E1448` |  |
| 859 | `MSVCP140.dll` | `?_Getcat@?$codecvt@DDU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z` | 433 | `0x178E1450` | `0x1578E1450` |  |
| 860 | `MSVCP140.dll` | `?_Getcat@?$codecvt@_WDU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z` | 437 | `0x178E1458` | `0x1578E1458` |  |
| 861 | `MSVCP140.dll` | `?_Getcat@?$ctype@D@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z` | 438 | `0x178E1460` | `0x1578E1460` |  |
| 862 | `MSVCP140.dll` | `?_Getcat@?$time_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z` | 447 | `0x178E1468` | `0x1578E1468` |  |
| 863 | `MSVCP140.dll` | `?_Getcat@?$time_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z` | 450 | `0x178E1470` | `0x1578E1470` |  |
| 864 | `MSVCP140.dll` | `?_Getcat@facet@locale@std@@SA_KPEAPEBV123@PEBV23@@Z` | 453 | `0x178E1478` | `0x1578E1478` |  |
| 865 | `MSVCP140.dll` | `?_Getcoll@_Locinfo@std@@QEBA?AU_Collvec@@XZ` | 454 | `0x178E1480` | `0x1578E1480` |  |
| 866 | `MSVCP140.dll` | `?_Getcvt@_Locinfo@std@@QEBA?AU_Cvtvec@@XZ` | 456 | `0x178E1488` | `0x1578E1488` |  |
| 867 | `MSVCP140.dll` | `?_Getfalse@_Locinfo@std@@QEBAPEBDXZ` | 459 | `0x178E1490` | `0x1578E1490` |  |
| 868 | `MSVCP140.dll` | `?_Getgloballocale@locale@std@@CAPEAV_Locimp@12@XZ` | 469 | `0x178E1498` | `0x1578E1498` |  |
| 869 | `MSVCP140.dll` | `?_Getlconv@_Locinfo@std@@QEBAPEBUlconv@@XZ` | 476 | `0x178E14A0` | `0x1578E14A0` |  |
| 870 | `MSVCP140.dll` | `?_Gettrue@_Locinfo@std@@QEBAPEBDXZ` | 481 | `0x178E14A8` | `0x1578E14A8` |  |
| 871 | `MSVCP140.dll` | `?_Id_cnt@id@locale@std@@0HA` | 494 | `0x178E14B0` | `0x1578E14B0` |  |
| 872 | `MSVCP140.dll` | `?_Incref@facet@locale@std@@UEAAXXZ` | 498 | `0x178E14B8` | `0x1578E14B8` |  |
| 873 | `MSVCP140.dll` | `?_Init@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXPEAPEAD0PEAH001@Z` | 500 | `0x178E14C0` | `0x1578E14C0` |  |
| 874 | `MSVCP140.dll` | `?_Init@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXXZ` | 501 | `0x178E14C8` | `0x1578E14C8` |  |
| 875 | `MSVCP140.dll` | `?_Init@locale@std@@CAPEAV_Locimp@12@_N@Z` | 527 | `0x178E14D0` | `0x1578E14D0` |  |
| 876 | `MSVCP140.dll` | `?_Ipfx@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA_N_N@Z` | 537 | `0x178E14D8` | `0x1578E14D8` |  |
| 877 | `MSVCP140.dll` | `?_Lock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ` | 552 | `0x178E14E0` | `0x1578E14E0` |  |
| 878 | `MSVCP140.dll` | `?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ` | 580 | `0x178E14E8` | `0x1578E14E8` |  |
| 879 | `MSVCP140.dll` | `?_Raise_handler@std@@3P6AXAEBVexception@stdext@@@ZEA` | 604 | `0x178E14F0` | `0x1578E14F0` |  |
| 880 | `MSVCP140.dll` | `?_Random_device@std@@YAIXZ` | 605 | `0x178E14F8` | `0x1578E14F8` |  |
| 881 | `MSVCP140.dll` | `?_Syserror_map@std@@YAPEBDH@Z` | 627 | `0x178E1500` | `0x1578E1500` |  |
| 882 | `MSVCP140.dll` | `?_Throw_C_error@std@@YAXH@Z` | 628 | `0x178E1508` | `0x1578E1508` |  |
| 883 | `MSVCP140.dll` | `?_Throw_Cpp_error@std@@YAXH@Z` | 629 | `0x178E1510` | `0x1578E1510` |  |
| 884 | `MSVCP140.dll` | `?_Unlock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ` | 639 | `0x178E1518` | `0x1578E1518` |  |
| 885 | `MSVCP140.dll` | `?_Xbad_alloc@std@@YAXXZ` | 651 | `0x178E1520` | `0x1578E1520` |  |
| 886 | `MSVCP140.dll` | `?_Xbad_function_call@std@@YAXXZ` | 652 | `0x178E1528` | `0x1578E1528` |  |
| 887 | `MSVCP140.dll` | `?_Xinvalid_argument@std@@YAXPEBD@Z` | 653 | `0x178E1530` | `0x1578E1530` |  |
| 888 | `MSVCP140.dll` | `?_Xlength_error@std@@YAXPEBD@Z` | 654 | `0x178E1538` | `0x1578E1538` |  |
| 889 | `MSVCP140.dll` | `?_Xout_of_range@std@@YAXPEBD@Z` | 655 | `0x178E1540` | `0x1578E1540` |  |
| 890 | `MSVCP140.dll` | `?_Xregex_error@std@@YAXW4error_type@regex_constants@1@@Z` | 657 | `0x178E1548` | `0x1578E1548` |  |
| 891 | `MSVCP140.dll` | `?always_noconv@codecvt_base@std@@QEBA_NXZ` | 669 | `0x178E1550` | `0x1578E1550` |  |
| 892 | `MSVCP140.dll` | `?c_str@?$_Yarn@D@std@@QEBAPEBDXZ` | 671 | `0x178E1558` | `0x1578E1558` |  |
| 893 | `MSVCP140.dll` | `?cerr@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A` | 674 | `0x178E1560` | `0x1578E1560` |  |
| 894 | `MSVCP140.dll` | `?classic@locale@std@@SAAEBV12@XZ` | 676 | `0x178E1568` | `0x1578E1568` |  |
| 895 | `MSVCP140.dll` | `?clear@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z` | 678 | `0x178E1570` | `0x1578E1570` |  |
| 896 | `MSVCP140.dll` | `?clog@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A` | 687 | `0x178E1578` | `0x1578E1578` |  |
| 897 | `MSVCP140.dll` | `?eback@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ` | 845 | `0x178E1580` | `0x1578E1580` |  |
| 898 | `MSVCP140.dll` | `?egptr@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ` | 848 | `0x178E1588` | `0x1578E1588` |  |
| 899 | `MSVCP140.dll` | `?eof@ios_base@std@@QEBA_NXZ` | 856 | `0x178E1590` | `0x1578E1590` |  |
| 900 | `MSVCP140.dll` | `?epptr@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ` | 857 | `0x178E1598` | `0x1578E1598` |  |
| 901 | `MSVCP140.dll` | `?fail@ios_base@std@@QEBA_NXZ` | 863 | `0x178E15A0` | `0x1578E15A0` |  |
| 902 | `MSVCP140.dll` | `?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ` | 872 | `0x178E15A8` | `0x1578E15A8` |  |
| 903 | `MSVCP140.dll` | `?get@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@AEAD@Z` | 881 | `0x178E15B0` | `0x1578E15B0` |  |
| 904 | `MSVCP140.dll` | `?get@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAHXZ` | 886 | `0x178E15B8` | `0x1578E15B8` |  |
| 905 | `MSVCP140.dll` | `?get@?$time_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@QEBA?AV?$istreambuf_iterator@DU?$char_traits@D@std@@@2@V32@0AEAVios_base@2@AEAHPEAUtm@@PEBD4@Z` | 933 | `0x178E15C0` | `0x1578E15C0` |  |
| 906 | `MSVCP140.dll` | `?getline@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEAD_J@Z` | 954 | `0x178E15C8` | `0x1578E15C8` |  |
| 907 | `MSVCP140.dll` | `?getloc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEBA?AVlocale@2@XZ` | 960 | `0x178E15D0` | `0x1578E15D0` |  |
| 908 | `MSVCP140.dll` | `?getloc@ios_base@std@@QEBA?AVlocale@2@XZ` | 963 | `0x178E15D8` | `0x1578E15D8` |  |
| 909 | `MSVCP140.dll` | `?good@ios_base@std@@QEBA_NXZ` | 965 | `0x178E15E0` | `0x1578E15E0` |  |
| 910 | `MSVCP140.dll` | `?gptr@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ` | 966 | `0x178E15E8` | `0x1578E15E8` |  |
| 911 | `MSVCP140.dll` | `?id@?$codecvt@DDU_Mbstatet@@@std@@2V0locale@2@A` | 969 | `0x178E15F0` | `0x1578E15F0` |  |
| 912 | `MSVCP140.dll` | `?id@?$codecvt@_WDU_Mbstatet@@@std@@2V0locale@2@A` | 971 | `0x178E15F8` | `0x1578E15F8` |  |
| 913 | `MSVCP140.dll` | `?id@?$collate@D@std@@2V0locale@2@A` | 972 | `0x178E1600` | `0x1578E1600` |  |
| 914 | `MSVCP140.dll` | `?id@?$ctype@D@std@@2V0locale@2@A` | 975 | `0x178E1608` | `0x1578E1608` |  |
| 915 | `MSVCP140.dll` | `?id@?$numpunct@D@std@@2V0locale@2@A` | 999 | `0x178E1610` | `0x1578E1610` |  |
| 916 | `MSVCP140.dll` | `?id@?$time_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@2V0locale@2@A` | 1002 | `0x178E1618` | `0x1578E1618` |  |
| 917 | `MSVCP140.dll` | `?id@?$time_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@2V0locale@2@A` | 1005 | `0x178E1620` | `0x1578E1620` |  |
| 918 | `MSVCP140.dll` | `?imbue@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAA?AVlocale@2@AEBV32@@Z` | 1011 | `0x178E1628` | `0x1578E1628` |  |
| 919 | `MSVCP140.dll` | `?imbue@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAXAEBVlocale@2@@Z` | 1014 | `0x178E1630` | `0x1578E1630` |  |
| 920 | `MSVCP140.dll` | `?in@?$codecvt@_WDU_Mbstatet@@@std@@QEBAHAEAU_Mbstatet@@PEBD1AEAPEBDPEA_W3AEAPEA_W@Z` | 1022 | `0x178E1638` | `0x1578E1638` |  |
| 921 | `MSVCP140.dll` | `?init@?$basic_ios@DU?$char_traits@D@std@@@std@@IEAAXPEAV?$basic_streambuf@DU?$char_traits@D@std@@@2@_N@Z` | 1026 | `0x178E1640` | `0x1578E1640` |  |
| 922 | `MSVCP140.dll` | `?overflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHH@Z` | 1080 | `0x178E1648` | `0x1578E1648` |  |
| 923 | `MSVCP140.dll` | `?pbackfail@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHH@Z` | 1083 | `0x178E1650` | `0x1578E1650` |  |
| 924 | `MSVCP140.dll` | `?pbase@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ` | 1086 | `0x178E1658` | `0x1578E1658` |  |
| 925 | `MSVCP140.dll` | `?peek@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAHXZ` | 1092 | `0x178E1660` | `0x1578E1660` |  |
| 926 | `MSVCP140.dll` | `?pptr@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEBAPEADXZ` | 1095 | `0x178E1668` | `0x1578E1668` |  |
| 927 | `MSVCP140.dll` | `?precision@ios_base@std@@QEAA_J_J@Z` | 1098 | `0x178E1670` | `0x1578E1670` |  |
| 928 | `MSVCP140.dll` | `?put@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@D@Z` | 1121 | `0x178E1678` | `0x1578E1678` |  |
| 929 | `MSVCP140.dll` | `?put@?$time_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@QEBA?AV?$ostreambuf_iterator@DU?$char_traits@D@std@@@2@V32@AEAVios_base@2@DPEBUtm@@DD@Z` | 1148 | `0x178E1680` | `0x1578E1680` |  |
| 930 | `MSVCP140.dll` | `?putback@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@D@Z` | 1154 | `0x178E1688` | `0x1578E1688` |  |
| 931 | `MSVCP140.dll` | `?rdbuf@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAPEAV?$basic_streambuf@DU?$char_traits@D@std@@@2@PEAV32@@Z` | 1158 | `0x178E1690` | `0x1578E1690` |  |
| 932 | `MSVCP140.dll` | `?rdbuf@?$basic_ios@DU?$char_traits@D@std@@@std@@QEBAPEAV?$basic_streambuf@DU?$char_traits@D@std@@@2@XZ` | 1159 | `0x178E1698` | `0x1578E1698` |  |
| 933 | `MSVCP140.dll` | `?read@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEAD_J@Z` | 1165 | `0x178E16A0` | `0x1578E16A0` |  |
| 934 | `MSVCP140.dll` | `?sbumpc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHXZ` | 1173 | `0x178E16A8` | `0x1578E16A8` |  |
| 935 | `MSVCP140.dll` | `?seekg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z` | 1182 | `0x178E16B0` | `0x1578E16B0` |  |
| 936 | `MSVCP140.dll` | `?seekg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@_JH@Z` | 1183 | `0x178E16B8` | `0x1578E16B8` |  |
| 937 | `MSVCP140.dll` | `?seekoff@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA?AV?$fpos@U_Mbstatet@@@2@_JHH@Z` | 1188 | `0x178E16C0` | `0x1578E16C0` |  |
| 938 | `MSVCP140.dll` | `?seekp@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z` | 1191 | `0x178E16C8` | `0x1578E16C8` |  |
| 939 | `MSVCP140.dll` | `?seekpos@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA?AV?$fpos@U_Mbstatet@@@2@V32@H@Z` | 1197 | `0x178E16D0` | `0x1578E16D0` |  |
| 940 | `MSVCP140.dll` | `?setbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAPEAV12@PEAD_J@Z` | 1205 | `0x178E16D8` | `0x1578E16D8` |  |
| 941 | `MSVCP140.dll` | `?setf@ios_base@std@@QEAAHH@Z` | 1208 | `0x178E16E0` | `0x1578E16E0` |  |
| 942 | `MSVCP140.dll` | `?setf@ios_base@std@@QEAAHHH@Z` | 1209 | `0x178E16E8` | `0x1578E16E8` |  |
| 943 | `MSVCP140.dll` | `?setg@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXPEAD00@Z` | 1210 | `0x178E16F0` | `0x1578E16F0` |  |
| 944 | `MSVCP140.dll` | `?setp@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXPEAD00@Z` | 1214 | `0x178E16F8` | `0x1578E16F8` |  |
| 945 | `MSVCP140.dll` | `?setp@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXPEAD0@Z` | 1215 | `0x178E1700` | `0x1578E1700` |  |
| 946 | `MSVCP140.dll` | `?setprecision@std@@YA?AU?$_Smanip@_J@1@_J@Z` | 1220 | `0x178E1708` | `0x1578E1708` |  |
| 947 | `MSVCP140.dll` | `?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z` | 1221 | `0x178E1710` | `0x1578E1710` |  |
| 948 | `MSVCP140.dll` | `?setw@std@@YA?AU?$_Smanip@_J@1@_J@Z` | 1230 | `0x178E1718` | `0x1578E1718` |  |
| 949 | `MSVCP140.dll` | `?sgetc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHXZ` | 1231 | `0x178E1720` | `0x1578E1720` |  |
| 950 | `MSVCP140.dll` | `?sgetn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEAD_J@Z` | 1234 | `0x178E1728` | `0x1578E1728` |  |
| 951 | `MSVCP140.dll` | `?showmanyc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JXZ` | 1237 | `0x178E1730` | `0x1578E1730` |  |
| 952 | `MSVCP140.dll` | `?snextc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHXZ` | 1240 | `0x178E1738` | `0x1578E1738` |  |
| 953 | `MSVCP140.dll` | `?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z` | 1246 | `0x178E1740` | `0x1578E1740` |  |
| 954 | `MSVCP140.dll` | `?sync@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ` | 1277 | `0x178E1748` | `0x1578E1748` |  |
| 955 | `MSVCP140.dll` | `?tellg@?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA?AV?$fpos@U_Mbstatet@@@2@XZ` | 1283 | `0x178E1750` | `0x1578E1750` |  |
| 956 | `MSVCP140.dll` | `?tellp@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA?AV?$fpos@U_Mbstatet@@@2@XZ` | 1286 | `0x178E1758` | `0x1578E1758` |  |
| 957 | `MSVCP140.dll` | `?tolower@?$ctype@D@std@@QEBADD@Z` | 1295 | `0x178E1760` | `0x1578E1760` |  |
| 958 | `MSVCP140.dll` | `?tolower@?$ctype@D@std@@QEBAPEBDPEADPEBD@Z` | 1296 | `0x178E1768` | `0x1578E1768` |  |
| 959 | `MSVCP140.dll` | `?uflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ` | 1307 | `0x178E1770` | `0x1578E1770` |  |
| 960 | `MSVCP140.dll` | `?uncaught_exceptions@std@@YAHXZ` | 1311 | `0x178E1778` | `0x1578E1778` |  |
| 961 | `MSVCP140.dll` | `?underflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ` | 1312 | `0x178E1780` | `0x1578E1780` |  |
| 962 | `MSVCP140.dll` | `?unsetf@ios_base@std@@QEAAXH@Z` | 1318 | `0x178E1788` | `0x1578E1788` |  |
| 963 | `MSVCP140.dll` | `?widen@?$basic_ios@DU?$char_traits@D@std@@@std@@QEBADD@Z` | 1332 | `0x178E1790` | `0x1578E1790` |  |
| 964 | `MSVCP140.dll` | `?width@ios_base@std@@QEAA_J_J@Z` | 1341 | `0x178E1798` | `0x1578E1798` |  |
| 965 | `MSVCP140.dll` | `?width@ios_base@std@@QEBA_JXZ` | 1342 | `0x178E17A0` | `0x1578E17A0` |  |
| 966 | `MSVCP140.dll` | `?write@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@PEBD_J@Z` | 1343 | `0x178E17A8` | `0x1578E17A8` |  |
| 967 | `MSVCP140.dll` | `?xsgetn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEAD_J@Z` | 1347 | `0x178E17B0` | `0x1578E17B0` |  |
| 968 | `MSVCP140.dll` | `?xsputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z` | 1350 | `0x178E17B8` | `0x1578E17B8` |  |
| 969 | `MSVCP140.dll` | `_Cnd_broadcast` | 1355 | `0x178E17C0` | `0x1578E17C0` |  |
| 970 | `MSVCP140.dll` | `_Cnd_destroy_in_situ` | 1357 | `0x178E17C8` | `0x1578E17C8` |  |
| 971 | `MSVCP140.dll` | `_Cnd_do_broadcast_at_thread_exit` | 1358 | `0x178E17D0` | `0x1578E17D0` |  |
| 972 | `MSVCP140.dll` | `_Cnd_init_in_situ` | 1360 | `0x178E17D8` | `0x1578E17D8` |  |
| 973 | `MSVCP140.dll` | `_Cnd_timedwait` | 1363 | `0x178E17E0` | `0x1578E17E0` |  |
| 974 | `MSVCP140.dll` | `_Cnd_wait` | 1365 | `0x178E17E8` | `0x1578E17E8` |  |
| 975 | `MSVCP140.dll` | `_Lock_shared_ptr_spin_lock` | 1402 | `0x178E17F0` | `0x1578E17F0` |  |
| 976 | `MSVCP140.dll` | `_Mtx_current_owns` | 1407 | `0x178E17F8` | `0x1578E17F8` |  |
| 977 | `MSVCP140.dll` | `_Mtx_destroy_in_situ` | 1409 | `0x178E1800` | `0x1578E1800` |  |
| 978 | `MSVCP140.dll` | `_Mtx_init_in_situ` | 1412 | `0x178E1808` | `0x1578E1808` |  |
| 979 | `MSVCP140.dll` | `_Mtx_lock` | 1413 | `0x178E1810` | `0x1578E1810` |  |
| 980 | `MSVCP140.dll` | `_Mtx_trylock` | 1416 | `0x178E1818` | `0x1578E1818` |  |
| 981 | `MSVCP140.dll` | `_Mtx_unlock` | 1417 | `0x178E1820` | `0x1578E1820` |  |
| 982 | `MSVCP140.dll` | `_Query_perf_counter` | 1424 | `0x178E1828` | `0x1578E1828` |  |
| 983 | `MSVCP140.dll` | `_Query_perf_frequency` | 1425 | `0x178E1830` | `0x1578E1830` |  |
| 984 | `MSVCP140.dll` | `_Strcoll` | 1448 | `0x178E1838` | `0x1578E1838` |  |
| 985 | `MSVCP140.dll` | `_Strxfrm` | 1449 | `0x178E1840` | `0x1578E1840` |  |
| 986 | `MSVCP140.dll` | `_Thrd_id` | 1460 | `0x178E1848` | `0x1578E1848` |  |
| 987 | `MSVCP140.dll` | `_Thrd_join` | 1461 | `0x178E1850` | `0x1578E1850` |  |
| 988 | `MSVCP140.dll` | `_Thrd_yield` | 1464 | `0x178E1858` | `0x1578E1858` |  |
| 989 | `MSVCP140.dll` | `_Unlock_shared_ptr_spin_lock` | 1472 | `0x178E1860` | `0x1578E1860` |  |
| 990 | `MSVCP140.dll` | `_Xtime_get_ticks` | 1484 | `0x178E1868` | `0x1578E1868` |  |
| 991 | `VERSION.dll` | `GetFileVersionInfoSizeW` | 7 | `0x178E1878` | `0x1578E1878` |  |
| 992 | `tbs.dll` | `Tbsi_GetDeviceInfo` | 7 | `0x178E1888` | `0x1578E1888` |  |
| 993 | `pdh.dll` | `PdhAddEnglishCounterW` | 3 | `0x178E1898` | `0x1578E1898` |  |
| 994 | `pdh.dll` | `PdhCloseQuery` | 13 | `0x178E18A0` | `0x1578E18A0` |  |
| 995 | `pdh.dll` | `PdhCollectQueryData` | 14 | `0x178E18A8` | `0x1578E18A8` |  |
| 996 | `pdh.dll` | `PdhGetFormattedCounterArrayW` | 60 | `0x178E18B0` | `0x1578E18B0` |  |
| 997 | `pdh.dll` | `PdhOpenQueryW` | 80 | `0x178E18B8` | `0x1578E18B8` |  |
| 998 | `UxTheme.dll` | `SetWindowTheme` | 81 | `0x178E18C8` | `0x1578E18C8` |  |
| 999 | `imagehlp.dll` | `ImageEnumerateCertificates` | 21 | `0x178E18D8` | `0x1578E18D8` |  |
| 1000 | `imagehlp.dll` | `ImageGetCertificateData` | 22 | `0x178E18E0` | `0x1578E18E0` |  |
| 1001 | `imagehlp.dll` | `ImageGetCertificateHeader` | 24 | `0x178E18E8` | `0x1578E18E8` |  |
| 1002 | `ncrypt.dll` | `NCryptCreatePersistedKey` | 64 | `0x178E18F8` | `0x1578E18F8` |  |
| 1003 | `ncrypt.dll` | `NCryptDecrypt` | 66 | `0x178E1900` | `0x1578E1900` |  |
| 1004 | `ncrypt.dll` | `NCryptFinalizeKey` | 75 | `0x178E1908` | `0x1578E1908` |  |
| 1005 | `ncrypt.dll` | `NCryptOpenStorageProvider` | 87 | `0x178E1910` | `0x1578E1910` |  |
| 1006 | `ncrypt.dll` | `NCryptSetProperty` | 94 | `0x178E1918` | `0x1578E1918` |  |
| 1007 | `HID.DLL` | `HidD_FreePreparsedData` | 1 | `0x178E1928` | `0x1578E1928` |  |
| 1008 | `HID.DLL` | `HidD_GetAttributes` | 2 | `0x178E1930` | `0x1578E1930` |  |
| 1009 | `HID.DLL` | `HidD_GetFeature` | 4 | `0x178E1938` | `0x1578E1938` |  |
| 1010 | `HID.DLL` | `HidD_GetHidGuid` | 5 | `0x178E1940` | `0x1578E1940` |  |
| 1011 | `HID.DLL` | `HidD_GetManufacturerString` | 8 | `0x178E1948` | `0x1578E1948` |  |
| 1012 | `HID.DLL` | `HidD_GetPreparsedData` | 12 | `0x178E1950` | `0x1578E1950` |  |
| 1013 | `HID.DLL` | `HidD_GetProductString` | 13 | `0x178E1958` | `0x1578E1958` |  |
| 1014 | `HID.DLL` | `HidD_GetSerialNumberString` | 14 | `0x178E1960` | `0x1578E1960` |  |
| 1015 | `HID.DLL` | `HidD_SetFeature` | 17 | `0x178E1968` | `0x1578E1968` |  |
| 1016 | `HID.DLL` | `HidP_GetCaps` | 22 | `0x178E1970` | `0x1578E1970` |  |
| 1017 | `HID.DLL` | `HidP_GetValueCaps` | 33 | `0x178E1978` | `0x1578E1978` |  |
| 1018 | `Secur32.dll` | `AcquireCredentialsHandleA` | 1 | `0x178E1988` | `0x1578E1988` |  |
| 1019 | `Secur32.dll` | `CompleteAuthToken` | 10 | `0x178E1990` | `0x1578E1990` |  |
| 1020 | `Secur32.dll` | `DeleteSecurityContext` | 14 | `0x178E1998` | `0x1578E1998` |  |
| 1021 | `Secur32.dll` | `FreeCredentialsHandle` | 22 | `0x178E19A0` | `0x1578E19A0` |  |
| 1022 | `Secur32.dll` | `InitializeSecurityContextA` | 33 | `0x178E19A8` | `0x1578E19A8` |  |
| 1023 | `VCRUNTIME140.dll` | `_CxxThrowException` | 1 | `0x178E19B8` | `0x1578E19B8` |  |
| 1024 | `VCRUNTIME140.dll` | `__C_specific_handler` | 8 | `0x178E19C0` | `0x1578E19C0` |  |
| 1025 | `VCRUNTIME140.dll` | `__CxxFrameHandler3` | 14 | `0x178E19C8` | `0x1578E19C8` |  |
| 1026 | `VCRUNTIME140.dll` | `__RTDynamicCast` | 24 | `0x178E19D0` | `0x1578E19D0` |  |
| 1027 | `VCRUNTIME140.dll` | `__RTtypeid` | 25 | `0x178E19D8` | `0x1578E19D8` |  |
| 1028 | `VCRUNTIME140.dll` | `__current_exception` | 27 | `0x178E19E0` | `0x1578E19E0` |  |
| 1029 | `VCRUNTIME140.dll` | `__current_exception_context` | 28 | `0x178E19E8` | `0x1578E19E8` |  |
| 1030 | `VCRUNTIME140.dll` | `__intrinsic_setjmp` | 29 | `0x178E19F0` | `0x1578E19F0` |  |
| 1031 | `VCRUNTIME140.dll` | `__std_exception_copy` | 33 | `0x178E19F8` | `0x1578E19F8` |  |
| 1032 | `VCRUNTIME140.dll` | `__std_exception_destroy` | 34 | `0x178E1A00` | `0x1578E1A00` |  |
| 1033 | `VCRUNTIME140.dll` | `__std_terminate` | 35 | `0x178E1A08` | `0x1578E1A08` |  |
| 1034 | `VCRUNTIME140.dll` | `__std_type_info_compare` | 36 | `0x178E1A10` | `0x1578E1A10` |  |
| 1035 | `VCRUNTIME140.dll` | `__std_type_info_name` | 39 | `0x178E1A18` | `0x1578E1A18` |  |
| 1036 | `VCRUNTIME140.dll` | `_purecall` | 54 | `0x178E1A20` | `0x1578E1A20` |  |
| 1037 | `VCRUNTIME140.dll` | `_set_purecall_handler` | 55 | `0x178E1A28` | `0x1578E1A28` |  |
| 1038 | `VCRUNTIME140.dll` | `longjmp` | 57 | `0x178E1A30` | `0x1578E1A30` |  |
| 1039 | `VCRUNTIME140.dll` | `memchr` | 58 | `0x178E1A38` | `0x1578E1A38` |  |
| 1040 | `VCRUNTIME140.dll` | `memcmp` | 59 | `0x178E1A40` | `0x1578E1A40` |  |
| 1041 | `VCRUNTIME140.dll` | `memcpy` | 60 | `0x178E1A48` | `0x1578E1A48` |  |
| 1042 | `VCRUNTIME140.dll` | `memmove` | 61 | `0x178E1A50` | `0x1578E1A50` |  |
| 1043 | `VCRUNTIME140.dll` | `memset` | 62 | `0x178E1A58` | `0x1578E1A58` |  |
| 1044 | `VCRUNTIME140.dll` | `strchr` | 64 | `0x178E1A60` | `0x1578E1A60` |  |
| 1045 | `VCRUNTIME140.dll` | `strrchr` | 65 | `0x178E1A68` | `0x1578E1A68` |  |
| 1046 | `VCRUNTIME140.dll` | `strstr` | 66 | `0x178E1A70` | `0x1578E1A70` |  |
| 1047 | `VCRUNTIME140.dll` | `wcschr` | 68 | `0x178E1A78` | `0x1578E1A78` |  |
| 1048 | `VCRUNTIME140.dll` | `wcsrchr` | 69 | `0x178E1A80` | `0x1578E1A80` |  |
| 1049 | `VCRUNTIME140.dll` | `wcsstr` | 70 | `0x178E1A88` | `0x1578E1A88` |  |
| 1050 | `VCRUNTIME140_1.dll` | `__CxxFrameHandler4` | 0 | `0x178E1A98` | `0x1578E1A98` |  |
| 1051 | `api-ms-win-crt-stdio-l1-1-0.dll` | `__acrt_iob_func` | 0 | `0x178E1AA8` | `0x1578E1AA8` |  |
| 1052 | `api-ms-win-crt-stdio-l1-1-0.dll` | `__p__commode` | 1 | `0x178E1AB0` | `0x1578E1AB0` |  |
| 1053 | `api-ms-win-crt-stdio-l1-1-0.dll` | `__stdio_common_vfprintf` | 3 | `0x178E1AB8` | `0x1578E1AB8` |  |
| 1054 | `api-ms-win-crt-stdio-l1-1-0.dll` | `__stdio_common_vfprintf_s` | 5 | `0x178E1AC0` | `0x1578E1AC0` |  |
| 1055 | `api-ms-win-crt-stdio-l1-1-0.dll` | `__stdio_common_vfwprintf` | 7 | `0x178E1AC8` | `0x1578E1AC8` |  |
| 1056 | `api-ms-win-crt-stdio-l1-1-0.dll` | `__stdio_common_vfwprintf_s` | 9 | `0x178E1AD0` | `0x1578E1AD0` |  |
| 1057 | `api-ms-win-crt-stdio-l1-1-0.dll` | `__stdio_common_vsnprintf_s` | 11 | `0x178E1AD8` | `0x1578E1AD8` |  |
| 1058 | `api-ms-win-crt-stdio-l1-1-0.dll` | `__stdio_common_vsprintf` | 13 | `0x178E1AE0` | `0x1578E1AE0` |  |
| 1059 | `api-ms-win-crt-stdio-l1-1-0.dll` | `__stdio_common_vsprintf_s` | 15 | `0x178E1AE8` | `0x1578E1AE8` |  |
| 1060 | `api-ms-win-crt-stdio-l1-1-0.dll` | `__stdio_common_vsscanf` | 16 | `0x178E1AF0` | `0x1578E1AF0` |  |
| 1061 | `api-ms-win-crt-stdio-l1-1-0.dll` | `__stdio_common_vswprintf` | 17 | `0x178E1AF8` | `0x1578E1AF8` |  |
| 1062 | `api-ms-win-crt-stdio-l1-1-0.dll` | `__stdio_common_vswprintf_s` | 19 | `0x178E1B00` | `0x1578E1B00` |  |
| 1063 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_close` | 23 | `0x178E1B08` | `0x1578E1B08` |  |
| 1064 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_fileno` | 38 | `0x178E1B10` | `0x1578E1B10` |  |
| 1065 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_fseeki64` | 47 | `0x178E1B18` | `0x1578E1B18` |  |
| 1066 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_ftelli64` | 51 | `0x178E1B20` | `0x1578E1B20` |  |
| 1067 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_get_stream_buffer_pointers` | 57 | `0x178E1B28` | `0x1578E1B28` |  |
| 1068 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_getcwd` | 59 | `0x178E1B30` | `0x1578E1B30` |  |
| 1069 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_isatty` | 66 | `0x178E1B38` | `0x1578E1B38` |  |
| 1070 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_lseeki64` | 70 | `0x178E1B40` | `0x1578E1B40` |  |
| 1071 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_open` | 73 | `0x178E1B48` | `0x1578E1B48` |  |
| 1072 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_read` | 82 | `0x178E1B50` | `0x1578E1B50` |  |
| 1073 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_set_fmode` | 84 | `0x178E1B58` | `0x1578E1B58` |  |
| 1074 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_setmode` | 87 | `0x178E1B60` | `0x1578E1B60` |  |
| 1075 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_wfopen` | 98 | `0x178E1B68` | `0x1578E1B68` |  |
| 1076 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_wfopen_s` | 99 | `0x178E1B70` | `0x1578E1B70` |  |
| 1077 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_wfsopen` | 102 | `0x178E1B78` | `0x1578E1B78` |  |
| 1078 | `api-ms-win-crt-stdio-l1-1-0.dll` | `_write` | 107 | `0x178E1B80` | `0x1578E1B80` |  |
| 1079 | `api-ms-win-crt-stdio-l1-1-0.dll` | `fclose` | 116 | `0x178E1B88` | `0x1578E1B88` |  |
| 1080 | `api-ms-win-crt-stdio-l1-1-0.dll` | `feof` | 117 | `0x178E1B90` | `0x1578E1B90` |  |
| 1081 | `api-ms-win-crt-stdio-l1-1-0.dll` | `ferror` | 118 | `0x178E1B98` | `0x1578E1B98` |  |
| 1082 | `api-ms-win-crt-stdio-l1-1-0.dll` | `fflush` | 119 | `0x178E1BA0` | `0x1578E1BA0` |  |
| 1083 | `api-ms-win-crt-stdio-l1-1-0.dll` | `fgetc` | 120 | `0x178E1BA8` | `0x1578E1BA8` |  |
| 1084 | `api-ms-win-crt-stdio-l1-1-0.dll` | `fgetpos` | 121 | `0x178E1BB0` | `0x1578E1BB0` |  |
| 1085 | `api-ms-win-crt-stdio-l1-1-0.dll` | `fgets` | 122 | `0x178E1BB8` | `0x1578E1BB8` |  |
| 1086 | `api-ms-win-crt-stdio-l1-1-0.dll` | `fopen` | 125 | `0x178E1BC0` | `0x1578E1BC0` |  |
| 1087 | `api-ms-win-crt-stdio-l1-1-0.dll` | `fopen_s` | 126 | `0x178E1BC8` | `0x1578E1BC8` |  |
| 1088 | `api-ms-win-crt-stdio-l1-1-0.dll` | `fputc` | 127 | `0x178E1BD0` | `0x1578E1BD0` |  |
| 1089 | `api-ms-win-crt-stdio-l1-1-0.dll` | `fputs` | 128 | `0x178E1BD8` | `0x1578E1BD8` |  |
| 1090 | `api-ms-win-crt-stdio-l1-1-0.dll` | `fread` | 131 | `0x178E1BE0` | `0x1578E1BE0` |  |
| 1091 | `api-ms-win-crt-stdio-l1-1-0.dll` | `fseek` | 135 | `0x178E1BE8` | `0x1578E1BE8` |  |
| 1092 | `api-ms-win-crt-stdio-l1-1-0.dll` | `fsetpos` | 136 | `0x178E1BF0` | `0x1578E1BF0` |  |
| 1093 | `api-ms-win-crt-stdio-l1-1-0.dll` | `ftell` | 137 | `0x178E1BF8` | `0x1578E1BF8` |  |
| 1094 | `api-ms-win-crt-stdio-l1-1-0.dll` | `fwrite` | 138 | `0x178E1C00` | `0x1578E1C00` |  |
| 1095 | `api-ms-win-crt-stdio-l1-1-0.dll` | `puts` | 147 | `0x178E1C08` | `0x1578E1C08` |  |
| 1096 | `api-ms-win-crt-stdio-l1-1-0.dll` | `setvbuf` | 152 | `0x178E1C10` | `0x1578E1C10` |  |
| 1097 | `api-ms-win-crt-stdio-l1-1-0.dll` | `ungetc` | 157 | `0x178E1C18` | `0x1578E1C18` |  |
| 1098 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_Exit` | 0 | `0x178E1C28` | `0x1578E1C28` |  |
| 1099 | `api-ms-win-crt-runtime-l1-1-0.dll` | `__sys_errlist` | 12 | `0x178E1C30` | `0x1578E1C30` |  |
| 1100 | `api-ms-win-crt-runtime-l1-1-0.dll` | `__sys_nerr` | 13 | `0x178E1C38` | `0x1578E1C38` |  |
| 1101 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_beginthread` | 19 | `0x178E1C40` | `0x1578E1C40` |  |
| 1102 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_beginthreadex` | 20 | `0x178E1C48` | `0x1578E1C48` |  |
| 1103 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_c_exit` | 21 | `0x178E1C50` | `0x1578E1C50` |  |
| 1104 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_cexit` | 22 | `0x178E1C58` | `0x1578E1C58` |  |
| 1105 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_configure_narrow_argv` | 24 | `0x178E1C60` | `0x1578E1C60` |  |
| 1106 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_crt_atexit` | 30 | `0x178E1C68` | `0x1578E1C68` |  |
| 1107 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_endthread` | 31 | `0x178E1C70` | `0x1578E1C70` |  |
| 1108 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_endthreadex` | 32 | `0x178E1C78` | `0x1578E1C78` |  |
| 1109 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_errno` | 33 | `0x178E1C80` | `0x1578E1C80` |  |
| 1110 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_exit` | 35 | `0x178E1C88` | `0x1578E1C88` |  |
| 1111 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_get_narrow_winmain_command_line` | 43 | `0x178E1C90` | `0x1578E1C90` |  |
| 1112 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_getpid` | 50 | `0x178E1C98` | `0x1578E1C98` |  |
| 1113 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_initialize_narrow_environment` | 51 | `0x178E1CA0` | `0x1578E1CA0` |  |
| 1114 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_initialize_onexit_table` | 52 | `0x178E1CA8` | `0x1578E1CA8` |  |
| 1115 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_initterm` | 54 | `0x178E1CB0` | `0x1578E1CB0` |  |
| 1116 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_initterm_e` | 55 | `0x178E1CB8` | `0x1578E1CB8` |  |
| 1117 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_invalid_parameter_noinfo` | 56 | `0x178E1CC0` | `0x1578E1CC0` |  |
| 1118 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_invalid_parameter_noinfo_noreturn` | 57 | `0x178E1CC8` | `0x1578E1CC8` |  |
| 1119 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_invoke_watson` | 58 | `0x178E1CD0` | `0x1578E1CD0` |  |
| 1120 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_register_onexit_function` | 60 | `0x178E1CD8` | `0x1578E1CD8` |  |
| 1121 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_register_thread_local_exe_atexit_callback` | 61 | `0x178E1CE0` | `0x1578E1CE0` |  |
| 1122 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_seh_filter_exe` | 64 | `0x178E1CE8` | `0x1578E1CE8` |  |
| 1123 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_set_app_type` | 66 | `0x178E1CF0` | `0x1578E1CF0` |  |
| 1124 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_set_invalid_parameter_handler` | 71 | `0x178E1CF8` | `0x1578E1CF8` |  |
| 1125 | `api-ms-win-crt-runtime-l1-1-0.dll` | `_wassert` | 79 | `0x178E1D00` | `0x1578E1D00` |  |
| 1126 | `api-ms-win-crt-runtime-l1-1-0.dll` | `abort` | 84 | `0x178E1D08` | `0x1578E1D08` |  |
| 1127 | `api-ms-win-crt-runtime-l1-1-0.dll` | `exit` | 85 | `0x178E1D10` | `0x1578E1D10` |  |
| 1128 | `api-ms-win-crt-runtime-l1-1-0.dll` | `raise` | 97 | `0x178E1D18` | `0x1578E1D18` |  |
| 1129 | `api-ms-win-crt-runtime-l1-1-0.dll` | `signal` | 99 | `0x178E1D20` | `0x1578E1D20` |  |
| 1130 | `api-ms-win-crt-runtime-l1-1-0.dll` | `strerror` | 100 | `0x178E1D28` | `0x1578E1D28` |  |
| 1131 | `api-ms-win-crt-runtime-l1-1-0.dll` | `strerror_s` | 101 | `0x178E1D30` | `0x1578E1D30` |  |
| 1132 | `api-ms-win-crt-runtime-l1-1-0.dll` | `terminate` | 103 | `0x178E1D38` | `0x1578E1D38` |  |
| 1133 | `api-ms-win-crt-time-l1-1-0.dll` | `__daylight` | 8 | `0x178E1D48` | `0x1578E1D48` |  |
| 1134 | `api-ms-win-crt-time-l1-1-0.dll` | `__dstbias` | 9 | `0x178E1D50` | `0x1578E1D50` |  |
| 1135 | `api-ms-win-crt-time-l1-1-0.dll` | `__timezone` | 10 | `0x178E1D58` | `0x1578E1D58` |  |
| 1136 | `api-ms-win-crt-time-l1-1-0.dll` | `__tzname` | 11 | `0x178E1D60` | `0x1578E1D60` |  |
| 1137 | `api-ms-win-crt-time-l1-1-0.dll` | `_ftime64` | 20 | `0x178E1D68` | `0x1578E1D68` |  |
| 1138 | `api-ms-win-crt-time-l1-1-0.dll` | `_ftime64_s` | 21 | `0x178E1D70` | `0x1578E1D70` |  |
| 1139 | `api-ms-win-crt-time-l1-1-0.dll` | `_get_dstbias` | 25 | `0x178E1D78` | `0x1578E1D78` |  |
| 1140 | `api-ms-win-crt-time-l1-1-0.dll` | `_get_timezone` | 26 | `0x178E1D80` | `0x1578E1D80` |  |
| 1141 | `api-ms-win-crt-time-l1-1-0.dll` | `_gmtime64` | 31 | `0x178E1D88` | `0x1578E1D88` |  |
| 1142 | `api-ms-win-crt-time-l1-1-0.dll` | `_gmtime64_s` | 32 | `0x178E1D90` | `0x1578E1D90` |  |
| 1143 | `api-ms-win-crt-time-l1-1-0.dll` | `_localtime64` | 35 | `0x178E1D98` | `0x1578E1D98` |  |
| 1144 | `api-ms-win-crt-time-l1-1-0.dll` | `_localtime64_s` | 36 | `0x178E1DA0` | `0x1578E1DA0` |  |
| 1145 | `api-ms-win-crt-time-l1-1-0.dll` | `_mktime64` | 40 | `0x178E1DA8` | `0x1578E1DA8` |  |
| 1146 | `api-ms-win-crt-time-l1-1-0.dll` | `_time64` | 48 | `0x178E1DB0` | `0x1578E1DB0` |  |
| 1147 | `api-ms-win-crt-time-l1-1-0.dll` | `_tzset` | 51 | `0x178E1DB8` | `0x1578E1DB8` |  |
| 1148 | `api-ms-win-crt-time-l1-1-0.dll` | `clock` | 69 | `0x178E1DC0` | `0x1578E1DC0` |  |
| 1149 | `api-ms-win-crt-time-l1-1-0.dll` | `strftime` | 70 | `0x178E1DC8` | `0x1578E1DC8` |  |
| 1150 | `api-ms-win-crt-environment-l1-1-0.dll` | `__p__wenviron` | 1 | `0x178E1DD8` | `0x1578E1DD8` |  |
| 1151 | `api-ms-win-crt-environment-l1-1-0.dll` | `_dupenv_s` | 2 | `0x178E1DE0` | `0x1578E1DE0` |  |
| 1152 | `api-ms-win-crt-environment-l1-1-0.dll` | `_putenv_s` | 4 | `0x178E1DE8` | `0x1578E1DE8` |  |
| 1153 | `api-ms-win-crt-environment-l1-1-0.dll` | `_wgetenv_s` | 11 | `0x178E1DF0` | `0x1578E1DF0` |  |
| 1154 | `api-ms-win-crt-environment-l1-1-0.dll` | `getenv` | 16 | `0x178E1DF8` | `0x1578E1DF8` |  |
| 1155 | `api-ms-win-crt-environment-l1-1-0.dll` | `getenv_s` | 17 | `0x178E1E00` | `0x1578E1E00` |  |
| 1156 | `api-ms-win-crt-heap-l1-1-0.dll` | `_aligned_free` | 0 | `0x178E1E10` | `0x1578E1E10` |  |
| 1157 | `api-ms-win-crt-heap-l1-1-0.dll` | `_aligned_malloc` | 1 | `0x178E1E18` | `0x1578E1E18` |  |
| 1158 | `api-ms-win-crt-heap-l1-1-0.dll` | `_aligned_realloc` | 6 | `0x178E1E20` | `0x1578E1E20` |  |
| 1159 | `api-ms-win-crt-heap-l1-1-0.dll` | `_get_heap_handle` | 12 | `0x178E1E28` | `0x1578E1E28` |  |
| 1160 | `api-ms-win-crt-heap-l1-1-0.dll` | `_heapchk` | 13 | `0x178E1E30` | `0x1578E1E30` |  |
| 1161 | `api-ms-win-crt-heap-l1-1-0.dll` | `_msize` | 17 | `0x178E1E38` | `0x1578E1E38` |  |
| 1162 | `api-ms-win-crt-heap-l1-1-0.dll` | `_set_new_mode` | 22 | `0x178E1E40` | `0x1578E1E40` |  |
| 1163 | `api-ms-win-crt-heap-l1-1-0.dll` | `calloc` | 23 | `0x178E1E48` | `0x1578E1E48` |  |
| 1164 | `api-ms-win-crt-heap-l1-1-0.dll` | `free` | 24 | `0x178E1E50` | `0x1578E1E50` |  |
| 1165 | `api-ms-win-crt-heap-l1-1-0.dll` | `malloc` | 25 | `0x178E1E58` | `0x1578E1E58` |  |
| 1166 | `api-ms-win-crt-heap-l1-1-0.dll` | `realloc` | 26 | `0x178E1E60` | `0x1578E1E60` |  |
| 1167 | `api-ms-win-crt-locale-l1-1-0.dll` | `_configthreadlocale` | 8 | `0x178E1E70` | `0x1578E1E70` |  |
| 1168 | `api-ms-win-crt-locale-l1-1-0.dll` | `_create_locale` | 9 | `0x178E1E78` | `0x1578E1E78` |  |
| 1169 | `api-ms-win-crt-locale-l1-1-0.dll` | `_free_locale` | 10 | `0x178E1E80` | `0x1578E1E80` |  |
| 1170 | `api-ms-win-crt-locale-l1-1-0.dll` | `localeconv` | 18 | `0x178E1E88` | `0x1578E1E88` |  |
| 1171 | `api-ms-win-crt-locale-l1-1-0.dll` | `setlocale` | 19 | `0x178E1E90` | `0x1578E1E90` |  |
| 1172 | `api-ms-win-crt-conio-l1-1-0.dll` | `_cputs` | 12 | `0x178E1EA0` | `0x1578E1EA0` |  |
| 1173 | `api-ms-win-crt-math-l1-1-0.dll` | `__setusermatherr` | 9 | `0x178E1EB0` | `0x1578E1EB0` |  |
| 1174 | `api-ms-win-crt-math-l1-1-0.dll` | `_dclass` | 16 | `0x178E1EB8` | `0x1578E1EB8` |  |
| 1175 | `api-ms-win-crt-math-l1-1-0.dll` | `_dsign` | 23 | `0x178E1EC0` | `0x1578E1EC0` |  |
| 1176 | `api-ms-win-crt-math-l1-1-0.dll` | `_fdclass` | 29 | `0x178E1EC8` | `0x1578E1EC8` |  |
| 1177 | `api-ms-win-crt-math-l1-1-0.dll` | `_fdopen` | 33 | `0x178E1ED0` | `0x1578E1ED0` |  |
| 1178 | `api-ms-win-crt-math-l1-1-0.dll` | `_fdsign` | 37 | `0x178E1ED8` | `0x1578E1ED8` |  |
| 1179 | `api-ms-win-crt-math-l1-1-0.dll` | `_finite` | 41 | `0x178E1EE0` | `0x1578E1EE0` |  |
| 1180 | `api-ms-win-crt-math-l1-1-0.dll` | `_isnan` | 48 | `0x178E1EE8` | `0x1578E1EE8` |  |
| 1181 | `api-ms-win-crt-math-l1-1-0.dll` | `_ldtest` | 62 | `0x178E1EF0` | `0x1578E1EF0` |  |
| 1182 | `api-ms-win-crt-math-l1-1-0.dll` | `acos` | 74 | `0x178E1EF8` | `0x1578E1EF8` |  |
| 1183 | `api-ms-win-crt-math-l1-1-0.dll` | `acosf` | 75 | `0x178E1F00` | `0x1578E1F00` |  |
| 1184 | `api-ms-win-crt-math-l1-1-0.dll` | `acosh` | 76 | `0x178E1F08` | `0x1578E1F08` |  |
| 1185 | `api-ms-win-crt-math-l1-1-0.dll` | `asin` | 79 | `0x178E1F10` | `0x1578E1F10` |  |
| 1186 | `api-ms-win-crt-math-l1-1-0.dll` | `asinf` | 80 | `0x178E1F18` | `0x1578E1F18` |  |
| 1187 | `api-ms-win-crt-math-l1-1-0.dll` | `asinh` | 81 | `0x178E1F20` | `0x1578E1F20` |  |
| 1188 | `api-ms-win-crt-math-l1-1-0.dll` | `atan` | 84 | `0x178E1F28` | `0x1578E1F28` |  |
| 1189 | `api-ms-win-crt-math-l1-1-0.dll` | `atan2` | 85 | `0x178E1F30` | `0x1578E1F30` |  |
| 1190 | `api-ms-win-crt-math-l1-1-0.dll` | `atan2f` | 86 | `0x178E1F38` | `0x1578E1F38` |  |
| 1191 | `api-ms-win-crt-math-l1-1-0.dll` | `atanf` | 87 | `0x178E1F40` | `0x1578E1F40` |  |
| 1192 | `api-ms-win-crt-math-l1-1-0.dll` | `atanh` | 88 | `0x178E1F48` | `0x1578E1F48` |  |
| 1193 | `api-ms-win-crt-math-l1-1-0.dll` | `cbrt` | 115 | `0x178E1F50` | `0x1578E1F50` |  |
| 1194 | `api-ms-win-crt-math-l1-1-0.dll` | `ceil` | 124 | `0x178E1F58` | `0x1578E1F58` |  |
| 1195 | `api-ms-win-crt-math-l1-1-0.dll` | `ceilf` | 125 | `0x178E1F60` | `0x1578E1F60` |  |
| 1196 | `api-ms-win-crt-math-l1-1-0.dll` | `copysign` | 141 | `0x178E1F68` | `0x1578E1F68` |  |
| 1197 | `api-ms-win-crt-math-l1-1-0.dll` | `copysignf` | 142 | `0x178E1F70` | `0x1578E1F70` |  |
| 1198 | `api-ms-win-crt-math-l1-1-0.dll` | `cos` | 144 | `0x178E1F78` | `0x1578E1F78` |  |
| 1199 | `api-ms-win-crt-math-l1-1-0.dll` | `cosf` | 145 | `0x178E1F80` | `0x1578E1F80` |  |
| 1200 | `api-ms-win-crt-math-l1-1-0.dll` | `cosh` | 146 | `0x178E1F88` | `0x1578E1F88` |  |
| 1201 | `api-ms-win-crt-math-l1-1-0.dll` | `exp` | 178 | `0x178E1F90` | `0x1578E1F90` |  |
| 1202 | `api-ms-win-crt-math-l1-1-0.dll` | `exp2` | 179 | `0x178E1F98` | `0x1578E1F98` |  |
| 1203 | `api-ms-win-crt-math-l1-1-0.dll` | `exp2f` | 180 | `0x178E1FA0` | `0x1578E1FA0` |  |
| 1204 | `api-ms-win-crt-math-l1-1-0.dll` | `expf` | 182 | `0x178E1FA8` | `0x1578E1FA8` |  |
| 1205 | `api-ms-win-crt-math-l1-1-0.dll` | `expm1` | 183 | `0x178E1FB0` | `0x1578E1FB0` |  |
| 1206 | `api-ms-win-crt-math-l1-1-0.dll` | `floor` | 190 | `0x178E1FB8` | `0x1578E1FB8` |  |
| 1207 | `api-ms-win-crt-math-l1-1-0.dll` | `floorf` | 191 | `0x178E1FC0` | `0x1578E1FC0` |  |
| 1208 | `api-ms-win-crt-math-l1-1-0.dll` | `fmod` | 201 | `0x178E1FC8` | `0x1578E1FC8` |  |
| 1209 | `api-ms-win-crt-math-l1-1-0.dll` | `fmodf` | 202 | `0x178E1FD0` | `0x1578E1FD0` |  |
| 1210 | `api-ms-win-crt-math-l1-1-0.dll` | `frexp` | 203 | `0x178E1FD8` | `0x1578E1FD8` |  |
| 1211 | `api-ms-win-crt-math-l1-1-0.dll` | `hypot` | 204 | `0x178E1FE0` | `0x1578E1FE0` |  |
| 1212 | `api-ms-win-crt-math-l1-1-0.dll` | `ldexp` | 208 | `0x178E1FE8` | `0x1578E1FE8` |  |
| 1213 | `api-ms-win-crt-math-l1-1-0.dll` | `llrint` | 212 | `0x178E1FF0` | `0x1578E1FF0` |  |
| 1214 | `api-ms-win-crt-math-l1-1-0.dll` | `llround` | 215 | `0x178E1FF8` | `0x1578E1FF8` |  |
| 1215 | `api-ms-win-crt-math-l1-1-0.dll` | `log` | 218 | `0x178E2000` | `0x1578E2000` |  |
| 1216 | `api-ms-win-crt-math-l1-1-0.dll` | `log10` | 219 | `0x178E2008` | `0x1578E2008` |  |
| 1217 | `api-ms-win-crt-math-l1-1-0.dll` | `log10f` | 220 | `0x178E2010` | `0x1578E2010` |  |
| 1218 | `api-ms-win-crt-math-l1-1-0.dll` | `log2` | 224 | `0x178E2018` | `0x1578E2018` |  |
| 1219 | `api-ms-win-crt-math-l1-1-0.dll` | `log2f` | 225 | `0x178E2020` | `0x1578E2020` |  |
| 1220 | `api-ms-win-crt-math-l1-1-0.dll` | `logbf` | 228 | `0x178E2028` | `0x1578E2028` |  |
| 1221 | `api-ms-win-crt-math-l1-1-0.dll` | `logf` | 230 | `0x178E2030` | `0x1578E2030` |  |
| 1222 | `api-ms-win-crt-math-l1-1-0.dll` | `lrint` | 231 | `0x178E2038` | `0x1578E2038` |  |
| 1223 | `api-ms-win-crt-math-l1-1-0.dll` | `lrintf` | 232 | `0x178E2040` | `0x1578E2040` |  |
| 1224 | `api-ms-win-crt-math-l1-1-0.dll` | `lround` | 234 | `0x178E2048` | `0x1578E2048` |  |
| 1225 | `api-ms-win-crt-math-l1-1-0.dll` | `lroundf` | 235 | `0x178E2050` | `0x1578E2050` |  |
| 1226 | `api-ms-win-crt-math-l1-1-0.dll` | `modf` | 237 | `0x178E2058` | `0x1578E2058` |  |
| 1227 | `api-ms-win-crt-math-l1-1-0.dll` | `modff` | 238 | `0x178E2060` | `0x1578E2060` |  |
| 1228 | `api-ms-win-crt-math-l1-1-0.dll` | `nan` | 239 | `0x178E2068` | `0x1578E2068` |  |
| 1229 | `api-ms-win-crt-math-l1-1-0.dll` | `nanf` | 240 | `0x178E2070` | `0x1578E2070` |  |
| 1230 | `api-ms-win-crt-math-l1-1-0.dll` | `nextafter` | 245 | `0x178E2078` | `0x1578E2078` |  |
| 1231 | `api-ms-win-crt-math-l1-1-0.dll` | `nextafterf` | 246 | `0x178E2080` | `0x1578E2080` |  |
| 1232 | `api-ms-win-crt-math-l1-1-0.dll` | `pow` | 254 | `0x178E2088` | `0x1578E2088` |  |
| 1233 | `api-ms-win-crt-math-l1-1-0.dll` | `powf` | 255 | `0x178E2090` | `0x1578E2090` |  |
| 1234 | `api-ms-win-crt-math-l1-1-0.dll` | `round` | 265 | `0x178E2098` | `0x1578E2098` |  |
| 1235 | `api-ms-win-crt-math-l1-1-0.dll` | `roundf` | 266 | `0x178E20A0` | `0x1578E20A0` |  |
| 1236 | `api-ms-win-crt-math-l1-1-0.dll` | `sin` | 274 | `0x178E20A8` | `0x1578E20A8` |  |
| 1237 | `api-ms-win-crt-math-l1-1-0.dll` | `sinf` | 275 | `0x178E20B0` | `0x1578E20B0` |  |
| 1238 | `api-ms-win-crt-math-l1-1-0.dll` | `sinh` | 276 | `0x178E20B8` | `0x1578E20B8` |  |
| 1239 | `api-ms-win-crt-math-l1-1-0.dll` | `sinhf` | 277 | `0x178E20C0` | `0x1578E20C0` |  |
| 1240 | `api-ms-win-crt-math-l1-1-0.dll` | `sqrt` | 278 | `0x178E20C8` | `0x1578E20C8` |  |
| 1241 | `api-ms-win-crt-math-l1-1-0.dll` | `sqrtf` | 279 | `0x178E20D0` | `0x1578E20D0` |  |
| 1242 | `api-ms-win-crt-math-l1-1-0.dll` | `tan` | 280 | `0x178E20D8` | `0x1578E20D8` |  |
| 1243 | `api-ms-win-crt-math-l1-1-0.dll` | `tanf` | 281 | `0x178E20E0` | `0x1578E20E0` |  |
| 1244 | `api-ms-win-crt-math-l1-1-0.dll` | `tanh` | 282 | `0x178E20E8` | `0x1578E20E8` |  |
| 1245 | `api-ms-win-crt-math-l1-1-0.dll` | `tanhf` | 283 | `0x178E20F0` | `0x1578E20F0` |  |
| 1246 | `api-ms-win-crt-filesystem-l1-1-0.dll` | `_fstat64` | 16 | `0x178E2100` | `0x1578E2100` |  |
| 1247 | `api-ms-win-crt-filesystem-l1-1-0.dll` | `_fullpath` | 18 | `0x178E2108` | `0x1578E2108` |  |
| 1248 | `api-ms-win-crt-filesystem-l1-1-0.dll` | `_lock_file` | 22 | `0x178E2110` | `0x1578E2110` |  |
| 1249 | `api-ms-win-crt-filesystem-l1-1-0.dll` | `_stat32i64` | 30 | `0x178E2118` | `0x1578E2118` |  |
| 1250 | `api-ms-win-crt-filesystem-l1-1-0.dll` | `_stat64` | 31 | `0x178E2120` | `0x1578E2120` |  |
| 1251 | `api-ms-win-crt-filesystem-l1-1-0.dll` | `_stat64i32` | 32 | `0x178E2128` | `0x1578E2128` |  |
| 1252 | `api-ms-win-crt-filesystem-l1-1-0.dll` | `_unlink` | 35 | `0x178E2130` | `0x1578E2130` |  |
| 1253 | `api-ms-win-crt-filesystem-l1-1-0.dll` | `_unlock_file` | 36 | `0x178E2138` | `0x1578E2138` |  |
| 1254 | `api-ms-win-crt-filesystem-l1-1-0.dll` | `_waccess` | 37 | `0x178E2140` | `0x1578E2140` |  |
| 1255 | `api-ms-win-crt-filesystem-l1-1-0.dll` | `_wstat64i32` | 61 | `0x178E2148` | `0x1578E2148` |  |
| 1256 | `api-ms-win-crt-filesystem-l1-1-0.dll` | `rename` | 64 | `0x178E2150` | `0x1578E2150` |  |
| 1257 | `api-ms-win-crt-multibyte-l1-1-0.dll` | `_mbsnbcmp` | 123 | `0x178E2160` | `0x1578E2160` |  |
| 1258 | `api-ms-win-crt-string-l1-1-0.dll` | `_strdup` | 41 | `0x178E2170` | `0x1578E2170` |  |
| 1259 | `api-ms-win-crt-string-l1-1-0.dll` | `_stricmp` | 42 | `0x178E2178` | `0x1578E2178` |  |
| 1260 | `api-ms-win-crt-string-l1-1-0.dll` | `_strnicmp` | 52 | `0x178E2180` | `0x1578E2180` |  |
| 1261 | `api-ms-win-crt-string-l1-1-0.dll` | `_wcsdup` | 73 | `0x178E2188` | `0x1578E2188` |  |
| 1262 | `api-ms-win-crt-string-l1-1-0.dll` | `_wcsicmp` | 74 | `0x178E2190` | `0x1578E2190` |  |
| 1263 | `api-ms-win-crt-string-l1-1-0.dll` | `_wcsnicmp` | 84 | `0x178E2198` | `0x1578E2198` |  |
| 1264 | `api-ms-win-crt-string-l1-1-0.dll` | `isalnum` | 100 | `0x178E21A0` | `0x1578E21A0` |  |
| 1265 | `api-ms-win-crt-string-l1-1-0.dll` | `isalpha` | 101 | `0x178E21A8` | `0x1578E21A8` |  |
| 1266 | `api-ms-win-crt-string-l1-1-0.dll` | `isdigit` | 104 | `0x178E21B0` | `0x1578E21B0` |  |
| 1267 | `api-ms-win-crt-string-l1-1-0.dll` | `islower` | 107 | `0x178E21B8` | `0x1578E21B8` |  |
| 1268 | `api-ms-win-crt-string-l1-1-0.dll` | `isprint` | 108 | `0x178E21C0` | `0x1578E21C0` |  |
| 1269 | `api-ms-win-crt-string-l1-1-0.dll` | `isspace` | 110 | `0x178E21C8` | `0x1578E21C8` |  |
| 1270 | `api-ms-win-crt-string-l1-1-0.dll` | `isupper` | 111 | `0x178E21D0` | `0x1578E21D0` |  |
| 1271 | `api-ms-win-crt-string-l1-1-0.dll` | `iswalnum` | 112 | `0x178E21D8` | `0x1578E21D8` |  |
| 1272 | `api-ms-win-crt-string-l1-1-0.dll` | `iswalpha` | 113 | `0x178E21E0` | `0x1578E21E0` |  |
| 1273 | `api-ms-win-crt-string-l1-1-0.dll` | `iswcntrl` | 116 | `0x178E21E8` | `0x1578E21E8` |  |
| 1274 | `api-ms-win-crt-string-l1-1-0.dll` | `iswdigit` | 118 | `0x178E21F0` | `0x1578E21F0` |  |
| 1275 | `api-ms-win-crt-string-l1-1-0.dll` | `iswlower` | 120 | `0x178E21F8` | `0x1578E21F8` |  |
| 1276 | `api-ms-win-crt-string-l1-1-0.dll` | `iswprint` | 121 | `0x178E2200` | `0x1578E2200` |  |
| 1277 | `api-ms-win-crt-string-l1-1-0.dll` | `iswpunct` | 122 | `0x178E2208` | `0x1578E2208` |  |
| 1278 | `api-ms-win-crt-string-l1-1-0.dll` | `iswspace` | 123 | `0x178E2210` | `0x1578E2210` |  |
| 1279 | `api-ms-win-crt-string-l1-1-0.dll` | `iswupper` | 124 | `0x178E2218` | `0x1578E2218` |  |
| 1280 | `api-ms-win-crt-string-l1-1-0.dll` | `iswxdigit` | 125 | `0x178E2220` | `0x1578E2220` |  |
| 1281 | `api-ms-win-crt-string-l1-1-0.dll` | `isxdigit` | 126 | `0x178E2228` | `0x1578E2228` |  |
| 1282 | `api-ms-win-crt-string-l1-1-0.dll` | `strcat` | 132 | `0x178E2230` | `0x1578E2230` |  |
| 1283 | `api-ms-win-crt-string-l1-1-0.dll` | `strcat_s` | 133 | `0x178E2238` | `0x1578E2238` |  |
| 1284 | `api-ms-win-crt-string-l1-1-0.dll` | `strcmp` | 134 | `0x178E2240` | `0x1578E2240` |  |
| 1285 | `api-ms-win-crt-string-l1-1-0.dll` | `strcpy` | 136 | `0x178E2248` | `0x1578E2248` |  |
| 1286 | `api-ms-win-crt-string-l1-1-0.dll` | `strcpy_s` | 137 | `0x178E2250` | `0x1578E2250` |  |
| 1287 | `api-ms-win-crt-string-l1-1-0.dll` | `strcspn` | 138 | `0x178E2258` | `0x1578E2258` |  |
| 1288 | `api-ms-win-crt-string-l1-1-0.dll` | `strlen` | 139 | `0x178E2260` | `0x1578E2260` |  |
| 1289 | `api-ms-win-crt-string-l1-1-0.dll` | `strncat` | 140 | `0x178E2268` | `0x1578E2268` |  |
| 1290 | `api-ms-win-crt-string-l1-1-0.dll` | `strncmp` | 142 | `0x178E2270` | `0x1578E2270` |  |
| 1291 | `api-ms-win-crt-string-l1-1-0.dll` | `strncpy` | 143 | `0x178E2278` | `0x1578E2278` |  |
| 1292 | `api-ms-win-crt-string-l1-1-0.dll` | `strncpy_s` | 144 | `0x178E2280` | `0x1578E2280` |  |
| 1293 | `api-ms-win-crt-string-l1-1-0.dll` | `strnlen` | 145 | `0x178E2288` | `0x1578E2288` |  |
| 1294 | `api-ms-win-crt-string-l1-1-0.dll` | `strpbrk` | 146 | `0x178E2290` | `0x1578E2290` |  |
| 1295 | `api-ms-win-crt-string-l1-1-0.dll` | `strspn` | 147 | `0x178E2298` | `0x1578E2298` |  |
| 1296 | `api-ms-win-crt-string-l1-1-0.dll` | `strtok_s` | 149 | `0x178E22A0` | `0x1578E22A0` |  |
| 1297 | `api-ms-win-crt-string-l1-1-0.dll` | `tolower` | 151 | `0x178E22A8` | `0x1578E22A8` |  |
| 1298 | `api-ms-win-crt-string-l1-1-0.dll` | `toupper` | 152 | `0x178E22B0` | `0x1578E22B0` |  |
| 1299 | `api-ms-win-crt-string-l1-1-0.dll` | `wcscat` | 156 | `0x178E22B8` | `0x1578E22B8` |  |
| 1300 | `api-ms-win-crt-string-l1-1-0.dll` | `wcscat_s` | 157 | `0x178E22C0` | `0x1578E22C0` |  |
| 1301 | `api-ms-win-crt-string-l1-1-0.dll` | `wcscmp` | 158 | `0x178E22C8` | `0x1578E22C8` |  |
| 1302 | `api-ms-win-crt-string-l1-1-0.dll` | `wcscpy` | 160 | `0x178E22D0` | `0x1578E22D0` |  |
| 1303 | `api-ms-win-crt-string-l1-1-0.dll` | `wcscpy_s` | 161 | `0x178E22D8` | `0x1578E22D8` |  |
| 1304 | `api-ms-win-crt-string-l1-1-0.dll` | `wcslen` | 163 | `0x178E22E0` | `0x1578E22E0` |  |
| 1305 | `api-ms-win-crt-string-l1-1-0.dll` | `wcsncmp` | 166 | `0x178E22E8` | `0x1578E22E8` |  |
| 1306 | `api-ms-win-crt-string-l1-1-0.dll` | `wcsncpy` | 167 | `0x178E22F0` | `0x1578E22F0` |  |
| 1307 | `api-ms-win-crt-string-l1-1-0.dll` | `wcsncpy_s` | 168 | `0x178E22F8` | `0x1578E22F8` |  |
| 1308 | `api-ms-win-crt-string-l1-1-0.dll` | `wcsnlen` | 169 | `0x178E2300` | `0x1578E2300` |  |
| 1309 | `api-ms-win-crt-convert-l1-1-0.dll` | `_strtoi64` | 33 | `0x178E2310` | `0x1578E2310` |  |
| 1310 | `api-ms-win-crt-convert-l1-1-0.dll` | `_strtoui64` | 39 | `0x178E2318` | `0x1578E2318` |  |
| 1311 | `api-ms-win-crt-convert-l1-1-0.dll` | `_wcstoi64` | 54 | `0x178E2320` | `0x1578E2320` |  |
| 1312 | `api-ms-win-crt-convert-l1-1-0.dll` | `_wcstoui64` | 62 | `0x178E2328` | `0x1578E2328` |  |
| 1313 | `api-ms-win-crt-convert-l1-1-0.dll` | `_wtof` | 69 | `0x178E2330` | `0x1578E2330` |  |
| 1314 | `api-ms-win-crt-convert-l1-1-0.dll` | `_wtoi` | 71 | `0x178E2338` | `0x1578E2338` |  |
| 1315 | `api-ms-win-crt-convert-l1-1-0.dll` | `_wtoi64` | 72 | `0x178E2340` | `0x1578E2340` |  |
| 1316 | `api-ms-win-crt-convert-l1-1-0.dll` | `atof` | 79 | `0x178E2348` | `0x1578E2348` |  |
| 1317 | `api-ms-win-crt-convert-l1-1-0.dll` | `atoi` | 80 | `0x178E2350` | `0x1578E2350` |  |
| 1318 | `api-ms-win-crt-convert-l1-1-0.dll` | `atoll` | 82 | `0x178E2358` | `0x1578E2358` |  |
| 1319 | `api-ms-win-crt-convert-l1-1-0.dll` | `mbstowcs` | 91 | `0x178E2360` | `0x1578E2360` |  |
| 1320 | `api-ms-win-crt-convert-l1-1-0.dll` | `mbstowcs_s` | 92 | `0x178E2368` | `0x1578E2368` |  |
| 1321 | `api-ms-win-crt-convert-l1-1-0.dll` | `strtod` | 94 | `0x178E2370` | `0x1578E2370` |  |
| 1322 | `api-ms-win-crt-convert-l1-1-0.dll` | `strtof` | 95 | `0x178E2378` | `0x1578E2378` |  |
| 1323 | `api-ms-win-crt-convert-l1-1-0.dll` | `strtol` | 97 | `0x178E2380` | `0x1578E2380` |  |
| 1324 | `api-ms-win-crt-convert-l1-1-0.dll` | `strtoll` | 99 | `0x178E2388` | `0x1578E2388` |  |
| 1325 | `api-ms-win-crt-convert-l1-1-0.dll` | `strtoul` | 100 | `0x178E2390` | `0x1578E2390` |  |
| 1326 | `api-ms-win-crt-convert-l1-1-0.dll` | `strtoull` | 101 | `0x178E2398` | `0x1578E2398` |  |
| 1327 | `api-ms-win-crt-convert-l1-1-0.dll` | `wcstod` | 107 | `0x178E23A0` | `0x1578E23A0` |  |
| 1328 | `api-ms-win-crt-convert-l1-1-0.dll` | `wcstol` | 110 | `0x178E23A8` | `0x1578E23A8` |  |
| 1329 | `api-ms-win-crt-convert-l1-1-0.dll` | `wcstombs` | 113 | `0x178E23B0` | `0x1578E23B0` |  |
| 1330 | `api-ms-win-crt-convert-l1-1-0.dll` | `wcstoul` | 115 | `0x178E23B8` | `0x1578E23B8` |  |
| 1331 | `api-ms-win-crt-utility-l1-1-0.dll` | `bsearch` | 16 | `0x178E23C8` | `0x1578E23C8` |  |
| 1332 | `api-ms-win-crt-utility-l1-1-0.dll` | `div` | 18 | `0x178E23D0` | `0x1578E23D0` |  |
| 1333 | `api-ms-win-crt-utility-l1-1-0.dll` | `qsort` | 25 | `0x178E23D8` | `0x1578E23D8` |  |
| 1334 | `api-ms-win-crt-utility-l1-1-0.dll` | `rand` | 27 | `0x178E23E0` | `0x1578E23E0` |  |
| 1335 | `api-ms-win-crt-utility-l1-1-0.dll` | `rand_s` | 28 | `0x178E23E8` | `0x1578E23E8` |  |
| 1336 | `api-ms-win-crt-utility-l1-1-0.dll` | `srand` | 29 | `0x178E23F0` | `0x1578E23F0` |  |
| 1337 | `XINPUT1_4.dll` | `#2` |  | `0x1C4B4080` | `0x15C4B4080` | Y |
| 1338 | `XINPUT1_4.dll` | `#3` |  | `0x1C4B4088` | `0x15C4B4088` | Y |
| 1339 | `libogg_64.dll` | `ogg_page_eos` | 0 | `0x1C4B4098` | `0x15C4B4098` | Y |
| 1340 | `libogg_64.dll` | `ogg_page_serialno` | 0 | `0x1C4B40A0` | `0x15C4B40A0` | Y |
| 1341 | `libogg_64.dll` | `ogg_stream_clear` | 0 | `0x1C4B40A8` | `0x15C4B40A8` | Y |
| 1342 | `libogg_64.dll` | `ogg_stream_init` | 0 | `0x1C4B40B0` | `0x15C4B40B0` | Y |
| 1343 | `libogg_64.dll` | `ogg_stream_packetout` | 0 | `0x1C4B40B8` | `0x15C4B40B8` | Y |
| 1344 | `libogg_64.dll` | `ogg_stream_pagein` | 0 | `0x1C4B40C0` | `0x15C4B40C0` | Y |
| 1345 | `libogg_64.dll` | `ogg_sync_buffer` | 0 | `0x1C4B40C8` | `0x15C4B40C8` | Y |
| 1346 | `libogg_64.dll` | `ogg_sync_clear` | 0 | `0x1C4B40D0` | `0x15C4B40D0` | Y |
| 1347 | `libogg_64.dll` | `ogg_sync_init` | 0 | `0x1C4B40D8` | `0x15C4B40D8` | Y |
| 1348 | `libogg_64.dll` | `ogg_sync_pageout` | 0 | `0x1C4B40E0` | `0x15C4B40E0` | Y |
| 1349 | `libogg_64.dll` | `ogg_sync_wrote` | 0 | `0x1C4B40E8` | `0x15C4B40E8` | Y |
| 1350 | `libvorbisfile_64.dll` | `ov_clear` | 0 | `0x1C4B40F8` | `0x15C4B40F8` | Y |
| 1351 | `libvorbisfile_64.dll` | `ov_halfrate` | 0 | `0x1C4B4100` | `0x15C4B4100` | Y |
| 1352 | `libvorbisfile_64.dll` | `ov_info` | 0 | `0x1C4B4108` | `0x15C4B4108` | Y |
| 1353 | `libvorbisfile_64.dll` | `ov_open_callbacks` | 0 | `0x1C4B4110` | `0x15C4B4110` | Y |
| 1354 | `libvorbisfile_64.dll` | `ov_pcm_seek` | 0 | `0x1C4B4118` | `0x15C4B4118` | Y |
| 1355 | `libvorbisfile_64.dll` | `ov_pcm_seek_page` | 0 | `0x1C4B4120` | `0x15C4B4120` | Y |
| 1356 | `libvorbisfile_64.dll` | `ov_pcm_total` | 0 | `0x1C4B4128` | `0x15C4B4128` | Y |
| 1357 | `libvorbisfile_64.dll` | `ov_read` | 0 | `0x1C4B4130` | `0x15C4B4130` | Y |
| 1358 | `libvorbisfile_64.dll` | `ov_time_seek` | 0 | `0x1C4B4138` | `0x15C4B4138` | Y |
| 1359 | `libvorbisfile_64.dll` | `ov_time_total` | 0 | `0x1C4B4140` | `0x15C4B4140` | Y |
| 1360 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_DX11_CreateContextHandle` | 0 | `0x1C4B4150` | `0x15C4B4150` | Y |
| 1361 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_DX11_Initialize` | 0 | `0x1C4B4158` | `0x15C4B4158` | Y |
| 1362 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_DX12_CreateContextHandle` | 0 | `0x1C4B4160` | `0x15C4B4160` | Y |
| 1363 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_DX12_Initialize` | 0 | `0x1C4B4168` | `0x15C4B4168` | Y |
| 1364 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_DX12_RegisterResource` | 0 | `0x1C4B4170` | `0x15C4B4170` | Y |
| 1365 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_DX12_UnregisterResource` | 0 | `0x1C4B4178` | `0x15C4B4178` | Y |
| 1366 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_EnableGpuCrashDumps` | 0 | `0x1C4B4180` | `0x15C4B4180` | Y |
| 1367 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GetCrashDumpStatus` | 0 | `0x1C4B4188` | `0x15C4B4188` | Y |
| 1368 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GetShaderDebugInfoIdentifier` | 0 | `0x1C4B4190` | `0x15C4B4190` | Y |
| 1369 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GetShaderHash` | 0 | `0x1C4B4198` | `0x15C4B4198` | Y |
| 1370 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GetShaderHashForShaderInfo` | 0 | `0x1C4B41A0` | `0x15C4B41A0` | Y |
| 1371 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GetShaderHashSpirv` | 0 | `0x1C4B41A8` | `0x15C4B41A8` | Y |
| 1372 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GpuCrashDumpEditor_GetCrashDumpData` | 0 | `0x1C4B41B0` | `0x15C4B41B0` | Y |
| 1373 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GpuCrashDumpEditor_ResolveEventMarkers` | 0 | `0x1C4B41B8` | `0x15C4B41B8` | Y |
| 1374 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GpuCrashDump_CreateDecoder` | 0 | `0x1C4B41C0` | `0x15C4B41C0` | Y |
| 1375 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GpuCrashDump_CreateEditor` | 0 | `0x1C4B41C8` | `0x15C4B41C8` | Y |
| 1376 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GpuCrashDump_DestroyDecoder` | 0 | `0x1C4B41D0` | `0x15C4B41D0` | Y |
| 1377 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GpuCrashDump_DestroyEditor` | 0 | `0x1C4B41D8` | `0x15C4B41D8` | Y |
| 1378 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GpuCrashDump_GenerateJSON` | 0 | `0x1C4B41E0` | `0x15C4B41E0` | Y |
| 1379 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GpuCrashDump_GetActiveShadersInfo` | 0 | `0x1C4B41E8` | `0x15C4B41E8` | Y |
| 1380 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GpuCrashDump_GetActiveShadersInfoCount` | 0 | `0x1C4B41F0` | `0x15C4B41F0` | Y |
| 1381 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GpuCrashDump_GetDeviceInfo` | 0 | `0x1C4B41F8` | `0x15C4B41F8` | Y |
| 1382 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GpuCrashDump_GetEventMarkersInfo` | 0 | `0x1C4B4200` | `0x15C4B4200` | Y |
| 1383 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GpuCrashDump_GetEventMarkersInfoCount` | 0 | `0x1C4B4208` | `0x15C4B4208` | Y |
| 1384 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GpuCrashDump_GetJSON` | 0 | `0x1C4B4210` | `0x15C4B4210` | Y |
| 1385 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GpuCrashDump_GetPageFaultInfo` | 0 | `0x1C4B4218` | `0x15C4B4218` | Y |
| 1386 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_GpuCrashDump_GetPageFaultResourceInfo` | 0 | `0x1C4B4220` | `0x15C4B4220` | Y |
| 1387 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_ReleaseContextHandle` | 0 | `0x1C4B4228` | `0x15C4B4228` | Y |
| 1388 | `GFSDK_Aftermath_Lib.x64.dll` | `GFSDK_Aftermath_SetEventMarker` | 0 | `0x1C4B4230` | `0x15C4B4230` | Y |
| 1389 | `WinPixEventRuntime.dll` | `PIXEventsReplaceBlock` | 0 | `0x1C4B4240` | `0x15C4B4240` | Y |
| 1390 | `WinPixEventRuntime.dll` | `PIXGetThreadInfo` | 0 | `0x1C4B4248` | `0x15C4B4248` | Y |
| 1391 | `XAudio2_9Redist.dll` | `#1` |  | `0x1C4B4258` | `0x15C4B4258` | Y |
| 1392 | `EOSSDK-Win64-Shipping.dll` | `EOS_Achievements_AddNotifyAchievementsUnlockedV2` | 0 | `0x1C4B4268` | `0x15C4B4268` | Y |
| 1393 | `EOSSDK-Win64-Shipping.dll` | `EOS_Achievements_CopyAchievementDefinitionByIndex` | 0 | `0x1C4B4270` | `0x15C4B4270` | Y |
| 1394 | `EOSSDK-Win64-Shipping.dll` | `EOS_Achievements_CopyAchievementDefinitionV2ByIndex` | 0 | `0x1C4B4278` | `0x15C4B4278` | Y |
| 1395 | `EOSSDK-Win64-Shipping.dll` | `EOS_Achievements_CopyPlayerAchievementByIndex` | 0 | `0x1C4B4280` | `0x15C4B4280` | Y |
| 1396 | `EOSSDK-Win64-Shipping.dll` | `EOS_Achievements_DefinitionV2_Release` | 0 | `0x1C4B4288` | `0x15C4B4288` | Y |
| 1397 | `EOSSDK-Win64-Shipping.dll` | `EOS_Achievements_Definition_Release` | 0 | `0x1C4B4290` | `0x15C4B4290` | Y |
| 1398 | `EOSSDK-Win64-Shipping.dll` | `EOS_Achievements_GetAchievementDefinitionCount` | 0 | `0x1C4B4298` | `0x15C4B4298` | Y |
| 1399 | `EOSSDK-Win64-Shipping.dll` | `EOS_Achievements_GetPlayerAchievementCount` | 0 | `0x1C4B42A0` | `0x15C4B42A0` | Y |
| 1400 | `EOSSDK-Win64-Shipping.dll` | `EOS_Achievements_PlayerAchievement_Release` | 0 | `0x1C4B42A8` | `0x15C4B42A8` | Y |
| 1401 | `EOSSDK-Win64-Shipping.dll` | `EOS_Achievements_QueryDefinitions` | 0 | `0x1C4B42B0` | `0x15C4B42B0` | Y |
| 1402 | `EOSSDK-Win64-Shipping.dll` | `EOS_Achievements_QueryPlayerAchievements` | 0 | `0x1C4B42B8` | `0x15C4B42B8` | Y |
| 1403 | `EOSSDK-Win64-Shipping.dll` | `EOS_Achievements_RemoveNotifyAchievementsUnlocked` | 0 | `0x1C4B42C0` | `0x15C4B42C0` | Y |
| 1404 | `EOSSDK-Win64-Shipping.dll` | `EOS_Achievements_UnlockAchievements` | 0 | `0x1C4B42C8` | `0x15C4B42C8` | Y |
| 1405 | `EOSSDK-Win64-Shipping.dll` | `EOS_ActiveSession_CopyInfo` | 0 | `0x1C4B42D0` | `0x15C4B42D0` | Y |
| 1406 | `EOSSDK-Win64-Shipping.dll` | `EOS_AntiCheatClient_AddNotifyClientIntegrityViolated` | 0 | `0x1C4B42D8` | `0x15C4B42D8` | Y |
| 1407 | `EOSSDK-Win64-Shipping.dll` | `EOS_AntiCheatClient_AddNotifyMessageToServer` | 0 | `0x1C4B42E0` | `0x15C4B42E0` | Y |
| 1408 | `EOSSDK-Win64-Shipping.dll` | `EOS_AntiCheatClient_BeginSession` | 0 | `0x1C4B42E8` | `0x15C4B42E8` | Y |
| 1409 | `EOSSDK-Win64-Shipping.dll` | `EOS_AntiCheatClient_EndSession` | 0 | `0x1C4B42F0` | `0x15C4B42F0` | Y |
| 1410 | `EOSSDK-Win64-Shipping.dll` | `EOS_AntiCheatClient_GetModuleBuildId` | 0 | `0x1C4B42F8` | `0x15C4B42F8` | Y |
| 1411 | `EOSSDK-Win64-Shipping.dll` | `EOS_AntiCheatClient_GetPersistentSetting` | 0 | `0x1C4B4300` | `0x15C4B4300` | Y |
| 1412 | `EOSSDK-Win64-Shipping.dll` | `EOS_AntiCheatClient_GetSystemConfig` | 0 | `0x1C4B4308` | `0x15C4B4308` | Y |
| 1413 | `EOSSDK-Win64-Shipping.dll` | `EOS_AntiCheatClient_GetSystemRequirementStatus` | 0 | `0x1C4B4310` | `0x15C4B4310` | Y |
| 1414 | `EOSSDK-Win64-Shipping.dll` | `EOS_AntiCheatClient_ReceiveMessageFromServer` | 0 | `0x1C4B4318` | `0x15C4B4318` | Y |
| 1415 | `EOSSDK-Win64-Shipping.dll` | `EOS_AntiCheatClient_RemoveNotifyClientIntegrityViolated` | 0 | `0x1C4B4320` | `0x15C4B4320` | Y |
| 1416 | `EOSSDK-Win64-Shipping.dll` | `EOS_AntiCheatClient_RemoveNotifyMessageToServer` | 0 | `0x1C4B4328` | `0x15C4B4328` | Y |
| 1417 | `EOSSDK-Win64-Shipping.dll` | `EOS_AntiCheatClient_Reserved02` | 0 | `0x1C4B4330` | `0x15C4B4330` | Y |
| 1418 | `EOSSDK-Win64-Shipping.dll` | `EOS_AntiCheatClient_SetPersistentSetting` | 0 | `0x1C4B4338` | `0x15C4B4338` | Y |
| 1419 | `EOSSDK-Win64-Shipping.dll` | `EOS_Auth_AddNotifyLoginStatusChanged` | 0 | `0x1C4B4340` | `0x15C4B4340` | Y |
| 1420 | `EOSSDK-Win64-Shipping.dll` | `EOS_Auth_CopyIdToken` | 0 | `0x1C4B4348` | `0x15C4B4348` | Y |
| 1421 | `EOSSDK-Win64-Shipping.dll` | `EOS_Auth_CopyUserAuthToken` | 0 | `0x1C4B4350` | `0x15C4B4350` | Y |
| 1422 | `EOSSDK-Win64-Shipping.dll` | `EOS_Auth_DeletePersistentAuth` | 0 | `0x1C4B4358` | `0x15C4B4358` | Y |
| 1423 | `EOSSDK-Win64-Shipping.dll` | `EOS_Auth_GetLoggedInAccountByIndex` | 0 | `0x1C4B4360` | `0x15C4B4360` | Y |
| 1424 | `EOSSDK-Win64-Shipping.dll` | `EOS_Auth_GetLoggedInAccountsCount` | 0 | `0x1C4B4368` | `0x15C4B4368` | Y |
| 1425 | `EOSSDK-Win64-Shipping.dll` | `EOS_Auth_GetLoginStatus` | 0 | `0x1C4B4370` | `0x15C4B4370` | Y |
| 1426 | `EOSSDK-Win64-Shipping.dll` | `EOS_Auth_IdToken_Release` | 0 | `0x1C4B4378` | `0x15C4B4378` | Y |
| 1427 | `EOSSDK-Win64-Shipping.dll` | `EOS_Auth_LinkAccount` | 0 | `0x1C4B4380` | `0x15C4B4380` | Y |
| 1428 | `EOSSDK-Win64-Shipping.dll` | `EOS_Auth_Login` | 0 | `0x1C4B4388` | `0x15C4B4388` | Y |
| 1429 | `EOSSDK-Win64-Shipping.dll` | `EOS_Auth_Logout` | 0 | `0x1C4B4390` | `0x15C4B4390` | Y |
| 1430 | `EOSSDK-Win64-Shipping.dll` | `EOS_Auth_RemoveNotifyLoginStatusChanged` | 0 | `0x1C4B4398` | `0x15C4B4398` | Y |
| 1431 | `EOSSDK-Win64-Shipping.dll` | `EOS_Auth_Token_Release` | 0 | `0x1C4B43A0` | `0x15C4B43A0` | Y |
| 1432 | `EOSSDK-Win64-Shipping.dll` | `EOS_ByteArray_ToString` | 0 | `0x1C4B43A8` | `0x15C4B43A8` | Y |
| 1433 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_AddNotifyAuthExpiration` | 0 | `0x1C4B43B0` | `0x15C4B43B0` | Y |
| 1434 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_AddNotifyClientAuthTokenGenerated` | 0 | `0x1C4B43B8` | `0x15C4B43B8` | Y |
| 1435 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_AddNotifyExchangeTokenStateChanged` | 0 | `0x1C4B43C0` | `0x15C4B43C0` | Y |
| 1436 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_AddNotifyLoginStatusChanged` | 0 | `0x1C4B43C8` | `0x15C4B43C8` | Y |
| 1437 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_CopyExchangeToken` | 0 | `0x1C4B43D0` | `0x15C4B43D0` | Y |
| 1438 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_CopyProductUserExternalAccountByIndex` | 0 | `0x1C4B43D8` | `0x15C4B43D8` | Y |
| 1439 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_CreateUser` | 0 | `0x1C4B43E0` | `0x15C4B43E0` | Y |
| 1440 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_ExchangeToken_Release` | 0 | `0x1C4B43E8` | `0x15C4B43E8` | Y |
| 1441 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_ExternalAccountInfo_Release` | 0 | `0x1C4B43F0` | `0x15C4B43F0` | Y |
| 1442 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_GetClientAuthTokenAsString` | 0 | `0x1C4B43F8` | `0x15C4B43F8` | Y |
| 1443 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_GetExternalAccountMapping` | 0 | `0x1C4B4400` | `0x15C4B4400` | Y |
| 1444 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_GetLoggedInUserByIndex` | 0 | `0x1C4B4408` | `0x15C4B4408` | Y |
| 1445 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_GetLoggedInUsersCount` | 0 | `0x1C4B4410` | `0x15C4B4410` | Y |
| 1446 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_GetLoginStatus` | 0 | `0x1C4B4418` | `0x15C4B4418` | Y |
| 1447 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_GetProductUserExternalAccountCount` | 0 | `0x1C4B4420` | `0x15C4B4420` | Y |
| 1448 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_GetProductUserIdMapping` | 0 | `0x1C4B4428` | `0x15C4B4428` | Y |
| 1449 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_GetUserAuthTokenAsString` | 0 | `0x1C4B4430` | `0x15C4B4430` | Y |
| 1450 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_Login` | 0 | `0x1C4B4438` | `0x15C4B4438` | Y |
| 1451 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_Logout` | 0 | `0x1C4B4440` | `0x15C4B4440` | Y |
| 1452 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_QueryExternalAccountMappings` | 0 | `0x1C4B4448` | `0x15C4B4448` | Y |
| 1453 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_QueryProductUserIdMappings` | 0 | `0x1C4B4450` | `0x15C4B4450` | Y |
| 1454 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_RemoveExchangeToken` | 0 | `0x1C4B4458` | `0x15C4B4458` | Y |
| 1455 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_RemoveNotifyAuthExpiration` | 0 | `0x1C4B4460` | `0x15C4B4460` | Y |
| 1456 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_RemoveNotifyClientAuthTokenGenerated` | 0 | `0x1C4B4468` | `0x15C4B4468` | Y |
| 1457 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_RemoveNotifyExchangeTokenStateChanged` | 0 | `0x1C4B4470` | `0x15C4B4470` | Y |
| 1458 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_RemoveNotifyLoginStatusChanged` | 0 | `0x1C4B4478` | `0x15C4B4478` | Y |
| 1459 | `EOSSDK-Win64-Shipping.dll` | `EOS_Connect_RequestExchangeToken` | 0 | `0x1C4B4480` | `0x15C4B4480` | Y |
| 1460 | `EOSSDK-Win64-Shipping.dll` | `EOS_CustomInvites_AddNotifyCustomInviteAccepted` | 0 | `0x1C4B4488` | `0x15C4B4488` | Y |
| 1461 | `EOSSDK-Win64-Shipping.dll` | `EOS_CustomInvites_FinalizeInvite` | 0 | `0x1C4B4490` | `0x15C4B4490` | Y |
| 1462 | `EOSSDK-Win64-Shipping.dll` | `EOS_CustomInvites_RemoveNotifyCustomInviteAccepted` | 0 | `0x1C4B4498` | `0x15C4B4498` | Y |
| 1463 | `EOSSDK-Win64-Shipping.dll` | `EOS_CustomInvites_SetCustomInvite` | 0 | `0x1C4B44A0` | `0x15C4B44A0` | Y |
| 1464 | `EOSSDK-Win64-Shipping.dll` | `EOS_EResult_IsOperationComplete` | 0 | `0x1C4B44A8` | `0x15C4B44A8` | Y |
| 1465 | `EOSSDK-Win64-Shipping.dll` | `EOS_EResult_ToString` | 0 | `0x1C4B44B0` | `0x15C4B44B0` | Y |
| 1466 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_CatalogItem_Release` | 0 | `0x1C4B44B8` | `0x15C4B44B8` | Y |
| 1467 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_CatalogOffer_Release` | 0 | `0x1C4B44C0` | `0x15C4B44C0` | Y |
| 1468 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_Checkout` | 0 | `0x1C4B44C8` | `0x15C4B44C8` | Y |
| 1469 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_CopyEntitlementByIndex` | 0 | `0x1C4B44D0` | `0x15C4B44D0` | Y |
| 1470 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_CopyItemById` | 0 | `0x1C4B44D8` | `0x15C4B44D8` | Y |
| 1471 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_CopyOfferByIndex` | 0 | `0x1C4B44E0` | `0x15C4B44E0` | Y |
| 1472 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_CopyTransactionById` | 0 | `0x1C4B44E8` | `0x15C4B44E8` | Y |
| 1473 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_Entitlement_Release` | 0 | `0x1C4B44F0` | `0x15C4B44F0` | Y |
| 1474 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_GetEntitlementsCount` | 0 | `0x1C4B44F8` | `0x15C4B44F8` | Y |
| 1475 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_GetOfferCount` | 0 | `0x1C4B4500` | `0x15C4B4500` | Y |
| 1476 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_QueryEntitlements` | 0 | `0x1C4B4508` | `0x15C4B4508` | Y |
| 1477 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_QueryOffers` | 0 | `0x1C4B4510` | `0x15C4B4510` | Y |
| 1478 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_QueryOwnershipBySandboxIds` | 0 | `0x1C4B4518` | `0x15C4B4518` | Y |
| 1479 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_QueryOwnershipToken` | 0 | `0x1C4B4520` | `0x15C4B4520` | Y |
| 1480 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_RedeemEntitlements` | 0 | `0x1C4B4528` | `0x15C4B4528` | Y |
| 1481 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_Transaction_CopyEntitlementByIndex` | 0 | `0x1C4B4530` | `0x15C4B4530` | Y |
| 1482 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_Transaction_GetEntitlementsCount` | 0 | `0x1C4B4538` | `0x15C4B4538` | Y |
| 1483 | `EOSSDK-Win64-Shipping.dll` | `EOS_Ecom_Transaction_Release` | 0 | `0x1C4B4540` | `0x15C4B4540` | Y |
| 1484 | `EOSSDK-Win64-Shipping.dll` | `EOS_EpicAccountId_FromString` | 0 | `0x1C4B4548` | `0x15C4B4548` | Y |
| 1485 | `EOSSDK-Win64-Shipping.dll` | `EOS_EpicAccountId_IsValid` | 0 | `0x1C4B4550` | `0x15C4B4550` | Y |
| 1486 | `EOSSDK-Win64-Shipping.dll` | `EOS_EpicAccountId_ToString` | 0 | `0x1C4B4558` | `0x15C4B4558` | Y |
| 1487 | `EOSSDK-Win64-Shipping.dll` | `EOS_EpicConnect_AddNotifyConnectionStatusChanged` | 0 | `0x1C4B4560` | `0x15C4B4560` | Y |
| 1488 | `EOSSDK-Win64-Shipping.dll` | `EOS_EpicConnect_AddNotifyMessageReceived` | 0 | `0x1C4B4568` | `0x15C4B4568` | Y |
| 1489 | `EOSSDK-Win64-Shipping.dll` | `EOS_EpicConnect_AddNotifySubscriptionStateChanged` | 0 | `0x1C4B4570` | `0x15C4B4570` | Y |
| 1490 | `EOSSDK-Win64-Shipping.dll` | `EOS_EpicConnect_GetConnectionId` | 0 | `0x1C4B4578` | `0x15C4B4578` | Y |
| 1491 | `EOSSDK-Win64-Shipping.dll` | `EOS_EpicConnect_RemoveNotifyConnectionStatusChanged` | 0 | `0x1C4B4580` | `0x15C4B4580` | Y |
| 1492 | `EOSSDK-Win64-Shipping.dll` | `EOS_EpicConnect_RemoveNotifyMessageReceived` | 0 | `0x1C4B4588` | `0x15C4B4588` | Y |
| 1493 | `EOSSDK-Win64-Shipping.dll` | `EOS_EpicConnect_RemoveNotifySubscriptionStateChanged` | 0 | `0x1C4B4590` | `0x15C4B4590` | Y |
| 1494 | `EOSSDK-Win64-Shipping.dll` | `EOS_FeatureOverride_AddNotifyFeatureStateUpdated` | 0 | `0x1C4B4598` | `0x15C4B4598` | Y |
| 1495 | `EOSSDK-Win64-Shipping.dll` | `EOS_FeatureOverride_GetFeatureState` | 0 | `0x1C4B45A0` | `0x15C4B45A0` | Y |
| 1496 | `EOSSDK-Win64-Shipping.dll` | `EOS_FeatureOverride_RemoveNotifyFeatureStateUpdated` | 0 | `0x1C4B45A8` | `0x15C4B45A8` | Y |
| 1497 | `EOSSDK-Win64-Shipping.dll` | `EOS_Friends_AcceptInvite` | 0 | `0x1C4B45B0` | `0x15C4B45B0` | Y |
| 1498 | `EOSSDK-Win64-Shipping.dll` | `EOS_Friends_AddNotifyFriendsUpdate` | 0 | `0x1C4B45B8` | `0x15C4B45B8` | Y |
| 1499 | `EOSSDK-Win64-Shipping.dll` | `EOS_Friends_GetFriendAtIndex` | 0 | `0x1C4B45C0` | `0x15C4B45C0` | Y |
| 1500 | `EOSSDK-Win64-Shipping.dll` | `EOS_Friends_GetFriendsCount` | 0 | `0x1C4B45C8` | `0x15C4B45C8` | Y |
| 1501 | `EOSSDK-Win64-Shipping.dll` | `EOS_Friends_GetStatus` | 0 | `0x1C4B45D0` | `0x15C4B45D0` | Y |
| 1502 | `EOSSDK-Win64-Shipping.dll` | `EOS_Friends_QueryFriends` | 0 | `0x1C4B45D8` | `0x15C4B45D8` | Y |
| 1503 | `EOSSDK-Win64-Shipping.dll` | `EOS_Friends_RejectInvite` | 0 | `0x1C4B45E0` | `0x15C4B45E0` | Y |
| 1504 | `EOSSDK-Win64-Shipping.dll` | `EOS_Friends_RemoveNotifyFriendsUpdate` | 0 | `0x1C4B45E8` | `0x15C4B45E8` | Y |
| 1505 | `EOSSDK-Win64-Shipping.dll` | `EOS_Friends_SendInvite` | 0 | `0x1C4B45F0` | `0x15C4B45F0` | Y |
| 1506 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_AddNotifyClipSavedInfoChanged` | 0 | `0x1C4B45F8` | `0x15C4B45F8` | Y |
| 1507 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_AddNotifyLogCollectionRequested` | 0 | `0x1C4B4600` | `0x15C4B4600` | Y |
| 1508 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_AddNotifyMetricPublished` | 0 | `0x1C4B4608` | `0x15C4B4608` | Y |
| 1509 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_AddNotifyStatusChanged` | 0 | `0x1C4B4610` | `0x15C4B4610` | Y |
| 1510 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_AddNotifyUserStatusChanged` | 0 | `0x1C4B4618` | `0x15C4B4618` | Y |
| 1511 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_Create` | 0 | `0x1C4B4620` | `0x15C4B4620` | Y |
| 1512 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_Disable` | 0 | `0x1C4B4628` | `0x15C4B4628` | Y |
| 1513 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_Enable` | 0 | `0x1C4B4630` | `0x15C4B4630` | Y |
| 1514 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_EnableCleanAudio` | 0 | `0x1C4B4638` | `0x15C4B4638` | Y |
| 1515 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_HideVideoArea` | 0 | `0x1C4B4640` | `0x15C4B4640` | Y |
| 1516 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_Initialize` | 0 | `0x1C4B4648` | `0x15C4B4648` | Y |
| 1517 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_RecordVideoFrame` | 0 | `0x1C4B4650` | `0x15C4B4650` | Y |
| 1518 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_RemoveNotifyLogCollectionRequested` | 0 | `0x1C4B4658` | `0x15C4B4658` | Y |
| 1519 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_RemoveNotifyMetricPublished` | 0 | `0x1C4B4660` | `0x15C4B4660` | Y |
| 1520 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_RemoveNotifyStatusChanged` | 0 | `0x1C4B4668` | `0x15C4B4668` | Y |
| 1521 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_RemoveNotifyUserStatusChanged` | 0 | `0x1C4B4670` | `0x15C4B4670` | Y |
| 1522 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_SendCleanAudio` | 0 | `0x1C4B4678` | `0x15C4B4678` | Y |
| 1523 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_SetMeta` | 0 | `0x1C4B4680` | `0x15C4B4680` | Y |
| 1524 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_SetSetting` | 0 | `0x1C4B4688` | `0x15C4B4688` | Y |
| 1525 | `EOSSDK-Win64-Shipping.dll` | `EOS_GameClips_UnHideVideoArea` | 0 | `0x1C4B4690` | `0x15C4B4690` | Y |
| 1526 | `EOSSDK-Win64-Shipping.dll` | `EOS_GetVersion` | 0 | `0x1C4B4698` | `0x15C4B4698` | Y |
| 1527 | `EOSSDK-Win64-Shipping.dll` | `EOS_Initialize` | 0 | `0x1C4B46A0` | `0x15C4B46A0` | Y |
| 1528 | `EOSSDK-Win64-Shipping.dll` | `EOS_IntegratedPlatformOptionsContainer_Add` | 0 | `0x1C4B46A8` | `0x15C4B46A8` | Y |
| 1529 | `EOSSDK-Win64-Shipping.dll` | `EOS_IntegratedPlatformOptionsContainer_Release` | 0 | `0x1C4B46B0` | `0x15C4B46B0` | Y |
| 1530 | `EOSSDK-Win64-Shipping.dll` | `EOS_IntegratedPlatform_CreateIntegratedPlatformOptionsContainer` | 0 | `0x1C4B46B8` | `0x15C4B46B8` | Y |
| 1531 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_CreateSubItem` | 0 | `0x1C4B46C0` | `0x15C4B46C0` | Y |
| 1532 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_DeleteSubItem` | 0 | `0x1C4B46C8` | `0x15C4B46C8` | Y |
| 1533 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_GetKey` | 0 | `0x1C4B46D0` | `0x15C4B46D0` | Y |
| 1534 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_GetSubItem` | 0 | `0x1C4B46D8` | `0x15C4B46D8` | Y |
| 1535 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_GetSubItemByIndex` | 0 | `0x1C4B46E0` | `0x15C4B46E0` | Y |
| 1536 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_GetSubItemsCount` | 0 | `0x1C4B46E8` | `0x15C4B46E8` | Y |
| 1537 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_GetValueAsBool` | 0 | `0x1C4B46F0` | `0x15C4B46F0` | Y |
| 1538 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_GetValueAsDouble` | 0 | `0x1C4B46F8` | `0x15C4B46F8` | Y |
| 1539 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_GetValueAsInt64` | 0 | `0x1C4B4700` | `0x15C4B4700` | Y |
| 1540 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_GetValueAsString` | 0 | `0x1C4B4708` | `0x15C4B4708` | Y |
| 1541 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_GetValueType` | 0 | `0x1C4B4710` | `0x15C4B4710` | Y |
| 1542 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_SetValueAsBool` | 0 | `0x1C4B4718` | `0x15C4B4718` | Y |
| 1543 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_SetValueAsDouble` | 0 | `0x1C4B4720` | `0x15C4B4720` | Y |
| 1544 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_SetValueAsInt64` | 0 | `0x1C4B4728` | `0x15C4B4728` | Y |
| 1545 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_SetValueAsString` | 0 | `0x1C4B4730` | `0x15C4B4730` | Y |
| 1546 | `EOSSDK-Win64-Shipping.dll` | `EOS_InventoryItem_SetValueAsUndefined` | 0 | `0x1C4B4738` | `0x15C4B4738` | Y |
| 1547 | `EOSSDK-Win64-Shipping.dll` | `EOS_Inventory_Close` | 0 | `0x1C4B4740` | `0x15C4B4740` | Y |
| 1548 | `EOSSDK-Win64-Shipping.dll` | `EOS_Inventory_Open` | 0 | `0x1C4B4748` | `0x15C4B4748` | Y |
| 1549 | `EOSSDK-Win64-Shipping.dll` | `EOS_Inventory_SetAdditionalSessionAuth` | 0 | `0x1C4B4750` | `0x15C4B4750` | Y |
| 1550 | `EOSSDK-Win64-Shipping.dll` | `EOS_Inventory_SetAdditionalSessionUserAuth` | 0 | `0x1C4B4758` | `0x15C4B4758` | Y |
| 1551 | `EOSSDK-Win64-Shipping.dll` | `EOS_Inventory_Write` | 0 | `0x1C4B4760` | `0x15C4B4760` | Y |
| 1552 | `EOSSDK-Win64-Shipping.dll` | `EOS_Inventory_WriteTransaction` | 0 | `0x1C4B4768` | `0x15C4B4768` | Y |
| 1553 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_AddNotifyAdditionalPlaytimeGranted` | 0 | `0x1C4B4770` | `0x15C4B4770` | Y |
| 1554 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_AddNotifyPlaytimeChanged` | 0 | `0x1C4B4778` | `0x15C4B4778` | Y |
| 1555 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_AddNotifyRemainingPlaytimeLimitReached` | 0 | `0x1C4B4780` | `0x15C4B4780` | Y |
| 1556 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_AddNotifySettingChanged` | 0 | `0x1C4B4788` | `0x15C4B4788` | Y |
| 1557 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_CopyPlaytimeScheduleWindow` | 0 | `0x1C4B4790` | `0x15C4B4790` | Y |
| 1558 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_CopySettingByIndex` | 0 | `0x1C4B4798` | `0x15C4B4798` | Y |
| 1559 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_CopySettingByName` | 0 | `0x1C4B47A0` | `0x15C4B47A0` | Y |
| 1560 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_CreatePin` | 0 | `0x1C4B47A8` | `0x15C4B47A8` | Y |
| 1561 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_GetPlaytime` | 0 | `0x1C4B47B0` | `0x15C4B47B0` | Y |
| 1562 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_GetSettingCount` | 0 | `0x1C4B47B8` | `0x15C4B47B8` | Y |
| 1563 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_GrantAdditionalPlaytime` | 0 | `0x1C4B47C0` | `0x15C4B47C0` | Y |
| 1564 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_PlaytimeScheduleWindow_Release` | 0 | `0x1C4B47C8` | `0x15C4B47C8` | Y |
| 1565 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_QuerySettings` | 0 | `0x1C4B47D0` | `0x15C4B47D0` | Y |
| 1566 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_QueryUserInfo` | 0 | `0x1C4B47D8` | `0x15C4B47D8` | Y |
| 1567 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_RemoveNotifyAdditionalPlaytimeGranted` | 0 | `0x1C4B47E0` | `0x15C4B47E0` | Y |
| 1568 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_RemoveNotifyPlaytimeChanged` | 0 | `0x1C4B47E8` | `0x15C4B47E8` | Y |
| 1569 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_RemoveNotifyRemainingPlaytimeLimitReached` | 0 | `0x1C4B47F0` | `0x15C4B47F0` | Y |
| 1570 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_RemoveNotifySettingChanged` | 0 | `0x1C4B47F8` | `0x15C4B47F8` | Y |
| 1571 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_RequestAdditionalPlaytime` | 0 | `0x1C4B4800` | `0x15C4B4800` | Y |
| 1572 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_RequestConsent` | 0 | `0x1C4B4808` | `0x15C4B4808` | Y |
| 1573 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_SetCurrentPlaytimeActivity` | 0 | `0x1C4B4810` | `0x15C4B4810` | Y |
| 1574 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_Setting_Release` | 0 | `0x1C4B4818` | `0x15C4B4818` | Y |
| 1575 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_UpdateSettings` | 0 | `0x1C4B4820` | `0x15C4B4820` | Y |
| 1576 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_UpdateUserInfo` | 0 | `0x1C4B4828` | `0x15C4B4828` | Y |
| 1577 | `EOSSDK-Win64-Shipping.dll` | `EOS_K3S_VerifyPin` | 0 | `0x1C4B4830` | `0x15C4B4830` | Y |
| 1578 | `EOSSDK-Win64-Shipping.dll` | `EOS_Leaderboards_CopyLeaderboardRecordByIndex` | 0 | `0x1C4B4838` | `0x15C4B4838` | Y |
| 1579 | `EOSSDK-Win64-Shipping.dll` | `EOS_Leaderboards_CopyLeaderboardRecordByUserId` | 0 | `0x1C4B4840` | `0x15C4B4840` | Y |
| 1580 | `EOSSDK-Win64-Shipping.dll` | `EOS_Leaderboards_CopyLeaderboardUserScoreByUserId` | 0 | `0x1C4B4848` | `0x15C4B4848` | Y |
| 1581 | `EOSSDK-Win64-Shipping.dll` | `EOS_Leaderboards_GetLeaderboardRecordCount` | 0 | `0x1C4B4850` | `0x15C4B4850` | Y |
| 1582 | `EOSSDK-Win64-Shipping.dll` | `EOS_Leaderboards_LeaderboardRecord_Release` | 0 | `0x1C4B4858` | `0x15C4B4858` | Y |
| 1583 | `EOSSDK-Win64-Shipping.dll` | `EOS_Leaderboards_LeaderboardUserScore_Release` | 0 | `0x1C4B4860` | `0x15C4B4860` | Y |
| 1584 | `EOSSDK-Win64-Shipping.dll` | `EOS_Leaderboards_QueryLeaderboardRanks` | 0 | `0x1C4B4868` | `0x15C4B4868` | Y |
| 1585 | `EOSSDK-Win64-Shipping.dll` | `EOS_Leaderboards_QueryLeaderboardUserScores` | 0 | `0x1C4B4870` | `0x15C4B4870` | Y |
| 1586 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyDetails_CopyAttributeByIndex` | 0 | `0x1C4B4878` | `0x15C4B4878` | Y |
| 1587 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyDetails_CopyInfo` | 0 | `0x1C4B4880` | `0x15C4B4880` | Y |
| 1588 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyDetails_CopyMemberAttributeByIndex` | 0 | `0x1C4B4888` | `0x15C4B4888` | Y |
| 1589 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyDetails_GetAttributeCount` | 0 | `0x1C4B4890` | `0x15C4B4890` | Y |
| 1590 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyDetails_GetLobbyOwner` | 0 | `0x1C4B4898` | `0x15C4B4898` | Y |
| 1591 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyDetails_GetMemberAttributeCount` | 0 | `0x1C4B48A0` | `0x15C4B48A0` | Y |
| 1592 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyDetails_GetMemberByIndex` | 0 | `0x1C4B48A8` | `0x15C4B48A8` | Y |
| 1593 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyDetails_GetMemberCount` | 0 | `0x1C4B48B0` | `0x15C4B48B0` | Y |
| 1594 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyDetails_Info_Release` | 0 | `0x1C4B48B8` | `0x15C4B48B8` | Y |
| 1595 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyDetails_Release` | 0 | `0x1C4B48C0` | `0x15C4B48C0` | Y |
| 1596 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyModification_AddAttribute` | 0 | `0x1C4B48C8` | `0x15C4B48C8` | Y |
| 1597 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyModification_AddMemberAttribute` | 0 | `0x1C4B48D0` | `0x15C4B48D0` | Y |
| 1598 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyModification_Release` | 0 | `0x1C4B48D8` | `0x15C4B48D8` | Y |
| 1599 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyModification_RemoveAttribute` | 0 | `0x1C4B48E0` | `0x15C4B48E0` | Y |
| 1600 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyModification_RemoveMemberAttribute` | 0 | `0x1C4B48E8` | `0x15C4B48E8` | Y |
| 1601 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyModification_SetBucketId` | 0 | `0x1C4B48F0` | `0x15C4B48F0` | Y |
| 1602 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyModification_SetMaxMembers` | 0 | `0x1C4B48F8` | `0x15C4B48F8` | Y |
| 1603 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbyModification_SetPermissionLevel` | 0 | `0x1C4B4900` | `0x15C4B4900` | Y |
| 1604 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbySearch_CopySearchResultByIndex` | 0 | `0x1C4B4908` | `0x15C4B4908` | Y |
| 1605 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbySearch_Find` | 0 | `0x1C4B4910` | `0x15C4B4910` | Y |
| 1606 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbySearch_GetSearchResultCount` | 0 | `0x1C4B4918` | `0x15C4B4918` | Y |
| 1607 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbySearch_Release` | 0 | `0x1C4B4920` | `0x15C4B4920` | Y |
| 1608 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbySearch_SetLobbyId` | 0 | `0x1C4B4928` | `0x15C4B4928` | Y |
| 1609 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbySearch_SetParameter` | 0 | `0x1C4B4930` | `0x15C4B4930` | Y |
| 1610 | `EOSSDK-Win64-Shipping.dll` | `EOS_LobbySearch_SetTargetUserId` | 0 | `0x1C4B4938` | `0x15C4B4938` | Y |
| 1611 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_AddNotifyJoinLobbyAccepted` | 0 | `0x1C4B4940` | `0x15C4B4940` | Y |
| 1612 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_AddNotifyLeaveLobbyRequested` | 0 | `0x1C4B4948` | `0x15C4B4948` | Y |
| 1613 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_AddNotifyLobbyInviteAccepted` | 0 | `0x1C4B4950` | `0x15C4B4950` | Y |
| 1614 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_AddNotifyLobbyInviteReceived` | 0 | `0x1C4B4958` | `0x15C4B4958` | Y |
| 1615 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_AddNotifyLobbyMemberStatusReceived` | 0 | `0x1C4B4960` | `0x15C4B4960` | Y |
| 1616 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_AddNotifyLobbyMemberUpdateReceived` | 0 | `0x1C4B4968` | `0x15C4B4968` | Y |
| 1617 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_AddNotifyLobbyUpdateReceived` | 0 | `0x1C4B4970` | `0x15C4B4970` | Y |
| 1618 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_Attribute_Release` | 0 | `0x1C4B4978` | `0x15C4B4978` | Y |
| 1619 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_CopyLobbyDetailsHandle` | 0 | `0x1C4B4980` | `0x15C4B4980` | Y |
| 1620 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_CopyLobbyDetailsHandleByInviteId` | 0 | `0x1C4B4988` | `0x15C4B4988` | Y |
| 1621 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_CopyLobbyDetailsHandleByUiEventId` | 0 | `0x1C4B4990` | `0x15C4B4990` | Y |
| 1622 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_CreateLobby` | 0 | `0x1C4B4998` | `0x15C4B4998` | Y |
| 1623 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_CreateLobbySearch` | 0 | `0x1C4B49A0` | `0x15C4B49A0` | Y |
| 1624 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_DestroyLobby` | 0 | `0x1C4B49A8` | `0x15C4B49A8` | Y |
| 1625 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_GetRTCRoomName` | 0 | `0x1C4B49B0` | `0x15C4B49B0` | Y |
| 1626 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_JoinLobby` | 0 | `0x1C4B49B8` | `0x15C4B49B8` | Y |
| 1627 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_KickMember` | 0 | `0x1C4B49C0` | `0x15C4B49C0` | Y |
| 1628 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_LeaveLobby` | 0 | `0x1C4B49C8` | `0x15C4B49C8` | Y |
| 1629 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_PromoteMember` | 0 | `0x1C4B49D0` | `0x15C4B49D0` | Y |
| 1630 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_RejectInvite` | 0 | `0x1C4B49D8` | `0x15C4B49D8` | Y |
| 1631 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_RemoveNotifyJoinLobbyAccepted` | 0 | `0x1C4B49E0` | `0x15C4B49E0` | Y |
| 1632 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_RemoveNotifyLeaveLobbyRequested` | 0 | `0x1C4B49E8` | `0x15C4B49E8` | Y |
| 1633 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_RemoveNotifyLobbyInviteAccepted` | 0 | `0x1C4B49F0` | `0x15C4B49F0` | Y |
| 1634 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_RemoveNotifyLobbyInviteReceived` | 0 | `0x1C4B49F8` | `0x15C4B49F8` | Y |
| 1635 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_RemoveNotifyLobbyMemberStatusReceived` | 0 | `0x1C4B4A00` | `0x15C4B4A00` | Y |
| 1636 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_RemoveNotifyLobbyMemberUpdateReceived` | 0 | `0x1C4B4A08` | `0x15C4B4A08` | Y |
| 1637 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_RemoveNotifyLobbyUpdateReceived` | 0 | `0x1C4B4A10` | `0x15C4B4A10` | Y |
| 1638 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_SendInvite` | 0 | `0x1C4B4A18` | `0x15C4B4A18` | Y |
| 1639 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_UpdateLobby` | 0 | `0x1C4B4A20` | `0x15C4B4A20` | Y |
| 1640 | `EOSSDK-Win64-Shipping.dll` | `EOS_Lobby_UpdateLobbyModification` | 0 | `0x1C4B4A28` | `0x15C4B4A28` | Y |
| 1641 | `EOSSDK-Win64-Shipping.dll` | `EOS_Logging_SetCallback` | 0 | `0x1C4B4A30` | `0x15C4B4A30` | Y |
| 1642 | `EOSSDK-Win64-Shipping.dll` | `EOS_Logging_SetLogLevel` | 0 | `0x1C4B4A38` | `0x15C4B4A38` | Y |
| 1643 | `EOSSDK-Win64-Shipping.dll` | `EOS_MatchmakingConstraint_AddCondition` | 0 | `0x1C4B4A40` | `0x15C4B4A40` | Y |
| 1644 | `EOSSDK-Win64-Shipping.dll` | `EOS_MatchmakingConstraint_AddSubConstraint` | 0 | `0x1C4B4A48` | `0x15C4B4A48` | Y |
| 1645 | `EOSSDK-Win64-Shipping.dll` | `EOS_MatchmakingConstraint_Release` | 0 | `0x1C4B4A50` | `0x15C4B4A50` | Y |
| 1646 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_AddNotifySessionAssignmentRequestReceived` | 0 | `0x1C4B4A58` | `0x15C4B4A58` | Y |
| 1647 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_AddNotifySessionClosed` | 0 | `0x1C4B4A60` | `0x15C4B4A60` | Y |
| 1648 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_AddNotifySessionStateChanged` | 0 | `0x1C4B4A68` | `0x15C4B4A68` | Y |
| 1649 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_AddNotifyTicketAssignmentReceived` | 0 | `0x1C4B4A70` | `0x15C4B4A70` | Y |
| 1650 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_AddNotifyTicketClosed` | 0 | `0x1C4B4A78` | `0x15C4B4A78` | Y |
| 1651 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_AddNotifyTicketQueueStatusChanged` | 0 | `0x1C4B4A80` | `0x15C4B4A80` | Y |
| 1652 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_AddNotifyTicketStateChanged` | 0 | `0x1C4B4A88` | `0x15C4B4A88` | Y |
| 1653 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_CreateConstraint` | 0 | `0x1C4B4A90` | `0x15C4B4A90` | Y |
| 1654 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_CreateLobby` | 0 | `0x1C4B4A98` | `0x15C4B4A98` | Y |
| 1655 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_DeregisterSession` | 0 | `0x1C4B4AA0` | `0x15C4B4AA0` | Y |
| 1656 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_KickLobbyMember` | 0 | `0x1C4B4AA8` | `0x15C4B4AA8` | Y |
| 1657 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_PlayerCloseTicket` | 0 | `0x1C4B4AB0` | `0x15C4B4AB0` | Y |
| 1658 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_PlayerJoinTicket` | 0 | `0x1C4B4AB8` | `0x15C4B4AB8` | Y |
| 1659 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_PlayerTicketPauseQueue` | 0 | `0x1C4B4AC0` | `0x15C4B4AC0` | Y |
| 1660 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_PlayerTicketPopQueue` | 0 | `0x1C4B4AC8` | `0x15C4B4AC8` | Y |
| 1661 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_PlayerTicketResumeQueue` | 0 | `0x1C4B4AD0` | `0x15C4B4AD0` | Y |
| 1662 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_RegisterBackfillSession` | 0 | `0x1C4B4AD8` | `0x15C4B4AD8` | Y |
| 1663 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_RegisterSession` | 0 | `0x1C4B4AE0` | `0x15C4B4AE0` | Y |
| 1664 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_RemoveNotifySessionAssignmentRequestReceived` | 0 | `0x1C4B4AE8` | `0x15C4B4AE8` | Y |
| 1665 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_RemoveNotifySessionClosed` | 0 | `0x1C4B4AF0` | `0x15C4B4AF0` | Y |
| 1666 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_RemoveNotifySessionStateChanged` | 0 | `0x1C4B4AF8` | `0x15C4B4AF8` | Y |
| 1667 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_RemoveNotifyTicketAssignmentReceived` | 0 | `0x1C4B4B00` | `0x15C4B4B00` | Y |
| 1668 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_RemoveNotifyTicketClosed` | 0 | `0x1C4B4B08` | `0x15C4B4B08` | Y |
| 1669 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_RemoveNotifyTicketQueueStatusChanged` | 0 | `0x1C4B4B10` | `0x15C4B4B10` | Y |
| 1670 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_RemoveNotifyTicketStateChanged` | 0 | `0x1C4B4B18` | `0x15C4B4B18` | Y |
| 1671 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_SendSessionAssignmentResponse` | 0 | `0x1C4B4B20` | `0x15C4B4B20` | Y |
| 1672 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_StartLobby` | 0 | `0x1C4B4B28` | `0x15C4B4B28` | Y |
| 1673 | `EOSSDK-Win64-Shipping.dll` | `EOS_Matchmaking_UpdateBackfillSession` | 0 | `0x1C4B4B30` | `0x15C4B4B30` | Y |
| 1674 | `EOSSDK-Win64-Shipping.dll` | `EOS_Metrics_BeginPlayerSession` | 0 | `0x1C4B4B38` | `0x15C4B4B38` | Y |
| 1675 | `EOSSDK-Win64-Shipping.dll` | `EOS_Metrics_EndPlayerSession` | 0 | `0x1C4B4B40` | `0x15C4B4B40` | Y |
| 1676 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_AddNotifyInviteCreated` | 0 | `0x1C4B4B48` | `0x15C4B4B48` | Y |
| 1677 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_AddNotifyInviteExpired` | 0 | `0x1C4B4B50` | `0x15C4B4B50` | Y |
| 1678 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_AddNotifyJoinRequestCreated` | 0 | `0x1C4B4B58` | `0x15C4B4B58` | Y |
| 1679 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_AddNotifyJoinRequestExpired` | 0 | `0x1C4B4B60` | `0x15C4B4B60` | Y |
| 1680 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_AddNotifyMemberConnected` | 0 | `0x1C4B4B68` | `0x15C4B4B68` | Y |
| 1681 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_AddNotifyMemberDisconnected` | 0 | `0x1C4B4B70` | `0x15C4B4B70` | Y |
| 1682 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_AddNotifyMemberExpiredAfterDisconnect` | 0 | `0x1C4B4B78` | `0x15C4B4B78` | Y |
| 1683 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_AddNotifyMemberExpiredInSoloParty` | 0 | `0x1C4B4B80` | `0x15C4B4B80` | Y |
| 1684 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_AddNotifyMemberExpiredPartyDisbanded` | 0 | `0x1C4B4B88` | `0x15C4B4B88` | Y |
| 1685 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_AddNotifyMemberJoined` | 0 | `0x1C4B4B90` | `0x15C4B4B90` | Y |
| 1686 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_AddNotifyMemberKicked` | 0 | `0x1C4B4B98` | `0x15C4B4B98` | Y |
| 1687 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_AddNotifyMemberLeft` | 0 | `0x1C4B4BA0` | `0x15C4B4BA0` | Y |
| 1688 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_AddNotifyMemberStateUpdated` | 0 | `0x1C4B4BA8` | `0x15C4B4BA8` | Y |
| 1689 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_AddNotifyPartyUpdated` | 0 | `0x1C4B4BB0` | `0x15C4B4BB0` | Y |
| 1690 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_AddNotifyRTCRoomConnectionChanged` | 0 | `0x1C4B4BB8` | `0x15C4B4BB8` | Y |
| 1691 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_ClearMemberStateCache` | 0 | `0x1C4B4BC0` | `0x15C4B4BC0` | Y |
| 1692 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_ClearPartyInfoByPartyIdCache` | 0 | `0x1C4B4BC8` | `0x15C4B4BC8` | Y |
| 1693 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_ClearPartyInfoCache` | 0 | `0x1C4B4BD0` | `0x15C4B4BD0` | Y |
| 1694 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_CopyPartyInfoByPartyId` | 0 | `0x1C4B4BD8` | `0x15C4B4BD8` | Y |
| 1695 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_CopyPartyInfoByUserId` | 0 | `0x1C4B4BE0` | `0x15C4B4BE0` | Y |
| 1696 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_CreateParty` | 0 | `0x1C4B4BE8` | `0x15C4B4BE8` | Y |
| 1697 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_DeclineGroupInvite` | 0 | `0x1C4B4BF0` | `0x15C4B4BF0` | Y |
| 1698 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_DeclineInvite` | 0 | `0x1C4B4BF8` | `0x15C4B4BF8` | Y |
| 1699 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_DeclineJoinRequest` | 0 | `0x1C4B4C00` | `0x15C4B4C00` | Y |
| 1700 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_DisconnectFromParty` | 0 | `0x1C4B4C08` | `0x15C4B4C08` | Y |
| 1701 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_GetParty` | 0 | `0x1C4B4C10` | `0x15C4B4C10` | Y |
| 1702 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_GetRTCRoomName` | 0 | `0x1C4B4C18` | `0x15C4B4C18` | Y |
| 1703 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_JoinPartyByGroup` | 0 | `0x1C4B4C20` | `0x15C4B4C20` | Y |
| 1704 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_JoinPartyByPartyId` | 0 | `0x1C4B4C28` | `0x15C4B4C28` | Y |
| 1705 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_JoinRTCRoom` | 0 | `0x1C4B4C30` | `0x15C4B4C30` | Y |
| 1706 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_KeepMemberAlive` | 0 | `0x1C4B4C38` | `0x15C4B4C38` | Y |
| 1707 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_KickMember` | 0 | `0x1C4B4C40` | `0x15C4B4C40` | Y |
| 1708 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_LeaveParty` | 0 | `0x1C4B4C48` | `0x15C4B4C48` | Y |
| 1709 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_LeaveRTCRoom` | 0 | `0x1C4B4C50` | `0x15C4B4C50` | Y |
| 1710 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_PartyInfo_Release` | 0 | `0x1C4B4C58` | `0x15C4B4C58` | Y |
| 1711 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_PromoteMember` | 0 | `0x1C4B4C60` | `0x15C4B4C60` | Y |
| 1712 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_QueryUserPartyInfo` | 0 | `0x1C4B4C68` | `0x15C4B4C68` | Y |
| 1713 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_RemoveNotifyInviteCreated` | 0 | `0x1C4B4C70` | `0x15C4B4C70` | Y |
| 1714 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_RemoveNotifyInviteExpired` | 0 | `0x1C4B4C78` | `0x15C4B4C78` | Y |
| 1715 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_RemoveNotifyJoinRequestCreated` | 0 | `0x1C4B4C80` | `0x15C4B4C80` | Y |
| 1716 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_RemoveNotifyJoinRequestExpired` | 0 | `0x1C4B4C88` | `0x15C4B4C88` | Y |
| 1717 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_RemoveNotifyMemberConnected` | 0 | `0x1C4B4C90` | `0x15C4B4C90` | Y |
| 1718 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_RemoveNotifyMemberDisconnected` | 0 | `0x1C4B4C98` | `0x15C4B4C98` | Y |
| 1719 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_RemoveNotifyMemberExpiredAfterDisconnect` | 0 | `0x1C4B4CA0` | `0x15C4B4CA0` | Y |
| 1720 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_RemoveNotifyMemberExpiredInSoloParty` | 0 | `0x1C4B4CA8` | `0x15C4B4CA8` | Y |
| 1721 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_RemoveNotifyMemberExpiredPartyDisbanded` | 0 | `0x1C4B4CB0` | `0x15C4B4CB0` | Y |
| 1722 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_RemoveNotifyMemberJoined` | 0 | `0x1C4B4CB8` | `0x15C4B4CB8` | Y |
| 1723 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_RemoveNotifyMemberKicked` | 0 | `0x1C4B4CC0` | `0x15C4B4CC0` | Y |
| 1724 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_RemoveNotifyMemberLeft` | 0 | `0x1C4B4CC8` | `0x15C4B4CC8` | Y |
| 1725 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_RemoveNotifyMemberStateUpdated` | 0 | `0x1C4B4CD0` | `0x15C4B4CD0` | Y |
| 1726 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_RemoveNotifyPartyUpdated` | 0 | `0x1C4B4CD8` | `0x15C4B4CD8` | Y |
| 1727 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_RemoveNotifyRTCRoomConnectionChanged` | 0 | `0x1C4B4CE0` | `0x15C4B4CE0` | Y |
| 1728 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_SendInvite` | 0 | `0x1C4B4CE8` | `0x15C4B4CE8` | Y |
| 1729 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_SendJoinRequest` | 0 | `0x1C4B4CF0` | `0x15C4B4CF0` | Y |
| 1730 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_UpdateMemberState` | 0 | `0x1C4B4CF8` | `0x15C4B4CF8` | Y |
| 1731 | `EOSSDK-Win64-Shipping.dll` | `EOS_PartiesInternal_UpdateParty` | 0 | `0x1C4B4D00` | `0x15C4B4D00` | Y |
| 1732 | `EOSSDK-Win64-Shipping.dll` | `EOS_Parties_AddNotifyMemberJoined` | 0 | `0x1C4B4D08` | `0x15C4B4D08` | Y |
| 1733 | `EOSSDK-Win64-Shipping.dll` | `EOS_Parties_AddNotifyMemberLeft` | 0 | `0x1C4B4D10` | `0x15C4B4D10` | Y |
| 1734 | `EOSSDK-Win64-Shipping.dll` | `EOS_Parties_AddNotifyUserPartyInfoCached` | 0 | `0x1C4B4D18` | `0x15C4B4D18` | Y |
| 1735 | `EOSSDK-Win64-Shipping.dll` | `EOS_Parties_CopyUserPartyInfoByUserId` | 0 | `0x1C4B4D20` | `0x15C4B4D20` | Y |
| 1736 | `EOSSDK-Win64-Shipping.dll` | `EOS_Parties_RemoveNotifyMemberJoined` | 0 | `0x1C4B4D28` | `0x15C4B4D28` | Y |
| 1737 | `EOSSDK-Win64-Shipping.dll` | `EOS_Parties_RemoveNotifyMemberLeft` | 0 | `0x1C4B4D30` | `0x15C4B4D30` | Y |
| 1738 | `EOSSDK-Win64-Shipping.dll` | `EOS_Parties_RemoveNotifyUserPartyInfoCached` | 0 | `0x1C4B4D38` | `0x15C4B4D38` | Y |
| 1739 | `EOSSDK-Win64-Shipping.dll` | `EOS_Parties_SetSyncMode` | 0 | `0x1C4B4D40` | `0x15C4B4D40` | Y |
| 1740 | `EOSSDK-Win64-Shipping.dll` | `EOS_Parties_UserPartyInfo_Release` | 0 | `0x1C4B4D48` | `0x15C4B4D48` | Y |
| 1741 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_Create` | 0 | `0x1C4B4D50` | `0x15C4B4D50` | Y |
| 1742 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetAchievementsInterface` | 0 | `0x1C4B4D58` | `0x15C4B4D58` | Y |
| 1743 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetAntiCheatClientInterface` | 0 | `0x1C4B4D60` | `0x15C4B4D60` | Y |
| 1744 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetApplicationStatus` | 0 | `0x1C4B4D68` | `0x15C4B4D68` | Y |
| 1745 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetAuthInterface` | 0 | `0x1C4B4D70` | `0x15C4B4D70` | Y |
| 1746 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetConnectInterface` | 0 | `0x1C4B4D78` | `0x15C4B4D78` | Y |
| 1747 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetCustomInvitesInterface` | 0 | `0x1C4B4D80` | `0x15C4B4D80` | Y |
| 1748 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetDesktopCrossplayStatus` | 0 | `0x1C4B4D88` | `0x15C4B4D88` | Y |
| 1749 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetEcomInterface` | 0 | `0x1C4B4D90` | `0x15C4B4D90` | Y |
| 1750 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetEpicConnectInterface` | 0 | `0x1C4B4D98` | `0x15C4B4D98` | Y |
| 1751 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetFeatureOverrideInterface` | 0 | `0x1C4B4DA0` | `0x15C4B4DA0` | Y |
| 1752 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetFriendsInterface` | 0 | `0x1C4B4DA8` | `0x15C4B4DA8` | Y |
| 1753 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetGameClipsInterface` | 0 | `0x1C4B4DB0` | `0x15C4B4DB0` | Y |
| 1754 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetInventoryInterface` | 0 | `0x1C4B4DB8` | `0x15C4B4DB8` | Y |
| 1755 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetK3SInterface` | 0 | `0x1C4B4DC0` | `0x15C4B4DC0` | Y |
| 1756 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetLeaderboardsInterface` | 0 | `0x1C4B4DC8` | `0x15C4B4DC8` | Y |
| 1757 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetLobbyInterface` | 0 | `0x1C4B4DD0` | `0x15C4B4DD0` | Y |
| 1758 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetMatchmakingInterface` | 0 | `0x1C4B4DD8` | `0x15C4B4DD8` | Y |
| 1759 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetMetricsInterface` | 0 | `0x1C4B4DE0` | `0x15C4B4DE0` | Y |
| 1760 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetNetworkStatus` | 0 | `0x1C4B4DE8` | `0x15C4B4DE8` | Y |
| 1761 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetOverrideCountryCode` | 0 | `0x1C4B4DF0` | `0x15C4B4DF0` | Y |
| 1762 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetOverrideLocaleCode` | 0 | `0x1C4B4DF8` | `0x15C4B4DF8` | Y |
| 1763 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetPartiesInterface` | 0 | `0x1C4B4E00` | `0x15C4B4E00` | Y |
| 1764 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetPartiesInternalInterface` | 0 | `0x1C4B4E08` | `0x15C4B4E08` | Y |
| 1765 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetPlayerDataStorageInterface` | 0 | `0x1C4B4E10` | `0x15C4B4E10` | Y |
| 1766 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetPresenceInterface` | 0 | `0x1C4B4E18` | `0x15C4B4E18` | Y |
| 1767 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetRTCInterface` | 0 | `0x1C4B4E20` | `0x15C4B4E20` | Y |
| 1768 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetReportsInterface` | 0 | `0x1C4B4E28` | `0x15C4B4E28` | Y |
| 1769 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetSanctionsInterface` | 0 | `0x1C4B4E30` | `0x15C4B4E30` | Y |
| 1770 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetSessionsInterface` | 0 | `0x1C4B4E38` | `0x15C4B4E38` | Y |
| 1771 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetStatsInterface` | 0 | `0x1C4B4E40` | `0x15C4B4E40` | Y |
| 1772 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetTextChatClientInterface` | 0 | `0x1C4B4E48` | `0x15C4B4E48` | Y |
| 1773 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetTextChatServerInterface` | 0 | `0x1C4B4E50` | `0x15C4B4E50` | Y |
| 1774 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetTextToSpeechInterface` | 0 | `0x1C4B4E58` | `0x15C4B4E58` | Y |
| 1775 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetTitleStorageInterface` | 0 | `0x1C4B4E60` | `0x15C4B4E60` | Y |
| 1776 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetUIInterface` | 0 | `0x1C4B4E68` | `0x15C4B4E68` | Y |
| 1777 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetUserInfoInterface` | 0 | `0x1C4B4E70` | `0x15C4B4E70` | Y |
| 1778 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetWeblinksInterface` | 0 | `0x1C4B4E78` | `0x15C4B4E78` | Y |
| 1779 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_GetWorldInventoryInterface` | 0 | `0x1C4B4E80` | `0x15C4B4E80` | Y |
| 1780 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_Release` | 0 | `0x1C4B4E88` | `0x15C4B4E88` | Y |
| 1781 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_SetApplicationStatus` | 0 | `0x1C4B4E90` | `0x15C4B4E90` | Y |
| 1782 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_SetNetworkStatus` | 0 | `0x1C4B4E98` | `0x15C4B4E98` | Y |
| 1783 | `EOSSDK-Win64-Shipping.dll` | `EOS_Platform_Tick` | 0 | `0x1C4B4EA0` | `0x15C4B4EA0` | Y |
| 1784 | `EOSSDK-Win64-Shipping.dll` | `EOS_PlayerDataStorageFileTransferRequest_CancelRequest` | 0 | `0x1C4B4EA8` | `0x15C4B4EA8` | Y |
| 1785 | `EOSSDK-Win64-Shipping.dll` | `EOS_PlayerDataStorageFileTransferRequest_Release` | 0 | `0x1C4B4EB0` | `0x15C4B4EB0` | Y |
| 1786 | `EOSSDK-Win64-Shipping.dll` | `EOS_PlayerDataStorage_CopyFileMetadataAtIndex` | 0 | `0x1C4B4EB8` | `0x15C4B4EB8` | Y |
| 1787 | `EOSSDK-Win64-Shipping.dll` | `EOS_PlayerDataStorage_DeleteFile` | 0 | `0x1C4B4EC0` | `0x15C4B4EC0` | Y |
| 1788 | `EOSSDK-Win64-Shipping.dll` | `EOS_PlayerDataStorage_DuplicateFile` | 0 | `0x1C4B4EC8` | `0x15C4B4EC8` | Y |
| 1789 | `EOSSDK-Win64-Shipping.dll` | `EOS_PlayerDataStorage_FileMetadata_Release` | 0 | `0x1C4B4ED0` | `0x15C4B4ED0` | Y |
| 1790 | `EOSSDK-Win64-Shipping.dll` | `EOS_PlayerDataStorage_GetFileMetadataCount` | 0 | `0x1C4B4ED8` | `0x15C4B4ED8` | Y |
| 1791 | `EOSSDK-Win64-Shipping.dll` | `EOS_PlayerDataStorage_QueryFileList` | 0 | `0x1C4B4EE0` | `0x15C4B4EE0` | Y |
| 1792 | `EOSSDK-Win64-Shipping.dll` | `EOS_PlayerDataStorage_ReadFile` | 0 | `0x1C4B4EE8` | `0x15C4B4EE8` | Y |
| 1793 | `EOSSDK-Win64-Shipping.dll` | `EOS_PlayerDataStorage_WriteFile` | 0 | `0x1C4B4EF0` | `0x15C4B4EF0` | Y |
| 1794 | `EOSSDK-Win64-Shipping.dll` | `EOS_PresenceModification_DeleteData` | 0 | `0x1C4B4EF8` | `0x15C4B4EF8` | Y |
| 1795 | `EOSSDK-Win64-Shipping.dll` | `EOS_PresenceModification_GlobalSetParty` | 0 | `0x1C4B4F00` | `0x15C4B4F00` | Y |
| 1796 | `EOSSDK-Win64-Shipping.dll` | `EOS_PresenceModification_Release` | 0 | `0x1C4B4F08` | `0x15C4B4F08` | Y |
| 1797 | `EOSSDK-Win64-Shipping.dll` | `EOS_PresenceModification_SetData` | 0 | `0x1C4B4F10` | `0x15C4B4F10` | Y |
| 1798 | `EOSSDK-Win64-Shipping.dll` | `EOS_PresenceModification_SetRawRichText` | 0 | `0x1C4B4F18` | `0x15C4B4F18` | Y |
| 1799 | `EOSSDK-Win64-Shipping.dll` | `EOS_PresenceModification_SetStatus` | 0 | `0x1C4B4F20` | `0x15C4B4F20` | Y |
| 1800 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_AddNotifyJoinGameAccepted` | 0 | `0x1C4B4F28` | `0x15C4B4F28` | Y |
| 1801 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_AddNotifyOnPresenceChanged` | 0 | `0x1C4B4F30` | `0x15C4B4F30` | Y |
| 1802 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_CopyPresence` | 0 | `0x1C4B4F38` | `0x15C4B4F38` | Y |
| 1803 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_CreatePresenceModification` | 0 | `0x1C4B4F40` | `0x15C4B4F40` | Y |
| 1804 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_GlobalAddNotifyOnPresenceChanged` | 0 | `0x1C4B4F48` | `0x15C4B4F48` | Y |
| 1805 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_GlobalCopyPresence` | 0 | `0x1C4B4F50` | `0x15C4B4F50` | Y |
| 1806 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_GlobalCreatePresenceModification` | 0 | `0x1C4B4F58` | `0x15C4B4F58` | Y |
| 1807 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_GlobalHasExplicitPresence` | 0 | `0x1C4B4F60` | `0x15C4B4F60` | Y |
| 1808 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_GlobalInfo_Release` | 0 | `0x1C4B4F68` | `0x15C4B4F68` | Y |
| 1809 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_GlobalQueryPresence` | 0 | `0x1C4B4F70` | `0x15C4B4F70` | Y |
| 1810 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_GlobalRemoveNotifyOnPresenceChanged` | 0 | `0x1C4B4F78` | `0x15C4B4F78` | Y |
| 1811 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_HasPresence` | 0 | `0x1C4B4F80` | `0x15C4B4F80` | Y |
| 1812 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_Info_Release` | 0 | `0x1C4B4F88` | `0x15C4B4F88` | Y |
| 1813 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_QueryPresence` | 0 | `0x1C4B4F90` | `0x15C4B4F90` | Y |
| 1814 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_RemoveNotifyJoinGameAccepted` | 0 | `0x1C4B4F98` | `0x15C4B4F98` | Y |
| 1815 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_RemoveNotifyOnPresenceChanged` | 0 | `0x1C4B4FA0` | `0x15C4B4FA0` | Y |
| 1816 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_SetGlobalPresence` | 0 | `0x1C4B4FA8` | `0x15C4B4FA8` | Y |
| 1817 | `EOSSDK-Win64-Shipping.dll` | `EOS_Presence_SetPresence` | 0 | `0x1C4B4FB0` | `0x15C4B4FB0` | Y |
| 1818 | `EOSSDK-Win64-Shipping.dll` | `EOS_ProductUserId_FromString` | 0 | `0x1C4B4FB8` | `0x15C4B4FB8` | Y |
| 1819 | `EOSSDK-Win64-Shipping.dll` | `EOS_ProductUserId_IsValid` | 0 | `0x1C4B4FC0` | `0x15C4B4FC0` | Y |
| 1820 | `EOSSDK-Win64-Shipping.dll` | `EOS_ProductUserId_ToString` | 0 | `0x1C4B4FC8` | `0x15C4B4FC8` | Y |
| 1821 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudioModeration_AddNotifyParticipantStatusChanged` | 0 | `0x1C4B4FD0` | `0x15C4B4FD0` | Y |
| 1822 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudioModeration_BindRoom` | 0 | `0x1C4B4FD8` | `0x15C4B4FD8` | Y |
| 1823 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudioModeration_CopyRecordInformation` | 0 | `0x1C4B4FE0` | `0x15C4B4FE0` | Y |
| 1824 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudioModeration_Create` | 0 | `0x1C4B4FE8` | `0x15C4B4FE8` | Y |
| 1825 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudioModeration_CreateBuffer` | 0 | `0x1C4B4FF0` | `0x15C4B4FF0` | Y |
| 1826 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudioModeration_Destroy` | 0 | `0x1C4B4FF8` | `0x15C4B4FF8` | Y |
| 1827 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudioModeration_DestroyBuffer` | 0 | `0x1C4B5000` | `0x15C4B5000` | Y |
| 1828 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudioModeration_QueryRecordInformation` | 0 | `0x1C4B5008` | `0x15C4B5008` | Y |
| 1829 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudioModeration_RecordInformation_Release` | 0 | `0x1C4B5010` | `0x15C4B5010` | Y |
| 1830 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudioModeration_RemoveNotifyParticipantStatusChanged` | 0 | `0x1C4B5018` | `0x15C4B5018` | Y |
| 1831 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudioModeration_Resume` | 0 | `0x1C4B5020` | `0x15C4B5020` | Y |
| 1832 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudioModeration_StartUpload` | 0 | `0x1C4B5028` | `0x15C4B5028` | Y |
| 1833 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudioModeration_StopUpload` | 0 | `0x1C4B5030` | `0x15C4B5030` | Y |
| 1834 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudioModeration_Suspend` | 0 | `0x1C4B5038` | `0x15C4B5038` | Y |
| 1835 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudioModeration_UpdateSendingSignature` | 0 | `0x1C4B5040` | `0x15C4B5040` | Y |
| 1836 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_AddNotifyAudioBeforeRender` | 0 | `0x1C4B5048` | `0x15C4B5048` | Y |
| 1837 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_AddNotifyAudioBeforeSend` | 0 | `0x1C4B5050` | `0x15C4B5050` | Y |
| 1838 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_AddNotifyAudioDevicesChanged` | 0 | `0x1C4B5058` | `0x15C4B5058` | Y |
| 1839 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_AddNotifyAudioInputState` | 0 | `0x1C4B5060` | `0x15C4B5060` | Y |
| 1840 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_AddNotifyParticipantUpdated` | 0 | `0x1C4B5068` | `0x15C4B5068` | Y |
| 1841 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_CopyInputDeviceInformationByIndex` | 0 | `0x1C4B5070` | `0x15C4B5070` | Y |
| 1842 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_CopyOutputDeviceInformationByIndex` | 0 | `0x1C4B5078` | `0x15C4B5078` | Y |
| 1843 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_GetInputDevicesCount` | 0 | `0x1C4B5080` | `0x15C4B5080` | Y |
| 1844 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_GetModerationInterface` | 0 | `0x1C4B5088` | `0x15C4B5088` | Y |
| 1845 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_GetOutputDevicesCount` | 0 | `0x1C4B5090` | `0x15C4B5090` | Y |
| 1846 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_InputDeviceInformation_Release` | 0 | `0x1C4B5098` | `0x15C4B5098` | Y |
| 1847 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_OutputDeviceInformation_Release` | 0 | `0x1C4B50A0` | `0x15C4B50A0` | Y |
| 1848 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_QueryInputDevicesInformation` | 0 | `0x1C4B50A8` | `0x15C4B50A8` | Y |
| 1849 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_QueryOutputDevicesInformation` | 0 | `0x1C4B50B0` | `0x15C4B50B0` | Y |
| 1850 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_RemoveNotifyAudioBeforeRender` | 0 | `0x1C4B50B8` | `0x15C4B50B8` | Y |
| 1851 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_RemoveNotifyAudioBeforeSend` | 0 | `0x1C4B50C0` | `0x15C4B50C0` | Y |
| 1852 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_RemoveNotifyAudioDevicesChanged` | 0 | `0x1C4B50C8` | `0x15C4B50C8` | Y |
| 1853 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_RemoveNotifyAudioInputState` | 0 | `0x1C4B50D0` | `0x15C4B50D0` | Y |
| 1854 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_RemoveNotifyParticipantUpdated` | 0 | `0x1C4B50D8` | `0x15C4B50D8` | Y |
| 1855 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_SetInputDeviceSettings` | 0 | `0x1C4B50E0` | `0x15C4B50E0` | Y |
| 1856 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_SetOutputDeviceSettings` | 0 | `0x1C4B50E8` | `0x15C4B50E8` | Y |
| 1857 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_SetPosition` | 0 | `0x1C4B50F0` | `0x15C4B50F0` | Y |
| 1858 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_SetPriorityList` | 0 | `0x1C4B50F8` | `0x15C4B50F8` | Y |
| 1859 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_UpdateEchoReference` | 0 | `0x1C4B5100` | `0x15C4B5100` | Y |
| 1860 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_UpdateParticipantVolume` | 0 | `0x1C4B5108` | `0x15C4B5108` | Y |
| 1861 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_UpdateReceiving` | 0 | `0x1C4B5110` | `0x15C4B5110` | Y |
| 1862 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_UpdateReceivingVolume` | 0 | `0x1C4B5118` | `0x15C4B5118` | Y |
| 1863 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_UpdateSending` | 0 | `0x1C4B5120` | `0x15C4B5120` | Y |
| 1864 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCAudio_UpdateSendingVolume` | 0 | `0x1C4B5128` | `0x15C4B5128` | Y |
| 1865 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCData_AddNotifyDataReceived` | 0 | `0x1C4B5130` | `0x15C4B5130` | Y |
| 1866 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCData_RemoveNotifyDataReceived` | 0 | `0x1C4B5138` | `0x15C4B5138` | Y |
| 1867 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCData_UpdateReceiving` | 0 | `0x1C4B5140` | `0x15C4B5140` | Y |
| 1868 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCUserId_FromEpicAccountId` | 0 | `0x1C4B5148` | `0x15C4B5148` | Y |
| 1869 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCUserId_FromProductUserId` | 0 | `0x1C4B5150` | `0x15C4B5150` | Y |
| 1870 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCUserId_IsValid` | 0 | `0x1C4B5158` | `0x15C4B5158` | Y |
| 1871 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTCUserId_ToString` | 0 | `0x1C4B5160` | `0x15C4B5160` | Y |
| 1872 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTC_AddNotifyDisconnected` | 0 | `0x1C4B5168` | `0x15C4B5168` | Y |
| 1873 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTC_AddNotifyParticipantStatusChanged` | 0 | `0x1C4B5170` | `0x15C4B5170` | Y |
| 1874 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTC_AddNotifyRoomBeforeJoin` | 0 | `0x1C4B5178` | `0x15C4B5178` | Y |
| 1875 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTC_AddNotifyRoomStatisticsUpdated` | 0 | `0x1C4B5180` | `0x15C4B5180` | Y |
| 1876 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTC_BlockParticipant` | 0 | `0x1C4B5188` | `0x15C4B5188` | Y |
| 1877 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTC_GetAudioInterface` | 0 | `0x1C4B5190` | `0x15C4B5190` | Y |
| 1878 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTC_GetDataInterface` | 0 | `0x1C4B5198` | `0x15C4B5198` | Y |
| 1879 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTC_JoinRoom` | 0 | `0x1C4B51A0` | `0x15C4B51A0` | Y |
| 1880 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTC_LeaveRoom` | 0 | `0x1C4B51A8` | `0x15C4B51A8` | Y |
| 1881 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTC_RemoveNotifyDisconnected` | 0 | `0x1C4B51B0` | `0x15C4B51B0` | Y |
| 1882 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTC_RemoveNotifyParticipantStatusChanged` | 0 | `0x1C4B51B8` | `0x15C4B51B8` | Y |
| 1883 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTC_RemoveNotifyRoomBeforeJoin` | 0 | `0x1C4B51C0` | `0x15C4B51C0` | Y |
| 1884 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTC_RemoveNotifyRoomStatisticsUpdated` | 0 | `0x1C4B51C8` | `0x15C4B51C8` | Y |
| 1885 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTC_SetRoomSetting` | 0 | `0x1C4B51D0` | `0x15C4B51D0` | Y |
| 1886 | `EOSSDK-Win64-Shipping.dll` | `EOS_RTC_SetSetting` | 0 | `0x1C4B51D8` | `0x15C4B51D8` | Y |
| 1887 | `EOSSDK-Win64-Shipping.dll` | `EOS_Reports_SendPlayerBehaviorReport` | 0 | `0x1C4B51E0` | `0x15C4B51E0` | Y |
| 1888 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sanctions_CopyPlayerSanctionByIndex` | 0 | `0x1C4B51E8` | `0x15C4B51E8` | Y |
| 1889 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sanctions_CreatePlayerSanctionAppeal` | 0 | `0x1C4B51F0` | `0x15C4B51F0` | Y |
| 1890 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sanctions_GetPlayerSanctionCount` | 0 | `0x1C4B51F8` | `0x15C4B51F8` | Y |
| 1891 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sanctions_PlayerSanction_Release` | 0 | `0x1C4B5200` | `0x15C4B5200` | Y |
| 1892 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sanctions_QueryActivePlayerSanctions` | 0 | `0x1C4B5208` | `0x15C4B5208` | Y |
| 1893 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionDetails_Attribute_Release` | 0 | `0x1C4B5210` | `0x15C4B5210` | Y |
| 1894 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionDetails_CopyInfo` | 0 | `0x1C4B5218` | `0x15C4B5218` | Y |
| 1895 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionDetails_CopySessionAttributeByIndex` | 0 | `0x1C4B5220` | `0x15C4B5220` | Y |
| 1896 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionDetails_GetSessionAttributeCount` | 0 | `0x1C4B5228` | `0x15C4B5228` | Y |
| 1897 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionDetails_Info_Release` | 0 | `0x1C4B5230` | `0x15C4B5230` | Y |
| 1898 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionDetails_Release` | 0 | `0x1C4B5238` | `0x15C4B5238` | Y |
| 1899 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionModification_AddAttribute` | 0 | `0x1C4B5240` | `0x15C4B5240` | Y |
| 1900 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionModification_Release` | 0 | `0x1C4B5248` | `0x15C4B5248` | Y |
| 1901 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionModification_RemoveAttribute` | 0 | `0x1C4B5250` | `0x15C4B5250` | Y |
| 1902 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionModification_SetBucketId` | 0 | `0x1C4B5258` | `0x15C4B5258` | Y |
| 1903 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionModification_SetHostAddress` | 0 | `0x1C4B5260` | `0x15C4B5260` | Y |
| 1904 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionModification_SetInvitesAllowed` | 0 | `0x1C4B5268` | `0x15C4B5268` | Y |
| 1905 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionModification_SetJoinInProgressAllowed` | 0 | `0x1C4B5270` | `0x15C4B5270` | Y |
| 1906 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionModification_SetMaxPlayers` | 0 | `0x1C4B5278` | `0x15C4B5278` | Y |
| 1907 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionModification_SetPermissionLevel` | 0 | `0x1C4B5280` | `0x15C4B5280` | Y |
| 1908 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionSearch_CopySearchResultByIndex` | 0 | `0x1C4B5288` | `0x15C4B5288` | Y |
| 1909 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionSearch_Find` | 0 | `0x1C4B5290` | `0x15C4B5290` | Y |
| 1910 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionSearch_GetSearchResultCount` | 0 | `0x1C4B5298` | `0x15C4B5298` | Y |
| 1911 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionSearch_Release` | 0 | `0x1C4B52A0` | `0x15C4B52A0` | Y |
| 1912 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionSearch_SetMaxResults` | 0 | `0x1C4B52A8` | `0x15C4B52A8` | Y |
| 1913 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionSearch_SetParameter` | 0 | `0x1C4B52B0` | `0x15C4B52B0` | Y |
| 1914 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionSearch_SetSessionId` | 0 | `0x1C4B52B8` | `0x15C4B52B8` | Y |
| 1915 | `EOSSDK-Win64-Shipping.dll` | `EOS_SessionSearch_SetTargetUserId` | 0 | `0x1C4B52C0` | `0x15C4B52C0` | Y |
| 1916 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_AddNotifyJoinSessionAccepted` | 0 | `0x1C4B52C8` | `0x15C4B52C8` | Y |
| 1917 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_AddNotifyLeaveSessionRequested` | 0 | `0x1C4B52D0` | `0x15C4B52D0` | Y |
| 1918 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_AddNotifySessionInviteAccepted` | 0 | `0x1C4B52D8` | `0x15C4B52D8` | Y |
| 1919 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_AddNotifySessionInviteReceived` | 0 | `0x1C4B52E0` | `0x15C4B52E0` | Y |
| 1920 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_CopyActiveSessionHandle` | 0 | `0x1C4B52E8` | `0x15C4B52E8` | Y |
| 1921 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_CopySessionHandleByInviteId` | 0 | `0x1C4B52F0` | `0x15C4B52F0` | Y |
| 1922 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_CopySessionHandleByUiEventId` | 0 | `0x1C4B52F8` | `0x15C4B52F8` | Y |
| 1923 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_CreateSessionModification` | 0 | `0x1C4B5300` | `0x15C4B5300` | Y |
| 1924 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_CreateSessionSearch` | 0 | `0x1C4B5308` | `0x15C4B5308` | Y |
| 1925 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_DestroySession` | 0 | `0x1C4B5310` | `0x15C4B5310` | Y |
| 1926 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_EndSession` | 0 | `0x1C4B5318` | `0x15C4B5318` | Y |
| 1927 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_JoinSession` | 0 | `0x1C4B5320` | `0x15C4B5320` | Y |
| 1928 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_RegisterPlayers` | 0 | `0x1C4B5328` | `0x15C4B5328` | Y |
| 1929 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_RejectInvite` | 0 | `0x1C4B5330` | `0x15C4B5330` | Y |
| 1930 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_RemoveNotifyJoinSessionAccepted` | 0 | `0x1C4B5338` | `0x15C4B5338` | Y |
| 1931 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_RemoveNotifyLeaveSessionRequested` | 0 | `0x1C4B5340` | `0x15C4B5340` | Y |
| 1932 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_RemoveNotifySessionInviteAccepted` | 0 | `0x1C4B5348` | `0x15C4B5348` | Y |
| 1933 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_RemoveNotifySessionInviteReceived` | 0 | `0x1C4B5350` | `0x15C4B5350` | Y |
| 1934 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_SendInvite` | 0 | `0x1C4B5358` | `0x15C4B5358` | Y |
| 1935 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_StartSession` | 0 | `0x1C4B5360` | `0x15C4B5360` | Y |
| 1936 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_UnregisterPlayers` | 0 | `0x1C4B5368` | `0x15C4B5368` | Y |
| 1937 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_UpdateSession` | 0 | `0x1C4B5370` | `0x15C4B5370` | Y |
| 1938 | `EOSSDK-Win64-Shipping.dll` | `EOS_Sessions_UpdateSessionModification` | 0 | `0x1C4B5378` | `0x15C4B5378` | Y |
| 1939 | `EOSSDK-Win64-Shipping.dll` | `EOS_Shutdown` | 0 | `0x1C4B5380` | `0x15C4B5380` | Y |
| 1940 | `EOSSDK-Win64-Shipping.dll` | `EOS_Stats_CopyStatByName` | 0 | `0x1C4B5388` | `0x15C4B5388` | Y |
| 1941 | `EOSSDK-Win64-Shipping.dll` | `EOS_Stats_IngestStat` | 0 | `0x1C4B5390` | `0x15C4B5390` | Y |
| 1942 | `EOSSDK-Win64-Shipping.dll` | `EOS_Stats_QueryStats` | 0 | `0x1C4B5398` | `0x15C4B5398` | Y |
| 1943 | `EOSSDK-Win64-Shipping.dll` | `EOS_Stats_Stat_Release` | 0 | `0x1C4B53A0` | `0x15C4B53A0` | Y |
| 1944 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddConversationMembers` | 0 | `0x1C4B53A8` | `0x15C4B53A8` | Y |
| 1945 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyConversationActivated` | 0 | `0x1C4B53B0` | `0x15C4B53B0` | Y |
| 1946 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyConversationCreated` | 0 | `0x1C4B53B8` | `0x15C4B53B8` | Y |
| 1947 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyConversationDeactivated` | 0 | `0x1C4B53C0` | `0x15C4B53C0` | Y |
| 1948 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyConversationDeleted` | 0 | `0x1C4B53C8` | `0x15C4B53C8` | Y |
| 1949 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyConversationTitleChange` | 0 | `0x1C4B53D0` | `0x15C4B53D0` | Y |
| 1950 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyInviteRejected` | 0 | `0x1C4B53D8` | `0x15C4B53D8` | Y |
| 1951 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyMembersJoin` | 0 | `0x1C4B53E0` | `0x15C4B53E0` | Y |
| 1952 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyMembersLeft` | 0 | `0x1C4B53E8` | `0x15C4B53E8` | Y |
| 1953 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyMessageDeleted` | 0 | `0x1C4B53F0` | `0x15C4B53F0` | Y |
| 1954 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyMessageRedacted` | 0 | `0x1C4B53F8` | `0x15C4B53F8` | Y |
| 1955 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyNewChildConversationCreated` | 0 | `0x1C4B5400` | `0x15C4B5400` | Y |
| 1956 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyNewConversationMessage` | 0 | `0x1C4B5408` | `0x15C4B5408` | Y |
| 1957 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyNewDirectMessage` | 0 | `0x1C4B5410` | `0x15C4B5410` | Y |
| 1958 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyNewInvite` | 0 | `0x1C4B5418` | `0x15C4B5418` | Y |
| 1959 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyPlatformFriendshipCheckReceived` | 0 | `0x1C4B5420` | `0x15C4B5420` | Y |
| 1960 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_AddNotifyReportabilityChange` | 0 | `0x1C4B5428` | `0x15C4B5428` | Y |
| 1961 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_ChangeConversationTitle` | 0 | `0x1C4B5430` | `0x15C4B5430` | Y |
| 1962 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_ClearConversationDetailsCache` | 0 | `0x1C4B5438` | `0x15C4B5438` | Y |
| 1963 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_ClearConversationMessagesCache` | 0 | `0x1C4B5440` | `0x15C4B5440` | Y |
| 1964 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_ClearDirectMessageConversationDetailsCache` | 0 | `0x1C4B5448` | `0x15C4B5448` | Y |
| 1965 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_ClearPersistentConversationsInfoCache` | 0 | `0x1C4B5450` | `0x15C4B5450` | Y |
| 1966 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_ConfirmPlatformFriendship` | 0 | `0x1C4B5458` | `0x15C4B5458` | Y |
| 1967 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_ConversationDetails_Release` | 0 | `0x1C4B5460` | `0x15C4B5460` | Y |
| 1968 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_ConversationMessage_Release` | 0 | `0x1C4B5468` | `0x15C4B5468` | Y |
| 1969 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_CopyConversationDetailsByConversationId` | 0 | `0x1C4B5470` | `0x15C4B5470` | Y |
| 1970 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_CopyConversationMessageByIndex` | 0 | `0x1C4B5478` | `0x15C4B5478` | Y |
| 1971 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_CopyDirectMessageConversationDetailsByUserId` | 0 | `0x1C4B5480` | `0x15C4B5480` | Y |
| 1972 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_CopyPersistentConversationsInfoByConversationId` | 0 | `0x1C4B5488` | `0x15C4B5488` | Y |
| 1973 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_CopyPersistentConversationsInfoByIndex` | 0 | `0x1C4B5490` | `0x15C4B5490` | Y |
| 1974 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_CreateConversation` | 0 | `0x1C4B5498` | `0x15C4B5498` | Y |
| 1975 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_PersistentConversationInfo_Release` | 0 | `0x1C4B54A0` | `0x15C4B54A0` | Y |
| 1976 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_QueryConversationDetails` | 0 | `0x1C4B54A8` | `0x15C4B54A8` | Y |
| 1977 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_QueryConversationMessages` | 0 | `0x1C4B54B0` | `0x15C4B54B0` | Y |
| 1978 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_QueryDirectMessageConversationDetails` | 0 | `0x1C4B54B8` | `0x15C4B54B8` | Y |
| 1979 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_QueryPersistentConversationInfo` | 0 | `0x1C4B54C0` | `0x15C4B54C0` | Y |
| 1980 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_QueryPersistentConversationsInfo` | 0 | `0x1C4B54C8` | `0x15C4B54C8` | Y |
| 1981 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_QueryUserConversationSummary` | 0 | `0x1C4B54D0` | `0x15C4B54D0` | Y |
| 1982 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveConversationMember` | 0 | `0x1C4B54D8` | `0x15C4B54D8` | Y |
| 1983 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyConversationActivated` | 0 | `0x1C4B54E0` | `0x15C4B54E0` | Y |
| 1984 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyConversationCreated` | 0 | `0x1C4B54E8` | `0x15C4B54E8` | Y |
| 1985 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyConversationDeactivated` | 0 | `0x1C4B54F0` | `0x15C4B54F0` | Y |
| 1986 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyConversationDeleted` | 0 | `0x1C4B54F8` | `0x15C4B54F8` | Y |
| 1987 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyConversationTitleChange` | 0 | `0x1C4B5500` | `0x15C4B5500` | Y |
| 1988 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyInviteRejected` | 0 | `0x1C4B5508` | `0x15C4B5508` | Y |
| 1989 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyMembersJoin` | 0 | `0x1C4B5510` | `0x15C4B5510` | Y |
| 1990 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyMembersLeft` | 0 | `0x1C4B5518` | `0x15C4B5518` | Y |
| 1991 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyMessageDeleted` | 0 | `0x1C4B5520` | `0x15C4B5520` | Y |
| 1992 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyMessageRedacted` | 0 | `0x1C4B5528` | `0x15C4B5528` | Y |
| 1993 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyNewChildConversationCreated` | 0 | `0x1C4B5530` | `0x15C4B5530` | Y |
| 1994 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyNewConversationMessage` | 0 | `0x1C4B5538` | `0x15C4B5538` | Y |
| 1995 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyNewDirectMessage` | 0 | `0x1C4B5540` | `0x15C4B5540` | Y |
| 1996 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyNewInvite` | 0 | `0x1C4B5548` | `0x15C4B5548` | Y |
| 1997 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyPlatformFriendshipCheckReceived` | 0 | `0x1C4B5550` | `0x15C4B5550` | Y |
| 1998 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_RemoveNotifyReportabilityChange` | 0 | `0x1C4B5558` | `0x15C4B5558` | Y |
| 1999 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_SendConversationMessage` | 0 | `0x1C4B5560` | `0x15C4B5560` | Y |
| 2000 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_SendDirectMessage` | 0 | `0x1C4B5568` | `0x15C4B5568` | Y |
| 2001 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_UpdateInvite` | 0 | `0x1C4B5570` | `0x15C4B5570` | Y |
| 2002 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatClient_FN_UpdateLastReadMessage` | 0 | `0x1C4B5578` | `0x15C4B5578` | Y |
| 2003 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatServer_FN_AddConversationMembers` | 0 | `0x1C4B5580` | `0x15C4B5580` | Y |
| 2004 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatServer_FN_CreateConversation` | 0 | `0x1C4B5588` | `0x15C4B5588` | Y |
| 2005 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatServer_FN_DeleteConversation` | 0 | `0x1C4B5590` | `0x15C4B5590` | Y |
| 2006 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextChatServer_FN_RemoveConversationMembers` | 0 | `0x1C4B5598` | `0x15C4B5598` | Y |
| 2007 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextToSpeech_GetSpeechChunk` | 0 | `0x1C4B55A0` | `0x15C4B55A0` | Y |
| 2008 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextToSpeech_RequestSpeechSynthesis` | 0 | `0x1C4B55A8` | `0x15C4B55A8` | Y |
| 2009 | `EOSSDK-Win64-Shipping.dll` | `EOS_TextToSpeech_SynthesizeSpeech` | 0 | `0x1C4B55B0` | `0x15C4B55B0` | Y |
| 2010 | `EOSSDK-Win64-Shipping.dll` | `EOS_TitleStorageFileTransferRequest_Release` | 0 | `0x1C4B55B8` | `0x15C4B55B8` | Y |
| 2011 | `EOSSDK-Win64-Shipping.dll` | `EOS_TitleStorage_CopyFileMetadataAtIndex` | 0 | `0x1C4B55C0` | `0x15C4B55C0` | Y |
| 2012 | `EOSSDK-Win64-Shipping.dll` | `EOS_TitleStorage_DeleteCache` | 0 | `0x1C4B55C8` | `0x15C4B55C8` | Y |
| 2013 | `EOSSDK-Win64-Shipping.dll` | `EOS_TitleStorage_FileMetadata_Release` | 0 | `0x1C4B55D0` | `0x15C4B55D0` | Y |
| 2014 | `EOSSDK-Win64-Shipping.dll` | `EOS_TitleStorage_GetFileMetadataCount` | 0 | `0x1C4B55D8` | `0x15C4B55D8` | Y |
| 2015 | `EOSSDK-Win64-Shipping.dll` | `EOS_TitleStorage_QueryFileList` | 0 | `0x1C4B55E0` | `0x15C4B55E0` | Y |
| 2016 | `EOSSDK-Win64-Shipping.dll` | `EOS_TitleStorage_ReadFile` | 0 | `0x1C4B55E8` | `0x15C4B55E8` | Y |
| 2017 | `EOSSDK-Win64-Shipping.dll` | `EOS_UI_AddNotifyDisplaySettingsUpdated` | 0 | `0x1C4B55F0` | `0x15C4B55F0` | Y |
| 2018 | `EOSSDK-Win64-Shipping.dll` | `EOS_UI_RemoveNotifyDisplaySettingsUpdated` | 0 | `0x1C4B55F8` | `0x15C4B55F8` | Y |
| 2019 | `EOSSDK-Win64-Shipping.dll` | `EOS_UI_SetMode` | 0 | `0x1C4B5600` | `0x15C4B5600` | Y |
| 2020 | `EOSSDK-Win64-Shipping.dll` | `EOS_UI_SetToggleFriendsButton` | 0 | `0x1C4B5608` | `0x15C4B5608` | Y |
| 2021 | `EOSSDK-Win64-Shipping.dll` | `EOS_UI_ShowBlockPlayer` | 0 | `0x1C4B5610` | `0x15C4B5610` | Y |
| 2022 | `EOSSDK-Win64-Shipping.dll` | `EOS_UI_ShowFriends` | 0 | `0x1C4B5618` | `0x15C4B5618` | Y |
| 2023 | `EOSSDK-Win64-Shipping.dll` | `EOS_UI_UpdateElements` | 0 | `0x1C4B5620` | `0x15C4B5620` | Y |
| 2024 | `EOSSDK-Win64-Shipping.dll` | `EOS_UserInfo_BestDisplayName_Release` | 0 | `0x1C4B5628` | `0x15C4B5628` | Y |
| 2025 | `EOSSDK-Win64-Shipping.dll` | `EOS_UserInfo_CopyBestDisplayName` | 0 | `0x1C4B5630` | `0x15C4B5630` | Y |
| 2026 | `EOSSDK-Win64-Shipping.dll` | `EOS_UserInfo_CopyBestDisplayNameWithPlatform` | 0 | `0x1C4B5638` | `0x15C4B5638` | Y |
| 2027 | `EOSSDK-Win64-Shipping.dll` | `EOS_UserInfo_CopyUserInfo` | 0 | `0x1C4B5640` | `0x15C4B5640` | Y |
| 2028 | `EOSSDK-Win64-Shipping.dll` | `EOS_UserInfo_QueryUserInfo` | 0 | `0x1C4B5648` | `0x15C4B5648` | Y |
| 2029 | `EOSSDK-Win64-Shipping.dll` | `EOS_UserInfo_QueryUserInfoByDisplayName` | 0 | `0x1C4B5650` | `0x15C4B5650` | Y |
| 2030 | `EOSSDK-Win64-Shipping.dll` | `EOS_UserInfo_Release` | 0 | `0x1C4B5658` | `0x15C4B5658` | Y |
| 2031 | `EOSSDK-Win64-Shipping.dll` | `EOS_Weblinks_AddNotifyWeblinkInviteReceived` | 0 | `0x1C4B5660` | `0x15C4B5660` | Y |
| 2032 | `EOSSDK-Win64-Shipping.dll` | `EOS_Weblinks_CreateWeblinkSession` | 0 | `0x1C4B5668` | `0x15C4B5668` | Y |
| 2033 | `EOSSDK-Win64-Shipping.dll` | `EOS_Weblinks_RemoveNotifyWeblinkInviteReceived` | 0 | `0x1C4B5670` | `0x15C4B5670` | Y |
| 2034 | `EOSSDK-Win64-Shipping.dll` | `EOS_WorldInventory_Close` | 0 | `0x1C4B5678` | `0x15C4B5678` | Y |
| 2035 | `EOSSDK-Win64-Shipping.dll` | `EOS_WorldInventory_CopyVersionMetadataByIndex` | 0 | `0x1C4B5680` | `0x15C4B5680` | Y |
| 2036 | `EOSSDK-Win64-Shipping.dll` | `EOS_WorldInventory_GetVersionMetadataCount` | 0 | `0x1C4B5688` | `0x15C4B5688` | Y |
| 2037 | `EOSSDK-Win64-Shipping.dll` | `EOS_WorldInventory_Open` | 0 | `0x1C4B5690` | `0x15C4B5690` | Y |
| 2038 | `EOSSDK-Win64-Shipping.dll` | `EOS_WorldInventory_OpenPlayer` | 0 | `0x1C4B5698` | `0x15C4B5698` | Y |
| 2039 | `EOSSDK-Win64-Shipping.dll` | `EOS_WorldInventory_OpenTile` | 0 | `0x1C4B56A0` | `0x15C4B56A0` | Y |
| 2040 | `EOSSDK-Win64-Shipping.dll` | `EOS_WorldInventory_QueryVersionMetadata` | 0 | `0x1C4B56A8` | `0x15C4B56A8` | Y |
| 2041 | `EOSSDK-Win64-Shipping.dll` | `EOS_WorldInventory_SetAdditionalSessionAuth` | 0 | `0x1C4B56B0` | `0x15C4B56B0` | Y |
| 2042 | `EOSSDK-Win64-Shipping.dll` | `EOS_WorldInventory_SetAdditionalSessionUserAuth` | 0 | `0x1C4B56B8` | `0x15C4B56B8` | Y |
| 2043 | `EOSSDK-Win64-Shipping.dll` | `EOS_WorldInventory_VersionMetadata_Release` | 0 | `0x1C4B56C0` | `0x15C4B56C0` | Y |
| 2044 | `EOSSDK-Win64-Shipping.dll` | `EOS_WorldInventory_Write` | 0 | `0x1C4B56C8` | `0x15C4B56C8` | Y |
| 2045 | `EOSSDK-Win64-Shipping.dll` | `EOS_WorldInventory_WriteTransaction` | 0 | `0x1C4B56D0` | `0x15C4B56D0` | Y |
| 2046 | `solstice.dll` | `solsticeCloseCursorMode` | 0 | `0x1C4B56E0` | `0x15C4B56E0` | Y |
| 2047 | `solstice.dll` | `solsticeDeleteTextEntryOptions` | 0 | `0x1C4B56E8` | `0x15C4B56E8` | Y |
| 2048 | `solstice.dll` | `solsticeExecuteCallbacks` | 0 | `0x1C4B56F0` | `0x15C4B56F0` | Y |
| 2049 | `solstice.dll` | `solsticeGetStreamDisplayCapabilities` | 0 | `0x1C4B56F8` | `0x15C4B56F8` | Y |
| 2050 | `solstice.dll` | `solsticeInitialize` | 0 | `0x1C4B5700` | `0x15C4B5700` | Y |
| 2051 | `solstice.dll` | `solsticeNewTextEntryOptions` | 0 | `0x1C4B5708` | `0x15C4B5708` | Y |
| 2052 | `solstice.dll` | `solsticeOpenCursorMode` | 0 | `0x1C4B5710` | `0x15C4B5710` | Y |
| 2053 | `solstice.dll` | `solsticeOpenUrl` | 0 | `0x1C4B5718` | `0x15C4B5718` | Y |
| 2054 | `solstice.dll` | `solsticeRegisterPlaySessionStartedCallback` | 0 | `0x1C4B5720` | `0x15C4B5720` | Y |
| 2055 | `solstice.dll` | `solsticeShowTextEntry` | 0 | `0x1C4B5728` | `0x15C4B5728` | Y |
| 2056 | `solstice.dll` | `solsticeTerminate` | 0 | `0x1C4B5730` | `0x15C4B5730` | Y |
| 2057 | `dvp.dll` | `?dvpBegin@@YA?AW4DVPStatus@@XZ` | 0 | `0x1C4B5740` | `0x15C4B5740` | Y |
| 2058 | `dvp.dll` | `?dvpBindToD3D11Device@@YA?AW4DVPStatus@@_KPEAUID3D11Device@@@Z` | 0 | `0x1C4B5748` | `0x15C4B5748` | Y |
| 2059 | `dvp.dll` | `?dvpBindToD3D12Device@@YA?AW4DVPStatus@@_KPEAUID3D12Device@@@Z` | 0 | `0x1C4B5750` | `0x15C4B5750` | Y |
| 2060 | `dvp.dll` | `?dvpBindToVkDevice@@YA?AW4DVPStatus@@_KPEAUVkDevice_T@@@Z` | 0 | `0x1C4B5758` | `0x15C4B5758` | Y |
| 2061 | `dvp.dll` | `?dvpCloseD3D11Device@@YA?AW4DVPStatus@@PEAUID3D11Device@@@Z` | 0 | `0x1C4B5760` | `0x15C4B5760` | Y |
| 2062 | `dvp.dll` | `?dvpCloseD3D12Device@@YA?AW4DVPStatus@@PEAUID3D12Device@@@Z` | 0 | `0x1C4B5768` | `0x15C4B5768` | Y |
| 2063 | `dvp.dll` | `?dvpCloseVkDevice@@YA?AW4DVPStatus@@PEAUVkDevice_T@@@Z` | 0 | `0x1C4B5770` | `0x15C4B5770` | Y |
| 2064 | `dvp.dll` | `?dvpCreateBuffer@@YA?AW4DVPStatus@@PEAUDVPSysmemBufferDescRec@@PEA_K@Z` | 0 | `0x1C4B5778` | `0x15C4B5778` | Y |
| 2065 | `dvp.dll` | `?dvpCreateGPUD3D11Resource@@YA?AW4DVPStatus@@PEAUID3D11Resource@@PEA_K@Z` | 0 | `0x1C4B5780` | `0x15C4B5780` | Y |
| 2066 | `dvp.dll` | `?dvpCreateGPUExternalResourceD3D12Device@@YA?AW4DVPStatus@@PEAUID3D12Device@@PEAUDVPGpuExternaResourceDescRec@@PEA_K@Z` | 0 | `0x1C4B5788` | `0x15C4B5788` | Y |
| 2067 | `dvp.dll` | `?dvpCreateGPUExternalResourceVkDevice@@YA?AW4DVPStatus@@PEAUVkDevice_T@@PEAUDVPGpuExternaResourceDescRec@@PEA_K@Z` | 0 | `0x1C4B5790` | `0x15C4B5790` | Y |
| 2068 | `dvp.dll` | `?dvpDestroyBuffer@@YA?AW4DVPStatus@@_K@Z` | 0 | `0x1C4B5798` | `0x15C4B5798` | Y |
| 2069 | `dvp.dll` | `?dvpEnd@@YA?AW4DVPStatus@@XZ` | 0 | `0x1C4B57A0` | `0x15C4B57A0` | Y |
| 2070 | `dvp.dll` | `?dvpFreeBuffer@@YA?AW4DVPStatus@@_K@Z` | 0 | `0x1C4B57A8` | `0x15C4B57A8` | Y |
| 2071 | `dvp.dll` | `?dvpFreeSyncObject@@YA?AW4DVPStatus@@_K@Z` | 0 | `0x1C4B57B0` | `0x15C4B57B0` | Y |
| 2072 | `dvp.dll` | `?dvpGetRequiredConstantsD3D11Device@@YA?AW4DVPStatus@@PEAI00000PEAUID3D11Device@@@Z` | 0 | `0x1C4B57B8` | `0x15C4B57B8` | Y |
| 2073 | `dvp.dll` | `?dvpGetRequiredConstantsD3D12Device@@YA?AW4DVPStatus@@PEAI00000PEAUID3D12Device@@@Z` | 0 | `0x1C4B57C0` | `0x15C4B57C0` | Y |
| 2074 | `dvp.dll` | `?dvpGetRequiredConstantsVkDevice@@YA?AW4DVPStatus@@PEAI00000PEAUVkDevice_T@@@Z` | 0 | `0x1C4B57C8` | `0x15C4B57C8` | Y |
| 2075 | `dvp.dll` | `?dvpImportSyncObject@@YA?AW4DVPStatus@@PEAUDVPSyncObjectDescRec@@PEA_K@Z` | 0 | `0x1C4B57D0` | `0x15C4B57D0` | Y |
| 2076 | `dvp.dll` | `?dvpInitD3D11Device@@YA?AW4DVPStatus@@PEAUID3D11Device@@I@Z` | 0 | `0x1C4B57D8` | `0x15C4B57D8` | Y |
| 2077 | `dvp.dll` | `?dvpInitD3D12Device@@YA?AW4DVPStatus@@PEAUID3D12Device@@I@Z` | 0 | `0x1C4B57E0` | `0x15C4B57E0` | Y |
| 2078 | `dvp.dll` | `?dvpInitVkDevice@@YA?AW4DVPStatus@@PEAUVkDevice_T@@IPEAX@Z` | 0 | `0x1C4B57E8` | `0x15C4B57E8` | Y |
| 2079 | `dvp.dll` | `?dvpMapBufferEndAPI@@YA?AW4DVPStatus@@_K@Z` | 0 | `0x1C4B57F0` | `0x15C4B57F0` | Y |
| 2080 | `dvp.dll` | `?dvpMapBufferEndD3D12@@YA?AW4DVPStatus@@_KPEAUID3D12CommandQueue@@@Z` | 0 | `0x1C4B57F8` | `0x15C4B57F8` | Y |
| 2081 | `dvp.dll` | `?dvpMapBufferEndDVP@@YA?AW4DVPStatus@@_K@Z` | 0 | `0x1C4B5800` | `0x15C4B5800` | Y |
| 2082 | `dvp.dll` | `?dvpMapBufferEndVk@@YA?AW4DVPStatus@@_KPEAUVkQueue_T@@@Z` | 0 | `0x1C4B5808` | `0x15C4B5808` | Y |
| 2083 | `dvp.dll` | `?dvpMapBufferWaitAPI@@YA?AW4DVPStatus@@_K@Z` | 0 | `0x1C4B5810` | `0x15C4B5810` | Y |
| 2084 | `dvp.dll` | `?dvpMapBufferWaitD3D12@@YA?AW4DVPStatus@@_KPEAUID3D12CommandQueue@@@Z` | 0 | `0x1C4B5818` | `0x15C4B5818` | Y |
| 2085 | `dvp.dll` | `?dvpMapBufferWaitDVP@@YA?AW4DVPStatus@@_K@Z` | 0 | `0x1C4B5820` | `0x15C4B5820` | Y |
| 2086 | `dvp.dll` | `?dvpMapBufferWaitVk@@YA?AW4DVPStatus@@_KPEAUVkQueue_T@@@Z` | 0 | `0x1C4B5828` | `0x15C4B5828` | Y |
| 2087 | `dvp.dll` | `?dvpMemcpy2D@@YA?AW4DVPStatus@@_K0I000IIIII@Z` | 0 | `0x1C4B5830` | `0x15C4B5830` | Y |
| 2088 | `dvp.dll` | `?dvpSyncObjClientWaitPartial@@YA?AW4DVPStatus@@_KI0@Z` | 0 | `0x1C4B5838` | `0x15C4B5838` | Y |
| 2089 | `dvp.dll` | `?dvpUnbindFromD3D11Device@@YA?AW4DVPStatus@@_KPEAUID3D11Device@@@Z` | 0 | `0x1C4B5840` | `0x15C4B5840` | Y |
| 2090 | `dvp.dll` | `?dvpUnbindFromD3D12Device@@YA?AW4DVPStatus@@_KPEAUID3D12Device@@@Z` | 0 | `0x1C4B5848` | `0x15C4B5848` | Y |
| 2091 | `dvp.dll` | `?dvpUnbindFromVkDevice@@YA?AW4DVPStatus@@_KPEAUVkDevice_T@@@Z` | 0 | `0x1C4B5850` | `0x15C4B5850` | Y |
| 2092 | `GfeSDK.dll` | `NVGSDK_AttachLogListener` | 0 | `0x1C4B5860` | `0x15C4B5860` | Y |
| 2093 | `GfeSDK.dll` | `NVGSDK_Create` | 0 | `0x1C4B5868` | `0x15C4B5868` | Y |
| 2094 | `GfeSDK.dll` | `NVGSDK_GetUILanguageAsync` | 0 | `0x1C4B5870` | `0x15C4B5870` | Y |
| 2095 | `GfeSDK.dll` | `NVGSDK_Highlights_CloseGroupAsync` | 0 | `0x1C4B5878` | `0x15C4B5878` | Y |
| 2096 | `GfeSDK.dll` | `NVGSDK_Highlights_ConfigureAsync` | 0 | `0x1C4B5880` | `0x15C4B5880` | Y |
| 2097 | `GfeSDK.dll` | `NVGSDK_Highlights_GetNumberOfHighlightsAsync` | 0 | `0x1C4B5888` | `0x15C4B5888` | Y |
| 2098 | `GfeSDK.dll` | `NVGSDK_Highlights_GetUserSettingsAsync` | 0 | `0x1C4B5890` | `0x15C4B5890` | Y |
| 2099 | `GfeSDK.dll` | `NVGSDK_Highlights_OpenGroupAsync` | 0 | `0x1C4B5898` | `0x15C4B5898` | Y |
| 2100 | `GfeSDK.dll` | `NVGSDK_Highlights_OpenSummaryAsync` | 0 | `0x1C4B58A0` | `0x15C4B58A0` | Y |
| 2101 | `GfeSDK.dll` | `NVGSDK_Highlights_SetScreenshotHighlightAsync` | 0 | `0x1C4B58A8` | `0x15C4B58A8` | Y |
| 2102 | `GfeSDK.dll` | `NVGSDK_Highlights_SetVideoHighlightAsync` | 0 | `0x1C4B58B0` | `0x15C4B58B0` | Y |
| 2103 | `GfeSDK.dll` | `NVGSDK_Poll` | 0 | `0x1C4B58B8` | `0x15C4B58B8` | Y |
| 2104 | `GfeSDK.dll` | `NVGSDK_Release` | 0 | `0x1C4B58C0` | `0x15C4B58C0` | Y |
| 2105 | `GfeSDK.dll` | `NVGSDK_RequestPermissionsAsync` | 0 | `0x1C4B58C8` | `0x15C4B58C8` | Y |
| 2106 | `GfeSDK.dll` | `NVGSDK_SetListenerLogLevel` | 0 | `0x1C4B58D0` | `0x15C4B58D0` | Y |
| 2107 | `GfeSDK.dll` | `NVGSDK_SetLogLevel` | 0 | `0x1C4B58D8` | `0x15C4B58D8` | Y |
| 2108 | `libcef.dll` | `cef_api_hash` | 0 | `0x1C4B58E8` | `0x15C4B58E8` | Y |
| 2109 | `libcef.dll` | `cef_browser_host_create_browser_sync` | 0 | `0x1C4B58F0` | `0x15C4B58F0` | Y |
| 2110 | `libcef.dll` | `cef_clear_scheme_handler_factories` | 0 | `0x1C4B58F8` | `0x15C4B58F8` | Y |
| 2111 | `libcef.dll` | `cef_cookie_manager_get_global_manager` | 0 | `0x1C4B5900` | `0x15C4B5900` | Y |
| 2112 | `libcef.dll` | `cef_currently_on` | 0 | `0x1C4B5908` | `0x15C4B5908` | Y |
| 2113 | `libcef.dll` | `cef_dictionary_value_create` | 0 | `0x1C4B5910` | `0x15C4B5910` | Y |
| 2114 | `libcef.dll` | `cef_do_message_loop_work` | 0 | `0x1C4B5918` | `0x15C4B5918` | Y |
| 2115 | `libcef.dll` | `cef_drag_data_create` | 0 | `0x1C4B5920` | `0x15C4B5920` | Y |
| 2116 | `libcef.dll` | `cef_get_exit_code` | 0 | `0x1C4B5928` | `0x15C4B5928` | Y |
| 2117 | `libcef.dll` | `cef_get_min_log_level` | 0 | `0x1C4B5930` | `0x15C4B5930` | Y |
| 2118 | `libcef.dll` | `cef_get_vlog_level` | 0 | `0x1C4B5938` | `0x15C4B5938` | Y |
| 2119 | `libcef.dll` | `cef_initialize` | 0 | `0x1C4B5940` | `0x15C4B5940` | Y |
| 2120 | `libcef.dll` | `cef_list_value_create` | 0 | `0x1C4B5948` | `0x15C4B5948` | Y |
| 2121 | `libcef.dll` | `cef_log` | 0 | `0x1C4B5950` | `0x15C4B5950` | Y |
| 2122 | `libcef.dll` | `cef_post_data_create` | 0 | `0x1C4B5958` | `0x15C4B5958` | Y |
| 2123 | `libcef.dll` | `cef_post_data_element_create` | 0 | `0x1C4B5960` | `0x15C4B5960` | Y |
| 2124 | `libcef.dll` | `cef_post_task` | 0 | `0x1C4B5968` | `0x15C4B5968` | Y |
| 2125 | `libcef.dll` | `cef_process_message_create` | 0 | `0x1C4B5970` | `0x15C4B5970` | Y |
| 2126 | `libcef.dll` | `cef_register_scheme_handler_factory` | 0 | `0x1C4B5978` | `0x15C4B5978` | Y |
| 2127 | `libcef.dll` | `cef_request_context_create_context` | 0 | `0x1C4B5980` | `0x15C4B5980` | Y |
| 2128 | `libcef.dll` | `cef_request_context_get_global_context` | 0 | `0x1C4B5988` | `0x15C4B5988` | Y |
| 2129 | `libcef.dll` | `cef_shutdown` | 0 | `0x1C4B5990` | `0x15C4B5990` | Y |
| 2130 | `libcef.dll` | `cef_string_list_alloc` | 0 | `0x1C4B5998` | `0x15C4B5998` | Y |
| 2131 | `libcef.dll` | `cef_string_list_append` | 0 | `0x1C4B59A0` | `0x15C4B59A0` | Y |
| 2132 | `libcef.dll` | `cef_string_list_free` | 0 | `0x1C4B59A8` | `0x15C4B59A8` | Y |
| 2133 | `libcef.dll` | `cef_string_list_size` | 0 | `0x1C4B59B0` | `0x15C4B59B0` | Y |
| 2134 | `libcef.dll` | `cef_string_list_value` | 0 | `0x1C4B59B8` | `0x15C4B59B8` | Y |
| 2135 | `libcef.dll` | `cef_string_map_alloc` | 0 | `0x1C4B59C0` | `0x15C4B59C0` | Y |
| 2136 | `libcef.dll` | `cef_string_map_append` | 0 | `0x1C4B59C8` | `0x15C4B59C8` | Y |
| 2137 | `libcef.dll` | `cef_string_map_free` | 0 | `0x1C4B59D0` | `0x15C4B59D0` | Y |
| 2138 | `libcef.dll` | `cef_string_map_key` | 0 | `0x1C4B59D8` | `0x15C4B59D8` | Y |
| 2139 | `libcef.dll` | `cef_string_map_size` | 0 | `0x1C4B59E0` | `0x15C4B59E0` | Y |
| 2140 | `libcef.dll` | `cef_string_map_value` | 0 | `0x1C4B59E8` | `0x15C4B59E8` | Y |
| 2141 | `libcef.dll` | `cef_string_multimap_alloc` | 0 | `0x1C4B59F0` | `0x15C4B59F0` | Y |
| 2142 | `libcef.dll` | `cef_string_multimap_append` | 0 | `0x1C4B59F8` | `0x15C4B59F8` | Y |
| 2143 | `libcef.dll` | `cef_string_multimap_free` | 0 | `0x1C4B5A00` | `0x15C4B5A00` | Y |
| 2144 | `libcef.dll` | `cef_string_multimap_key` | 0 | `0x1C4B5A08` | `0x15C4B5A08` | Y |
| 2145 | `libcef.dll` | `cef_string_multimap_size` | 0 | `0x1C4B5A10` | `0x15C4B5A10` | Y |
| 2146 | `libcef.dll` | `cef_string_multimap_value` | 0 | `0x1C4B5A18` | `0x15C4B5A18` | Y |
| 2147 | `libcef.dll` | `cef_string_userfree_utf16_free` | 0 | `0x1C4B5A20` | `0x15C4B5A20` | Y |
| 2148 | `libcef.dll` | `cef_string_utf16_clear` | 0 | `0x1C4B5A28` | `0x15C4B5A28` | Y |
| 2149 | `libcef.dll` | `cef_string_utf16_cmp` | 0 | `0x1C4B5A30` | `0x15C4B5A30` | Y |
| 2150 | `libcef.dll` | `cef_string_utf16_set` | 0 | `0x1C4B5A38` | `0x15C4B5A38` | Y |
| 2151 | `libcef.dll` | `cef_string_utf16_to_utf8` | 0 | `0x1C4B5A40` | `0x15C4B5A40` | Y |
| 2152 | `libcef.dll` | `cef_string_utf8_clear` | 0 | `0x1C4B5A48` | `0x15C4B5A48` | Y |
| 2153 | `libcef.dll` | `cef_string_utf8_to_utf16` | 0 | `0x1C4B5A50` | `0x15C4B5A50` | Y |
| 2154 | `libcef.dll` | `cef_time_to_basetime` | 0 | `0x1C4B5A58` | `0x15C4B5A58` | Y |
| 2155 | `libcef.dll` | `cef_version_info` | 0 | `0x1C4B5A60` | `0x15C4B5A60` | Y |
| 2156 | `libxess.dll` | `xessD3D12BuildPipelines` | 0 | `0x1C4B5A70` | `0x15C4B5A70` | Y |
| 2157 | `libxess.dll` | `xessD3D12CreateContext` | 0 | `0x1C4B5A78` | `0x15C4B5A78` | Y |
| 2158 | `libxess.dll` | `xessD3D12Execute` | 0 | `0x1C4B5A80` | `0x15C4B5A80` | Y |
| 2159 | `libxess.dll` | `xessD3D12Init` | 0 | `0x1C4B5A88` | `0x15C4B5A88` | Y |
| 2160 | `libxess.dll` | `xessDestroyContext` | 0 | `0x1C4B5A90` | `0x15C4B5A90` | Y |
| 2161 | `libxess.dll` | `xessGetIntelXeFXVersion` | 0 | `0x1C4B5A98` | `0x15C4B5A98` | Y |
| 2162 | `libxess.dll` | `xessGetOptimalInputResolution` | 0 | `0x1C4B5AA0` | `0x15C4B5AA0` | Y |
| 2163 | `libxess.dll` | `xessGetVersion` | 0 | `0x1C4B5AA8` | `0x15C4B5AA8` | Y |
| 2164 | `libxess.dll` | `xessSetLoggingCallback` | 0 | `0x1C4B5AB0` | `0x15C4B5AB0` | Y |
| 2165 | `libxess.dll` | `xessStartDump` | 0 | `0x1C4B5AB8` | `0x15C4B5AB8` | Y |
| 2166 | `discord-rpc.dll` | `Discord_Initialize` | 0 | `0x1C4B5AC8` | `0x15C4B5AC8` | Y |
| 2167 | `discord-rpc.dll` | `Discord_RunCallbacks` | 0 | `0x1C4B5AD0` | `0x15C4B5AD0` | Y |
| 2168 | `discord-rpc.dll` | `Discord_Shutdown` | 0 | `0x1C4B5AD8` | `0x15C4B5AD8` | Y |
| 2169 | `discord-rpc.dll` | `Discord_UpdatePresence` | 0 | `0x1C4B5AE0` | `0x15C4B5AE0` | Y |
| 2170 | `SG_Com.dll` | `SG_AdvanceOutput` | 0 | `0x1C4B5AF0` | `0x15C4B5AF0` | Y |
| 2171 | `SG_Com.dll` | `SG_GetAnimationChannelName` | 0 | `0x1C4B5AF8` | `0x15C4B5AF8` | Y |
| 2172 | `SG_Com.dll` | `SG_GetAnimationNodeInfo` | 0 | `0x1C4B5B00` | `0x15C4B5B00` | Y |
| 2173 | `SG_Com.dll` | `SG_GetExceptionText` | 0 | `0x1C4B5B08` | `0x15C4B5B08` | Y |
| 2174 | `SG_Com.dll` | `SG_GetMoodList` | 0 | `0x1C4B5B10` | `0x15C4B5B10` | Y |
| 2175 | `SG_Com.dll` | `SG_GetOutputAnimation` | 0 | `0x1C4B5B18` | `0x15C4B5B18` | Y |
| 2176 | `SG_Com.dll` | `SG_GetOutputTraits` | 0 | `0x1C4B5B20` | `0x15C4B5B20` | Y |
| 2177 | `SG_Com.dll` | `SG_Initialize` | 0 | `0x1C4B5B28` | `0x15C4B5B28` | Y |
| 2178 | `SG_Com.dll` | `SG_Input` | 0 | `0x1C4B5B30` | `0x15C4B5B30` | Y |
| 2179 | `SG_Com.dll` | `SG_STDLN_CreateTransceiver` | 0 | `0x1C4B5B38` | `0x15C4B5B38` | Y |
| 2180 | `SG_Com.dll` | `SG_STDLN_DestroyTransceiver` | 0 | `0x1C4B5B40` | `0x15C4B5B40` | Y |
| 2181 | `SG_Com.dll` | `SG_SetIntensity` | 0 | `0x1C4B5B48` | `0x15C4B5B48` | Y |
| 2182 | `SG_Com.dll` | `SG_SetLoggingLevel` | 0 | `0x1C4B5B50` | `0x15C4B5B50` | Y |
| 2183 | `SG_Com.dll` | `SG_SetMood` | 0 | `0x1C4B5B58` | `0x15C4B5B58` | Y |
| 2184 | `SG_Com.dll` | `SG_Shutdown` | 0 | `0x1C4B5B60` | `0x15C4B5B60` | Y |
| 2185 | `SG_Com.dll` | `SG_UpdateInputTraits` | 0 | `0x1C4B5B68` | `0x15C4B5B68` | Y |
| 2186 | `DirectML.dll` | `#1` |  | `0x1C4B5B78` | `0x15C4B5B78` | Y |
| 2187 | `dbghelp.dll` | `ImageNtHeader` | 0 | `0x1C4B5B88` | `0x15C4B5B88` | Y |
| 2188 | `dbghelp.dll` | `MiniDumpWriteDump` | 0 | `0x1C4B5B90` | `0x15C4B5B90` | Y |
| 2189 | `dbghelp.dll` | `StackWalk64` | 0 | `0x1C4B5B98` | `0x15C4B5B98` | Y |
| 2190 | `dbghelp.dll` | `SymAddrIncludeInlineTrace` | 0 | `0x1C4B5BA0` | `0x15C4B5BA0` | Y |
| 2191 | `dbghelp.dll` | `SymCleanup` | 0 | `0x1C4B5BA8` | `0x15C4B5BA8` | Y |
| 2192 | `dbghelp.dll` | `SymFromAddr` | 0 | `0x1C4B5BB0` | `0x15C4B5BB0` | Y |
| 2193 | `dbghelp.dll` | `SymFromInlineContext` | 0 | `0x1C4B5BB8` | `0x15C4B5BB8` | Y |
| 2194 | `dbghelp.dll` | `SymFunctionTableAccess64` | 0 | `0x1C4B5BC0` | `0x15C4B5BC0` | Y |
| 2195 | `dbghelp.dll` | `SymGetLineFromAddr64` | 0 | `0x1C4B5BC8` | `0x15C4B5BC8` | Y |
| 2196 | `dbghelp.dll` | `SymGetLineFromInlineContext` | 0 | `0x1C4B5BD0` | `0x15C4B5BD0` | Y |
| 2197 | `dbghelp.dll` | `SymGetModuleBase64` | 0 | `0x1C4B5BD8` | `0x15C4B5BD8` | Y |
| 2198 | `dbghelp.dll` | `SymGetModuleInfo64` | 0 | `0x1C4B5BE0` | `0x15C4B5BE0` | Y |
| 2199 | `dbghelp.dll` | `SymGetModuleInfoW64` | 0 | `0x1C4B5BE8` | `0x15C4B5BE8` | Y |
| 2200 | `dbghelp.dll` | `SymGetOptions` | 0 | `0x1C4B5BF0` | `0x15C4B5BF0` | Y |
| 2201 | `dbghelp.dll` | `SymInitializeW` | 0 | `0x1C4B5BF8` | `0x15C4B5BF8` | Y |
| 2202 | `dbghelp.dll` | `SymLoadModuleExW` | 0 | `0x1C4B5C00` | `0x15C4B5C00` | Y |
| 2203 | `dbghelp.dll` | `SymQueryInlineTrace` | 0 | `0x1C4B5C08` | `0x15C4B5C08` | Y |
| 2204 | `dbghelp.dll` | `SymSetOptions` | 0 | `0x1C4B5C10` | `0x15C4B5C10` | Y |
| 2205 | `dbghelp.dll` | `SymSetSearchPathW` | 0 | `0x1C4B5C18` | `0x15C4B5C18` | Y |
| 2206 | `d3d11.dll` | `D3D11CreateDevice` | 0 | `0x1C4B5C28` | `0x15C4B5C28` | Y |
| 2207 | `d3d12.dll` | `#101` |  | `0x1C4B5C38` | `0x15C4B5C38` | Y |
| 2208 | `d3d12.dll` | `#102` |  | `0x1C4B5C40` | `0x15C4B5C40` | Y |
| 2209 | `d3d12.dll` | `D3D12SerializeRootSignature` | 0 | `0x1C4B5C48` | `0x15C4B5C48` | Y |
| 2210 | `d3d12.dll` | `D3D12SerializeVersionedRootSignature` | 0 | `0x1C4B5C50` | `0x15C4B5C50` | Y |
| 2211 | `MFPlat.DLL` | `MFCreateAlignedMemoryBuffer` | 0 | `0x1C4B5C60` | `0x15C4B5C60` | Y |
| 2212 | `MFPlat.DLL` | `MFCreateAsyncResult` | 0 | `0x1C4B5C68` | `0x15C4B5C68` | Y |
| 2213 | `MFPlat.DLL` | `MFCreateAttributes` | 0 | `0x1C4B5C70` | `0x15C4B5C70` | Y |
| 2214 | `MFPlat.DLL` | `MFCreateDXGIDeviceManager` | 0 | `0x1C4B5C78` | `0x15C4B5C78` | Y |
| 2215 | `MFPlat.DLL` | `MFCreateEventQueue` | 0 | `0x1C4B5C80` | `0x15C4B5C80` | Y |
| 2216 | `MFPlat.DLL` | `MFCreateFile` | 0 | `0x1C4B5C88` | `0x15C4B5C88` | Y |
| 2217 | `MFPlat.DLL` | `MFCreateMediaType` | 0 | `0x1C4B5C90` | `0x15C4B5C90` | Y |
| 2218 | `MFPlat.DLL` | `MFCreateMemoryBuffer` | 0 | `0x1C4B5C98` | `0x15C4B5C98` | Y |
| 2219 | `MFPlat.DLL` | `MFCreateSample` | 0 | `0x1C4B5CA0` | `0x15C4B5CA0` | Y |
| 2220 | `MFPlat.DLL` | `MFCreateSourceResolver` | 0 | `0x1C4B5CA8` | `0x15C4B5CA8` | Y |
| 2221 | `MFPlat.DLL` | `MFCreateWaveFormatExFromMFMediaType` | 0 | `0x1C4B5CB0` | `0x15C4B5CB0` | Y |
| 2222 | `MFPlat.DLL` | `MFInvokeCallback` | 0 | `0x1C4B5CB8` | `0x15C4B5CB8` | Y |
| 2223 | `MFPlat.DLL` | `MFPutWorkItem` | 0 | `0x1C4B5CC0` | `0x15C4B5CC0` | Y |
| 2224 | `MFPlat.DLL` | `MFShutdown` | 0 | `0x1C4B5CC8` | `0x15C4B5CC8` | Y |
| 2225 | `MFPlat.DLL` | `MFStartup` | 0 | `0x1C4B5CD0` | `0x15C4B5CD0` | Y |
| 2226 | `MFPlat.DLL` | `MFTEnumEx` | 0 | `0x1C4B5CD8` | `0x15C4B5CD8` | Y |
| 2227 | `MFReadWrite.dll` | `MFCreateSinkWriterFromURL` | 0 | `0x1C4B5CE8` | `0x15C4B5CE8` | Y |
| 2228 | `PROPSYS.dll` | `PSStringFromPropertyKey` | 0 | `0x1C4B5CF8` | `0x15C4B5CF8` | Y |
| 2229 | `MF.dll` | `MFCreateAudioRendererActivate` | 0 | `0x1C4B5D08` | `0x15C4B5D08` | Y |
| 2230 | `MF.dll` | `MFCreateDeviceSource` | 0 | `0x1C4B5D10` | `0x15C4B5D10` | Y |
| 2231 | `MF.dll` | `MFCreateMediaSession` | 0 | `0x1C4B5D18` | `0x15C4B5D18` | Y |
| 2232 | `MF.dll` | `MFCreateSampleGrabberSinkActivate` | 0 | `0x1C4B5D20` | `0x15C4B5D20` | Y |
| 2233 | `MF.dll` | `MFCreateTopology` | 0 | `0x1C4B5D28` | `0x15C4B5D28` | Y |
| 2234 | `MF.dll` | `MFCreateTopologyNode` | 0 | `0x1C4B5D30` | `0x15C4B5D30` | Y |
| 2235 | `MF.dll` | `MFEnumDeviceSources` | 0 | `0x1C4B5D38` | `0x15C4B5D38` | Y |
| 2236 | `MF.dll` | `MFGetService` | 0 | `0x1C4B5D40` | `0x15C4B5D40` | Y |
| 2237 | `SHLWAPI.dll` | `AssocQueryStringW` | 0 | `0x1C4B5D50` | `0x15C4B5D50` | Y |
| 2238 | `SHLWAPI.dll` | `PathFileExistsW` | 0 | `0x1C4B5D58` | `0x15C4B5D58` | Y |
| 2239 | `SHLWAPI.dll` | `#219` |  | `0x1C4B5D60` | `0x15C4B5D60` | Y |
