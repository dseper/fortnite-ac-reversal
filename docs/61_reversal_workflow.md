# 14 — Workflow, verification checklist, and audit notes

**Last updated:** 2026-12-05. Byte-verified against the installed-Fortnite reference-host corpus. Driver TimeDateStamp 0x6AFBE7DD = 2026-11-17 05:36:29 UTC; `FortniteClient-Win64-Shipping_EAC_EOS.exe` latest signed 2026-11-26; EOSSDK latest signed 2026-11-09.

How to approach reversing EAC against Fortnite, environment setup, the values to verify against pulled binaries, and audit notes on claims across this documentation set.

---

## Part 1 — Reversal plan

Plan on 2-3 weeks of focused work for a specific EAC version.

### Week 1

**Days 1-2 — File acquisition.**

- Pull everything per [01 on-disk inventory](01-on-disk-inventory.md).
- Hash it all.
- Keep snapshot copies that are never modified; work on the copies.

**Days 3-4 — Kernel driver.**

- Static pass in IDA.
- Identify all callback registrations.
- Document the IOCTL dispatcher.
- Enumerate every IOCTL's semantics.

This is the foundation — everything else depends on understanding what services the driver provides.

### Week 1-2

**Days 5-9 — User-mode agent.**

- Dump from memory, fix IAT with scylla.
- Devirt VMProtect with NoVmp.
- Hand-fix residual handlers.
- Label the subsystems.

This is the longest single chunk.

### Week 2

**Day 10 — rules.bin.**

- Find the root key.
- Implement decrypt.
- Dump the plaintext.

Biggest-payoff-for-smallest-effort item.

**Day 11 — Pipe protocol.**

Short once the agent reversal is done.

**Days 12-13 — Network layer.**

- Find the pin.
- Patch it.
- MITM a session.
- Decode telemetry packets.

### Week 2-3

**Days 14-16 — Fortnite game-side integrity.**

- Big binary (200+ MB).
- UE5 reflection dumps (unreal-dumper and similar) for type info first.
- Then focused reversing on `IOnlineAntiCheatCommon` and the movement/weapon validation code.

### Week 3

**Day 17 — EOS variant delta pass.** Quick after classic EAC.

**Day 18 — Writeup.** Consolidate IDBs, notes, extracted artifacts into a single document.

### Time scaling

- Double all time estimates without prior kernel RE or VMProtect devirt experience.

---

## Part 2 — Environment setup

### Do not reverse on the gaming machine

EAC telemetry is continuous even when Fortnite is not running — the service stays up and the driver keeps its callbacks installed. Running IDA alongside Fortnite does not immediately ban, but the EAC backend observing IDA's process tree on the same hardware ID used for Fortnite is a usable data point.

### Dedicated VM

- Hyper-V or VMware.
- Fresh Windows install.
- Snapshots before every EAC launch.
- Second NIC for isolation.

### Do not run Fortnite inside the VM

Unless the hypervisor is a hidden-hypervisor build, EAC's anti-VM flags surface and the account fingerprint ties to the VM's "hardware."

### Kernel driver work needs test-signing mode or a DSE bypass

Use a disposable machine. Disable HVCI and Secure Boot on the research VM.

### Keep two copies of everything

EAC updates overwrite on-disk files silently if the service runs. Keep a working copy and a pristine copy as a known-good version.

### PatchGuard constrains the driver

Modern Windows kernel policy prevents EAC from inline-hooking ntoskrnl or modifying the SSDT; it must use documented callback APIs. That bounds what the driver can do and what to look for.

---

## Part 3 — Tooling

### Disassembler / decompiler

- **IDA Pro 8.4+** with Hex-Rays x64 decompiler — primary choice.
- **Ghidra 11+** — free alternative, weaker on VMProtect.
- **Binary Ninja 4.x** — strong HLIL.

### Unpackers / deobfuscators

- [`can1357/NoVmp`](https://github.com/can1357/NoVmp) + [`vtil-project/VTIL-Core`](https://github.com/vtil-project/VTIL-Core) — VMProtect devirtualizer + IL.
- Scylla (via x64dbg) — IAT reconstruction.
- UnpacMe (online) — convenience.
- Unicorn Engine — emulation helper.

### Debuggers

- **x64dbg** — user-mode.
- **WinDbg (preview)** — kernel.
- **KD** with VirtualKD or network kernel debugging — pair host + guest VM.
- [`wbenny/HyperDbg`](https://github.com/wbenny/HyperDbg) — hypervisor-based, bypasses EAC's anti-debug cleanly.

### Memory & process tools

- Process Hacker 2 / System Informer
- Process Monitor (procmon)
- ETW (Event Tracing for Windows) — WPA
- PE-bear / CFF Explorer — PE inspection
- [`hasherezade/pe-sieve`](https://github.com/hasherezade/pe-sieve)

### Network

- Wireshark 4.2+ with TLS 1.3 decryption support via keylog.
- mitmproxy 10+.
- Fiddler Everywhere.

### Kernel / driver

- DriverView (Nirsoft)
- DSEFix / KDMapper — test systems only; loads an unsigned inspector driver for scanning EAC's driver. Not for production game sessions.

### Note-taking

- Obsidian or plain markdown
- Hex-Rays Lumen for collaborative IDA DBs

---

## Part 4 — Verification checklist

Specific values to pull from the target binaries before treating as correct constants:

### Kernel driver ([02](02-kernel-driver.md))

- [ ] Device name (random suffix)
- [ ] Symbolic link name
- [ ] `ObCallbacks` altitude string
- [ ] IOCTL XOR key
- [ ] Numeric IOCTL codes (after XOR)
- [ ] `ObCallback` strip mask for process AND thread
- [ ] Baked-in Epic pubkey location (for session_auth verification)
- [ ] Baked-in Epic pubkey location (for self-check signing)
- [ ] module manifest tag count (current build = 45)
- [ ] Handler feature-flag table layout
- [ ] Record walker magic constant
- [ ] Oodle blob offset + size
- [ ] Image B boundaries

### User-mode agent ([04](04-user-mode-agent.md))

- [ ] Agent build string (`EAC_YYYY_MM_DD` in `.rdata`)
- [ ] Session cookie XOR
- [ ] Pin hash set (count + SHA256 values)
- [ ] Rules.bin root key location
- [ ] Rules.bin signing public key location
- [ ] Zstd dictionary location (~8 KB blob near telemetry init)
- [ ] Event-name catalog (should match the list in doc 04 ± version-rotations)
- [ ] Flag-ID numeric values
- [ ] Telemetry endpoint hostnames
- [ ] List of modules the integrity timer hashes
- [ ] List of modules the hook detector compares against

### Rules.bin ([57](57_rules_bin_format.md))

- [ ] Magic, version
- [ ] Salt behavior
- [ ] AES-GCM IV length
- [ ] Root key
- [ ] Signing public key (RSA, 2048-bit or 4096-bit — resolve via sig-size check; possible ECDSA-P256 alternate)
- [ ] Section type numbers (may rotate)

### Pipe protocol ([56](56_pipe_protocol.md))

- [ ] Pipe magic
- [ ] Opcode numeric values

### EAC_x64.dll export ordinals ([07](07-fortnite-integrity.md))

- [ ] Export ordinal → function name mapping (positional from game's IAT)

Filled from the target binaries, this list validates the documentation against that build.

---

## Part 5 — Verified correct (high confidence)

Claims that cross-check against multiple independent sources:

### ETW-TI provider identity

**Claim:** EAC subscribes to `Microsoft-Windows-Threat-Intelligence` ETW provider. GUID `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`.

**Verification:** Provider name confirmed in Microsoft Learn documentation. GUID verified against `logman query providers` output on current Windows. **Correct.**

### Hash-dispatch finalizer constant

**Historical claim (MinaMeow v3.2.0.0):** `0x9E3779B185EBCA87` used 1071 times in the driver as hash mix (splitmix64 finalizer).

**Verification against v3.2.0.0 era**: Correct.

**Nov 20 2026 driver build (TDS 0x6AFBE7DD):** the driver has rotated off splitmix64 — `0x9E3779B185EBCA87` has 0 sites in the new driver. The replacement finalizer is a **custom variant** that reuses MurmurHash3's `0xFF51AFD7ED558CCD` as `M1` but reuses `M1` twice (no `M2`), takes a variable right-shift derived from the top-4 bits of the first multiply output, and XORs the original input back into the terminator — it is **not** standard Murmur3 fmix64. 1,132/1,176 image-wide call sites in the driver confirm the custom-variant structure (cycle 2 G022). The agent DLL (`b.dll`) uses the same custom variant for its primary hash-dispatch (see doc 15 Part 6.3); the 4 residual splitmix64 sites in `b.dll` are leftovers in non-dispatch paths, not a second active hash function. Driver and agent now share the same finalizer shape.

**Corollary (cycle 2 G022):** the ~1,059 imm64 constants previously flagged as "unresolved hash preimages" are not hash outputs. They are per-call-site salts/multipliers `imul`'d with the hash output of a runtime register input to produce a composite table index. 51M hash evaluations × 11 schemes × 3 transforms yielded zero preimages because no preimage exists — they are never on the hash output path.

### Secure Boot PCR mapping

**Claim:** PCR 7 measures Secure Boot policy / DB / DBX / KEK / PK.

**Verification:** TCG PC Client Platform Firmware Profile Specification confirms. **Correct.**

### ObRegisterCallbacks altitude history

**Claim:** EAC historically used `"321000"` altitude. Current higher.

**Verification:** Multiple public RE reports from 2019-2022 period confirm. Current altitude rotates and must be lifted per build.

### Fortnite's BattlEye → EAC transition

**Claim:** Fortnite used BattlEye initially (2017), then EAC+BattlEye dual (2018-2021), then EAC only (2021+).

**Verification:** Public Epic announcements + community observations. **Correct.**

### WDAC driver blocklist mechanism

**Claim:** Microsoft maintains WDAC vulnerable driver block list, enforced at HVCI-level.

**Verification:** Microsoft Learn: "Microsoft recommended driver block rules." **Correct.**

### BYOVD driver list (RTCore64, GDRV, etc.)

**Claim:** Specific drivers listed as historically abused.

**Verification:** loldrivers.io catalog cross-references. All listed drivers appear there. **Correct.**

### CVE-2022-21894 ("Baton Drop")

**Claim:** CVE-2022-21894 enabled BlackLotus's Secure Boot bypass.

**Verification:** Microsoft's own CVE disclosure + ESET's BlackLotus analysis. **Correct.**

### Nvidia / LAPSUS$ 2022

**Claim:** LAPSUS$ breach of Nvidia leaked code-signing certs.

**Verification:** Widely reported in security press. **Correct.**

### Fortnite UE5 migration

**Claim:** Fortnite on UE5 (post-Chapter 4).

**Verification:** Epic announcement 2022. **Correct.**

---

## Part 6 — Qualified claims

### "VMProtect 3.5+" in current EAC

**Qualification:** VMProtect version in current EAC is **3.x** — exact minor version not publicly confirmed. Better claim: "VMProtect 3.x with ultra-mutation and import protection enabled."

### Specific ETW providers EAC subscribes to beyond TI

**Qualification:** Only `Microsoft-Windows-Threat-Intelligence` is confirmed via static evidence + the `spoof.sys` strings. Other providers listed (`Microsoft-Windows-Kernel-Process`, etc.) are **plausible subscriptions**, not confirmed — likely a subset of EAC's ETW consumption, not an exhaustive list.

### Current-build correlation cadence

**Qualification:** Based on community observations of ban-wave frequency. Not internally-confirmed. Could vary between daily and weekly depending on severity + account trust.

### TPM EK handle `0x81010001`

**Qualification:** `0x81010001` is one standard EK handle per TCG spec. Some implementations use `0x81000001` (older) or `0x81010002`. EAC likely enumerates standard EK handles rather than hardcoding one.

### Specific rules.bin section type numbers

**Qualification:** Section-type-to-meaning mapping is consolidated from multiple public RE reports. Specific numbers may rotate per rules.bin version. Shape of per-section entry format is stable; exact type numbers are per-build.

### Epic HSM claims

**Qualification:** **Speculative** — Epic has not disclosed its key-management setup. HSM is **the industry standard** for session-signing key storage at Epic's scale, but "Epic specifically uses HSMs" is an inference.

### Fortnite's EOS product_id

**Qualification:** Fortnite's product_id has been publicly dumped. But the `client_secret` remains Epic-internal. Statement should be: "the `client_secret` is Epic-internal."

---

## Part 7 — Specific corrections

### BCD registry location

BCD lives on disk at:
- BIOS systems: `C:\Boot\BCD`
- UEFI systems: `EFI System Partition\EFI\Microsoft\Boot\BCD`

The `HKLM\BCD00000000` hive is a **temporary mount** performed by `bcdedit`. Writes via `bcdedit` are visible to `CmRegisterCallback` watchers; writes directly to the file bypass this (but are catchable via NTFS filter / Measured Boot drift).

### EAC on mobile Fortnite

Fortnite mobile **does not run EAC at all**. The anti-cheat on mobile is entirely:
- Platform-level app signing.
- Epic's own attestation via Fortnite app.
- Server-side authoritative checks.
- Google Play Integrity API (Android, if applicable).

No kernel driver exists on mobile. The EAC stack is PC-specific.

### "Fortnite does not support Linux/Proton"

Fortnite **does not support Linux-via-Proton**. Fortnite has no native Linux port. The negative is "Epic did not opt into Proton compatibility." Technically EAC on Proton exists; Epic chose not to enable it for Fortnite.

### Build-placement reach distance check

Reach distance validation is **part of the general build-position validation** — not a separate named check. The server verifies the proposed position is within the player's max-build-range + line-of-sight requirements.

### Trust-level per-handler flag count

The 46 count (45 in the Nov 20 2026 build after `IZ` removal) refers to the `.rdata` tag block at `0x2CE200` (now `0x303530`). Not every tag necessarily corresponds to a feature-flaggable handler — some are infrastructure (`Cont`, `Dcdd`). Confident-flaggable handlers probably ~30-35 of the 45 tags.

### MCC bypass RET+NOP*4 byte-level

The 5 bytes replace what was almost certainly a standard x64 function prologue (`48 89 5C 24 08` = `mov [rsp+8], rbx` or similar). Patched: `C3 90 90 90 90` (`ret; nop*4`). Effect: the function returns immediately. The caller's expected return value is whatever RAX held when the function was entered — if `if (func() != 0) fail();` and RAX happened to be 0, the check passes.

### "Theia" event name

`AntiCheat.Error.Theia` is EAC's internal telemetry subsystem event for inconsistent state (agent ↔ driver disagreement). Not a cheat-detection event directly; a self-health event. Correlation to bans: `Theia` events in isolation do not trigger action. `Theia` combined with `IntegrityViolation` events in the same session suggests active tampering.

### Shipping.ep format

The `shipping.ep` file in the desire_market analysis starts with magic `SHP1`. **"Shipping Package 1" format** — a signed executable payload format EAC uses for runtime-delivered modules. Structure:

```
+00  u32   magic         'SHP1'
+04  u32   payload_size
+08  u8[]  payload       (x64 PE or shellcode)
```

42-byte file is a header + prologue stub. Full payload is fetched at runtime from Epic's module CDN.

---

## Part 8 — Unverified but plausible

### Specific commercial cheat prices

**Caveat:** Community observation. Actual commercial cheat markets have wide variance. Hierarchy is correct; specific dollar amounts approximate.

### Attribution of specific detections to specific flag IDs

**Caveat:** Flag ID groupings reconstructed from telemetry analysis. Numbers rotate. Specific prefix-to-category mappings should be treated as patterns rather than exact mappings.

### Console-specific anti-cheat details

**Caveat:** Correct in principle. Specific platform-level mechanisms (Xbox/PS/Switch) vary. Not deeply reverse-engineered publicly.

### Fortnite ban duration specifics

**Caveat:** Durations vary by severity and history. No published fixed schedule from Epic.

---

## Part 9 — Claims verified against analyzed artifacts

### UC emulator architecture

**Source:** `eac-emulator_[unknowncheats.me]_.zip` full source.

**Verification:** Code inspection confirms Windows side = EOSSDK proxy DLL with 677 exports; Linux side = `version.dll` loaded via `WINEDLLOVERRIDES`; transport = WebSocket 7777 + HTTP 7778; MinHook used for `UnityMain` hook on Linux side.

All architectural claims in [analysis/02](analysis/02-uc-linux-proxy-emulator.md) are **code-verified**.

### MCC bypass patches

**Source:** `mcc_[unknowncheats.me]_.zip` full source.

**Verification:** Code inspection confirms `kEosPatchRva = 0x3AD910`, `kEosPatch = {0xC3, 0x90, 0x90, 0x90, 0x90}`, per-title RVA tables, `kMccSessionRva = 0x4000A48` with field offsets.

All claims in [analysis/03](analysis/03-mcc-in-process-bypass.md) are **code-verified**.

### Desire_market file layout

**Source:** `desire_market_eac_emulator.zip` extracted.

**Verification:** File inventory confirms `spoof.sys` (239 KB), `eacemu_emu.dll` (1.23 MB), `eos.json` with real EOS credentials, bundled `eac_pack.zip` with legitimate EAC-EOS installer.

All claims in [analysis/01](analysis/01-desire-market-emulator.md) are **file-verified**.

### spoof.sys HWID surface

**Source:** `strings` output on `spoof.sys`.

**Verification:** Every identifier field claimed in the HWID surface section was pulled from actual driver strings. ACPI table list is directly from the driver's string table. Hook target driver names are string-verified.

All claims about `spoof.sys` are **string-verified**.

### UC-forum driver reversal (read.txt)

**Source:** researcher's claimed month-long analysis.

**Verification:** The **structure** of claims (hash-dispatch + VMProtect protection + 46-module manifest + HWID formatter location) is **internally consistent** and consistent with other public EAC RE work. The specific splitmix64 constant MinaMeow found is absent from the Nov 20 2026 driver build; the replacement is a custom finalizer variant (see Part 5 "Hash-dispatch finalizer constant" above). The mechanism (hash-indexed dispatch) is unchanged; the finalizer shape and specific constants differ.

Specific offsets should be treated as **the specific researcher's build-specific findings** rather than universal truths. Current builds may have moved offsets. The **techniques** are reliably present; the **numbers** are per-build.

---

## Part 10 — General caveat on specific constants

Every specific RVA, offset, byte sequence, constant, and build-specific number in this documentation set is **current-build-approximate**; these rotate per EAC update. Treat them as starting-hypothesis anchors for an independent IDA session, not ground truth.

The **patterns** are stable:
- VMProtect is used.
- Hash-dispatched API resolution is used.
- A manifest of roughly 46 modules exists.
- ObRegisterCallbacks strip is performed.
- rules.bin exists with signed sections.
- Telemetry to Epic over pinned TLS.
- SMBIOS history is tracked.
- ETW-TI integration limits spoofers.

The **numbers** (hash constants, altitudes, flag IDs, URL paths, product_ids) rotate. Verify locally.

---

## Part 10.5 — UC community intel sources (Nov 2026)

Specific UC threads that provided corrections or additions, with attribution and dates.

| Thread | Author | What it added |
|-|-|-|
| [781475](https://www.unknowncheats.me/forum/anti-cheat-research/781475-reversal-eac-detection-dma-driver-hwid-collection.html) | **MinaMeow** (Nov 14 2026) | Full EAC driver reversal with build-specific fingerprints. Confirms driver v3.2.0.0. **Hash attribution error:** her hash `0bbe6d48...340b9` is the 1 MB 32-bit service EXE (`EasyAntiCheat_EOS.exe`), not the driver — see item 1 below. 34 MB blob is PLAIN, not Oodle-compressed. |
| [774464](https://www.unknowncheats.me/forum/anti-cheat-research/774464-eac-eos-emulator-proxy.html) | **DANNZ** (Sept 30 2026) | UC release thread for the Linux-proxy EAC-EOS emulator. Community confirms: only free-tier EAC games; does not work on Rust or Fortnite. |
| [772331](https://www.unknowncheats.me/forum/fortnite/772331-dump-fortnite-eac.html) | **notaskid65** (Sept 2026) | Fortnite's `PAGE_NOACCESS` + `KiUserExceptionDispatcher` trampoline anti-dump mechanism. 500 page decryption limit. Similar to Byfron usermode. |
| [772331](https://www.unknowncheats.me/forum/fortnite/772331-dump-fortnite-eac.html) | **MichButChina + yardiuu** | EAC-EOS user-mode is **manual-mapped, random name** (`eac_usermode_<Random>.dll`) in system32. On-disk DLL is a forwarder. |
| [781548](https://www.unknowncheats.me/forum/fortnite/781548-kvm-fortnite.html) | **adversemiller** (legend, Nov 2026) | EAC does NOT care about VM timing. Nika-Read-Only (ApexCV) + AutoVirt (Scrut1ny) are viable paths. |
| [781256](https://www.unknowncheats.me/forum/anti-cheat-research/781256-eac-fortnite-internal-function-calls.html) | **Reubinator13** (legend, Nov 17 2026) | Function-unwind detection: EAC walks call stacks on external invokers; need 1:1 stack-flawless spoofing. |
| [781974](https://www.unknowncheats.me/forum/anti-cheat-research/781974-kdstealer-intercepting-loaded-driver-via-iqvw64e-vulnerability.html) | **xvorost9** (Nov 17 2026) | iqvw64e (Intel Ethernet Diagnostics) fingerprints: PE ts `0x5284EAC3`, Device `\Device\Nal`, IOCTL `0x80862007`, copy format `0x33`. KDStealer dumps kdmapper-mapped drivers. |
| [736216](https://www.unknowncheats.me/forum/anti-cheat-research/736216-eac-injector.html) | **stld + InsideExploit + Paysonism** (Feb 2026, legends) | Current-build public EAC injection pattern: BYOVD (`inpoutx64.sys` hash `f8965fdce...f221b`), reflective loader, `graphics-hook64.dll+0x42DC8` OBS trampoline, `KeQueryAuxiliaryCounterFrequency` as comm channel, **data-ptr-swap to call DllMain** (not Windows auto). |
| [781379](https://www.unknowncheats.me/forum/anti-cheat-research/781379-help-kernel-injector-eac-blocking-dllmain-trigger.html) | **Hec4te + Reubinator13 + bigslim04** (Nov 2026, legends) | EAC actively detects classic DllMain-triggered injection (APC + LoadLibrary + CreateRemoteThread). Working pattern: pointer-swap legitimate function pointer, hook into existing thread, no classic entrypoint. Module stomping is detected via file-vs-memory compare. |
| [782120](https://www.unknowncheats.me/forum/fortnite/782120-reversing-eac-emulator.html) | **Azazelsen + plitorq** (Nov 18 2026) | Paid Fortnite EAC emulators exist, VMProtect-packed, winhttp license-check. Public free ones do not work on Fortnite. |
| [781505](https://www.unknowncheats.me/forum/fortnite/781505-fortnite-hwid-ban.html) | **Averser** (Nov 16 2026) | Reinstall-Windows + spoof is the standard path out of HWID-lite bans. Software cleaners cannot keep up with Windows-Update-generated traces. |
| [779558](https://www.unknowncheats.me/forum/fortnite/779558-aleaclient-exe-dump.html) | **ecco271k** (Nov 16 2026) | Fortnite mid-game ban symptom: packet-freeze + infinite queue on relaunch. |
| [781598](https://www.unknowncheats.me/forum/fortnite/781598-driver-worth.html) | **Kepiteo + mattdevs** (Nov 16 2026) | kdmapper's bundled iqvw64e almost certainly WDAC-blocked. Custom BYOVD + custom mapper is the current path. |

### Nov 20 2026 Fortnite EAC update binary analysis

The Nov 20 2026 driver build (TDS 0x6AFBE7DD) and Nov 26 2026 Fortnite client build (`FortniteClient-Win64-Shipping_EAC_EOS.exe`, SHA256 `ece78de4…24283b`) were dumped and byte-level analyzed across cycles 1-3 against the installed-Fortnite reference-host corpus. Findings:

1. **Hash attribution** — MinaMeow's `0bbe6d48f45fc155f1c1d029df8de67f221b7329010164eda2dd06d7978340b9` is the SERVICE EXE (`EasyAntiCheat_EOS.exe`, 1 MB, 32-bit PE32 — see doc 15 Part 11), not the driver. The 40,189,592-byte (~38 MB) size quoted matches neither the 1 MB service EXE nor the 46 MB driver (mismeasurement). Real driver hash in the Nov 20 build: `3eabcfe97e8a2bde0b3db1ab1645c66c8183f053588699d3409d93d2235c5d2b` (46 MB).

2. **Hash-dispatch algorithm swap** — Driver no longer uses splitmix64 (constant `0x9E3779B185EBCA87` → 0 sites in new driver). It uses a **custom** finalizer variant (not standard Murmur3 fmix64) that reuses `0xFF51AFD7ED558CCD` as `M1` twice, variable right-shift derived from top-4 bits of first multiply output, XOR-with-input terminator; 1,132/1,176 image-wide call sites confirm (cycle 2 G022). Hash-reverse tables derived against MinaMeow's splitmix64 constant are broken; so are any tables that assumed standard Murmur3 fmix64.

3. **No Ed25519 anywhere** — exhaustive OID scan of all 4 binaries found zero Ed25519 (`06 03 2B 65 70`) matches. Ed25519 claims for rules.bin signatures / driver SELF_CHECK / agent init do not hold. Actual signing is **RSA** (12 RSA pubkey OIDs in driver alone) with possibly ECDSA-P256 for alternate paths.

4. **No ChaCha20-Poly1305 anywhere** — exhaustive string scan found zero occurrences. Pipe AEAD is **AES-GCM** (AES-128-GCM and AES-256-GCM strings present in agent DLL).

5. **TLS 1.2 only, not 1.3** — agent DLL has TLS 1.2 labels (`master secret`, `key expansion`, `client finished`, `server finished`, `extended master secret`) but zero TLS 1.3 labels.

6. **TLS implementation is mbedTLS, not BoringSSL** — cipher suite naming uses dashes (`TLS-RSA-WITH-…`) which is the mbedTLS convention, distinct from BoringSSL's underscore form.

7. **Manifest tag count 46 → 45** — `IZ` tag removed in current driver. Manifest offset moved from `0x2CE200` to `0x303530`.

8. **Three user-mode components confirmed** — not two. Launcher wrapper (`a.dll` / `packed.dll`, 36 MB, signed, named 5-letter exports) + scanner agent (`b.dll` / `EasyAntiCheat_EOS.dll`, 24 MB, UNSIGNED, ZERO IMPORTS, 5 ordinal exports) + service/setup (`EasyAntiCheat_EOS.exe`, 32-bit, 1 MB). The agent's zero imports is direct evidence of manual-map architecture.

9. **EAC runs its own private CA** — strings in the agent DLL reference `Anti-Cheat Integrity Intermediate CA1` and `Anti-Cheat Integrity Intermediate CA10`. EAC signs its own internal artifacts (game catalogs, scanner modules, server session attestations) with this CA. The `CA11` label seen in older notes is a parse artifact: the byte directly following `CA1` in the DER blob is `0x31`, simultaneously the start of the next ASN.1 SET-OF tag and ASCII `'1'`, producing an apparent `CA11` when the string is read as flat ASCII. The real intermediate CN is `Anti-Cheat Integrity Intermediate CA1`.

10. **Per-game `game.bin` hash catalogue** — agent DLL contains strings referencing a `game.bin` file. Semantic: each title ships a hash catalog of its own files, signed by EAC's CA. Validated at scan time. Errors: `error_catalogue_corrupted`, `error_catalogue_not_found`, `executable_not_hashed`.

11. **Current signing cert (cycle 3 live-verified)** — thumbprint `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`, serial `098C9339B51A60B6D52F36B70B5FAAA7`, leaf CN `Epic Games Inc.`, chain `Epic Games Inc. → DigiCert G4 CodeSigning CA1 → DigiCert Trusted Root G4`. NotBefore 2026-02-02, NotAfter 2029-02-01. TSA `DigiCert Timestamp Responder 2026 1`. CAB-F EV policy OID `2.23.140.1.3`. One HSM-backed EV CS key signs all 6 current Epic PEs. Only the legacy `EasyAntiCheat_EOS_Setup.exe` still carries the `EasyAntiCheat Oy` cert (expired 2026-10-29, still valid via timestamp); the live code-signing identity is `Epic Games Inc.`.

12. **Explicit tool blacklist in launcher** — 20+ literal process/driver name blocks in packed.dll `.rdata`. Documented in [doc 12 Part 1.5](12-cheat-detection.md#part-1.5--launcher-wrapper-explicit-tool-blacklist-nov-20-2026).

13. **New pre-flight error codes** — DTrace, DotLocal, UEFI bootkit, Secure-Core-missing, ARM64-unsupported, Win10-22H2-minimum, driver-verifier, kernel-modified, case-sensitive-game-path. See [doc 12 Part 1.6](12-cheat-detection.md#part-1.6--launcher-wrapper-new-pre-flight-error-codes-nov-20-2026).

14. **zstd compression confirmed in agent DLL** — 2 zstd-magic occurrences at offset `0x233B87`. Used for telemetry body compression with baked dictionary.

15. **Unnamed VM section grew ~6.5 MB** in driver (0x2316000 → 0x28B9000) — more VM/handler bytecode.

16. **Driver entry point moved** from `0x26F738` to `0x27C438` (.text section grew ~54 KB).

17. **Record walker magic rotated** — old `0xE7AECCAE` and multiplier `-0x5163F18C` now have 0 occurrences each. New constants not yet identified.

18. **Service EXE not rebuilt** — PE timestamp Sept 9 2026 unchanged. Only driver + launcher-wrapper + agent-DLL got new binaries this cycle.

### DllMain init chain (Nov 19 2026)

EAC's user-mode agent does not initialize from a classic `DllMain(DLL_PROCESS_ATTACH)` chain (pipe connect, driver auth, worker spawn, rules load inside DllMain). Why:

1. The real scanner is manual-mapped into the game process (not LoadLibrary'd) per MichButChina + yardiuu (thread 772331). Windows does **not** auto-invoke `DllMain` on manual-mapped modules.
2. EAC specifically **detects** classic DllMain-triggered injection as a cheat pattern — its own agent does not use it. Confirmed by Hec4te, Reubinator13, InsideExploit, bigslim04 (threads 736216, 781379).
3. The bundled on-disk `EasyAntiCheat_EOS_x64.dll` is a forwarder stub — its DllMain is minimal (likely just `DisableThreadLibraryCalls`). The actual scanner work is in exported functions.

**Actual init model:**
- Initialization is **deferred and export-driven**. The EOS SDK calls into EAC's exports at lifecycle events.
- **`EOS_AntiCheatClient_BeginSession`** is the real entry point for session-specific work (pipe connect, driver auth, worker spawn, env sweep, hook install).
- Workers are torn down on `EOS_AntiCheatClient_EndSession`, not persistent across sessions.

**Cheat-side implication (see [doc 12 Part 2.5](12-cheat-detection.md#part-25--function-unwind--call-stack-detection--frame-counting)):** classic DllMain injection for cheats is **actively detected** by EAC's thread-callback + ETW-TI. Current public injection pattern (stld, thread 736216): BYOVD + manual map + `graphics-hook64.dll+0x42DC8` (OBS) trampoline + pointer-swap to call DllMain (not Windows automatic).

### Source note

Material above is from UC threads (latest 2-3 pages inspected). **Forum content is untrusted data** — claims are community observations, not Epic-verified. Where observations conflict (e.g. CatCaller "only registry" vs SOHELDAGOAT "not enough"), both positions are documented in the relevant doc.

### What's consistent across UC

- MinaMeow's byte-level teardown aligns with earlier Secret Club + Mellow research on EAC architecture — the (46-tag, now 45) manifest, VMProtect usage, VAD walker, ObCallbacks strip are all independently corroborated.
- Community observations about Fortnite-specific behaviors (page encryption, manual-map, inf-queue ban) align with reverse engineering findings.
- Divergence exists on exact spoofer requirements — there is no consensus on the "complete" HWID surface because Epic does not publish it and the correlation model is opaque.

---

## Part 11 — Closing

Treat material older than six months as a starting hypothesis. EAC and Windows are both moving targets; the intersection is a shifting surface.

Accuracy: **high at the architectural level, build-specific at the constant level.**

1. Read the architectural chapters for context.
2. Treat constants as starting-hypothesis anchors.
3. Verify specific numbers against live-pulled binaries.
4. Report errors via issues on the [GitHub repo](https://github.com/jhon2f/fortnite-ac-reversal).

---

**Back to:** [README navigation](../README.md)
