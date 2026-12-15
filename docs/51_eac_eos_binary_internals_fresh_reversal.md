---
title: EAC_EOS Binary Internals - Fresh Reversal
layer: kernel + usermode
last_updated: 2026-12-07
---

# EAC_EOS Binary Internals - Fresh Reversal

**Scope:** Binary hashes, kernel RVAs, encrypted fptr decode, internal VM resolver frame, verdict-write sites, and parallel bypass primitives (kernemul, KVM passthrough, kernel-mode HWID IOCTLs) from two community reversals.
**Extends:** `24_murmur_fmix64_dispatch_catalog`.
**Context:** Doc 24 cataloged the 1,176-site Murmur-M1 dispatch surface and its two canonical resolver entry points. One repo pins the current `EAC_EOS.sys` to CRC32 + SHA256 and names the encrypted function-pointer table RVA with its mul-then-XOR decode; the other devirtualizes the internal VM resolver into an r12 frame layout with a hash key, lookup-chain RVAs, and verdict-write sites. Both add bypass primitives absent from the corpus.

## Repos covered

### EntityRealm/EACKernelReversal - https://github.com/EntityRealm/EACKernelReversal
- Three-file markdown dump; marked months stale, no PoC code, and the NIST P-256 limb math is flagged inconsistent. The crypto numerics are suspect and require verification against a live sample.
- Unique contribution: pins the current `EAC_EOS.sys` sample to MD5 `5e24c2f5c8ffca3375122809cbf43110`, SHA256 `89b8df395b4a6ae2768ea1d10c1016ab5f2479c55312b4fc39b0ede13fa41136`, CRC32 `0x49F46BAF`, image size `0x25A7000`; live load base `0xFFFFF807C1E10000`; `DriverEntry` at `0x14017D5F8`. The accompanying `EAC_EOS.exe` lands at MD5 `b46d788322465fde8dc2ff28c36eb2b0`, entry `0x4852B0`. Names the encrypted function-pointer table at `0xFFFFF807C2068E78` with a mul-then-XOR decode (multiply by a per-slot key, then XOR against a rolling constant - distinct from doc 24's M1 fmix) and a driver-unload canary of `0xBC44A31CA74B4AAF`. Gives two live signature-string tables at `aBin@0xFFFFF807C1FFEE10` and `aBin_0@0xFFFFF807C1FFEDF0`, the VMP-variant section layout `HyperFast1..HyperFast4 + ExceptionDir`, and a 184-byte telemetry packet with version at offset `0x00` and a trailing 64-byte ECDSA (P-256) signature. Names the PDB `EasyAntiCheat_EOS_Setup.pdb` and build root `D:\devel\Projects\eac\Client\Common\3rd_party\OodleDataCompression\`. Enumerates the full Oodle codec roster on the client side - Kraken, Leviathan, Mermaid, Selkie, Hydra, Bitknit, Lzna, Lzh, Lznib, Lzb16 - with symbols `oo2::OodleLZ_Decompress`, `oo2::NewlzDecode`, `oo2::NewlzhcDeco`; driver side runs Zstd plus SSE2/AVX2 Huffman+FSE. Kernel HWID path lifts disk serial via `IOCTL_ATA_PASS_THROUGH` (ATA IDENTIFY issued from the driver, bypassing the usermode spoof layer), burnt-in MAC via `IOCTL_NDIS_QUERY_GLOBAL_STATS` + `OID_802_3_PERMANENT_ADDRESS`, plus `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`, `IOCTL_STORAGE_QUERY_PROPERTY`, `IoGetDeviceProperty DEVPKEY_Device_InstanceId`, raw `HKLM\SYSTEM\CurrentControlSet\Enum\PCI` walk, and TPM via `Tbsi_Context_Create` / `Tbsi_GetDeviceInfo` / `Tbsip_Submit_Command`. Also fingerprints a rolling-XOR string obfuscator and a `XOR 0x90` encode on linked-list node fields at runtime.
- Cross-ref: extends `24_murmur_fmix64_dispatch_catalog` (encrypted fptr table is a sibling resolver primitive), `39_telemetry_channel` (packet shape), `42_hwid_fingerprinting` (kernel-mode harvest path), `49_vmp_themida_coverage_map` (HyperFast1..4 section tags).

### UnknownCr1ppl3/eac-project - https://github.com/UnknownCr1ppl3/eac-project
- Active repo, last touched 2026-11-27. Mixed C++17/20, Python 3, Rust, PowerShell, shell. Ships a devirtualizer rather than a strings dump.
- Unique contribution: devirtualizes the internal VM resolver that doc 24 only reached from the outside. The VM stub lives at RVA `0x1A9D99` with the jump plate at `0x469017` and the native side at `0x1A9DDC`; VM entry proper at `0x244E3C8` with PC seeded to `-0x168` and target `acc+0x3D99E9`. A frame-shift gadget at `0x38DCF7` slides a 0x190-byte frame by `|PC|` each step. The lookup chain is pinned end-to-end: `0x44E0B4 -> 0x2C2D9FA -> 0x4200C1 -> 0x19D3754 -> 0x3A4B54 -> 0x483ED9 -> 0x2831329`. The decisive match test lives at `0x19D3789` as `add rdx,[r12+0xD8]; sete bl; cmove rcx,r8`; hit falls to `0x482761`, miss to `0x3A33DC`, and the verdict is written at `0x483EE3`, `0x3A4B5E`, and `0x483EFB`. The r12 frame layout is nailed down: `[+0x50]` target hash, `[+0x58]` table base, `[+0x90]` driver base, `[+0xB8/0xD8/0x118/0x190/0x198]` context slots; each table entry is 0x128 bytes with the hash at `+0x10` and the API pointer at `+0x0`. The decisive resolver key is `rdx=rsi=0xB929C359D056048E` and the ntoskrnl match mask is `0xFFFFF80000000000`; six resolver calls per run under a `BP_MAX=500` ceiling. The on-disk driver RVA table is at `0x154000` with entry seeds `0x15C413 / 0x15C42D / 0x15C43F / 0x15C457` and an index of `rdi=0x1B561`. Alongside the devirt it ships `kernemul`, a user-mode emulator for `eac_driver` with a `KERNEMUL_BP_MAX` knob and a CPUID probe for the HV-detect surface (an out-of-game alternative to in-kernel hooking), plus a KVM/QEMU VFIO single- and dual-GPU passthrough recipe with HV-hiding as a parallel bypass path. Force-PASS is achieved by overwriting `[r12+0x50]` before the match test. A Rust ESP loads via a `dl-runner` + mapper + payload + `hyperrev` HV overlay with TPM/HWID spoof.
- Cross-ref: direct extension of `24_murmur_fmix64_dispatch_catalog`; also touches `10_architecture_overview`, `16_hypervisor_detection`, `23_historical_bypass_surface_kernel`.

## Synthesis - what emerges across these repos

The two repos triangulate on the same resolver from opposite sides. EntityRealm names the physical slot - an encrypted fptr table at `0xFFFFF807C2068E78` decoded by a mul-then-XOR kernel - without saying what resolves into it. UnknownCr1ppl3 names the resolver that writes into it: a VM with a 0x190-byte frame, a 7-stage lookup chain, a decisive match key `0xB929C359D056048E`, and a ntoskrnl discrimination mask `0xFFFFF80000000000`. Together they close the loop between doc 24's Murmur-M1 dispatch surface and the actual indirect-call table EAC_EOS uses for kernel-API resolution. The mul-then-XOR decode is a distinct primitive from the M1 fmix cataloged in doc 24; both coexist, which means the driver runs at least two independent hash-indexed dispatch lanes in parallel.

Three concrete new primitives emerge. First, verdict falsification by overwriting `[r12+0x50]` before the `add rdx,[r12+0xD8]; sete bl; cmove rcx,r8` compare at RVA `0x19D3789` - a direct intercept of the ban pipeline. Second, HWID harvest via raw kernel `IOCTL_ATA_PASS_THROUGH` and NDIS `OID_802_3_PERMANENT_ADDRESS`, which skips every usermode spoofer in the public tool ecosystem because the driver issues the IOCTL itself from ring 0. Third, out-of-game analysis via `kernemul`, which emulates `eac_driver` in usermode and exposes the full dispatch surface to a debugger without tripping the in-kernel detection stack - the same debugger-friendliness that the KVM-passthrough + HV-hiding path gives at the hardware level.

Concrete gaps remain. EntityRealm's RVAs are single-sample; the mul-then-XOR decode is named but no decoded table slot is reconstructed, no mul-key enumeration, no slot-count. UnknownCr1ppl3 names the VM frame but does not publish the full resolver table rebuild; the lookup chain is observed, not synthesized. The 184-byte telemetry packet gets a size and signature-trailer length but no field breakdown beyond `version@0x00`. Oodle codec roster is enumerated but the codec selection byte in the handshake is not. Kernel HWID IOCTLs are named by symbolic constant only - no `CTL_CODE` triple extracted, no device path fuzzed. The crypto limb math is flagged suspect and must be re-derived from a fresh capture. Every numeric from EntityRealm is a sample-pinned constant, not a universal value.

Telemetry overlap with doc 39 is near-total on the URL side (`api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data` with `AppID=EOSSDK.AntiCheatExt.Service`, UA tokens `Service/1.5.6` and `EOS/1.0.0`, event names `GameTrust`, `g.ChunkFailure`, `AntiCheat.Error`, `Bugcheck`) but EntityRealm adds the packet shape (184B + 64B sig) that doc 39 did not pin.

## Cross-reference to existing corpus

- Dispatch/resolver surface: `24_murmur_fmix64_dispatch_catalog` (extended here) and `27_ioctl_handlers_full_walk`.
- Encrypted fptr table primitive: `22_kernel_module_integrity` and `26_bdll_syscall_table`.
- Kernel-mode HWID IOCTL set: `42_hwid_fingerprinting` and `21_ioctl_surface`.
- Telemetry packet shape: `39_telemetry_channel` and `40_backend_verdict_pipeline`.
- VMP `HyperFast1..4` section layout: `49_vmp_themida_coverage_map`.
- KVM/HV-hiding bypass path: `16_hypervisor_detection` and `23_historical_bypass_surface_kernel`.
- Rust-ESP + hyperrev loader chain: `30_usermode_module_layout` and `44_historical_bypass_surface_usermode`.
- Launcher and EOS SDK touchpoints referenced by the binaries: `36_launcher_and_easy_services`, `37_eos_sdk_touchpoints`, `47_eossdk_full_export_walk`.
- PatchGuard interaction with the encrypted fptr decode: `17_patchguard_interaction`.

## Extraction notes

- EntityRealm/EACKernelReversal: the three markdown files for EAC_EOS.sys sig tables (`aBin`, `aBin_0`), the Oodle codec string list, and the telemetry packet field notes. Verify every numeric constant against a fresh dump; the repo is flagged stale.
- UnknownCr1ppl3/eac-project: the `kernemul` emulator source (the `KERNEMUL_BP_MAX` knob and the CPUID probe wiring), the VM-devirt notes with the r12 frame layout, the KVM/QEMU passthrough shell scripts (single- and dual-GPU variants + HV-hiding), and the Rust ESP + `hyperrev` + `dl-runner` + mapper loader chain. The verdict-write RVAs at `0x483EE3 / 0x3A4B5E / 0x483EFB` are the first patch targets; the Force-PASS write at `[r12+0x50]` is the minimum-viable intercept.
- Both repos: diff against a live `EAC_EOS.sys` to re-derive the mul-then-XOR decode key and the decisive resolver hash key `0xB929C359D056048E` from first principles — the shipped constants should not be trusted without a round-trip.

## References

- https://github.com/EntityRealm/EACKernelReversal
- https://github.com/UnknownCr1ppl3/eac-project
- Upstream Epic telemetry: `api.epicgames.dev/telemetry/data/datarouter/api/v1/public/data`, `datarouter.ol.epicgames.com/datarouter/api/v1/public/data`
- Oodle Data Compression (RAD Game Tools / Epic): codec reference for Kraken/Leviathan/Mermaid/Selkie/Hydra/Bitknit/Lzna/Lzh/Lznib/Lzb16
- Windows kernel references: `IOCTL_ATA_PASS_THROUGH` (ntddscsi.h), `IOCTL_NDIS_QUERY_GLOBAL_STATS` + `OID_802_3_PERMANENT_ADDRESS` (ndis.h), `IOCTL_STORAGE_QUERY_PROPERTY` (ntddstor.h), `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` (ntddvol.h), TBS API (`Tbsi_Context_Create` et al., tbs.h)
