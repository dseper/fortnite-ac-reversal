---
title: Physical Memory Acquisition Paths
layer: kernel
last_updated: 2026-12-05
---
# Physical Memory Acquisition Paths

## Overview

A cheat with a kernel-mode read primitive can bypass user-mode handle
restrictions entirely by reading the target process's pages through its
physical backing — either via `\\Device\\PhysicalMemory`, via a BYOVD
driver that exposes `MmMapIoSpace`/`MmCopyMemory`-style IOCTLs, or via
PCIe-DMA hardware. This document inventories those routes, how EAC
watches for them, and what the public bypass surface looks like.

## Internals

### Routes in scope

1. **`\\Device\\PhysicalMemory`** (`\Device\PhysicalMemory`).
   - Section object exposed by the kernel; restricted on modern Windows
     to kernel-mode on Win10+ for most uses (Microsoft removed the
     user-mode section object years ago).
   - Still relevant as a historical path on legacy systems.
2. **`MmMapIoSpace` / `MmMapIoSpaceEx`.**
   - Kernel-mode API intended for device drivers mapping MMIO.
   - Accepts any `PHYSICAL_ADDRESS`. Abused by vulnerable drivers that
     expose an IOCTL forwarding arbitrary physical addresses.
3. **`MmCopyMemory` with `MM_COPY_MEMORY_PHYSICAL`.**
   - Official API for physical copies. Same abuse pattern: if a signed
     driver forwards IOCTL args into it, the IOCTL becomes a
     read-what-where primitive.
4. **`ZwMapViewOfSection` on a section mapping physical memory.**
   - If a vulnerable driver creates such a section, a user-mode handle
     to it becomes a RAM-RW window.
5. **DMA via PCIe.** Hardware devices (Screamer / PCILeech class,
   FPGA-based) perform reads over the memory bus. From the host CPU's
   perspective this is indistinguishable from a legitimate DMA peer
   unless IOMMU (VT-d / AMD-Vi) is enforcing per-device tables.
6. **DMA via Thunderbolt / external PCIe.** Sub-case of #5, Thunderbolt
   has historically defaulted permissive; Microsoft's Kernel DMA
   Protection changes that on supporting hardware.

### How EAC watches

- **Image-load callback** records every driver that loads. A driver whose
  authenticode hash or signer sits on the vulnerable-driver / leaked-cert
  list immediately raises weight.
- **Big-pool scan.** Non-paged `PAGE_EXECUTE` pool with no owning image
  (see [`./14_memory_integrity_scans.md`](./14_memory_integrity_scans.md)).
- **IOCTL surface fingerprint.** Vulnerable drivers' IOCTL codes are
  known; EAC can issue a non-destructive `DeviceIoControl` probe against
  known device-object names (`\\.\<driver>`) to detect the presence of
  the vulnerable IOCTL surface. Does not exploit — only confirms shape.
- **Kernel DMA Protection posture.** Read via
  `SystemDmaGuardPolicyInformation`; a host with `DmaGuardPolicy = Off`
  AND an active USB4/Thunderbolt controller AND a cheat-aligned verdict
  pattern is weighted accordingly. (Not a ban by itself — plenty of
  benign setups have DMA protection off.)
- **IOMMU VT-d posture.** Read the DMAR ACPI tables (via
  `AuxKlibQueryModuleInformation` / ACPI device enumeration) and record
  whether DMA remapping is active and whether pre-boot DMA attacks are
  blocked.
- **Page-walk cross-check.** If a page EAC reads via `MmCopyMemory`
  virtual path differs from a physical-path read (resolve via CR3 →
  PML4 → ... → PT), that disagreement indicates an in-flight modifying
  layer.

### DMA detection — practical host-side signals

Host-side DMA detection has well-known limits. Practical
signals include:

- **Novel PCIe device enumerated.** If a new device appears at a `0x0000`
  / `0x0001` vendor-ID or spoofed-vendor-ID that does not match a
  shipped-system part list → suspicious.
- **Device enumerated post-boot.** A PCIe device appearing during a
  gameplay session (as opposed to at boot) is highly unusual.
- **IOMMU reports unknown bus-master.** When IOMMU is on, any device
  attempting DMA outside its table trips a translation fault which EAC
  can observe via WHEA.
- **Cursor jitter / input-correlation anomalies.** A cheat that uses DMA
  for memory and an external device for input has a cross-correlation
  signature covered in `./33_input_device_integrity.md` and
  `./34_overlay_and_window_detection.md`.

## Detection Vectors

- Vulnerable-signed-driver on `PsLoadedModuleList` or image-load
  stream.
- Known cheat-driver device-object name present.
- Big-pool `PAGE_EXECUTE` with no owning image.
- Kernel DMA Protection off + novel PCIe device + verdict signals.
- VAD/PTE/physical cross-read disagreement.
- Virtual-path read says "clean" but physical-path read says "patched"
  (or vice versa) — classic hypervisor or page-remap artifact.

## Known Bypass Surface (historical/public)

- **PCILeech / Screamer.** The canonical DMA cheat. Public since 2016.
  Counter is IOMMU / Kernel DMA Protection; host-side detection alone is
  not sufficient against a well-tuned DMA cheat.
- **MemProcFS reading the game.** Same substrate as above.
- **Classic `MmMapIoSpace`-exposing BYOVD drivers** (Gigabyte
  `GDRV.sys`, iQVW64, Phymem, Zemana, etc.) — all on the revocation
  list; see [`./19_driver_signature_and_cert_chain.md`](./19_driver_signature_and_cert_chain.md).
- **Thunderbolt-era pre-boot DMA attacks.** Mitigated by Kernel DMA
  Protection on supporting hardware (Thunderbolt 3+, Windows 10 1803+).

## References

- Microsoft Docs — `MmCopyMemory`, `MmMapIoSpaceEx`,
  `ZwMapViewOfSection`.
  <https://learn.microsoft.com/windows-hardware/drivers/>
- Microsoft — Kernel DMA Protection documentation.
  <https://learn.microsoft.com/windows/security/information-protection/kernel-dma-protection-for-thunderbolt>
- Intel VT-d spec; AMD-Vi spec.
- `loldrivers.io` — vulnerable-driver index.
- Ulf Frisk — PCILeech and MemProcFS public releases and talks.
  <https://github.com/ufrisk/pcileech>
  <https://github.com/ufrisk/MemProcFS>
- jrmillin / vmcall, "Why anti-cheat software utilize kernel
  drivers" (secret.club, 2020-04-17) — the public discussion of
  hardware-port monitoring for PCIe-Screamer-class DMA devices and
  why the counter has to be kernel-side:
  <https://secret.club/2020/04/17/kernel-anticheats.html>
- UnknownCheats — DMA subforum (indexed at
  [`./45_references_and_sources.md`](./45_references_and_sources.md)).
