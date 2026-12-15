---
title: Driver Signature and Cert Chain
layer: kernel
last_updated: 2026-12-05
---
# Driver Signature and Cert Chain

## Overview

`EasyAntiCheat_EOS.sys` (pre-EOS title name `EasyAntiCheat.sys`,
retained as historical label) is a Microsoft-attested kernel driver.
This document covers (a) its public Authenticode / WHQL posture, (b) a
**second, private PKI** this build carries for operational-artifact
trust — the "Anti-Cheat Integrity CA11" chain — and (c) the
signature-chain self-checks EAC performs on other drivers loaded on
the same machine to populate the kernel-module integrity cache.

The two-trust-roots story is byte-verified in `ARCHITECTURAL_FACTS.md`
§9 and is load-bearing for understanding the module-update path
(see [`./36_launcher_and_easy_services.md`](./36_launcher_and_easy_services.md)).

## Internals

### `EasyAntiCheat_EOS.sys`'s public Authenticode chain **[byte]**

All four pinned binaries (`EasyAntiCheat_EOS.sys`,
`EasyAntiCheat_EOS.exe`, `EasyAntiCheat_EOS.dll` (b.dll),
`EasyAntiCheat.packed (1).dll` (a.dll)) carry the same DigiCert
chain references in their embedded certificate tables
(`ARCHITECTURAL_FACTS.md` §9):

| Role             | Subject                                                           |
|------------------|-------------------------------------------------------------------|
| Signer           | **EasyAntiCheat Oy**                                              |
| Signing CA       | `DigiCertTrustedG4CodeSigningRSA4096SHA3842021CA1`                |
| Timestamp CA     | `DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1`               |
| Intermediate     | `DigiCertTrustedRootG4`                                           |
| Legacy root ref  | `DigiCertAssuredIDRootCA` (still referenced in embedded chain)    |

Additional attributes of the signed images:

- WHQL / attestation-signed by Microsoft (required for modern Windows
  10 and all Windows 11 kernel loads).
- Timestamp countersignature present so revocation of the signer cert
  at some future date does not instantly invalidate historical loads
  (within trust-list policy).
- `/INTEGRITYCHECK` link flag so that CI verifies the image on every
  map, not only at load.
- No sections with `IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE`
  (HVCI-compatible).

The user-mode stub (`eac_usermode_<13-digit>.dll`, 21,432 B) carries
the same signer / CA identity — `EasyAntiCheat Oy` via
`DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1`
(`EAC_USERMODE_STUB_ANALYSIS.md`).

The nine remaining `http://` URLs embedded in `svc` beyond the two
DataRouter endpoints are DigiCert CRL / OCSP URIs inside the
Authenticode blob, not operational URIs (`ARCHITECTURAL_FACTS.md`
§4).

### Private PKI: Anti-Cheat Integrity Intermediate CA1 **[byte]**

> **Naming note: CA1 vs CA11.** Every "CA11" below is a byte-scan
> rendering artifact. The ASN.1-encoded CN in the embedded intermediate
> cert is `Anti-Cheat Integrity Intermediate CA1`; the byte immediately
> after that CN is `0x31` (a length/set marker for the next ASN.1
> field), which some ASCII-dumping tools render as a trailing `1`. The
> canonical name of the intermediate is **CA1**, not **CA11**. The root
> CN is similarly `Anti-Cheat Integrity CA` (exact form pending
> byte-anchor against current corpus). References below that say "CA11"
> quote the upstream corpus rendering; the underlying bytes decode to
> CA1.

The build additionally ships a **second, private** two-tier PKI whose
root is referenced across the upstream corpus as the *"Anti-Cheat
Integrity CA11"* chain (actual CN: `Anti-Cheat Integrity CA` — see
naming note above). Details below are from `ARCHITECTURAL_FACTS.md` §9,
`EAC_FINAL_DOSSIER.md` §certificate-validation, and
`EAC_MASTER_DOSSIER.md` §13 ("EAC Private PKI — Anti-Cheat Integrity
CA11"):

- **Root:** "Anti-Cheat Integrity CA11" (actual CN `Anti-Cheat Integrity
  CA`) — offline / semi-offline.
  The scanner does **not** carry the root as a full certificate — it
  carries an **SPKI SHA-256 hash pin** of the root constant in-binary.
- **DigiCert pinned thumbprint (public Authenticode side, same build):**
  SHA-256 `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`
  (`EAC_FINAL_DOSSIER.md` §certificate-validation).
- **Intermediate CA1** — embedded **byte-identical** in two images in
  the game process:
  - `a.dll` at offset `0xf4d50`
  - `b.dll` at offset `0x2f46c0`
- **Intermediate CA10** — referenced by string in the corpus
  (`EAC_MASTER_DOSSIER.md` §13 and §catalog-signer); role-segregated
  from CA1.
- The private chain signs **operational artifacts** — `game.bin` hash
  catalogs, pushed scanner modules streamed from the Epic CDN, and
  (likely) per-session attestation tokens — while the DigiCert chain
  signs the shipped binaries themselves for Windows DSE acceptance.
  *"Two separate trust roots."*
- **Scanner-owned CRL** — the scanner performs its own revocation
  check ("EAC index certificate revoked" is the public error string;
  CRL embedded in `pbrules.bin`), **bypassing Windows CryptoAPI chain
  validation** so a compromised OS crypto layer does not silently
  pass a revoked chain.
- The embedded launcher certificate is additionally pinned
  (`embedded_launcher_cert.der`, `epic_games_cert.der` in the
  corpus); [`./36_launcher_and_easy_services.md`](./36_launcher_and_easy_services.md)
  covers how the launcher uses it.

This is why the kernel-module-integrity story in
[`./22_kernel_module_integrity.md`](./22_kernel_module_integrity.md)
is necessary even though all shipped images already pass the public
Authenticode path: operational modules pulled at runtime are gated by
the private CA11 chain, not the public Authenticode chain, and the
driver scanner wants a unified view of both.

### What the OS checks

1. On `NtLoadDriver` the kernel calls into `ci.dll` /
   `SeValidateImageHeader` which:
   - Verifies the PE is well-formed.
   - Verifies the authenticode signature chains to a trusted root.
   - Verifies the WHQL/attestation leaf is in the trust list.
   - Verifies the timestamp.
   - Under HVCI, additional checks occur in VTL1.
2. On any attempt to execute a page, CI may be re-invoked depending on
   paging state and HVCI.

### Signature self-check (defence in depth)

Even though the OS already validated the driver, EAC independently:

- Re-reads its own PE headers at `DriverEntry`.
- Re-hashes its `.text` against an embedded baseline.
- Stores the resulting self-posture in the report blob.

A cheat that has silently patched `ci.dll` to pass invalid images will
still fail EAC's internal recompute — because EAC does not trust `ci.dll`
for this specific purpose.

### Other drivers' signature posture

For every image-load notification from
`PsSetLoadImageNotifyRoutine`, EAC records:

- Device path and normalised DOS path.
- PE timestamp and `OptionalHeader.MajorLinkerVersion`.
- Authenticode signer (parsed from the certificate table).
- Authenticode hash (recomputed).
- `/INTEGRITYCHECK` flag state.
- Whether the driver has `IMAGE_SUBSYSTEM_NATIVE` or an unusual
  subsystem value.

That record is the input to
[`./22_kernel_module_integrity.md`](./22_kernel_module_integrity.md).

### Revocation posture

EAC maintains a server-sourced list of known-vulnerable signed drivers
(the BYOVD list — contains Zemana, iQVW, and other known-vulnerable drivers).
The list can be refreshed by the service at session start. A driver on
the list being present in `PsLoadedModuleList` is an immediate strong
signal; being loaded during the session is stronger still.

The BYOVD list substantially overlaps Microsoft's "vulnerable driver
blocklist" shipped with Windows 11 — EAC's list is a superset, including
drivers whose vulnerabilities have no formal CVE but are
field-known.

## Detection Vectors

- `ci.dll` runtime mutation → EAC's self-hash vs OS verdict will
  disagree.
- BYOVD driver loaded → authenticode-hash match against revocation list.
- Unsigned kernel image loaded on DSE-off box → trivially caught by
  image-load callback (no cert chain, no WHQL leaf).
- Signed with a revoked / stolen cert → authenticode valid but signer
  on the list; recorded.
- Cert-chain downgrade (e.g. a very old Win7-era signing cert still
  working because of a loose trust list) → recorded.

## Known Bypass Surface (historical/public)

- **BYOVD** — the entire category. Still the dominant kernel-cheat
  staging mechanism circa 2024-2026.
- **Leaked code-signing certs.** Several "undetected" cheat drivers in
  2020-2022 used leaked cert material from game-company breaches. Caught
  once the cert enters the EAC/Microsoft revocation lists.
- **Attestation-sign a benign shell, swap `.text` at runtime.** Dies on
  HVCI; dies on self-hash on non-HVCI.
- **Pre-attack during system boot before EAC is loaded.** Caught by
  kernel-module scan of `PsLoadedModuleList` at EAC load time — a cheat
  driver already resident is visible.

## References

- Local corpus (byte-verified): `ARCHITECTURAL_FACTS.md` §9 (two trust
  roots + embedded CA1 at `a.dll:0xf4d50` / `b.dll:0x2f46c0`);
  `EAC_USERMODE_STUB_ANALYSIS.md` (stub signer = `EasyAntiCheat Oy`);
  `BINARIES_PIN_MANIFEST.md`.
- Microsoft Docs — Authenticode for Windows Executables; WHQL /
  attestation signing programme docs.
  <https://learn.microsoft.com/windows-hardware/drivers/install/>
- Microsoft — Recommended driver block rules.
  <https://learn.microsoft.com/windows/security/threat-protection/windows-defender-application-control/microsoft-recommended-driver-block-rules>
- `loldrivers.io` — community-maintained vulnerable-driver index.
- UnknownCheats — BYOVD-pathway threads
  (indexed at [`./45_references_and_sources.md`](./45_references_and_sources.md)).
