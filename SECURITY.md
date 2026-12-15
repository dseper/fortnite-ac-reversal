# Security policy

This repository is reverse-engineering documentation and proof-of-concept
code for EasyAntiCheat-EOS as shipped with Fortnite, plus a set of PoC
emulators, kernel blinders, and response fakers.

## Scope

**Covered:**
- Structural analysis of shipped EAC binaries (driver, launcher DLL, agent
  DLL, service EXE): RVAs, section layout, PE metadata, signature chains,
  IOCTL surfaces, telemetry endpoints.
- Pipe-protocol, shared-memory and named-object framing.
- Rules / catalogue file formats and module manifest decode.
- EAC's detection surface: kernel callbacks, hook audit, memory integrity,
  enumeration, named-object probes.
- Public BYOVD / manual-map / DKOM / callback-neutering primitives
  (teardown, not loaders).
- PoC emulators that stand up a local replacement for the EAC stack.
- PoC blinders / response fakers that filter detections for a
  researcher-controlled target.

**Not covered:**
- A working drop-in cheat for Fortnite or any live EOS-integrated title.
- Credential-theft scaffolding, license-check bypass, account-takeover
  helpers, in-game currency fraud.
- Active attacks on Epic infrastructure. The `research/EPIC_*` dossiers are
  passive recon of externally visible surfaces.
- Server-side session-signing bypass. The private PKI chain cannot be
  faked from client-side material; see `docs/60_eac_emulation_reality.md`
  Part 2.

## Reporting

- Scope or accuracy issue: open an issue tagged `security:scope` with the
  file and line.
- Provenance or licensing issue: open an issue tagged `provenance:fix`.
- Epic Games retraction request: open an issue tagged
  `epic:retraction-request` naming the file and line; the material is
  removed and replaced with a retraction note.

## Third-party material and license

The MIT license at the repo root covers the author's research text and PoC
source. Third-party artifacts under `external_research/` and `corpus/`
retain their upstream terms; see `docs/THIRD_PARTY.md` for the
artifact-level provenance inventory.
