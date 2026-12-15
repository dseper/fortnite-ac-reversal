# 13 — EAC emulation + live-server bypass reality

**Last updated:** 2026-12-05. Byte-verified against the installed-Fortnite reference-host corpus. Driver TimeDateStamp pinned to `0x6AFBE7DD` = 2026-11-17 05:36:29 UTC; `FortniteClient-Win64-Shipping_EAC_EOS.exe` signed 2026-11-26; EOSSDK latest signed 2026-11-09.

What emulating EAC means, what a live-server bypass requires (cryptographic signature chain analysis), what private-server projects do (Project Reboot catalog), three analyzed emulator architectures, and a PoC of a stub EAC client.

**Code lives in [`pocs/eac-emu-stub/`](../pocs/eac-emu-stub/).**

Scope: emulator architecture concepts, live-server bypass requirements, private-server implementations, and comparison across the three analyzed emulators.

---

## Part 1 — What "emulating EAC" means

Two possible halves:

| Half | What it is |
|-|-|
| **(1) Client-side stub** | A replacement `EasyAntiCheat_x64.dll` (classic EAC) / `EasyAntiCheat_EOS_x64.dll` (current EOS build — launcher-wrapper also known as `a.dll`; RVA-level export inventory [unverified against current corpus]) with the same export table, same ordinals, same function signatures as real EAC. All exported functions return "success" or no-op values. |
| **(2) Backend emulator** | A stand-in for Epic's EAC backend. Talks the EAC backend protocol over EOS SDK, issues valid-looking session signatures using keys the emulator controls, which the game's local EAC client accepts. |

The PoC covers **(1) only**; (2) is private-server territory.

---

## Part 2 — The signature chain (why live-server bypass is hard)

Fortnite's server-side acceptance of a session depends on EAC producing signed proofs that only the real EAC can produce. Walking the chain:

### The chain of signatures

1. **Launcher → EAC** — `FortniteLauncher.exe` signs a session token with a private key baked into the launcher's signed binary + rotated per Epic build.
2. **EAC Driver → Service** — Driver SELF_CHECK IOCTL signs (hash || nonce || bootCookie) with key material embedded in / derived inside the driver. Exact asymmetric primitive and in-image offsets [unverified against current corpus]; the current driver (`EasyAntiCheat_EOS.sys`, SHA256 `3eabcfe9…c5d2b`, TDS 2026-11-20) has only one static import (`FLTMGR.SYS!FltRegisterFilter`) with all crypto surface unpacked post-VMP, so OID-table scans of the on-disk image are not a reliable primitive identifier.
3. **EAC Agent → Fortnite Shipping** — Two separate crypto roles sit at this link:
   - *Identity signature.* The agent's init callback produces a **long-term asymmetric signature** over session-setup state (agent build hash, driver attestation, launcher-provided session token). The long-term keypair is Epic-issued and rotates per build; master dossier §25 identifies the on-disk OID evidence as **RSA (12 pubkey OIDs in `.rdata`, first at `0x2C035B6`)**; no Ed25519 OID is present.
   - *Per-session symmetric MAC key.* The agent and backend separately run an **ECDH key agreement** at session-setup to derive a short-lived symmetric key. That symmetric key is what MACs the steady-state telemetry / heartbeat / verdict messages — not an RSA signature per message.
   - The two roles compose as in TLS ECDHE-RSA: the long-term RSA key signs the ECDH ephemeral public key the agent sends at setup, binding the symmetric channel to the agent's long-term identity. Breaking "link 3" therefore means *both* forging the RSA identity signature *and* completing an ECDH exchange whose agent-side ephemeral public key is signed by that RSA key.
4. **EAC Service → Epic Datarouter** — Service posts telemetry signed by an authenticated TLS session, cert pinned.
5. **EAC Backend → Game Server** — Epic's backend returns session-attestation tokens the game server verifies.

**Each link must be unforgeable from the client side.** Break any one and the chain's intent is compromised.

### Requirements to forge a live Fortnite session

| Link | Required to break | Feasibility |
|-|-|-|
| 1 — Launcher session token | Steal launcher signing key OR patch Launcher to use an attacker key | **Infeasible.** Launcher binary is signed with Epic's cert; patching it breaks its own signature check. |
| 2 — Driver SELF_CHECK signing | Extract the signing private key from the signed `.sys` OR find a reversal path to leak it during runtime | **Infeasible.** Driver ships with only `FLTMGR.SYS!FltRegisterFilter` statically imported; all crypto primitives are behind the VMP unpack stub and only materialize at runtime. Even if extracted, the backend verifies that the driver hash matches a public-key record, so a rotated driver hash would need to be whitelisted by Epic. |
| 3a — Agent init RSA identity signature | Extract the long-term RSA private key from the agent image, or forge a signed ECDH ephemeral public key the backend will accept | **Infeasible.** Long-term key is Epic-controlled and the agent only holds / uses the public half for verification. Private half signs new agent builds at Epic, not on the client. |
| 3b — Agent ↔ backend ECDH symmetric key | Observe both sides of the ephemeral ECDH exchange and recover the shared secret | **Hard-to-infeasible.** The ECDH is carried inside the TLS 1.2 channel that pins Epic's leaf. MITM of the pin requires link 4 compromise first; even a successful MITM only yields the ECDH shared secret for *that one session*, not the long-term RSA identity signature link 3a still needs. |
| 4 — Service → Datarouter TLS | MITM the pinned TLS connection | **Doable for observation** (Kaspersky SSL trick). **Not doable for forgery.** |
| 5 — Backend session attestation | Impersonate Epic's backend to a controlled game server | **Possible only in a private-server context.** Not possible against Epic's own game servers. |

**Practical conclusion:** live Fortnite server bypass requires either (a) compromising Epic's backend keys (nation-state-level access or insider threat), or (b) running a full private backend and patched client.

---

## Part 3 — Theoretical live-server attacks

Not practical; a threat model of what an advanced adversary would need.

### Attack 3.1 — Extract the driver SELF_CHECK signing key

The driver signs SELF_CHECK with key material embedded in / derived inside the signed `.sys`. The exact primitive is not identifiable from the static on-disk image — the driver's only static import is `FLTMGR.SYS!FltRegisterFilter`, so every crypto routine (and any associated ASN.1 OID tables) lives in the VMP unpack blob and only resolves at runtime. If extracted:

Steps:
1. Reverse `EasyAntiCheat_EOS.sys` past the VMProtect layer around the signing function.
2. Find the private key material OR trace the derivation of a runtime-constructed key.
3. Extract.

Blockers:
- VMProtect devirt is a multi-week effort per build.
- The key may be split across memory + derived at runtime from a boot-cookie-sealed source.
- Even with the key, the matching **public key must be on Epic's backend whitelist**; rotating the signing key means Epic does not recognize the driver.

**Result:** ability to forge SELF_CHECK responses locally. **Not enough** — the chain still requires live ECDH with Epic's backend for the session-ephemeral key in link 3. (The telemetry channel the service uses to deliver attestation back to Epic's datarouter is itself TLS-pinned; see cycle 3 live-service posture at `SCM_ACL_EASYANTICHEAT_EOS.md` for the surrounding service surface.)

### Attack 3.2 — Compromise ECDH session key during negotiation

Agent and backend do ECDH during session setup to derive a short-lived symmetric MAC key. If both sides can be observed:

Steps:
1. Patch EAC's pin check to allow MITM with a controlled CA.
2. MITM the TLS channel carrying the ECDH key exchange.
3. Capture both ephemeral public halves and the shared secret.
4. Use the recovered symmetric key to MAC subsequent telemetry / heartbeat messages as the agent.

Blockers:
- The symmetric key is per-session — it dies at session end, so a compromise does not buy anything persistent.
- The agent's ephemeral ECDH public key is **signed by the agent's long-term RSA identity key** (link 3a) before the backend will complete the handshake. An attacker without that RSA signing capability cannot present a valid ephemeral pubkey; the backend aborts before the shared secret matters.
- Even with a working MITM of the TLS, the handshake still requires the backend's acceptance of the agent-side RSA-signed ephemeral — which an attacker without link 3a cannot produce.

**Chain-break:** link 3b alone is not a breach. It needs link 3a (RSA identity key compromise) and link 4 (TLS pin bypass) *together*.

### Attack 3.3 — Compromise Epic's HSM

Blockers:
- HSMs with FIPS 140-2 Level 3+ do not export keys. Compromise requires either an HSM-firmware vulnerability or physical access.
- Epic's HSMs are AWS CloudHSM / Azure Dedicated HSM / physical devices. **(Inference — Epic has not disclosed its key-management setup. The one HSM datapoint byte-verified from the signed PE chain is that the code-signing leaf "Epic Games Inc." THP `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8` is an EV CS leaf — HSM-backed per CAB-F policy OID `2.23.140.1.3` — and the same key signs every current Epic PE in the Fortnite tree.)**
- No public evidence of a compromise.

### Attack 3.4 — EAC Oy signing cert leak (historical)

Circa 2020, an alleged leak of an older EAC-signing certificate circulated. Short-term impact: allowed loading a custom "signed" EAC.sys without SmartScreen warnings, pre-WDAC-blocklist.

Caveats:
- Microsoft revoked within weeks.
- WDAC catches any revoked-cert driver load regardless.
- The leaked cert was a **signing** cert — it signed binaries. **It was not the session-attestation key.**
- Live-verified (cycle 3): the current `EasyAntiCheat_EOS.sys` leaf is "Epic Games Inc." (THP `3CD980E3BACD8FB6FB3F532AFF62753FB7DE47A8`, serial `098C9339B51A60B6D52F36B70B5FAAA7`, NotBefore 2026-02-02, NotAfter 2029-02-01) chaining through DigiCert G4 CodeSigning CA1 → DigiCert Trusted Root G4. Only the legacy installer `EasyAntiCheat_EOS_Setup.exe` still carries the "EasyAntiCheat Oy" leaf (expired 2026-10-29, still valid through its RFC 3161 TSA countersignature).

### Attack 3.5 — Insider threat

Theoretical path with highest practical likelihood. An Epic engineer with HSM access leaking keys. No public evidence this has happened.

---

## Part 4 — Near-miss approaches

### "Patch the EAC_x64 init callback to return success + spoofed signature"

What it attempts: bypass link 3 by producing a signature with an attacker-controlled key.

Why it fails: the shipping exe verifies the signature against a pubkey **pinned in the shipping exe itself**, so the shipping exe must also be patched to accept the attacker's pubkey. A modified shipping exe:
- Fails EAC's integrity scan if EAC's driver is live.
- Is detected by Epic's backend via hash-reporting.

Partial mitigation: operate with EAC effectively disabled, but then the backend's first "where is EAC" check fails → session rejection.

**Result:** "patch shipping exe + disable EAC entirely" → the full private-server path, not a live-server bypass.

### "Dual-launch trick"

Run two Fortnite instances — one clean, one modified. Have the clean one authenticate while the modified one plays.

Why it fails: session tied to a specific process ID + launcher-issued token. The clean instance's session does not transfer to the modified one. Attempts to share tokens trigger duplicate-session detection server-side.

### "MITM via network driver to replay session traffic"

Observe a legitimate session's traffic from a clean machine, replay from a modified machine.

Why it fails: every message has a per-session nonce bound to the ECDH-derived session key. Replay produces invalid MACs server-side.

### "Use a BYOVD to disable EAC's kernel callbacks mid-session"

Unregister EAC's `PsSet*NotifyRoutine` entries while session is active.

Partial success: unregistering the callbacks works, but:
- Internal watchdog logic / "GameTrust" event names [unverified against current corpus].
- ETW-TI still emits events even with callbacks unregistered.
- EAC's IOCTL surface (15 codes `0x22E007`..`0x22E06B`, all `METHOD_NEITHER` on `\\.\EasyAntiCheat_EOS`) includes several handler shapes that still require a live game + WinDbg kit to resolve; a callback-dump audit channel in that range is consistent with cycle 1 G019 but not individually byte-confirmed.

**Lifetime: seconds, not minutes.**

### "DMA card that spoofs its PCI config space"

External PCIe FPGA cheat that presents itself as a legitimate device, reads game memory via DMA.

Partial success, mostly for players without Kernel DMA Protection:
- EAC's PCI enum reads config space → sees the fake device's IDs.
- Device-level anomalies → soft flag.
- Behavioral correlation → ban eventually.

---

## Part 5 — Private server projects (the "(b)" path)

### Project Reboot (and derivatives)

Current state: active, OG-season focused. Main public Fortnite private server project.

Architecture:
- **Custom backend** reimplementing Epic's services: MCP (Master Control Program), Lightswitch, Matchmaking, Friends, Party, Catalog, XMPP, Game Session.
- **Patched `FortniteClient-Win64-Shipping.exe`** to point at the private backend + skip EAC integrity checks.
- **Hand-patched EAC binaries** that accept the emulator's ephemeral keys.
- **Specific chapter/season support** — most popular: Chapter 1 Season 5, Chapter 2 Season 1-2 (OG era).

What they skip:
- No live-server-equivalent anti-cheat. Integrity enforcement is client-side only.
- Behavioral correlation via ML is not implemented.
- Shadow-ban mechanics do not exist.

Why target OG seasons specifically:
- Pre-EAC-expansion Fortnite had weaker integrity.
- Nostalgia market — biggest private-server playerbase wants OG seasons.
- Epic's DMCA attention focuses on current-build piracy; OG seasons get less legal pressure.

GitHub-visible successor projects (names rotate as repos get DMCA'd):
- Reboot Launcher
- LawinServer / Project Lawin
- Momentum
- Neonite (API mock)
- Memento Mori
- Project Aurora

### What a complete Fortnite private server has to implement

The service catalog Epic ships, each needing a mock:

| Service | Purpose | Minimum viable |
|-|-|-|
| Lightswitch | Feature flags per account per app | Static JSON return "service up" |
| MCP (Master Control Program) | Save data — Battle Royale profile, STW profile, Creative profile | Per-user SQLite + MCP profile JSON schema |
| Matchmaker | Session queueing + bucket assignment | Simple queue → start session |
| Session service | Active-session registry | In-memory session list |
| Friends | Friend list CRUD | Per-user friend table |
| Party | Party formation + state sync | WebSocket + state diff protocol |
| XMPP | In-game chat | Prosody or ejabberd configured |
| Catalog | Item Shop | Static JSON of configured items per season |
| Storefront | Entitlement grants | Grant-all or configurable |
| Entitlement | Who owns what | Per-user entitlement table |
| Fortnite Content | CDN for cosmetics/sounds/maps | Pre-cached CDN mirror |
| Launcher Services | Patch/update notification | Return "no updates" |
| Account | Login + profile | Custom auth → returns valid-looking tokens |
| OAuth Token | Access/refresh tokens | Hand-mint JWTs with keys the client is patched to trust |
| EpicGamesService (profile) | Display name, avatar | Per-user profile table |

**Estimate:** 10-30 KLOC of C# or Node.js to get a minimum-viable Chapter 1 OG season working. Active maintenance per Fortnite patch.

### EAC bypass approach in a private server

Specifically what Reboot-style projects do to make EAC not block the client:

1. **Launch bypass** — patch shipping exe to skip the EAC wrapper check, OR launch via `FortniteClient-Win64-Shipping.exe` directly (works for pre-signature-check builds).
2. **Integrity callback stub** — either stub EAC_x64.dll entirely (works for old builds without signature verification) OR patch the shipping exe to not verify the signature on EAC init callback (required for current builds).
3. **Backend keys** — replace Epic's pinned pubkey in the shipping exe with the private server's pubkey. Private server's backend signs session attestations with the matching private key.
4. **EOS SDK** — replace `EOSSDK-Win64-Shipping.dll` with a redirect version or stub that routes to the private backend.

Observed pattern:
- Exact binary patches at known RVAs (changes per Fortnite build — Reboot-style projects maintain a per-build patch catalog).
- Hash-check skipping.
- Session continuation tokens issued by the private backend with the private server's signing key.

### Legal status

- Fortnite EULA prohibits private servers.
- Epic has issued DMCA takedowns + lawsuits against specific projects (Project Lawin targeted repeatedly).
- Most projects operate pseudonymously and host repos in jurisdictions with weaker IP enforcement.
- Playing on a private server does not directly affect the Epic account (the private server does not touch it), but **the tools to patch client binaries violate the EULA**.

---

## Part 6 — Three analyzed emulator architectures

Three approaches to defeating EAC, each analyzed from binaries and source.

| | Approach | Scope | Required capability |
|-|-|-|-|
| [desire_market](analysis/01-desire-market-emulator.md) | **Full EAC-EOS launcher emulation** with bundled HWID spoof driver | Launch a game under a self-provisioned "EAC" session that reaches real Epic backend with controlled credentials | Kernel driver + real EOS product provisioning |
| [UC Linux-proxy](analysis/02-uc-linux-proxy-emulator.md) | **Windows → Linux EOS/EAC proxy** | Offload EAC/EOS session to Wine/Proton where integrity checks are weaker | Dual-side DLL hook (Windows client + Linux server over WebSocket) |
| [MCC bypass](analysis/03-mcc-in-process-bypass.md) | **In-process EOS integrity-check patch + identity spoof** for Halo MCC | NOP the specific EOS validation function + overwrite local XUID with host XUID | User-mode DLL injection, specific RVA knowledge |

### Full emulation (desire_market) summary

- Ships **its own `FortniteLauncher.exe`, its own `start_protected_game.exe`, its own `eacemu_emu.dll`.**
- Provisions **its own EOS product** (real `product_id`, real `sandbox_id`, real `client_secret`).
- Includes a **`spoof.sys` HWID spoof driver**.
- Replaces the `EasyAntiCheat` directory via a bundled `eac_pack.zip`.
- Target: run a locally-built "protected game" that the real EOS backend will acknowledge as a session.

**Not a Fortnite bypass: a toolkit to build an EAC-protected game using EAC's infrastructure.**

### Linux proxy (UC) summary

- Windows side: replacement `EOSSDK-Win64-Shipping.dll` that **proxies every EOS SDK call over WebSocket / HTTP** to a Linux backend.
- Linux side: `version.dll` loaded via `WINEDLLOVERRIDES` into a Proton prefix where the real EOS SDK + EAC Linux client run.
- Real Linux EOS/EAC client talks to Epic's backend. Session legitimate from Epic's view.
- **Exploits that EAC's Linux-under-Proton integrity checks are weaker** than the full Windows kernel integration.

Works for games that can tolerate running their session under Wine/Proton on the Linux side while the user plays on Windows. **Fortnite has no Linux build, so there is no Linux EAC session to proxy to — does not work for Fortnite.**

### In-process RVA patch (MCC) summary

- Runtime user-mode DLL injected into a running game.
- NOPs a **specific EOS SDK function** at hard-coded RVA (`0x3AD910` → `ret; nop*4`) to short-circuit the EOS integrity validation.
- Spoofs **XUIDs**: reads the host's XUID from MCC's session object, writes it over the local XUID in the title DLL.

The simplest and most fragile of the three. **Does not apply to Fortnite** — Fortnite ships EAC's full kernel driver stack, not just the EOS SDK.

### What each shows about EAC

- **desire_market**: EAC is provisionable. Epic sells EAC as a service through the EOS developer portal. Any dev can provision an EAC-protected product. The "emulator" does not bypass EAC — it uses the official SDK with its own product.
- **UC emulator**: EAC on Linux/Proton is weaker than on Windows. Not useful against Fortnite (no Linux build) but shows the architectural asymmetry.
- **MCC bypass**: EOS integrity validation is a user-mode function that can be short-circuited with a RET. Current-build Fortnite EAC specifically defends against this by cryptographic signature verification.

---

## Part 7 — Stub DLL architecture (the PoC)

The PoC is a **(1) client-side stub** approach.

### Architecture

- **Match the real `EAC_x64` / `EasyAntiCheat_EOS_x64` export table ordinal-by-ordinal.** The game imports by ordinal.
- **Each stubbed function takes the same parameters** as the real one and returns a value the game interprets as "fine, move on."
- **Callback-registering functions** store the callback pointer and periodically call it with "nothing bad detected" results.

### Ordinal recovery

1. Open the real `EasyAntiCheat_x64.dll` (classic) or `EasyAntiCheat_EOS_x64.dll` (current EOS launcher wrapper, aka `a.dll`) in CFF Explorer.
2. Dump the export table. The current EOS wrapper exports 5 named functions `a,b,c,d,e`; exact RVAs [unverified against current corpus, see doc 15 Part 1]. The classic build exports by ordinal only.
3. Open the Fortnite shipping exe's IAT for its EAC wrapper imports.
4. Positional mapping — game's Nth import is EAC's Nth export.
5. Name candidates come from UE5's public anti-cheat module source + EOS SDK public samples.

---

## Part 8 — The PoC — what's in [`pocs/eac-emu-stub/`](../pocs/eac-emu-stub/)

- [`eac_emu_stub.c`](../pocs/eac-emu-stub/eac_emu_stub.c) — single C file implementing the stub.
- [`eac_emu_stub.def`](../pocs/eac-emu-stub/eac_emu_stub.def) — module definition file assigning ordinals.
- [`build.bat`](../pocs/eac-emu-stub/build.bat) — MSVC build script.
- [`README.md`](../pocs/eac-emu-stub/README.md) — PoC-specific notes.

### Build

Open a Developer Command Prompt for VS, run:

```bat
cd poc\eac-emu-stub
build.bat
```

Or manually:

```bat
cl /LD /O2 eac_emu_stub.c /Fe:EasyAntiCheat_x64.dll ^
   /link /DEF:eac_emu_stub.def
```

(For a current-build Fortnite install, substitute the output name `EasyAntiCheat_EOS_x64.dll`.)

### Use

1. Rename the real EAC wrapper in the Fortnite install to `.bak` — classic builds use `EasyAntiCheat_x64.dll` → `EasyAntiCheat_x64.dll.bak`; current builds (Fortnite client `FortniteClient-Win64-Shipping_EAC_EOS.exe` signed 2026-11-26) use `EasyAntiCheat_EOS_x64.dll` → `EasyAntiCheat_EOS_x64.dll.bak` (and the manual-mapped scanner `EasyAntiCheat_EOS.dll` aka `b.dll` sits alongside it).
2. Drop the stub in its place.
3. Launch via `FortniteClient-Win64-Shipping.exe` directly — not the `_EAC` wrapper.

---

## Part 9 — Limits of this approach

### Server-side rejection

Epic's backend does not accept sessions without a valid EAC backend session signature; a stubbed client is kicked at matchmaking time. **Useful only for:**

- Offline single-player / sandbox / creative modes.
- Private-server implementations where both ends are controlled.
- Research / modding where EAC integration otherwise prevents loading.

### Launcher wrapper refuses the stub

`FortniteClient-Win64-Shipping_EAC.exe` loads `EasyAntiCheat.exe` first, which verifies the on-disk hash of `EAC_x64.dll` **before** injection. The stub has a different hash, so the launcher refuses.

**Bypass:** Launch the base `FortniteClient-Win64-Shipping.exe` directly.

### Current-build signature check breaks the stub on live Fortnite

Current builds (late-2026, driver TDS 2026-11-20 / shipping client signed 2026-11-26) verify that EAC's init callback returned not just success but also a matching cryptographic attestation over session state that only the real EAC can produce. The exact asymmetric primitive is not identifiable from static scans of the on-disk driver because the only static import is `FLTMGR.SYS!FltRegisterFilter` and the crypto routines live behind the VMP unpack stub.

A stub's callback return does not carry that signature → current Fortnite **exits at startup** even when launched directly.

### Workarounds for current-build shipping exe check

- **Patch the shipping exe to skip the EAC init signature check.** Find the verification function via string xrefs like `"anti-cheat init failed"` or similar, replace the compare/branch with a `jmp`.
- **Implement backend emulation with an emulator-controlled signing key.** Replace the pinned Epic pubkey in the shipping exe (or in `EAC_x64`) with that key; the emulated backend signs sessions with the matching private key.

---

## Part 10 — Full private-server stack

For running a private Fortnite server, the complete picture:

| Component | What it does |
|-|-|
| **(a) Stub `EasyAntiCheat_x64.dll` / `EasyAntiCheat_EOS_x64.dll`** (or patched shipping exe skipping EAC init signature check) | Makes the client not block on EAC |
| **(b) Private server** | Implements Fortnite's game protocol |
| **(c) Backend emulation** | Stands in for Epic's matchmaking, leaderboards, and critically the EAC backend session-signing |
| **(d) Patched shipping exe** | Accepts the emulated backend's signature (replace pinned pubkey in shipping exe or `EAC_x64` with an emulator-controlled key) |

Community-maintained projects doing this openly (Project Reboot and similar efforts) have implemented all four.

---

## Part 11 — Limits of key compromise

Even if all of Epic's current keys leaked:

- **Session attestation keys rotate per-season** (observed over years of public RE — the RSA/ECDSA session-attestation keypair changes between Fortnite chapters).
- **Backend state has nonces + timestamps** — a stolen key allows forging sessions for a window (hours), not permanently.
- **Epic can invalidate individual session IDs** server-side — mass-invalidate forged sessions once detected.
- **The ban list is key-independent** — forged sessions still get flagged by behavioral ML, and HWID bans apply regardless of cryptographic authenticity.

A successful key-compromise attack buys **a few sessions before detection** and key rotation — not permanent capability.

---

## Part 12 — The real asymmetry

The pattern across subsystems is the same:

- **Cryptographic signatures protect specific events** (session attestation, driver integrity).
- **Behavioral ML protects classes of anomaly** (impossibly consistent aim, impossibly fast reactions).
- **HWID binding protects accounts** across hardware.

A cheat developer can beat one layer but not all three simultaneously for long. **Each session is probabilistic protection; multi-session correlation closes the window.**

**The practical problem for a cheat developer:** bypassing EAC while still looking statistically normal across hundreds of sessions. Most cheats eventually fail on the second part.

---

## Part 12.5 — Paid Fortnite EAC emulators

Per plitorq and Azazelsen (UC thread 782120, Nov 2026):

**Paid EAC emulators that specifically target Fortnite are sold on private channels.** Consistent community observations:

- **VMProtect-packed** — the emulator binary itself is VMP'd to resist reversal.
- **winhttp license-check** — the emulator makes a winhttp request to a key server at launch to validate the license.
- **Recurring subscription model** — weekly/monthly keys.

### Reversing a paid emulator (per Azazelsen)

> managed to get a paid eac emulator exe tried to reverse it but that bih had vmprotect i have low knowledge abt reversing vmprotected software so im learning it still once i figure it out its just a matter of finding the imported winhttp req and hooking to ur own key sys

Pattern: find the WinHttp API call in the emulator binary, hook it to redirect to a controlled key server, serve fake "license OK" responses → run the emulator without a valid license.

### Community consensus on free public emulators for Fortnite

Confirmed across multiple threads (781422, 781288, 782120):
- **"It will never work with EAC on fortnite, maybe on low tier game not fortnite."** (janolaim, direct quote)
- **"only works on free-tier eac games"** (NextrixVFX)
- The DANNZ/huzun1 EAC-EOS Proxy emulator → VRChat and similar, **not Fortnite**.

**Status (2026-12-05, against driver TDS 2026-11-20 / client signed 2026-11-26):** no public free Fortnite EAC emulator exists as of late 2026. Paid emulators exist but are proprietary, VMP-protected, and key-locked.

### Emulator-versus-reinstall economics for HWID-banned players

Common thread in current discussions: HWID-banned players debating emulator versus full reinstall.

Averser (UC thread 781505): *"Cleanall diskpart. Reinstall win. Reinstalling Windows is enough to clean everything. because each update leaves a lot of new traces. cleaning software can barely keep up."*

Reinstalling Windows is the **cheapest reliable path** out of HWID-lite bans (24h-365day duration), not full hardware-level HWID bans.

**Reason:** software-only cleaners struggle against EAC's trace surface because Windows regenerates traces across updates; an OS reinstall is operationally simpler than tracking every artifact.

---

## Part 13 — Historical analogies

The architecture is not novel. The current-Fortnite implementation is more work than older games because current-build EAC verifies signatures the stub cannot produce.

- **EmuWarface** — Warface private servers.
- **H1Z1 private servers** (2017-2020) — multiple operated publicly before DMCA.
- **UDK-era Unreal games with EAC stubs** for modding.

Each follows the same pattern: stub client + emulated backend + patched game binary where needed.

---

## Part 14 — PoC scope limits

- **Does not bypass live-server session signing.** Cannot be used to play on Epic's servers.
- **Does not disable EAC's driver.** The kernel driver still loads if the service is running. The stub operates at the DLL layer.
- **Does not provide any cheat capability.** Only removes the game's dependency on EAC's integration contract.
- **Does not include the private-server backend.** Client-side half only.

Scope: research, modding, and private-server scaffolding.

---

**Next:** [14 — Workflow & verification checklist](14-workflow-and-checklist.md)
