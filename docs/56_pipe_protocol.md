# 56 — Pipe protocol

**Last updated:** 2026-12-05. Byte-verified against the installed-Fortnite reference-host corpus. Driver TimeDateStamp 0x6AFBE7DD = 2026-11-17 05:36:29 UTC; FortniteClient-Win64-Shipping_EAC_EOS.exe current signed build 2026-11-26.

> **Scope.** This document describes the historical user-mode **named-pipe** IPC between an `EasyAntiCheat.*.exe` service process and the injected agent DLL. **The primary IPC channel in the current EasyAntiCheat_EOS build is not this pipe — it is a DeviceIoControl surface against the kernel driver's control device `\\.\EasyAntiCheat_EOS` with IOCTLs in the range `0x22E007..0x22E06B` (15 codes, METHOD_NEITHER, FILE_DEVICE_UNKNOWN).** The usermode stub `eac_usermode_<13-digits>.dll` opens that device per call via `CreateFileW` from its IPC dispatcher at VA `0x180002902` and submits a 40-byte record on IOCTL `0x22E043` (the NtVirtualMemory arbitrate channel, byte-proven cycle 1 G010). See docs 02 and the IOCTL dossier for the byte-anchored evidence.
>
> Whether a *separate* named-pipe channel between the user-mode service `EasyAntiCheat_EOS.exe` (WIN32_OWN_PROCESS, 32-bit WOW64=0x14C, DEMAND_START, LocalSystem) and the in-process agent (`a.dll`, loaded at runtime from service ciphertext) still exists in current builds is **not byte-verified** against the installed-host corpus. The frame layout, opcode names, and handshake grammar below are **not byte-anchored to any current binary** and are a structural model only.

- Path (historical): `\\.\pipe\EasyAntiCheat_<session-guid>` — *[unverified against current corpus]*
- Mode (historical): `PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE` — *[unverified against current corpus]*
- Flags (historical): `PIPE_REJECT_REMOTE_CLIENTS` — *[unverified against current corpus]*
- Overlapped I/O both sides — *[unverified against current corpus]*

---

## Frame format *[unverified against current corpus]*

```
'EACP'       u32  magic
opcode       u16
flags        u16  (bitfield — see below)
payloadLen   u32
crc32        u32  (of payload)
payload      u8[payloadLen]
```

### Flags

| Bit | Meaning |
|-|-|
| `0x1` | `ENCRYPTED` — payload is AES-GCM under session ephemeral key. |
| `0x2` | `ACK_REQUIRED` — sender expects an ack frame. |
| `0x4` | `FRAGMENT` — payload continues in next frame. |

### Encryption (when `ENCRYPTED` is set)

- Cipher: **AES** — AES primitives are byte-confirmed in `a.dll` (SHA-256 K @ `0x1800f69c0`, SHA-512 K @ `0x1800f9110`, SHA-1 NI @ `0x1800a2400`, CRC32C @ `0x1800f6d00`, TLS 1.2 PRF labels, RFC 3526 DH-2048 prime; see cycle 2 G014). The **specific AEAD mode (GCM vs other)** is *not* statically attributable from current binaries — the decryptor sits behind VMP at `0x18221a000` in `a.dll` and the 22,272,811-byte `.data` blob at `0x180103000` (H=8.0000, chi² ≈ 210.9) is ciphertext-class, but the primitive cannot be pinned without live unpack. "AES-GCM" remains provisional pending live dynamic trace.
- The historical nonce / tag layout and the "AES-128 vs AES-256" ambiguity below are *[unverified against current corpus]*.
- Nonce (historical): 12 bytes = `[session_nonce_prefix (8)] + [counter (4)]`. Counter increments per frame.
- Tag (historical): 16-byte GCM tag appended after the ciphertext.
- Key (historical): session ephemeral key (16 or 32 bytes), delivered by the launcher in `WELCOME`.

> **Crypto note.** A cycle-2 byte-scan of the current binaries (driver `EasyAntiCheat_EOS.sys`, SDK `EOSSDK-Win64-Shipping.dll`, launcher `FortniteClient-Win64-Shipping_EAC_EOS.exe`, agent `a.dll`, usermode stub, bdll, adll) found **zero** occurrences of ChaCha / Poly1305 / XChaCha strings or constants. AES mode strings are present in the agent DLL. The AEAD family is AES; the exact mode is open pending live trace. See doc 04 Part 4 and doc 06.

- CRC coverage (historical): the `crc32` field is computed over the bytes that appear in `payload` on the wire. When `ENCRYPTED` is set that means the CRC covers the ciphertext **including the trailing 16-byte GCM tag** — not the plaintext. Verify CRC first, then decrypt. *[unverified against current corpus]*

---

## Handshake *[unverified against current corpus]*

First few frames are unencrypted so both sides can agree on the session key.

### 1. `HELLO` (agent → launcher)

```
protocolVer   u16
agentBuild    char[32]      // "EAC_2026_MM_DD" style
processId     u32
bootCookie    u64
```

### 2. `WELCOME` (launcher → agent)

```
sessionId        u8[16]       // GUID
ephemeralKey     u8[32]       // AES session key (128/256-bit)
serverTime       u64
```

From here on frames can set `ENCRYPTED`.

### 3. `AUTH` (agent → launcher)

```
sessionToken     u8[...]      // the launcher's signed proof-of-launch blob
```

### 4. `AUTH_OK` or `AUTH_FAIL` (launcher → agent)

```
AUTH_OK:
  capsBitmap     u32          // which features the launcher's build supports

AUTH_FAIL:
  reasonCode     u32
```

### 5. `CONFIG` (launcher → agent)

```
scan_intervals {
  module_s, window_s, hook_s, integrity_s, input_s     // all u16
}
enabled_modules          u64       // bitmap of which scanners are on
frame_capture_period_s   u16
env_check_period_s       u16
```

The `enabled_modules` bit-to-scanner mapping is **not fixed** — the backend rotates per-handler feature flags per session, and the bit order shifts with each driver build. The current mapping is recovered by cross-referencing the dispatch table the agent indexes with this bitmap against the handler offsets listed in docs 02 and 04. Bit numbers must not be hard-coded.

Handshake ends here — once `CONFIG` is applied the agent transitions to the steady-state loop. `REMOTE_MODULE_LOAD` is modelled as a server-push opcode that may arrive at any point during the session, not a handshake frame; see the deep-dive below the opcode table.

---

## Opcode table *[unverified against current corpus]*

Numbers rotate per build — descriptions by behavior. The procedure below **anchors** these names to current-build integers from live trace; the names themselves are not byte-confirmed in the current build.

### Recovering current-build numbers

The opcode space is modelled as a dense `switch` inside the agent's pipe-frame dispatcher. To anchor it for a given build:

1. Find the dispatch switch in the agent DLL (the function called immediately after frame CRC/decrypt, taking `opcode` as its selector).
2. Anchor opcode `1` by setting a breakpoint on the `HELLO` handler — it is always the first frame the agent sends, so it is trivial to catch at session start and walk back to the switch arm.
3. Once `HELLO` is anchored, label the remaining arms by behavior (every other opcode in the agent → launcher column has a distinct handler: scan triggers, report serializers, keepalive, etc.).
4. For launcher → agent opcodes, hook `WELCOME` first (second frame on the wire) and work outward.

Alternatively, dump a few sessions of plaintext pre-encryption frames and correlate payload shapes with the handler bodies.

### Agent → launcher

| Opcode | Content |
|-|-|
| `HELLO` | Build id, protocol version, pid. |
| `AUTH` | Session token blob. |
| `HEARTBEAT` | Periodic keepalive. |
| `REPORT_FLAG` | A scan found something. |
| `REPORT_MODULE_LIST` | Periodic LDR snapshot. |
| `REPORT_VAD` | Periodic VAD snapshot. |
| `REPORT_DRIVERS` | Periodic kernel driver list. |
| `REPORT_CALLBACKS` | Competing kernel callbacks. |
| `REPORT_SCREENSHOT` | Compressed captured frame (JPEG or AVIF). |
| `REPORT_INPUT_STATS` | Binned mouse distributions. |
| `REPORT_ENV_DRIFT` | Environment-fingerprint change observed. |
| `PIPE_LOG` | Debug log. Usually debug builds only. |
| `BAIL` | Fatal, closing connection. |

### Launcher → agent

| Opcode | Content |
|-|-|
| `WELCOME` | Session id, ephemeral key, server time. |
| `AUTH_OK` / `AUTH_FAIL` | Response to agent `AUTH`. |
| `CONFIG` | Scan intervals + enabled module bitmap. |
| `RULES_UPDATE` | Push a refreshed rules blob. |
| `REQUEST_SCAN` | Immediate scan of category N. |
| `REQUEST_SCREENSHOT` | Capture a frame now. |
| `KICK` | Please close gracefully. |
| `HARD_KILL` | Die now. |
| `REMOTE_MODULE_LOAD` | Load a signed auxiliary scanner DLL from the module CDN. |

---

## `REMOTE_MODULE_LOAD` deep dive *[unverified against current corpus]*

Modelled as a modern server-push opcode. The signing/verification half of the model is anchored to what the corpus proves about current crypto; the pipe-frame half is not.

### Why

Lets Epic deploy new detections without shipping a new EAC version. A new cheat loader appears in the wild; Epic reverses it, writes a scanner, signs it, pushes it. Next session start, every player's agent pulls the new scanner down, runs it alongside the baked-in ones.

### How

1. Launcher receives (or has cached) a signed module blob from a module CDN (host string *[unverified against current corpus]*).
2. Launcher pushes it to the agent over the IPC channel via `REMOTE_MODULE_LOAD`.
3. Agent verifies the **RSA** signature with a baked-in Epic pubkey. (**Byte-anchored:** cycle-2 crypto scan found 12 RSA pubkey OIDs in the driver and **zero** Ed25519 OIDs in any current binary — see doc 06.)
4. Agent **manually maps** the module (not `LoadLibrary` — adding an unsigned-path-looking module to LDR would be hygiene-breakage and self-flag).
5. Agent builds a minimal IAT via `GetProcAddress` internally.
6. Agent calls the module's exported entrypoint with a pointer to an EAC-provided `scan context`.
7. The scan module reports findings back via a callback in the context.
8. Module stays resident for the session, unmapped at teardown.

### How to capture

Two historical routes:

- **IPC tap.** Observe frames in the agent's IPC dispatcher. In the current build, the byte-proven surface is IOCTL `0x22E043` against `\\.\EasyAntiCheat_EOS` (40-byte in/out record, METHOD_NEITHER) — a usermode→kernel channel, not a pipe. Whether `REMOTE_MODULE_LOAD`-shaped delivery exists on a separate pipe is unverified.
- **CDN tap.** Observing the launcher's outbound TLS against the module CDN after resolving the pin-check — see [08 — protection stack](08-protection-stack.md).

Remote modules accumulate across sessions as detections are added and retired. Each captured module is a separate reverse-engineering target.

---

**Next:** [06 — rules.bin](06-rules-bin.md)
