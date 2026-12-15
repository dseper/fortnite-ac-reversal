# external_research/

Third-party reversal corpora and public research references; all content
is credited inline. Kept for cross-reference, technique catalog, and gap
analysis against `FORTNITE_EAC_COMPLETE.md`.

Subdirectories hold write-ups only, not the upstream kits; where an
upstream repo or binary matters, the entry below names it.

---

## Contents

### 1. `eac-eos-fortnite-analysis-UC/`

Pointer to an independently-released EAC-EOS reversal (UnknownCheats
author credits Gemini 4 Hydrogen). The upstream work is heavy on Unicorn
emulation + static deobfuscation scripts; the primary pipeline here is
NoVmp + VTIL fallback. The two lines of work cross-validate on
architectural claims (VMProtect layout, callback inventory, enforcement
ladder).

**Upstream:** UC thread (see
`../research/EAC_HANDBOOK_HONEST_GAPS.md` for the citation chain —
the thread URL rotates occasionally).

**Not vendored:** the 7 docs + 50+ scripts + sample tree the upstream
ships; a pointer note is kept here because the upstream material is
covered by its own license and under active churn.

### 2. `hd2mem-bypass-pattern/`

Reference pattern for the "allow unsigned kernel driver on a VBS +
HVCI host" problem that every EAC-adjacent build eventually hits.
Upstream is a PowerShell kit for Helldivers 2 (different game, same
Windows-side anti-cheat bypass pattern). A write-up of the toggle
sequence is kept here without shipping the upstream binaries.

**Upstream binary SHA-256 (hd2mem.exe, for forensic cross-reference):**
`75F4AD7974F5AE269CF7757CB2FA64BEAF596704F95EC7AD18E39B60E291F1B1`.

**Canonical toggle recipe** (what the upstream script does, distilled):

```
bcdedit /set hypervisorlaunchtype off
HKLM\...\DeviceGuard\EnableVirtualizationBasedSecurity              = 0
HKLM\...\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled = 0
HKLM\...\LSA\LsaCfgFlags                                            = 0
HKLM\...\CI\Config\VulnerableDriverBlocklistEnable                  = 0
```

Reboot, load the unsigned driver, run, reverse the toggles. The
canonical "safely reversible" implementation is a snapshot-JSON
restore pass — the upstream kit is the reference for that pattern.

**Documented in:** `FORTNITE_EAC_COMPLETE.md` §22.

### 3. `hendev75-fortnite-linux-cheat.md`

Standalone analysis of `github.com/hendev75/fortnite-linux-cheat` — a
Linux-Proton external cheat for Fortnite 44.00. Covers **why it's
undetected** (zero ptrace, zero injection, `/proc/<pid>/pagemap` +
`/proc/kcore` read path, XTest input injection) and where EAC-Linux
would need to extend detection to catch it.

**Source not vendored.** Upstream is a public demonstration of the
"LSM-hook-gap external" class.

**Cross-reference:** `FORTNITE_EAC_COMPLETE.md` §18 (Linux EAC v2 port)
lists EAC-Linux's current LSM hook set — this cheat exploits a gap in
that set.

### 4. `notes/`

Primary-source community evidence trail — UnknownCheats thread captures
from the research window. Low-signal per byte but occasionally resolves
unclear architecture claims.

- `uc_thread_hwid_detection.txt` — UC thread "Research on EAC how it
  detects, and send information to determine HWID" (29 KB).
- `uc_hd2mem_thread.txt` — UC thread related to the hd2mem bypass
  pattern above (16 KB).

---

## Keep criteria

| Item | Why keep |
|-|-|
| `eac-eos-fortnite-analysis-UC/` | Independent toolchain → cross-validation of key claims |
| `hd2mem-bypass-pattern/` | Canonical VBS/HVCI toggle recipe for any EAC-adjacent Windows target |
| `hendev75-fortnite-linux-cheat.md` | Documents an active EAC-Linux detection gap |
| `notes/*.txt` | Primary-source community evidence |

Marketing, low-signal noise, and material too stale to match upstream are
excluded.

If external-source material conflicts with the shipped-binary reversal,
the shipped-binary bytes are ground truth; external sources are secondary
evidence.
