---
title: "EAC reversal toolkit"
last_updated: 2026-12-08
---

# EAC reversal toolkit

Tools used across static and dynamic analysis, grouped by static vs
dynamic. Pair with `docs/61_reversal_workflow.md` for workflow usage.


---

## A. Static tooling — Ghidra, NoVmp, capa, pefile, RE scripts

**Title:** Complete inventory of static-analysis / recon / dynamic-attach tooling across `pocs/` and the scratchpad.

**Scope:** All `*.py` / `*.js` / `*.sh` files under
- `./pocs/` (durable, checked-in PoCs)
- `research/_scripts/` (per-run scratch artifacts — flagged `[SESSION]`)

No shell scripts (`.sh`) exist in either tree; the `pocs/eac-blinder-integrated/` and `pocs/eac-*` trees carry only `.bat` build shims plus C sources, which fall outside this toolkit's declared file-type filter.

---

## INDEX BY CATEGORY

| Category          | Durable (pocs/) | Scratchpad |
| ----------------- | --------------- | ---------- |
| BINARY_ANALYSIS   | 2               | ~55        |
| HASH_DISPATCH     | 0               | 4          |
| NETWORK           | 0               | ~15        |
| FRIDA             | 2               | 0          |
| UNICORN           | 1               | 0          |
| RECON             | 0               | ~8         |
| OTHER             | 1               | ~4         |

---

## BINARY_ANALYSIS — pefile + capstone static scans

### Durable (pocs/)

**`./pocs/tls_pin/pin_static_xref.py`**
- Purpose: Static analyzer locating the pin-string argument supplied to EAC's statically-linked libcurl at the `Curl_pin_peer_pubkey` call-site (`0x441c03` in `EasyAntiCheat_EOS.exe`, Nov 2026 build). Walks every xref backward up to 256 instructions searching for `lea reg, [rip + imm]` targeting .rdata `sha256//<base64>=` candidates.
- Deps: `pefile`, `capstone`
- CLI: optional `--binary PATH` (default `binaries/service/EasyAntiCheat_EOS.exe`)
- Input: `EasyAntiCheat_EOS.exe`
- Output: `pin_static_xref.json` (candidates + confidence scores)
- Byte-anchors: `0x441c03` fn entry, `0x441be9`/`0x441bf8`/`0x444e3b` log-string refs
- Run: `python -I ./pocs/tls_pin/pin_static_xref.py`

**`./pocs/tls_pin/setup_wrapper_callers.py`**
- Purpose: Locate the TLS pin wrapper in `EasyAntiCheat_EOS_Setup.exe` (x86 cdecl), enumerate callers, classify each caller's pin-arg source via 3rd-from-last PUSH + `add esp, N` arity check.
- Deps: `pefile`, `capstone`
- Input: `dynamic_capture/collected/b8f0.../EasyAntiCheat_EOS_Setup.exe`
- Output: `setup_wrapper_callers.json`
- Byte-anchors: `Curl_pin_peer_pubkey @ 0x42a900`, wrapper CALL `@ 0x43f885`, pin-arg PUSH `@ 0x43f87e`
- Run: `python -I ./pocs/tls_pin/setup_wrapper_callers.py`

### Scratchpad [SESSION]

Prefix (all): `research/_scripts/`

**PE dossier + section layout**
- `pe_dossier.py` — PE forensics (sections, imports, exports, data dirs). Emits JSON doc list to stdout. Run: `python -I pe_dossier.py <bin1> <bin2> ...`. Output consumed by `summarize.py`. Produces `pe_dossier.json`/`pe_dossier.err` siblings.
- `summarize.py` — Pretty-print consumer of `pe_dossier.json`. Run: `python -I summarize.py pe_dossier.json > pe_summary.txt`.
- `adll_sections.py` — Minimal section-layout dump for packed adll. Run: `python -I adll_sections.py`.
- `sys_scan.py` — Full `pefile` dump (sections/imports/exports/data dirs) of `EasyAntiCheat_EOS.sys`. Run: `python -I sys_scan.py`.
- `scan_pe.py` — Multi-binary PE walker (section VAs, machine, imagebase). Run: `python -I scan_pe.py`.

**IAT / API xref**
- `iat_xref.py` — Count xrefs per IAT entry across process-enum APIs (NtQSI, OpenProcess, Toolhelp32, WTS, service, window, SCM, EnumProcessModules, debugger checks). Run: `python -I iat_xref.py`.
- `iat_xref_va.py` — Same target set as `iat_xref.py` but emits per-xref call-site VAs for ground-truth citation.
- `sys_dis.py` — `capstone` disassembly of specific driver fn prologues (process/thread/image notify, VMENTER wrappers, IOCTL dispatcher/parsers). Input: `EasyAntiCheat_EOS.sys`. Run: `python -I sys_dis.py`.

**Named-object detection scans (adll + bdll + driver + svc)**
- `scan_namedobj.py` — Byte-level scan of packed adll for CALL sites referencing `OpenEventW`/`OpenFileMappingW`/`OpenMutexW`/`OpenSemaphoreW` IAT slots.
- `scan_namedobj_v2.py` — Full import-table dump of adll for every named-object API.
- `reverify_namedobj.py` — Adversarial re-verification of claims in `EAC_NAMED_OBJECT_DETECTIONS.md` (VA bytes, IB, offsets).
- `verify_namedobj.py` — Capstone-decode verification of byte-level claims in `EAC_NAMED_OBJECT_DETECTIONS.md`.
- `bdll_probe_hunt.py` — Hunt bdll for hash-dispatch Murmur3/splitmix magics resolving named-object APIs.
- `driver_probe_hunt.py` — Hunt driver for kernel-mode named-object primitives (`ZwOpenEvent`, `ObReferenceObjectByName`, Nal/WinRing0/DBUtil device names).
- `cheat_name_hunt.py` — ASCII+UTF-16LE hunt for plaintext community-cheat signatures (CE, kdmapper, ReClass, x64dbg, scylla) across the four binaries.
- `full_label_dump.py` — Dump the complete tool-label table from adll `0xfcf00..0xfe400`.

**String extraction / verification**
- `extract_strings.py` — Generic contiguous-ASCII extractor (min_len=4). Run: `python -I extract_strings.py <bin1> ...`. Output: `<bin>.strings.txt`.
- `find_strings.py` — Hunt specific tool/debugger names in `adll_01__rdata_runtime.bin`. Byte-anchor: BASE=`0x1800ea000`.
- `find_svc_str.py` — Find exact location of claimed svc.exe strings. Run: `python -I find_svc_str.py`.
- `raw_scan.py` — Raw blob scanner (no PE parse) for process-enum API names + blacklisted debugger/cheat strings.
- `sys_const.py` — Count MurmurHash3 fmix64 M1/M2 occurrences in driver mapped image.
- `sys_strings.py` — ASCII `.rdata` string hunt in driver for kernel/anti-cheat keywords.
- `sys_wstr.py` — UTF-16LE string unique-list in driver.
- `scan_integrity.py` — Memory-integrity primitives scan (CRC/SHA/Murmur/SplitMix/BLAKE2/XXH64 constants + cheat strings + RSA SPKI blobs) across `bdll`/`driver`/`adll_loaded_v2.dmp`.
- `scan_ctx.py` — Context dump around integrity/cheat/hack strings + UTF-16LE 'integrity' hits in bdll.
- `scan_more.py` — Deep scan: WinTrust GUIDs, CryptoAPI import names, PE-parse patterns, Ps/Mm/Rtl kernel-API references.
- `scan_final.py` — Final hunt: EasyAntiCheat cert-path strings, VAD/Mm/Ps rdata refs, imm64 hash multipliers (wyhash, XXH64, SipHash) in driver + bdll.
- `scan_mds.py` — Hash-magic + Wintrust GUID hunt across driver + bdll.
- `ctx_dump.py` — Hex context around specific cheat-name offsets in adll/bdll/driver/svc.

**Syscall / constant counting**
- `count_syscalls.py` — Count `\x0f\x05` (SYSCALL) byte sequences in whole file vs `.text` only for driver + bdll.
- `constants_table.py` — Dump 11-imm64 cluster at `~0x1816f7a8f` in packed adll and verify.
- `check_sentinel.py` — All occurrences of imm32 `0x2b3efd12` in adll `.text`.
- `seed_search.py` — Search `mov r11, [rbp-0x58]` pattern across packed DLL.

**VA / offset verifiers (byte-anchor spot-checks)**
- `verify.py` — Byte-anchor spot-check for `EAC_KERNEL_DETECTION_MAP.md` claims (ImageBase, SizeOfImage, EntryPoint).
- `verify2.py` — Part 2: label catalog, bdll/driver constant counts, rot13 check, imports walk.
- `verify3.py` — bdll UTF-16LE `SysWOW64` + CALL-disp arithmetic verification.
- `verify4.py` — Capstone-based site cross-verification in packed adll (A1..A4 CITE sites).
- `verify5.py` — mov-rcx,[rip+disp] target VA computation for sites A1..A4 + pre-A1 mov rsi.
- `verify_adll.py` — Verify A1..A4 cite sites in packed adll.
- `verify_adll_strings.py` — Verify a.dll runtime .rdata string offsets (base `0x1800ea000`).
- `verify_bdll.py` — Verify bdll splitmix64-m2 constants + syscall site counts.
- `verify_claims.py` — Verify byte-anchored IAT VA claims in `EAC_PROCESS_ENUMERATION.md`.
- `verify_driver_sys.py` — Verify driver `.sys` claims (ImageBase `0x140000000`, 46 MB, hash-group VAs).
- `verify_eac.py` — Verify EAC `.sys` kernel detection map byte-anchors.
- `verify_imm64.py` — Verify imm64 constants near claim VAs in packed adll.
- `verify_launcher.py` — Verify launcher (`FortniteClient-Win64-Shipping_EAC_EOS.exe`) prologue bytes (DS4Windows/InputMapper scan).
- `verify_launcher_eossdk.py` — Verify launcher + EOSSDK IAT claims.
- `verify_memint_fixes.py` — Re-verify three memory-integrity errors in bdll against bytes.
- `verify_stub.py` — Verify `eac_usermode_stub.dll` DllMain at `0x180001b28`.
- `verify_svc_rdata.py` — Verify svc.exe `.rdata` string VAs.
- `verify_svc_rdata.py` + spot-checks: `spot_check.py`, `spot_check2.py`, `spot_check3.py` — Byte-anchor verifiers for `EAC_KERNEL_DETECTION_MAP.md` and surrounding dossiers.

---

## HASH_DISPATCH — fmix64 resolver + hash-table build [SESSION]

All in scratchpad.

**`fmix64_resolver.py`** — Enumerate hash-dispatch call-sites across driver/bdll/adll-dump/svc; precompute 10 hash families (std_fmix64, eac_variant, splitmix64_m2, fnv1a_64, crc64_ecma, djb2_64, sdbm_64, +case variants) over every export of 14 system DLLs; build reverse-hash multimap; emit resolved API hits + miss histogram. Deps: `pefile`, `capstone`. Output dir: `./pocs/hash_dispatch/`.

**`hash_table_full.py`** — Emit `hash_table.csv` as full imm64 census (unique hash × freq ≥ 2) across driver+bdll+svc `.text`, resolved-API columns + first-5 VAs + category hint. Replaces the header-only output of `fmix64_resolver.py`. Deps: `pefile`. Byte-anchors: `M1=0xff51afd7ed558ccd`, `M2=0xc4ceb9fe1a85ec53`, `SPLITMIX_M2=0x94d049bb133111eb`.

**`m1_site_catalog.py`** — For every Murmur3-M1 occurrence in driver/bdll/svc `.text`, record per-site salts in ±64-byte window + per-binary M1/M2 counts. Deps: `pefile`.

**`m1_site_csv.py`** — Full per-site CSV: every driver M1 call site + chained per-site salts + enclosing `.pdata` RUNTIME_FUNCTION BeginAddress. Also bdll splitmix64-m2 sites as secondary CSV. Deps: `pefile`.

**`m1_deep_scan.py`** — Deep scan for SplitMix64 m1 (`0xBF58476D1CE4E5B9`) under every encoding (LE/BE imm64, 32-bit halves, movabs patterns) in bdll.

Run (any): `python -I <script>.py`.

---

## NETWORK — HTTP probes, CT sweeps, DNS, favicon equality [SESSION]

All in scratchpad. Hard rules enforced per-script: benign UA, no auth/cookies, GET/HEAD only, no outbound PII, bounded rate (1–5 rps), request-budget caps.

- **`ct_retry_sweep.py`** — Passive crt.sh re-sweep (5 queries, 1 req/s, exp backoff, 5 MB cap) + DNS A/AAAA via 1.1.1.1 UDP; delta against `EPIC_INFRA_INVENTORY.md` baseline (`G_master_hosts.txt`, 3629 hosts). Output: `ct_retry_sweep.json`.
- **`ct_dns_followup.py`** — Resolve all 771 new `.on.epicgames.com` hosts (internal-zone hypothesis) + DNS-probe high-value externals; appends to `ct_retry_sweep.json`. Imports `resolve` from `ct_retry_sweep`.
- **`okta_deep_probe.py`** — Passive HTTP probe of 5 Epic `.on.epicgames.com` hosts; parses OIDC metadata + JWKS; scrapes bodies for `0oa[A-Za-z0-9]{17}` Okta client-ids. Output: `okta_deep_results.json`.
- **`clientid_correlate.py`** — Correlate Okta client-id `0oa3RMCBGBxL4qOsYvlp` across Epic surfaces; crt.sh sweep of new `.on.epicgames.com`. Caps at 40 requests. Output: `clientid_correlate.json`.
- **`fab_live12_auth.py`** — Passive auth-surface fingerprint on 12 live fab.com hosts; probes auth-paths with benign UA; scans for Okta/EOS/Unreal signatures. Output: `fab_live12_auth.json`, `FAB_LIVE12_AUTH_INVENTORY.md`.
- **`fab_live12_enrich.py`** — Second-pass over `fab_live12_auth.json` (no new network); extracts `derived_auth_integrations` per host. Rewrites JSON + MD.
- **`fab_ws_cors.py`** — Passive WebSocket discovery + CORS reflection probe on fab.com cluster. 2 rps/host, 200-req budget. Output: `fab_ws_cors.json`.
- **`favicon_equality.py`** — Passive favicon byte-equality across Accredible/Unreal credential hosts + Webflow CDN defaults. Deps: `mmh3`. Output: `favicon_equality.json`, `favicon_cred.ico`.
- **`accredible_favicon.py`** — Pull Angular SPA from `credentialdirectory.unrealengine.com`, enumerate candidate favicon paths, compute Shodan `mmh3` + Censys `sha256`. Output: `accredible_favicon.json`.
- **`probe_credentialdirectory.py`** — Passive OSINT probe for `credentialdirectory.unrealengine.com`. Deps: `mmh3` (optional). Output: `credentialdirectory_osint.json`.
- **`probe_credential_sibling.py`** — Passive vendor-id probe for `credential.unrealengine.com` (sibling of credentialdirectory). Output: `credential_sibling_osint.json`.
- **`fleet_identity.py`** — Passive infra inventory across `leela`/`collab`/`collabhub.on.epicgames.com` — DNS A/AAAA/CNAME, reverse-PTR, TLS cert (subject/issuer/SAN/SPKI pin), WHOIS via raw TCP to `whois.arin.net:43`. Output: `fleet_identity.json`.
- **`dig.py` / `dig2.py`** — Instruction dump + sentinel offset hunts in packed adll (binary-analysis helpers; listed here because their output feeds the clientid/network dossier).
- **`0oa3_byte_audit.py`** — Byte-level forensic audit of the `0oa3RMCBGBxL4qOsYvlp` Okta hit in `okta_deep_results.json`: field path + byte offset + context window. Output: `0oa3_byte_audit.json` + `0oa3_byte_audit.md`.
- **`0oa3_inspect_leela5.py`** — Pull parent dict hosting the 0oa3 hit so URL/status/response_body can be read. Input: `okta_deep_results.json`.

Run (any): `python -I <script>.py`.

---

## FRIDA — dynamic-attach companions (durable)

**`./pocs/tls_pin/pin_frida.js`**
- Purpose: Runtime capture of EAC's TLS pin value by hooking `Curl_pin_peer_pubkey` inside statically-linked libcurl in `EasyAntiCheat_EOS.exe` (x86 cdecl). Captures `arg1 = pinnedpubkey string pointer`.
- Byte-anchors: `OFF_CURL_PIN_PEER_PUBKEY = 0x41c00`, `OFF_PIN_CALLER_CALL_SITE = 0x62875`, `OFF_PIN_BUFFER_FILLER = 0x81200`.
- Run: `frida -f "C:/Program Files (x86)/EasyAntiCheat_EOS/EasyAntiCheat_EOS.exe" -l pin_frida.js --no-pause` (attach fallback: `frida -n EasyAntiCheat_EOS.exe -l pin_frida.js`).
- Caveat: Service self-protects via `ObRegisterCallbacks` stripping `PROCESS_VM_READ/WRITE`; launch suspended or use sandbox VM without the kernel driver.

**`./pocs/adll_namedobj/adll_namedobj_frida.js`**
- Purpose: Capture 4 lpName arguments of EAC's adll named-object probes (`OpenEventW` ×3, `OpenFileMappingW` ×1) by hooking each CALL VA and reading R8 at onEnter (Win64 ABI: `lpName` is the 3rd arg).
- Byte-anchors: RVAs `0x9bd6d`, `0x9bd89`, `0x9bdc0`, `0x9bea2`; IAT slots `0x180100b20` (OpenEventW), `0x180100b28` (OpenFileMappingW).
- Run: `frida -f FortniteClient-Win64-Shipping.exe --no-pause -l adll_namedobj_frida.js` OR run in sandbox VM where EAC's kernel driver isn't loaded.

---

## UNICORN — emulation harnesses (durable)

**`./pocs/adll_namedobj/adll_namedobj_decrypt.py`**
- Purpose: Unicorn-emulate adll across the function containing the 4 named-object probe sites (`0x18009bd6d .. 0x18009bea2`, fn entry `~0x18009b4d9`) to recover decrypted LPWSTR names passed to `OpenEventW` / `OpenFileMappingW`. Intercepts IAT-indirect calls, reads `rcx` (first-arg LPWSTR), logs name, steps past CALL.
- Deps: `pefile`, `unicorn` (+ `unicorn.x86_const`)
- Input: `./EasyAntiCheat_EOS.dll`
- Byte-anchor: `IMG_BASE=0x180000000`, `FN_ENTRY_HINT=0x18009b4d9`
- Expected output: 3 event names + 1 file-mapping name (stdout log)
- Run: `python -I ./pocs/adll_namedobj/adll_namedobj_decrypt.py`

---

## RECON — OSINT, CT, fingerprint [SESSION]

Covered under NETWORK above; the recon-specific scripts (`fleet_identity.py`, `accredible_favicon.py`, `probe_credentialdirectory.py`, `probe_credential_sibling.py`, `favicon_equality.py`, `ct_retry_sweep.py`, `ct_dns_followup.py`) all live in scratchpad and follow identical passive-OSINT rules (benign UA, no auth, no PII, bounded rate).

---

## OTHER

### Durable

**`./pocs/eac-blinder-integrated/strip_pdata.py`**
- Purpose: Zero `DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION]` (index 3) in a PE32+ driver so the manual-map loader's mapper skips `nt!RtlInsertInvertedFunctionTable` (fixes BSOD `0xE4 WORKER_INVALID` param1=1).
- Deps: stdlib only (`struct`)
- Input: path to `.sys` on argv
- Output: in-place patch; prints before/after RVA+Size
- Run: `python ./pocs/eac-blinder-integrated/strip_pdata.py path\to\blinder.sys`

### Scratchpad [SESSION]

- `dig.py` / `dig2.py` — Instruction dumps around the 11-imm64 cluster in packed adll (binary-analysis helpers; also listed under NETWORK above).

---

## STUB / INCOMPLETE FLAGS

- No script in the inventory is a pure stub. All `scan_*.py` / `verify_*.py` are complete-but-narrow one-shot scratch tools scoped to a single byte-anchor claim or dossier assertion.
- `fmix64_resolver.py` emitted `hash_table.csv` as header-only (zero resolved rows across 10 families × 9,265 APIs × 108,546 imm64 candidates) — behavior is correct (reflects hash-dispatch not being direct-fmix64-of-API-name); `hash_table_full.py` replaces that CSV output with the frequency-ranked imm64 census.

---

## ALPHABETICAL INDEX (all paths absolute)

### pocs/ (durable)
1. `./pocs/adll_namedobj/adll_namedobj_decrypt.py` — UNICORN
2. `./pocs/adll_namedobj/adll_namedobj_frida.js` — FRIDA
3. `./pocs/eac-blinder-integrated/strip_pdata.py` — OTHER (PE patch)
4. `./pocs/tls_pin/pin_frida.js` — FRIDA
5. `./pocs/tls_pin/pin_static_xref.py` — BINARY_ANALYSIS
6. `./pocs/tls_pin/setup_wrapper_callers.py` — BINARY_ANALYSIS

### scratchpad/ [SESSION; path prefix: `research/_scripts/`]
1. `0oa3_byte_audit.py` — NETWORK
2. `0oa3_inspect_leela5.py` — NETWORK
3. `accredible_favicon.py` — NETWORK/RECON
4. `adll_sections.py` — BINARY_ANALYSIS
5. `bdll_probe_hunt.py` — BINARY_ANALYSIS
6. `cheat_name_hunt.py` — BINARY_ANALYSIS
7. `check_sentinel.py` — BINARY_ANALYSIS
8. `clientid_correlate.py` — NETWORK
9. `constants_table.py` — BINARY_ANALYSIS
10. `count_syscalls.py` — BINARY_ANALYSIS
11. `ct_dns_followup.py` — NETWORK
12. `ct_retry_sweep.py` — NETWORK
13. `ctx_dump.py` — BINARY_ANALYSIS
14. `dig.py` — BINARY_ANALYSIS
15. `dig2.py` — BINARY_ANALYSIS
16. `driver_probe_hunt.py` — BINARY_ANALYSIS
17. `extract_strings.py` — BINARY_ANALYSIS
18. `fab_live12_auth.py` — NETWORK
19. `fab_live12_enrich.py` — NETWORK
20. `fab_ws_cors.py` — NETWORK
21. `favicon_equality.py` — NETWORK/RECON
22. `find_strings.py` — BINARY_ANALYSIS
23. `find_svc_str.py` — BINARY_ANALYSIS
24. `fleet_identity.py` — NETWORK/RECON
25. `fmix64_resolver.py` — HASH_DISPATCH
26. `full_label_dump.py` — BINARY_ANALYSIS
27. `hash_table_full.py` — HASH_DISPATCH
28. `iat_xref.py` — BINARY_ANALYSIS
29. `iat_xref_va.py` — BINARY_ANALYSIS
30. `m1_deep_scan.py` — HASH_DISPATCH
31. `m1_site_catalog.py` — HASH_DISPATCH
32. `m1_site_csv.py` — HASH_DISPATCH
33. `okta_deep_probe.py` — NETWORK
34. `pe_dossier.py` — BINARY_ANALYSIS
35. `probe_credential_sibling.py` — NETWORK/RECON
36. `probe_credentialdirectory.py` — NETWORK/RECON
37. `raw_scan.py` — BINARY_ANALYSIS
38. `reverify_namedobj.py` — BINARY_ANALYSIS
39. `scan_ctx.py` — BINARY_ANALYSIS
40. `scan_final.py` — BINARY_ANALYSIS
41. `scan_integrity.py` — BINARY_ANALYSIS
42. `scan_mds.py` — BINARY_ANALYSIS
43. `scan_more.py` — BINARY_ANALYSIS
44. `scan_namedobj.py` — BINARY_ANALYSIS
45. `scan_namedobj_v2.py` — BINARY_ANALYSIS
46. `scan_pe.py` — BINARY_ANALYSIS
47. `seed_search.py` — BINARY_ANALYSIS
48. `spot_check.py` — BINARY_ANALYSIS
49. `spot_check2.py` — BINARY_ANALYSIS
50. `spot_check3.py` — BINARY_ANALYSIS
51. `summarize.py` — BINARY_ANALYSIS (pe_dossier consumer)
52. `sys_const.py` — BINARY_ANALYSIS
53. `sys_dis.py` — BINARY_ANALYSIS
54. `sys_scan.py` — BINARY_ANALYSIS
55. `sys_strings.py` — BINARY_ANALYSIS
56. `sys_wstr.py` — BINARY_ANALYSIS
57. `verify.py` — BINARY_ANALYSIS
58. `verify2.py` — BINARY_ANALYSIS
59. `verify3.py` — BINARY_ANALYSIS
60. `verify4.py` — BINARY_ANALYSIS
61. `verify5.py` — BINARY_ANALYSIS
62. `verify_adll.py` — BINARY_ANALYSIS
63. `verify_adll_strings.py` — BINARY_ANALYSIS
64. `verify_bdll.py` — BINARY_ANALYSIS
65. `verify_claims.py` — BINARY_ANALYSIS
66. `verify_driver_sys.py` — BINARY_ANALYSIS
67. `verify_eac.py` — BINARY_ANALYSIS
68. `verify_imm64.py` — BINARY_ANALYSIS
69. `verify_launcher.py` — BINARY_ANALYSIS
70. `verify_launcher_eossdk.py` — BINARY_ANALYSIS
71. `verify_memint_fixes.py` — BINARY_ANALYSIS
72. `verify_namedobj.py` — BINARY_ANALYSIS
73. `verify_stub.py` — BINARY_ANALYSIS
74. `verify_svc_rdata.py` — BINARY_ANALYSIS

---

## COMMON DEPENDENCY MATRIX

| Dependency      | Scripts                                                                                     |
| --------------- | ------------------------------------------------------------------------------------------- |
| `pefile`        | All `pocs/tls_pin/*.py`, `pocs/adll_namedobj/adll_namedobj_decrypt.py`, ~60% of scratchpad  |
| `capstone`      | `pin_static_xref.py`, `setup_wrapper_callers.py`, `sys_dis.py`, `verify.py`, `verify4.py`, `verify_launcher*.py`, `verify_stub.py` |
| `unicorn`       | `pocs/adll_namedobj/adll_namedobj_decrypt.py` (only)                                        |
| `mmh3`          | `favicon_equality.py`, `accredible_favicon.py`, `probe_credentialdirectory.py` (optional)   |
| stdlib-only     | `strip_pdata.py`, `extract_strings.py`, `find_strings.py`, `raw_scan.py`, `sys_strings.py`, `sys_wstr.py`, `constants_table.py`, `check_sentinel.py`, `seed_search.py`, all NETWORK scripts (urllib+ssl+socket) |

---

## INVARIANT SAFETY RULES (enforced across NETWORK/RECON scripts)

1. Benign UA (`Mozilla/5.0 ... Chrome/131.0.0.0 Safari/537.36` or `passive-ct-research/1.0`).
2. GET / HEAD only — never POST, never body, never credentials.
3. No cookies, no auth headers, no user PII in outbound queries.
4. Bounded request budget per script (40–200 reqs), rate cap 1–5 rps per host.
5. Up to 5 redirects followed.
6. `urllib` + `ssl` + `socket` stdlib only (plus optional `mmh3` for favicon hashing).

---

## USAGE PATTERN (canonical scratchpad run)

```powershell
cd research/_scripts/
python -I <script>.py                     # -I: isolated; blocks planted json.py/pefile.py in cwd
# or for binary-analysis helpers:
python -I <script>.py <abs-path-to-binary>
```

For durable PoCs:

```powershell
# TLS pin static:
python -I ./pocs\tls_pin\pin_static_xref.py

# TLS pin runtime:
frida -f "C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.exe" -l ./pocs\tls_pin\pin_frida.js --no-pause

# Named-object decrypt (Unicorn):
python -I ./pocs\adll_namedobj\adll_namedobj_decrypt.py

# Named-object runtime (Frida):
frida -f FortniteClient-Win64-Shipping.exe --no-pause -l ./pocs\adll_namedobj\adll_namedobj_frida.js

# .pdata strip (fixes mapper BSOD 0xE4):
python ./pocs\eac-blinder-integrated\strip_pdata.py path\to\blinder.sys
```

---

## B. Dynamic tooling — Frida, Unicorn, ETW, ProcMon, mitm captures

**Title:** EAC dynamic analysis toolkit — Frida + Unicorn inventory + coverage gaps

Date: 2026-12-07
Scope: every artifact in `./` that either (a) runs
against a live Windows process (Frida `.js` payloads + their Python drivers)
or (b) emulates EAC code inside Unicorn. Vendor test/sample files under
`extract\tools\unicorn-src\` and `extract\tools\capstone-src\` are excluded —
they are the upstream regression suites, not EAC analysis.

Index:

1. Frida scripts (4 actual)
2. Unicorn / emulation harnesses (project-written)
3. External-research Unicorn scripts (`external_research/...-UC/scripts/emulation/`)
4. Coverage gaps — static dossiers without dynamic counterparts
5. Proposed MVP Frida harnesses to fill the gaps
6. Cross-cutting prerequisites and limitations

═══════════════════════════════════════════════════════════════════════
## 1. Frida scripts (byte-verified)
═══════════════════════════════════════════════════════════════════════

Enumerated via `find pocs -name '*.js'` plus the two Frida payloads under
`dynamic_capture/`.

### 1.1 `pocs/adll_namedobj/adll_namedobj_frida.js`

- **Path on disk:** `./pocs\adll_namedobj\adll_namedobj_frida.js` (94 lines).
- **Target process / module:** any process that has
  `EasyAntiCheat_EOS.dll` loaded — in practice
  `FortniteClient-Win64-Shipping_EAC_EOS.exe`. Script calls
  `Process.findModuleByName("EasyAntiCheat_EOS.dll")`.
- **Hook sites (4 call-site VAs, lifted from `EAC_NAMED_OBJECT_DETECTIONS.md §A.1`):**
  - `bdll + 0x9bd6d` — `OpenEventW` call (lpName in R8)
  - `bdll + 0x9bd89` — `OpenEventW` call
  - `bdll + 0x9bdc0` — `OpenEventW` call
  - `bdll + 0x9bea2` — `OpenFileMappingW` call
  - Image base assumed `0x180000000`; absolute VAs
    `0x18009bd6d / 0x18009bd89 / 0x18009bdc0 / 0x18009bea2`.
- **Hook strategy:** Win64 ABI — RCX=dwDesiredAccess, RDX=bInheritHandle,
  R8=lpName (LPCWSTR). Script `Interceptor.attach`es each CALL VA (not the
  callee), reads `this.context.r8` on `onEnter`, decodes via
  `readUtf16String(256)`.
- **Expected send-tag output:**
  - `{tag:"info", msg:"adll base: 0x..."}` on startup
  - `{tag:"named_object.arg", api, site, r8, lpname}` per invocation
  - `{tag:"named_object.ret", api, site, handle}` on return
  - `{tag:"fatal", ...}` if module not loaded
- **Prerequisites:**
  - Frida-tools installed (the project standardises on 17.26.4 per
    `dynamic_capture/G020_README.md` prereq block).
  - Fortnite running (bdll only loads inside the game process).
  - Either `frida -f ...FortniteClient-Win64-Shipping.exe --no-pause -l this.js`
    (early-inject before EAC kernel driver arms OpenProcess strip) or
    attach inside a sandbox VM that is not running the EAC service/driver.
  - SeDebugPrivilege + Admin shell.
- **Known limitations:**
  - The RVAs `0x9bd93 / 0x9be4f / 0x9beb3` disassemble as post-call
    bytes and would read dwAccess into R8; the script hooks the call-site
    RVAs listed above.
  - The persistent seed `r11` that drives the name decryption
    is loaded from a stack slot earlier in the enclosing function
    (`bdll+0x9bb6e..0xa0b7d`). The seed-load VA is unresolved; the file's
    footer notes `0x18009b98b` did not reproduce from its own bytes.
    Without a seed hook, only the post-decryption lpName is observable —
    enough for cataloguing, not for reversing the decrypt itself.
  - If EAC's kernel driver is loaded on the host, cross-PID attach to
    the game process fails; the only reliable path is `-f` spawn.

### 1.2 `pocs/tls_pin/pin_frida.js`

- **Path on disk:** `./pocs\tls_pin\pin_frida.js` (165 lines).
- **Target process / module:** `EasyAntiCheat_EOS.exe` (x86 service binary).
- **Hook sites (3 — from `pin_static_xref.py` findings, image base
  `0x400000`, cdecl x86 args at `[esp+4..+10]`):**
  - `exe + 0x41c00` — `Curl_pin_peer_pubkey` entry (the libcurl pin verifier)
  - `exe + 0x62875` — the one caller site of `Curl_pin_peer_pubkey`
  - `exe + 0x81200` — the helper that fills the `[ebp-0x200]` buffer
    whose `+0xf0` slot ends up as the pin pointer
- **Hook strategy:**
  - Hook 1 reads `[esp+4..+10]` on entry: sslPtr, pinPtr (the 2nd arg —
    `sha256//<b64>=` string), certPtr, certLen. Dereferences pinPtr
    with `readCString(2048)` and also logs `this.returnAddress`.
  - Hook 2 is the same arg capture one call-frame earlier, used as a
    belt-and-braces path if the fn hook fails due to TLS/anti-attach.
  - Hook 3 (buffer filler) logs `[buffer + 0xf0]` after the helper
    returns, catching the moment the pin pointer is written into the
    outer config struct.
- **Expected send-tag output:** `Curl_pin_peer_pubkey.enter` /
  `.leave`, `bufFiller.enter` / `.leave`, `pin_caller.callsite`
  — see `TLS_PIN_HARNESS.md` for the schema and `pin_static_xref.json`
  for the pre-computed candidate pin strings.
- **Prerequisites:**
  - Frida-tools, Python x86 (because `EasyAntiCheat_EOS.exe` is x86;
    Frida needs a matching bitness).
  - Admin shell. Service self-protects via `ObRegisterCallbacks`
    stripping `PROCESS_VM_READ/WRITE` — launch suspended (`-f`) to
    inject before callbacks install.
  - If the EAC kernel driver is live at service start, kernel-mode
    handle protection kills attach entirely. Fallback: unpack the
    service into a sandbox VM with no EAC driver.
- **Known limitations:**
  - Script does not capture the SHA256 computation of the presented
    cert (that's inside libcurl's `Curl_extract_certinfo` /
    `Curl_pin_peer_pubkey` body). It only observes the inputs.
  - Pin string is logged as-is; if EAC uses the `sha256//` form, this
    is enough to replay. If the build ever flips to raw-DER pinning,
    the deref would need widening.

### 1.3 `dynamic_capture/G017_eossdk_anticheat_trace.js`

- **Path on disk:** `./dynamic_capture\G017_eossdk_anticheat_trace.js` (162 lines).
- **Target process / module:** Fortnite (Shipping or EAC_EOS variant);
  **module `EOSSDK-Win64-Shipping.dll`**.
- **Hook sites (dynamic enumeration, not fixed VAs):**
  - Every export whose name starts with `EOS_AntiCheat` (Client / Server /
    Common families) — resolved via `mod.enumerateExports()`.
  - Plus the two bootstrap accessors
    `EOS_Platform_GetAntiCheatClientInterface` and
    `EOS_Platform_GetAntiCheatServerInterface` (from the fixed list
    `PLATFORM_EXTRA`).
  - One-shot `Thread.backtrace(ACCURATE)` on the first invocation of
    each API resolves the Fortnite caller RIP to symbol if PDB is
    available.
- **Hook strategy:** Win64 ABI arg snap for 6 slots — RCX, RDX, R8,
  R9, `[rsp+0x28]`, `[rsp+0x30]` — each dumped as raw pointer value,
  `readU32` (ApiVersion-shaped), `readU64`, and first 128 bytes
  deref'd as hex (`deref64`). Volume-controlled: every call for the
  first `FIRST_N=10`, then one-in-`SAMPLE_EVERY=100` afterwards.
- **Expected send-tag output:**
  - `{evt:"enum", module, base, size, targets_total, targets:[...]}` on load
  - `{evt:"call", ts, tid, api, addr, callN, args:[...], bt:[...]}` per hit
  - `{evt:"hook_fail", api, err}` on individual Interceptor.attach failure
  - `{evt:"ready", hooks_installed}`, `{evt:"fatal", msg}`
- **Prerequisites:** Same as 1.1 — Frida-tools, Fortnite + EOS SDK loaded,
  SeDebugPrivilege; `-f` spawn when the EAC driver is live.
- **Known limitations:**
  - Hook count depends on actual EOS SDK build; export name set drifts
    across versions. Script logs the enumerated set at startup, so the
    coverage is self-documenting but not guaranteed.
  - 128-byte deref is per-arg; for options structs whose relevant field
    is beyond 128B the analyst must widen `DEREF_BYTES`.
  - No `onLeave` hook — callback-based APIs' results are not captured
    here (would need a separate `EOS_AntiCheat_*_CallbackFn` attach).

### 1.4 `dynamic_capture/G020_hook_resolver_frida.js`

- **Path on disk:** `./dynamic_capture\G020_hook_resolver_frida.js` (176 lines).
- **Target process / module:** any process that loads an
  `eac_usermode_<digits>.dll` stub (regex `/eac_usermode_\d+\.dll/i`).
  Observed on the probe host: five rotating copies under
  `C:\Windows\System32\eac_usermode_{167843594496242, 2969293106727,
  359545614811, 458736112379, 485212454814}.dll`, all byte-identical
  (SHA256 `052C169C1F7384E119A75CA02E12E808237647076AC2522D0487E0A0FC527112`
  per `G020_README.md`).
- **Hook sites:**
  - `stub + 0x1659` — the resolver (ImageBase `0x180000000` → abs VA
    `0x180001659`). onEnter captures RCX (handle arg) + `this.returnAddress`
    + caller-module name/base/RVA; onLeave captures PID returned.
  - 8 Nt* trampoline bodies, RVAs supplied at runtime by the Python
    driver (`G020_hook_resolver_frida.py`) which walks the stub's
    `.pdata` and names each by the `lea r? [rip+disp]` pattern in the
    per-module hooker body at `0x180001e19`. Each attach logs
    NTSTATUS on leave.
  - Script also captures the dispatcher @ `stub + 0x2902` as a name
    (constant) but does not attach — that's left for extension.
- **Expected send-tag output (all written to
  `.\captures\eac_resolver_hits_<pid>_<ts>.jsonl`):**
  - `{kind:"module", pid, name, base, size, resolver, dispatcher, path}`
  - `{kind:"installed", api, rva, addr}`
  - `{kind:"resolver", tid, tsEnter, tsLeave, callerRip, callerModule, callerBase, callerRva, callerSym, handleArg, returnedPid}`
  - `{kind:"trampoline", api, stubRva, tid, tsEnter, tsLeave, callerRip, callerModule, callerBase, callerRva, ntstatus}`
  - `{kind:"error", msg}` / `{kind:"install-error", ...}`
- **Prerequisites:** admin shell, EAC previously run (stubs resident
  in `System32`), Frida 17.26.4, pefile 2024.8.26 (Python side). For
  protected targets (Fortnite / lsass), use `--spawn` so Frida injects
  before the EAC driver's `ObRegisterCallbacks` arms. For a safe test
  harness, use `--test-harness` (a scratch process that just
  `LoadLibrary`s the stub).
- **Known limitations:**
  - Trampoline RVAs are build-dependent (walked each run via pefile) —
    across future stub rebuilds the walker's lea-pattern heuristic may
    miss hooks and need re-tuning.
  - Does NOT capture the whitelist decision logic itself (the RIP
    classification inside `0x180001659`); it only logs the input RIP
    and the resolved PID. Reconstructing the trusted-range table
    requires a Stalker trace or a second-level emulator — see §4.2.

═══════════════════════════════════════════════════════════════════════
## 2. Unicorn / emulation harnesses (project-written)
═══════════════════════════════════════════════════════════════════════

Scope: `grep -lE '(from unicorn|import unicorn|Uc\()' pocs extract` minus
upstream vendor regressions. Grouped by role; verbatim byte-anchored VAs
preserved from the script bodies.

### 2.1 Named-object decryptor

- **`pocs/adll_namedobj/adll_namedobj_decrypt.py`** (309 lines).
  - Target arch: x86-64 PE+ at `IMG_BASE = 0x180000000`
    (`EasyAntiCheat_EOS.dll` — the "bdll"/"adll" preflight worker).
  - Function entry: scans backward from `FN_ENTRY_HINT = 0x18009b4d9`
    (the `sub rsp, 0x138` byte) for a `push rbp/rsi/rdi/rbx` preceded by
    `int3/ret/nop` — picks the real prolog.
  - Hook: `UC_HOOK_CODE` watches for `ff 15 disp32` IAT-indirect calls;
    when disp resolves to the IAT slot for `OpenEventW` or
    `OpenFileMappingW`, reads RCX (named-arg after decrypt) and skips
    the call by bumping RIP and setting RAX=0.
  - Seed sweep: tries `r11 ∈ {image_base, 0, 1, ~image_base}` because
    the real seed load site is still unresolved (mirrors the gap in 1.1).
  - Lazy-maps unmapped pages via `UC_HOOK_MEM_UNMAPPED`.
  - Expected output: `adll_namedobj_recovered.json` with up to 4 decoded
    LPWSTR names. On failure, instructs the operator to run the Frida hook in
    1.1 to capture r11 live, then re-run.
  - Limitation: without the correct seed, the script's own exit path
    writes "no named-object strings recovered" — it depends on 1.1 for
    completeness.

### 2.2 Driver (`EasyAntiCheat_EOS.sys`) VM-devirt pipeline

The driver is VMProtect-virtualised with 12 entry points. A ladder of
Unicorn passes each refines the trace. Entry VA list (identical across
stages 6/7/12/13):

```
0x140421634  0x14043d1b8  0x1403feec1  0x1403f96c4
0x14040320f  0x1403c58b7  0x14048d793  0x140420445
0x14049504d  0x140499df5  0x14044c66e  0x14041aa62
```

- **`extract/stage4_unicorn.py`** — generic Unicorn harness, scans
  `.text` for `jmp/call` into any exec section >50 KB, emulates each
  stub a short burst. Takes `<binary> <outdir>` on argv (works on `.sys`
  or `.dll`).
- **`extract/stage6_mass_trace.py`** — large-scale BB trace: up to
  `MAX_INSNS=100_000` (configurable 3rd arg) per entry, outputs
  `bb_frequency.json`, `bb_top100.txt`, `handler_candidates.json`,
  `per_entry_summary.json`.
- **`extract/stage7_hand_devirt.py`** — single-step 500 K insns per
  entry, infers VIP/VSP/VRK register roles by counting indirect-jmp
  reach; writes `per_entry_detail.txt`, `dispatcher_candidates.json`,
  `register_roles.json`.
- **`extract/stage12_full_unicorn_chain.py`** — 200 K-insn chain
  walker, writes a pointer-filled stack + heap + fake ntoskrnl at
  `0xFFFFF80000000000`, captures every `jmp reg`/`jmp [reg]` target.
- **`extract/stage13_deep_trace.py`** — same shape, 500 K insns,
  produces per-entry trace with full indirect graph into
  `extract/driver/stage13/`.
- **`extract/emulate_chain.py` / `emulate_chain_v2.py` /
  `emulate_chain_v3.py`** — DriverEntry chain emulation. Pre-maps a
  1 GB stack at `0x7FFF_0000_0000`, SCRATCH stub of `0xC3` RETs at
  `0x10000000`, injects `VIP_SEED = 0x43dfaad29144ae98` at
  `r12_init = rsp_init + 8` and `BASE = 0x140003DC3` at `r12 + 0xc0`.
  v1/v2 run 100 K / 500 K steps; v3 keeps 1 M steps and tracks
  `unique_handlers` + `first_time_seen`.
- Expected output: handler-reachability sets, dispatcher candidate
  lists, per-entry VM traces. Collected into `extract/driver/stage*/`
  trees.
- Limitations:
  - All six scripts pre-fill stack/heap with self-referential pointer
    chains to survive random `mov rax, [reg]` and avoid mem-faults;
    this means any logic that reads a *real* kernel object (ETHREAD,
    PsLoadedModuleList, etc.) emulates against garbage and produces
    paths that live code would never take.
  - Timeouts and `MAX_INSNS` caps guarantee incomplete traces on
    heavy virtualised dispatchers.
  - No model for `rdtsc`/`cpuid`/MSR reads — many EAC paths that key
    off hardware state fall off the trace.

### 2.3 Devirt replay / handler characterisation

- **`extract/replay_driverentry_states.py`** — `HandlerReplayer` class
  used by the probe family. Loads `EasyAntiCheat_EOS.sys`, maps image
  + 2 MB stack at `STACK_BASE = 0x7FE00000`, reads a 0x240/0x248-byte
  state blob (16 GPR regs @ `0x1C0..0x240`, optional EFLAGS @ `0x240`),
  stops on `final_jmp` via `UC_HOOK_CODE`. Stack / image / extra-memory
  overlays can be injected per-replay.
- **`extract/trace_handler230_selector.py`** — specialises
  `HandlerReplayer` for entry `0x141B3533F`, final jmp `0x141B36D6F`,
  watches the `UC_HOOK_MEM_READ` of `SELECTOR=0x7FFFFA32` to confirm
  the UTF-16 code unit "e" in `\DosDevices\EasyAntiCheat_EOS`
  dispatches to next handler `0x14043164D`. Output:
  `extract/driverentry_handler230_selector_read.json`.
- **`extract/trace_ioctl_second_bridge.py`** — chains a producer
  state (`ioctl_slot_probe.bin`) into bridge-15 (`ioctl_bridge15_state.bin`)
  via `UC_HOOK_MEM_WRITE` on slot `0x7FFFFB58`, verifies the second
  IOCTL native target lands on `0x14014FF6F`. Output:
  `extract/ioctl_second_bridge_trace.json`.
- **`extract/probe_ioctl_native_modexp.py`** — isolates the first
  resolved IOCTL arithmetic callee `BASE + 0x97D8E` (→ `0x14009_7D8E`),
  returns at `0x140097E58`, fuzzes with random inputs vs. a reference
  `eac_hash()` (fastHash64 with multiplier `0xFF51AFD7ED558CCD`)
  and checks the function reproduces that hash.
- **Family of `probe_*.py` scripts** (15 files, all in `extract/`):
  `probe_image_notify / process_notify / thread_notify / registry_candidate /
  ob_preop / flt_set_information / flt_native_policy / name_policy_frames /
  name_policy_outer / name_policy_retained_path / name_policy_snapshot /
  name_policy_sha1 / name_callbacks / startup_matcher / eos_action_wrappers`.
  Each pins a specific driver function (e.g. `probe_startup_matcher.py`
  anchors `BASE + 0xAB945 .. BASE + 0xABA85`, exits at `BASE + 0x6725D`)
  and runs the `HandlerReplayer` through it with handcrafted state to
  confirm the static dossier claim.
- Limitations:
  - Replay states are per-state-blob — each requires a prior VMPLift
    capture (`driverentry_stack229_state.bin`, `ioctl_slot_probe.bin`,
    etc.). Without those blobs the replayers cannot be invoked.
  - Handler-level emulation assumes the surrounding DriverEntry
    produced the exact register/stack/image-overlay state captured; any
    build change requires re-capturing.

### 2.4 Cross-binary obfuscation + syscall resolvers

- **`extract/stage14_decrypt_hunt.py`** — loads
  `EasyAntiCheat.packed (1).dll` (the "a.dll" packed shell), maps at
  its ImageBase, calls each of its 5 exports (`a, b, c, d, e`) with
  plausible stub args, watches a 34 MB `.data` payload at
  `VA 0x180103000..0x18221_3EC0`. Any READ-then-WRITE-plaintext (MZ/PE
  header) marks the decryption routine; captures register state at the
  hit. Emits to `extract/adll/decrypt_hunt/`.
- **`extract/stage16_obf_resolver.py`** — mass dynamic resolver for
  the 8,846 catalogued inline-obf sites (stage15 output). For each
  site, emulates the enclosing function far enough to snap the seed
  register at the `imul`, then computes
  `real_ptr = base_tbl - (K * seed)` and derefs. Runs across `adll`
  (packed) and `bdll` (`EasyAntiCheat_EOS.dll`); driver excluded (its
  PE+ quirks need separate handling). Outputs
  `extract/obf_resolved/{adll,bdll}_resolved.json`.
- **`extract/stage21_syscall_resolver.py`** — targets the 106 syscall
  sites in `bdll`'s `.text`. For each `0F 05` byte pattern, disassembles
  32 B of prologue, catalogs every `xor` constant, emulates the
  prologue via Unicorn, and at `UC_HOOK_INSN_SYSCALL` reads RAX = the
  resolved SSN. The constant set alone fingerprints EAC's syscall
  obfuscator, even without resolution.
- Limitations:
  - `stage14` is a search — if no export decrypts in-process (EAC's
    unpacker gates on DLL-load context), the run yields no decryption
    event and the analyst falls back to the static `direct_dump_adll.py`
    / `load_and_dump_adll.py` under `tools/`.
  - `stage16` assumes the seed register is a GPR (16 unicorn IDs
    mapped); SSE/AVX seeds would be missed.
  - `stage21` syscall-prologue emulation is deliberately short; any
    site where the XOR chain pulls from heap/TEB rather than register
    state will not resolve.

═══════════════════════════════════════════════════════════════════════
## 3. External-research Unicorn scripts
═══════════════════════════════════════════════════════════════════════

Path prefix: `external_research\eac-eos-fortnite-analysis-UC\scripts\emulation\`.
13 scripts, imported verbatim from an UnknownCheats-origin analysis. Each
hardcodes `T:\EAC Reversal\samples\...` paths and will not run in this tree
without path rewrite. Treated as reference, not as runnable harnesses here.
Byte-anchored highlights:

- `debug_eac_div.py` — unpacked `easyanticheat_x64.unpacked.dll`, builds
  TEB/PEB/LDR/TLS at `0x500000..0x540000`, pins ImageBase, demos the
  first div-by-zero crash site.
- `trace_eac_driver_full.py` — driver ETL, pins the RESOLVER site
  `0x1401BF566`, logs caller RIP / RCX / RDX / R8 whenever that BB fires.
- `trace_eac_driver_blocks.py`, `trace_eac_step.py`, `fast_trace.py`,
  `trace_eac_pre_div.py`, `devirt_trace.py` — concentric tracers of the
  same driver, differing by step granularity and output volume.
- `probe_eac_dll_exports.py`, `trace_eac_exports.py`, `probe_exc.py`,
  `probe_plan.py`, `probe_stops.py`, `probe_eac_crash.py` — per-export
  behaviour harnesses against the unpacked DLL.

Use these as reference VAs and harness skeletons — do not expect them to
run until paths are rewritten.

═══════════════════════════════════════════════════════════════════════
## 4. Coverage gaps (static dossier exists, no dynamic harness)
═══════════════════════════════════════════════════════════════════════

Each dossier listed below has byte-level claims but no corresponding
`.js`/`.py` that exercises those bytes against a live process or
emulator.

### 4.1 BAN_PIPELINE_WALKTHROUGH event dispatcher
- Static artifact: `BAN_PIPELINE_WALKTHROUGH.md §3.3` describes the
  23-case event-emit dispatcher at `svc.exe + 0x00413440` and lines up
  case `5` as the fatal-event emit (ref line 693 of that dossier).
- Dynamic coverage: **none**. No Frida payload hooks `0x00413440`. The
  G017 trace covers EOSSDK exports, not svc's internal dispatcher.
- Why it matters: the walkthrough is inferred from static call graph +
  log-string lookup. One live capture would confirm which case fires
  on real ban vs. real trip, and expose any case that static missed.

### 4.2 Hash-dispatch resolver live
- Static artifact: `EAC_HASH_DISPATCH_CATALOG.md` enumerates three
  layers — driver Murmur3-M1 (1,176 sites), bdll splitmix64 (1,973),
  and the inline-obf resolver (per `stage16`, offline-only).
- Dynamic coverage: **partial**. `stage16_obf_resolver.py` resolves via
  Unicorn (§2.4) but only offline. No Frida payload logs
  `(hash_imm, resolved_api_rva)` tuples live inside a running
  Fortnite process. Also no hook on the driver-side resolver anchor
  (`0x1401BF566` from §3's external script).
- Why it matters: offline resolution can miss salt-rotation paths
  that only fire during live cheat-scan ticks.

### 4.3 IPC between service and user-mode agent
- Static artifact: `EAC_SESSION_LIFECYCLE.md`, `EAC_BAN_TRIGGERS_CATALOG.md`
  reference named-pipe + ALPC channels but no byte-level capture.
- Dynamic coverage: **none for IPC itself**. `G020` logs ntdll
  trampoline NTSTATUSes but not IPC payloads. No Frida hook on
  `NtCreateNamedPipeFile` / `NtAlpcSendWaitReceivePort` /
  `NtDeviceIoControlFile` filtered to EAC's device object
  (`\Device\EasyAntiCheat_EOS` per `trace_handler230_selector.py`).

### 4.4 Server protocol TLS payloads
- Static artifact: `EAC_SERVER_PROTOCOL.md`, pin material in
  `TLS_PIN_HARNESS.md`, pin candidates in `pocs/tls_pin/pin_static_xref.json`.
- Dynamic coverage: **pin value is covered by 1.2**, but the actual
  cleartext HTTP(S) payload bodies — the JSON bytes EAC sends to its
  endpoints — are not captured anywhere. mitmproxy + Frida TLS keylog
  (SSL_write hook exporting the premaster secret) is the gap.

═══════════════════════════════════════════════════════════════════════
## 5. Proposed MVP Frida harnesses (gaps → stubs, 10-20 lines each)
═══════════════════════════════════════════════════════════════════════

Each block below is **proposed** (not shipped). Drop into the matching
`pocs/<name>/` folder and wire up a Python driver mirroring the
`G020_hook_resolver_frida.py` shape.

### 5.1 [PROPOSED] `pocs/ban_pipeline/ban_dispatch_frida.js`
```js
// Hook svc.exe's 23-case event-emit dispatcher at 0x00413440.
"use strict";
(function () {
  const mod = Process.findModuleByName("EasyAntiCheat_EOS.exe");
  if (!mod) { send({tag:"fatal", msg:"svc not loaded"}); return; }
  const DISPATCH_RVA = 0x013440;   // svc ImageBase 0x400000 -> 0x413440
  const addr = mod.base.add(DISPATCH_RVA);
  Interceptor.attach(addr, {
    onEnter() {
      // x86 cdecl — case-index / event-data on stack.
      const esp = this.context.esp;
      send({tag:"ban.dispatch",
            case_idx: esp.add(4).readU32(),
            evt_ptr:  esp.add(8).readPointer().toString(),
            evt_head: esp.add(8).readPointer().readByteArray(64),
            caller:   this.returnAddress.toString()});
    }
  });
  send({tag:"ready", site: addr.toString()});
})();
```
Captures: case index + first 64 B of event struct + caller — enough to
map each case fire to the static walkthrough.

### 5.2 [PROPOSED] `pocs/hash_dispatch/resolver_live_frida.js`
```js
// 1-minute live tap of bdll's splitmix64 resolver entry.
"use strict";
(function () {
  const bdll = Process.findModuleByName("EasyAntiCheat_EOS.dll");
  if (!bdll) { send({tag:"fatal"}); return; }
  // Resolver entry RVA — not implemented: fill from
  // pocs/hash_dispatch/bdll_splitmix64_sites.csv (per-function row 1).
  const RESOLVER_RVA = 0x000000;   // placeholder
  const site = bdll.base.add(RESOLVER_RVA);
  Interceptor.attach(site, {
    onEnter() {
      this.hash = this.context.rcx.toString();
      this.caller = this.returnAddress.toString();
    },
    onLeave(ret) {
      send({tag:"hash.resolve", hash:this.hash,
            resolved_api_va:ret.toString(), caller:this.caller});
    }
  });
})();
```
Run with a 60 s `frida-trace` timeout to produce the `(hash, api)` table;
diff against `stage16`'s offline resolution to find dynamic-only entries.

### 5.3 [PROPOSED] `pocs/svc_ipc/ipc_capture_frida.js`
```js
// Named-pipe + IOCTL capture scoped to EAC's device.
"use strict";
(function () {
  const nt = Module.load("ntdll.dll");
  ["NtCreateFile","NtDeviceIoControlFile","NtWriteFile","NtReadFile",
   "NtAlpcSendWaitReceivePort"].forEach(n => {
    const p = nt.getExportByName(n);
    Interceptor.attach(p, {
      onEnter(args) {
        // Record only if OBJECT_ATTRIBUTES->ObjectName references EAC.
        this.api = n; this.a0 = args[0]; this.a1 = args[1];
        this.a2 = args[2]; this.a3 = args[3];
      },
      onLeave(ret) {
        send({tag:"ipc", api:this.api,
              ntstatus: ret.toInt32(),
              a0:this.a0.toString(), a1:this.a1.toString(),
              a2:this.a2.toString(), a3:this.a3.toString()});
      }
    });
  });
})();
```
Post-filter in Python by resolving OBJECT_ATTRIBUTES → UNICODE_STRING,
matching `\Device\EasyAntiCheat_EOS` or `\\.\pipe\EasyAntiCheat*`.

### 5.4 [PROPOSED] `pocs/tls_keylog/tls_keylog_frida.js`
```js
// Export premaster/session secrets for Wireshark/mitmproxy decrypt.
"use strict";
(function () {
  // bdll statically-links libcurl+openssl. Find SSL_read / SSL_write
  // by scanning for the known prologue, OR anchor via symbols if PDB.
  // Here: hook libcurl's internal `Curl_send` / `Curl_recv` wrappers
  // at the two offsets exported by pin_static_xref.py's sibling scan.
  const exe = Process.findModuleByName("EasyAntiCheat_EOS.exe");
  const SEND_RVA = 0x00000;  // not implemented: RVA from pin_static_xref sibling table
  const RECV_RVA = 0x00000;  // not implemented: RVA from pin_static_xref sibling table
  Interceptor.attach(exe.base.add(SEND_RVA), {
    onEnter() {
      const buf = this.context.esp.add(8).readPointer();
      const len = this.context.esp.add(0xc).readU32();
      send({tag:"tls.send", bytes: buf.readByteArray(Math.min(len, 4096))});
    }
  });
  Interceptor.attach(exe.base.add(RECV_RVA), {
    onLeave(ret) {
      // Capture after decryption — buffer in the arg pointer.
      send({tag:"tls.recv", retval: ret.toInt32()});
    }
  });
})();
```
Pairs with a `scripts/` runner that launches mitmproxy with the pin bypass
already shipped in `dynamic_capture/G026_mitmproxy_pinbypass.ps1`.

═══════════════════════════════════════════════════════════════════════
## 6. Cross-cutting prerequisites + limitations
═══════════════════════════════════════════════════════════════════════

Prereqs common to every Frida hook above:
- Admin shell (SeDebugPrivilege for attach; SeSecurityPrivilege for ETW
  parallels in `dynamic_capture/`).
- Frida 17.26.4 + frida-tools (standardised across this tree per
  `dynamic_capture/G020_README.md`).
- Python matching target bitness — x86 Python for the svc.exe hooks
  (1.2, 5.1, 5.4), x64 Python for Fortnite/bdll hooks.
- The target binary must be loaded — for Fortnite that means EOS
  Launcher → Fortnite → match-entry; for svc, the Epic launcher runs
  it as a service.

Prereqs common to every Unicorn harness above:
- `pip install unicorn capstone pefile`.
- The three EAC binaries present at the tree root:
  `EasyAntiCheat_EOS.exe`, `EasyAntiCheat_EOS.dll`, `EasyAntiCheat_EOS.sys`.
- For replay-based probes (§2.3): their state blobs under `extract/`
  must already be present from a prior VMPLift capture.

Limitations common to all Unicorn work in this tree:
- No MSR / `rdtsc` / `cpuid` / VMX modelling — EAC paths that key off
  hardware state silently diverge.
- Stack and heap are pointer-chain-filled, not real — any pointer-table
  walk emulates against synthetic data.
- Driver emulation treats `ntoskrnl.exe` as a map of zeros; any direct
  Nt*/Zw* / IoXxx call behaves as a no-op returning 0. For paths that
  gate on NTSTATUS, results are therefore unreliable.
- Max-insn caps (100 K .. 2 M depending on stage) guarantee incomplete
  traces on deeply virtualised dispatchers.

Limitations common to all Frida work against protected Fortnite:
- The EAC kernel driver's `ObRegisterCallbacks` strips
  `PROCESS_VM_READ/WRITE` from cross-PID handles once it arms. Frida
  attach after that point fails. Only early-inject (`frida -f ... --no-pause`)
  survives.
- PP(L) escalation on some channels can stop even early inject. In
  that case the sandbox-VM-without-driver path (1.1, 1.2) is the only
  option, at the cost of losing whatever behaviour depends on the
  driver being live.
