/*
 * eac_service_emu.c
 *
 * Minimum-viable service-side emulator for EAC EOS. Stands up:
 *   - Pipe server on \\.\pipe\EasyAntiCheat_EOS (EACP frame protocol
 *     model from docs/56 + handshake: HELLO/WELCOME/AUTH/AUTH_OK/CONFIG)
 *   - Named events in Global\ namespace (Driver/Game/Module) — manual-reset
 *   - Shared memory mapping Global\EasyAntiCheat_EOSBin (96 MiB)
 *   - 30 ErrRpt_* registry values under HKLM\Software\EasyAntiCheat_EOS
 *     (11 top-level: ServiceState, GameState, LastInitTime,
 *      LastUnloadDuration, LastInitProductId, LastInitDeploymentId,
 *      LastInitSandboxId, LastInitBuildId, LastProductId,
 *      LastInitInfo1, LastInitInfo2;
 *      5 GameCrash*: CreateTime, ExitTime, ExitStatus, PID, ProductId;
 *      14 GameCrashInfo01..14).
 *   - TPM status stubs under HKLM\SYSTEM\CurrentControlSet\Services\EasyAntiCheat_EOS\Attestation
 *
 * Build (as Administrator, 64-bit):
 *   cl /O2 /DUNICODE /D_UNICODE eac_service_emu.c /Fe:EasyAntiCheat_EOS.exe \
 *      /link advapi32.lib kernel32.lib user32.lib
 *
 * Install as service (as Administrator):
 *   sc create EasyAntiCheat_EOS binPath= "<fullpath>\EasyAntiCheat_EOS.exe"
 *   sc start EasyAntiCheat_EOS
 *
 * Service-identity note: `EasyAntiCheat_EOS` is the user-mode service name
 * in the real product architecture. `EasyAntiCheat_EOSSys` is the
 * kernel-driver service name (transient, loaded via NtLoadDriver at game
 * launch — see docs/63 line 75). This is a user-mode WIN32_OWN_PROCESS
 * emulator, not a kernel driver, so it registers as `EasyAntiCheat_EOS`.
 *
 * Install CLI mode (matches real EasyAntiCheat_EOS_Setup.exe):
 *   EasyAntiCheat_EOS.exe install <productId>
 *   EasyAntiCheat_EOS.exe verify-installation <productId>
 *
 * This is on-host emulation only. Server-side gate (Epic / EAC backend)
 * will reject any session this creates — see docs/62_protocol_recreation.md
 * Part 13 for the hard limit.
 *
 * Reference sample (what this emulator models the surface of):
 *   - Nov pin: EasyAntiCheat_EOS.exe v1.5.9, PE TDS 2026-09-09, 1,041,336 B.
 *   - Dec pin (current real): EasyAntiCheat_EOS.exe v1.6.0, PE TDS 2026-11-23,
 *     1,043,896 B. The Dec drop adds two Linux/Proton telemetry metric keys
 *     (AntiCheat.Info.LinuxLaunchCompatInfo,
 *      AntiCheat.Info.LinuxPlatformRequirement). This emulator does not
 *     yet model the Linux-path telemetry; the pipe + shared-memory +
 *     ErrRpt_* surface is invariant across both pins. See
 *     docs/64_dec_2026_update_delta.md sections 8 + G for the full delta
 *     and STATUS.md section L.16 for the Linux-telemetry send-path trace
 *     follow-up.
 */

#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#define SERVICE_NAME       L"EasyAntiCheat_EOS"   /* user-mode service (see identity note at top) */
#define PIPE_NAME          L"\\\\.\\pipe\\EasyAntiCheat_EOS"
#define SM_NAME            L"Global\\EasyAntiCheat_EOSBin"
#define EV_DRIVER          L"Global\\EasyAntiCheat_EOSEventDriver"
#define EV_GAME            L"Global\\EasyAntiCheat_EOSEventGame"
#define EV_MODULE          L"Global\\EasyAntiCheat_EOSEventModule"

#define REG_ROOT           L"Software\\EasyAntiCheat_EOS"
#define REG_ATTEST         L"SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS\\Attestation"

/* 96 MiB: the real svc's CreateFileMappingW passes dwMaximumSizeLow=0x6000000
 * (corpus Stage 58/68, svc 0x00424412; docs 00 glossary / 10 architecture).
 * Earlier drafts used 64 KB, which contradicted the byte-verified size. */
#define SM_SIZE            0x6000000

static SERVICE_STATUS         g_status = { 0 };
static SERVICE_STATUS_HANDLE  g_status_handle = NULL;
static HANDLE                 g_stop_event = NULL;
static HANDLE                 g_sm_handle = NULL;
static LPVOID                 g_sm_view = NULL;
static HANDLE                 g_ev_driver = NULL;
static HANDLE                 g_ev_game = NULL;
static HANDLE                 g_ev_module = NULL;

/* -------------------------- registry helpers ----------------------------- */

/*
 * The real service EXE is a 32-bit PE32 (`0x14C`) and therefore writes under
 * the WOW64 32-bit view of HKLM — the actual on-disk key when the service
 * runs is HKLM\SOFTWARE\WOW6432Node\EasyAntiCheat_EOS. To match that
 * footprint from this 64-bit emulator we force the 32-bit view on every
 * open with `KEY_WOW64_32KEY`. Without this flag a 64-bit process writes
 * under HKLM\SOFTWARE\EasyAntiCheat_EOS, which does NOT match the real
 * service's registry footprint and will not be observed by a 32-bit
 * consumer walking its own view.
 */
#define REG_ACCESS_WOW32   (KEY_SET_VALUE | KEY_WOW64_32KEY)
#define REG_READ_WOW32     (KEY_QUERY_VALUE | KEY_WOW64_32KEY)

static LONG set_dword(HKEY root, const wchar_t* subkey, const wchar_t* name, DWORD val)
{
    HKEY h;
    LONG r = RegCreateKeyExW(root, subkey, 0, NULL, 0, REG_ACCESS_WOW32, NULL, &h, NULL);
    if (r != ERROR_SUCCESS) return r;
    r = RegSetValueExW(h, name, 0, REG_DWORD, (BYTE*)&val, sizeof(val));
    RegCloseKey(h);
    return r;
}

static LONG set_qword(HKEY root, const wchar_t* subkey, const wchar_t* name, uint64_t val)
{
    HKEY h;
    LONG r = RegCreateKeyExW(root, subkey, 0, NULL, 0, REG_ACCESS_WOW32, NULL, &h, NULL);
    if (r != ERROR_SUCCESS) return r;
    r = RegSetValueExW(h, name, 0, REG_QWORD, (BYTE*)&val, sizeof(val));
    RegCloseKey(h);
    return r;
}

static LONG set_str(HKEY root, const wchar_t* subkey, const wchar_t* name, const wchar_t* val)
{
    HKEY h;
    LONG r = RegCreateKeyExW(root, subkey, 0, NULL, 0, REG_ACCESS_WOW32, NULL, &h, NULL);
    if (r != ERROR_SUCCESS) return r;
    r = RegSetValueExW(h, name, 0, REG_SZ, (BYTE*)val,
                       (DWORD)((wcslen(val) + 1) * sizeof(wchar_t)));
    RegCloseKey(h);
    return r;
}

/* Verify that an expected value exists under the 32-bit view. Returns
 * ERROR_SUCCESS on hit, ERROR_FILE_NOT_FOUND on miss. */
static LONG probe_value(HKEY root, const wchar_t* subkey, const wchar_t* name)
{
    HKEY h;
    LONG r = RegOpenKeyExW(root, subkey, 0, REG_READ_WOW32, &h);
    if (r != ERROR_SUCCESS) return r;
    DWORD sz = 0;
    r = RegQueryValueExW(h, name, NULL, NULL, NULL, &sz);
    RegCloseKey(h);
    return r;
}

/* Write the 30 ErrRpt_* values (25 byte-confirmed + 5 inferred) + 2 TPM-attestation
 * status values. Returns the number of registry writes that failed; 0 means every
 * write succeeded. Callers (install, repair, service start-up) use the return
 * value so partial failures are not reported as success. */
static int seed_registry_baseline(void)
{
    int fail = 0;
    #define SB_DW(subkey, name, val)  do { if (set_dword(HKEY_LOCAL_MACHINE, (subkey), (name), (val)) != ERROR_SUCCESS) fail++; } while (0)
    #define SB_QW(subkey, name, val)  do { if (set_qword(HKEY_LOCAL_MACHINE, (subkey), (name), (val)) != ERROR_SUCCESS) fail++; } while (0)
    #define SB_SZ(subkey, name, val)  do { if (set_str  (HKEY_LOCAL_MACHINE, (subkey), (name), (val)) != ERROR_SUCCESS) fail++; } while (0)

    uint64_t now;
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    now = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;

    /* Session-state baseline */
    SB_DW(REG_ROOT, L"ErrRpt_ServiceState",       1);  /* 1=running */
    SB_DW(REG_ROOT, L"ErrRpt_GameState",          0);
    SB_QW(REG_ROOT, L"ErrRpt_LastInitTime",       now);
    SB_QW(REG_ROOT, L"ErrRpt_LastUnloadDuration", 0);

    /* Last-session identifiers — synthetic placeholders.
       The ProductId is the Fortnite anti-cheat product ID commonly reported
       in public EOS SDK traces; DeploymentId / SandboxId / BuildId are
       deliberate `"stub"` / `"0.0.0.0"` placeholders so a reader scanning
       the registry can see this is not a live installation baseline. */
    SB_SZ(REG_ROOT, L"ErrRpt_LastInitProductId",
              L"95e760e6a6a447c28dc50db3e78d060f");
    SB_SZ(REG_ROOT, L"ErrRpt_LastInitDeploymentId", L"stub");
    SB_SZ(REG_ROOT, L"ErrRpt_LastInitSandboxId",    L"stub");
    SB_SZ(REG_ROOT, L"ErrRpt_LastInitBuildId",      L"0.0.0.0");
    SB_SZ(REG_ROOT, L"ErrRpt_LastProductId",
              L"95e760e6a6a447c28dc50db3e78d060f");
    /* LastInitInfo1 / LastInitInfo2 — live protocol dossier identifies these
       as 64-bit values carrying the last driver kernel VA and the loaded
       image size (e.g. 0xFFFFF80674450000 + 0x02C57000). We write zero DWORDs
       as placeholders because the emulator does not load a kernel driver and
       so there is no VA to report. Readers should not treat these as a
       live-baseline snapshot. */
    SB_DW(REG_ROOT, L"ErrRpt_LastInitInfo1",       0);
    SB_DW(REG_ROOT, L"ErrRpt_LastInitInfo2",       0);

    /* Crash slots — all zero means "no prior crash" */
    SB_QW(REG_ROOT, L"ErrRpt_GameCrashCreateTime", 0);
    SB_QW(REG_ROOT, L"ErrRpt_GameCrashExitTime",   0);
    SB_DW(REG_ROOT, L"ErrRpt_GameCrashExitStatus", 0);
    SB_DW(REG_ROOT, L"ErrRpt_GameCrashPID",        0);
    SB_SZ(REG_ROOT, L"ErrRpt_GameCrashProductId",  L"");
    /* GameCrashInfo01..14 — 14 slot values.
       Byte-confirmed in the 8-binary string-scan: Info01 + Info07..14 (9 slots).
       INFERRED (not byte-confirmed): Info02..Info06 (5 slots). The gap between
       `01` and `07` is not backed by a direct string match in the shipped PEs
       as of the master dossier §4.5 audit. These are written anyway because a
       real EAC crash-info writer fills a contiguous range (slot number = crash
       frame index), and leaving them absent would be a visible drift the
       launcher could flag. If you need a strictly byte-faithful emulation,
       write only Info01 + Info07..14 and drop Info02..06. */
    for (int i = 1; i <= 14; i++) {
        wchar_t name[64];
        wsprintfW(name, L"ErrRpt_GameCrashInfo%02d", i);
        SB_DW(REG_ROOT, name, 0);
    }

    /* TPM attestation stubs.
       Live-reference value per docs/60 and protocol dossier Section B.7: the service
       writes `QuoteKeyStatus = 0x2` for a provisioned AIK (status enum, not a
       boolean). Prior emulator drafts wrote `1` with an "ok" comment which is
       wrong -- 1 is "key present but not yet quoted"; 2 is the
       "AIK provisioned + quote ready" state the launcher polls for. */
    SB_DW(REG_ATTEST, L"QuoteKeyStatus",     2);  /* 2 = provisioned AIK */
    SB_DW(REG_ATTEST, L"QuoteKeyStatusCode", 0);  /* 0 = no error */

    #undef SB_DW
    #undef SB_QW
    #undef SB_SZ
    return fail;
}

/* -------------------------- IPC primitives ------------------------------- */

/* Namespace prefix for the section + events. The real service lives in
   Session 0 LocalSystem and creates them in Global\; an unprivileged test
   run (e.g. `serve` from a normal shell) can set EAC_EMU_LOCAL_NS=1 to
   use Local\ names instead (and an owner-less SD, since a non-elevated
   creator cannot set owner LocalSystem -> ERROR_INVALID_OWNER 1307). */
static int emu_local_ns(void)
{
    static int cached = -1;
    if (cached < 0) {
        wchar_t buf[8];
        cached = (GetEnvironmentVariableW(L"EAC_EMU_LOCAL_NS", buf, 8) > 0) ? 1 : 0;
    }
    return cached;
}

static const wchar_t* ns_prefix(void)
{
    return emu_local_ns() ? L"Local\\" : L"Global\\";
}

/* Build the IPC SD used for the section, the events and the pipe. */
static int build_ipc_sd(PSECURITY_DESCRIPTOR* out_psd)
{
    static const wchar_t SDDL_FULL[] =
        L"O:SYG:SYD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0xC0100000;;;IU)(A;;0xC0100000;;;AC)";
    static const wchar_t SDDL_LOCAL[] =
        L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0xC0100000;;;IU)(A;;0xC0100000;;;AC)";
    const wchar_t* sddl = emu_local_ns() ? SDDL_LOCAL : SDDL_FULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, out_psd, NULL)) {
        fprintf(stderr, "ConvertStringSecurityDescriptor failed: %lu\n",
                GetLastError());
        return 0;
    }
    return 1;
}

static int create_ipc_objects(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, FALSE };
    PSECURITY_DESCRIPTOR psd = NULL;
    const wchar_t* ns = ns_prefix();
    wchar_t sm_name[64], ev_driver_name[64], ev_game_name[64], ev_module_name[64];
    swprintf(sm_name, 64, L"%lsEasyAntiCheat_EOSBin", ns);
    swprintf(ev_driver_name, 64, L"%lsEasyAntiCheat_EOSEventDriver", ns);
    swprintf(ev_game_name, 64, L"%lsEasyAntiCheat_EOSEventGame", ns);
    swprintf(ev_module_name, 64, L"%lsEasyAntiCheat_EOSEventModule", ns);
    /* DACL design:
         O:SY       owner = LocalSystem
         G:SY       group = LocalSystem
         D:         DACL
           (A;;GA;;;SY)                  LocalSystem    : GENERIC_ALL
           (A;;GA;;;BA)                  BUILTIN\Admins : GENERIC_ALL
           (A;;0xC0100000;;;IU)          Interactive    : GENERIC_READ|GENERIC_WRITE|SYNCHRONIZE
           (A;;0xC0100000;;;AC)          AppContainer   : GENERIC_READ|GENERIC_WRITE|SYNCHRONIZE
       The numeric mask is used because SDDL "GRGWSYNC"/"GRGWSY" is invalid:
       ConvertStringSecurityDescriptor fails 1336 ERROR_INVALID_ACL (generic
       tokens cannot be mixed with SY in the SDDL rights string).
       Do not grant Everyone GENERIC_ALL ("D:(A;;GA;;;WD)"): with the service
       running as SYSTEM any local user could open the shared memory and events
       and tamper with emulator state. The real EAC service grants the game
       process (interactive user) just enough rights to open and map/signal the
       objects; this DACL limits non-SYSTEM/non-admin access to the Interactive
       logon SID with explicit GR|GW|SYNC bits (no DELETE, no WRITE_DAC, no
       CHANGE_NOTIFY on the SACL). AppContainer is included so a sandboxed EAC
       agent (WIN32_OWN_PROCESS running as LocalService in low-integrity
       containers) can still connect. */
    if (!build_ipc_sd(&psd)) return 0;
    sa.lpSecurityDescriptor = psd;

    g_sm_handle = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa,
                                     PAGE_READWRITE, 0, SM_SIZE, sm_name);
    if (!g_sm_handle) {
        fprintf(stderr, "CreateFileMapping failed: %lu\n", GetLastError());
        LocalFree(psd);
        return 0;
    }
    /* Detect an already-existing named mapping and refuse to overwrite it.
       Without this check a second emu instance — or the real EAC service
       running concurrently — would have its shared-memory header silently
       zeroed by ZeroMemory below. */
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        fprintf(stderr,
                "CreateFileMapping: %ls already exists. "
                "Another EAC service (real or emulator) is running. Refusing to "
                "re-initialise shared memory.\n", sm_name);
        CloseHandle(g_sm_handle); g_sm_handle = NULL;
        LocalFree(psd);
        return 0;
    }
    g_sm_view = MapViewOfFile(g_sm_handle, FILE_MAP_ALL_ACCESS, 0, 0, SM_SIZE);
    if (!g_sm_view) {
        fprintf(stderr, "MapViewOfFile failed: %lu\n", GetLastError());
        CloseHandle(g_sm_handle); g_sm_handle = NULL;
        LocalFree(psd);
        return 0;
    }
    /* A freshly created pagefile-backed mapping is zero-initialised; only
       the modelled header words need writing (not a 96 MiB memset). */
    ZeroMemory(g_sm_view, 0x100);
    /* Header: magic 'EACS' (speculative — real magic is not byte-verified),
       version 1, both ring offsets, both ring sizes.
       Byte-verified gate on the real consumer (adll 0x18009beef):
         *(DWORD*)mapped ^ (low32(splitmix64((arg3<<41)|arg1)) * 0x88C94726)
           == 0x9B9BDCD5
       The seed is caller-supplied to adll's manual-map helper, so an
       emulator cannot precompute the first dword for a real adll; the
       'EACS' header below is the model value for this PoC's own client. */
    uint32_t* hdr = (uint32_t*)g_sm_view;
    hdr[0] = 'E' | ('A'<<8) | ('C'<<16) | ('S'<<24);
    hdr[1] = 1;        /* version */
    hdr[2] = 0x100;    /* agent_ring_offset */
    hdr[3] = 0x7000;   /* agent_ring_size */
    hdr[4] = 0x7100;   /* service_ring_offset */
    hdr[5] = 0x8F00;   /* service_ring_size */

    /* The real svc creates all three events manual-reset, initially
       unsignaled (corpus Stage 93: CreateEventW(edi, TRUE, FALSE, name)). */
    g_ev_driver = CreateEventW(&sa, TRUE, FALSE, ev_driver_name);
    g_ev_game   = CreateEventW(&sa, TRUE, FALSE, ev_game_name);
    g_ev_module = CreateEventW(&sa, TRUE, FALSE, ev_module_name);
    if (!g_ev_driver || !g_ev_game || !g_ev_module) {
        fprintf(stderr, "CreateEvent failed: %lu\n", GetLastError());
        LocalFree(psd);
        return 0;
    }
    /* Kernel copies the SD into each object at creation, so we can free the
       descriptor here without affecting the already-created handles. */
    LocalFree(psd);

    /* Shared-section-ready pulse: the real svc SetEvent()s the Driver event
       at 0x00424eff right after populating the section (Stage 78; it is the
       signal adll WaitForSingleObject()s on before mapping/reading). */
    SetEvent(g_ev_driver);
    return 1;
}

/* Worker-thread tracking ring.
   Bounded slot count keeps memory and handle usage predictable. 64 is an
   overprovision for a PoC; real EAC's pipe handler fan-out rarely exceeds
   a few. Slots are CAS-free because the pipe_server loop is the only
   writer and the shutdown path is the only reader. */
#define WORKER_SLOT_COUNT 64
static HANDLE   g_worker_slots[WORKER_SLOT_COUNT];
static SRWLOCK  g_worker_lock = SRWLOCK_INIT;

/* Try to insert `t` into a free slot. If every slot is busy, first sweep
   for completed workers (WaitForSingleObject(..., 0) == WAIT_OBJECT_0)
   and reclaim them, then retry. Returns 1 on insert, 0 on ring-full. */
static int track_worker(HANDLE t)
{
    AcquireSRWLockExclusive(&g_worker_lock);
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < WORKER_SLOT_COUNT; i++) {
            if (!g_worker_slots[i]) {
                g_worker_slots[i] = t;
                ReleaseSRWLockExclusive(&g_worker_lock);
                return 1;
            }
        }
        /* Full on first pass — reap completed slots and retry. */
        for (int i = 0; i < WORKER_SLOT_COUNT; i++) {
            if (g_worker_slots[i]
                && WaitForSingleObject(g_worker_slots[i], 0) == WAIT_OBJECT_0) {
                CloseHandle(g_worker_slots[i]);
                g_worker_slots[i] = NULL;
            }
        }
    }
    ReleaseSRWLockExclusive(&g_worker_lock);
    return 0;
}

/* Wait on every tracked worker. `budget_ms` is the hard per-slot budget;
   if a worker misses, we issue CancelSynchronousIo + wait a further
   `cancel_ms`, then give up and leak the handle (logged). Returns 1
   iff every slot exited cleanly, 0 if any were abandoned. */
static BOOL join_workers(DWORD budget_ms, DWORD cancel_ms)
{
    BOOL clean = TRUE;
    AcquireSRWLockExclusive(&g_worker_lock);
    for (int i = 0; i < WORKER_SLOT_COUNT; i++) {
        HANDLE w = g_worker_slots[i];
        if (!w) continue;
        DWORD r = WaitForSingleObject(w, budget_ms);
        if (r != WAIT_OBJECT_0) {
            CancelSynchronousIo(w);
            r = WaitForSingleObject(w, cancel_ms);
        }
        if (r == WAIT_OBJECT_0) {
            CloseHandle(w);
        } else {
            fprintf(stderr, "worker slot %d did not exit; handle leaked\n", i);
            clean = FALSE;
        }
        g_worker_slots[i] = NULL;
    }
    ReleaseSRWLockExclusive(&g_worker_lock);
    return clean;
}

static void destroy_ipc_objects(void)
{
    if (g_sm_view)   { UnmapViewOfFile(g_sm_view);     g_sm_view = NULL; }
    if (g_sm_handle) { CloseHandle(g_sm_handle);       g_sm_handle = NULL; }
    if (g_ev_driver) { CloseHandle(g_ev_driver);       g_ev_driver = NULL; }
    if (g_ev_game)   { CloseHandle(g_ev_game);         g_ev_game = NULL; }
    if (g_ev_module) { CloseHandle(g_ev_module);       g_ev_module = NULL; }
}

/* -------------------------- pipe server --------------------------------- */

/*
 * EOS pipe protocol — docs/56_pipe_protocol.md model, implemented in full.
 *
 * Scope note (docs/56 header): the current EAC-EOS build's primary IPC is
 * the driver DeviceIoControl surface (15 IOCTLs 0x22E007..0x22E06B); the
 * named-pipe frame grammar is the structural model from docs/56 and is
 * NOT byte-anchored to a current binary. This emulator implements the
 * model faithfully so a client that speaks it gets a real handshake
 * instead of the old blind echo.
 *
 * Wire frame (all little-endian):
 *   'EACP'      u32  magic (memory bytes 'E','A','C','P')
 *   opcode      u16
 *   flags       u16  (0x1 ENCRYPTED, 0x2 ACK_REQUIRED, 0x4 FRAGMENT)
 *   payloadLen  u32
 *   crc32       u32  CRC32C (Castagnoli) over the payload bytes
 *   payload     u8[payloadLen]
 *
 * Handshake (docs/56):
 *   agent  -> HELLO   { protocolVer u16, agentBuild char[32], processId u32,
 *                       bootCookie u64 }
 *   svc    -> WELCOME { sessionId u8[16], ephemeralKey u8[32], serverTime u64 }
 *   agent  -> AUTH    { sessionToken u8[...] }
 *   svc    -> AUTH_OK { capsBitmap u32 }   followed by
 *             CONFIG  { scan_intervals 5*u16 (module_s, window_s, hook_s,
 *                       integrity_s, input_s), enabled_modules u64,
 *                       frame_capture_period_s u16, env_check_period_s u16 }
 *
 * Opcode numbers rotate per build in the real product ("descriptions by
 * behavior", docs/56); the EAC_OP_* values below are this emulator's model
 * numbering, not byte-verified. REPORT_xxx and HEARTBEAT frames are logged;
 * ACK_REQUIRED frames get an empty same-opcode reply. BAIL closes the
 * connection. ENCRYPTED frames are refused: the AEAD mode is provisional
 * in docs/56 and no key schedule is byte-pinned (the WELCOME ephemeral key
 * is a model value); the documented handshake is plaintext until both
 * sides agree on a key.
 *
 * Legacy compatibility: a frame that does not start with the EACP magic
 * is treated as the pre-model echo probe { len, seq, opcode, flags } and
 * still answered with the old success envelope.
 */

#define EACP_MAGIC_U32          0x50434145u   /* memory bytes 'E','A','C','P' */
#define EACP_HDR_SIZE           16u           /* 4+2+2+4+4 */
#define EACP_MAX_PAYLOAD        0x8000u
#define EACP_FLAG_ENCRYPTED     0x0001u
#define EACP_FLAG_ACK_REQUIRED  0x0002u
#define EACP_FLAG_FRAGMENT      0x0004u

/* Model opcode numbers (behavior names from docs/56). */
enum {
    EAC_OP_HELLO                = 0x0001,
    EAC_OP_AUTH                 = 0x0002,
    EAC_OP_HEARTBEAT            = 0x0003,
    EAC_OP_REPORT_FLAG          = 0x0004,
    EAC_OP_REPORT_MODULE_LIST   = 0x0005,
    EAC_OP_REPORT_VAD           = 0x0006,
    EAC_OP_REPORT_DRIVERS       = 0x0007,
    EAC_OP_REPORT_CALLBACKS     = 0x0008,
    EAC_OP_REPORT_SCREENSHOT    = 0x0009,
    EAC_OP_REPORT_INPUT_STATS   = 0x000A,
    EAC_OP_REPORT_ENV_DRIFT     = 0x000B,
    EAC_OP_PIPE_LOG             = 0x000C,
    EAC_OP_BAIL                 = 0x000D,
    EAC_OP_WELCOME              = 0x0101,
    EAC_OP_AUTH_OK              = 0x0102,
    EAC_OP_AUTH_FAIL            = 0x0103,
    EAC_OP_CONFIG               = 0x0104,
    EAC_OP_RULES_UPDATE         = 0x0105,
    EAC_OP_REQUEST_SCAN         = 0x0106,
    EAC_OP_REQUEST_SCREENSHOT   = 0x0107,
    EAC_OP_KICK                 = 0x0108,
    EAC_OP_HARD_KILL            = 0x0109,
    EAC_OP_REMOTE_MODULE_LOAD   = 0x010A
};

#pragma pack(push, 1)
typedef struct {
    uint32_t magic;
    uint16_t opcode;
    uint16_t flags;
    uint32_t payload_len;
    uint32_t crc32;
} eac_eacp_hdr;
#pragma pack(pop)

/* Legacy model-less echo frame (kept for backward compatibility). */
typedef struct {
    uint32_t len;
    uint32_t seq;
    uint32_t opcode;
    uint32_t flags;
} eac_frame_hdr;

/* ---- CRC32C (Castagnoli) — the primitive byte-confirmed in a.dll
 * (0x1800f6d00) and the docs/56 crc32 field. Table built once. */
static uint32_t g_crc32c_table[256];
static int      g_crc32c_ready = 0;

static void crc32c_init(void)
{
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++)
            c = (c & 1u) ? (0x82F63B78u ^ (c >> 1)) : (c >> 1);
        g_crc32c_table[i] = c;
    }
    g_crc32c_ready = 1;
}

static uint32_t crc32c(const uint8_t* data, uint32_t len)
{
    uint32_t c = 0xFFFFFFFFu;
    if (!g_crc32c_ready) crc32c_init();
    for (uint32_t i = 0; i < len; i++)
        c = g_crc32c_table[(c ^ data[i]) & 0xFFu] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

/* ---- per-connection session state ------------------------------------ */
typedef struct {
    int      state;              /* 0 = expect HELLO, 1 = expect AUTH, 2 = up */
    uint8_t  session_id[16];
    uint8_t  ephemeral_key[32];
    uint32_t caps_bitmap;
    char     agent_build[33];
    uint32_t agent_pid;
} eac_session;

typedef BOOLEAN (WINAPI *rtl_gen_random_fn)(PVOID, ULONG);

static void emu_random_bytes(uint8_t* out, size_t n)
{
    static rtl_gen_random_fn gen = NULL;
    static LONG calls = 0;
    if (!gen) {
        HMODULE adv = GetModuleHandleW(L"advapi32.dll");
        if (adv)
            gen = (rtl_gen_random_fn)(void*)GetProcAddress(adv, "SystemFunction036");
    }
    if (gen && gen(out, (ULONG)n)) return;
    /* Fallback: xorshift over a time/pid-mixed seed (model value only). */
    {
        uint64_t x = GetTickCount64() ^ ((uint64_t)GetCurrentProcessId() << 32)
                   ^ (uint64_t)InterlockedIncrement(&calls) * 0x9E3779B97F4A7C15ULL;
        for (size_t i = 0; i < n; i++) {
            x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
            out[i] = (uint8_t)((x * 0x2545F4914F6CDD1DULL) >> 56);
        }
    }
}

static int pipe_send_frame(HANDLE pipe, uint16_t opcode, uint16_t flags,
                           const void* payload, uint32_t len)
{
    uint8_t buf[EACP_HDR_SIZE + EACP_MAX_PAYLOAD];
    if (len > EACP_MAX_PAYLOAD) return 0;
    eac_eacp_hdr h;
    h.magic       = EACP_MAGIC_U32;
    h.opcode      = opcode;
    h.flags       = flags;
    h.payload_len = len;
    h.crc32       = crc32c((const uint8_t*)payload, len);
    memcpy(buf, &h, EACP_HDR_SIZE);
    if (len) memcpy(buf + EACP_HDR_SIZE, payload, len);
    DWORD wrote = 0;
    if (!WriteFile(pipe, buf, EACP_HDR_SIZE + len, &wrote, NULL))
        return 0;
    return wrote == EACP_HDR_SIZE + len;
}

static int pipe_handle_eacp(HANDLE pipe, eac_session* s,
                            const eac_eacp_hdr* in, const uint8_t* payload)
{
    BOOL want_ack = (in->flags & EACP_FLAG_ACK_REQUIRED) != 0;

    switch (in->opcode) {
    case EAC_OP_HELLO: {
        uint16_t proto = 0;
        uint32_t pid = 0;
        uint64_t cookie = 0;
        char build[33];
        memset(build, 0, sizeof(build));
        if (in->payload_len >= 2)  memcpy(&proto, payload, 2);
        if (in->payload_len >= 34) memcpy(build, payload + 2, 32);
        if (in->payload_len >= 38) memcpy(&pid, payload + 34, 4);
        if (in->payload_len >= 46) memcpy(&cookie, payload + 38, 8);
        fprintf(stderr, "[pipe] HELLO proto=%u build=%s pid=%u cookie=0x%llx\n",
                (unsigned)proto, build, pid, (unsigned long long)cookie);
        memset(s, 0, sizeof(*s));
        s->state = 1;
        s->agent_pid = pid;
        memcpy(s->agent_build, build, sizeof(s->agent_build));
        emu_random_bytes(s->session_id, sizeof(s->session_id));
        emu_random_bytes(s->ephemeral_key, sizeof(s->ephemeral_key));
        /* WELCOME payload: sessionId[16] + ephemeralKey[32] + serverTime u64
           (FILETIME — the docs/56 model does not pin the epoch). */
        uint8_t w[56];
        memcpy(w, s->session_id, 16);
        memcpy(w + 16, s->ephemeral_key, 32);
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        memcpy(w + 48, &ft, 8);
        return pipe_send_frame(pipe, EAC_OP_WELCOME, 0, w, sizeof(w));
    }
    case EAC_OP_AUTH: {
        fprintf(stderr, "[pipe] AUTH token_len=%u\n", in->payload_len);
        s->caps_bitmap = 0x00000003u;   /* model caps bitmap */
        uint8_t ok[4];
        memcpy(ok, &s->caps_bitmap, 4);
        if (!pipe_send_frame(pipe, EAC_OP_AUTH_OK, 0, ok, 4)) return 0;
        /* CONFIG: 5*u16 scan intervals + u64 enabled_modules + 2*u16 periods */
        uint8_t cfg[22];
        uint16_t iv[5] = { 5, 1, 1, 3, 2 };   /* module, window, hook, integrity, input (s) */
        uint64_t enabled = 0x000000000000000FULL; /* model: modules 0..3 enabled */
        uint16_t fcp = 10, ecp = 30;
        memcpy(cfg, iv, 10);
        memcpy(cfg + 10, &enabled, 8);
        memcpy(cfg + 18, &fcp, 2);
        memcpy(cfg + 20, &ecp, 2);
        if (!pipe_send_frame(pipe, EAC_OP_CONFIG, 0, cfg, sizeof(cfg))) return 0;
        s->state = 2;
        return 1;
    }
    case EAC_OP_HEARTBEAT:
        fprintf(stderr, "[pipe] HEARTBEAT\n");
        return pipe_send_frame(pipe, EAC_OP_HEARTBEAT, 0, NULL, 0);
    case EAC_OP_BAIL:
        fprintf(stderr, "[pipe] BAIL — client closing session\n");
        return 0;
    case EAC_OP_REPORT_FLAG:
    case EAC_OP_REPORT_MODULE_LIST:
    case EAC_OP_REPORT_VAD:
    case EAC_OP_REPORT_DRIVERS:
    case EAC_OP_REPORT_CALLBACKS:
    case EAC_OP_REPORT_SCREENSHOT:
    case EAC_OP_REPORT_INPUT_STATS:
    case EAC_OP_REPORT_ENV_DRIFT:
    case EAC_OP_PIPE_LOG:
        fprintf(stderr, "[pipe] report opcode=0x%04x len=%u%s\n",
                in->opcode, in->payload_len, want_ack ? " (ack)" : "");
        if (want_ack)
            return pipe_send_frame(pipe, in->opcode, 0, NULL, 0);
        return 1;
    default:
        fprintf(stderr, "[pipe] unknown opcode=0x%04x len=%u\n",
                in->opcode, in->payload_len);
        if (want_ack)
            return pipe_send_frame(pipe, in->opcode, 0, NULL, 0);
        return 1;
    }
}

static DWORD WINAPI pipe_worker(LPVOID param)
{
    HANDLE pipe = (HANDLE)param;
    uint8_t buf[0x10000];
    eac_session sess;

    memset(&sess, 0, sizeof(sess));
    if (!g_crc32c_ready) crc32c_init();

    for (;;) {
        DWORD got = 0;
        if (!ReadFile(pipe, buf, sizeof(buf), &got, NULL) || got == 0)
            break;

        if (got >= EACP_HDR_SIZE) {
            eac_eacp_hdr in;
            memcpy(&in, buf, sizeof(in));
            if (in.magic == EACP_MAGIC_U32) {
                if (in.payload_len > EACP_MAX_PAYLOAD ||
                    in.payload_len > got - EACP_HDR_SIZE) {
                    fprintf(stderr, "[pipe] bad EACP length %u (msg %lu) — closing\n",
                            in.payload_len, (unsigned long)got);
                    break;
                }
                const uint8_t* payload = buf + EACP_HDR_SIZE;
                if (crc32c(payload, in.payload_len) != in.crc32) {
                    fprintf(stderr, "[pipe] CRC32C mismatch opcode=0x%04x len=%u — closing\n",
                            in.opcode, in.payload_len);
                    break;
                }
                if (in.flags & EACP_FLAG_ENCRYPTED) {
                    fprintf(stderr, "[pipe] ENCRYPTED frame opcode=0x%04x len=%u refused "
                            "(AEAD mode provisional per docs/56) — closing\n",
                            in.opcode, in.payload_len);
                    break;
                }
                if (!pipe_handle_eacp(pipe, &sess, &in, payload))
                    break;
                continue;
            }
        }

        /* Legacy probe: old fixed 16-byte {len,seq,opcode,flags} echo. */
        if (got >= sizeof(eac_frame_hdr)) {
            eac_frame_hdr* in = (eac_frame_hdr*)buf;
            eac_frame_hdr out;
            out.len    = 0;
            out.seq    = in->seq;
            out.opcode = in->opcode;
            out.flags  = 1;
            DWORD wrote = 0;
            if (!WriteFile(pipe, &out, sizeof(out), &wrote, NULL))
                break;
            continue;
        }
        break;
    }
    FlushFileBuffers(pipe);
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    return 0;
}

static DWORD WINAPI pipe_server(LPVOID unused)
{
    (void)unused;
    /* Pipe DACL: pass the same SDDL as the shared-memory + event DACL
       (LocalSystem + Admins full; Interactive + AC minimum bits) and add
       PIPE_REJECT_REMOTE_CLIENTS at CreateNamedPipeW below. A NULL
       SECURITY_ATTRIBUTES would give the default DACL (process token owner
       only), inconsistent with the other IPC objects. */
    PSECURITY_DESCRIPTOR pipe_psd = NULL;
    SECURITY_ATTRIBUTES  pipe_sa  = { sizeof(pipe_sa), NULL, FALSE };
    if (!build_ipc_sd(&pipe_psd)) return 1;
    pipe_sa.lpSecurityDescriptor = pipe_psd;

    while (WaitForSingleObject(g_stop_event, 0) != WAIT_OBJECT_0) {
        /* No FILE_FLAG_OVERLAPPED — the worker below issues blocking
           ReadFile/WriteFile with a NULL OVERLAPPED, which would otherwise
           fail with ERROR_INVALID_PARAMETER on the first I/O call and the
           worker would exit before echoing a single frame. */
        HANDLE pipe = CreateNamedPipeW(
            PIPE_NAME,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT
                | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            0x10000, 0x10000,
            0,
            &pipe_sa);
        if (pipe == INVALID_HANDLE_VALUE) {
            /* FILE_FLAG_FIRST_PIPE_INSTANCE on the first create; drop it on
               retries so subsequent instances can share the name. */
            if (GetLastError() == ERROR_ACCESS_DENIED) {
                pipe = CreateNamedPipeW(
                    PIPE_NAME, PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT
                        | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES, 0x10000, 0x10000, 0, &pipe_sa);
            }
            if (pipe == INVALID_HANDLE_VALUE) { Sleep(100); continue; }
        }
        if (!ConnectNamedPipe(pipe, NULL)
            && GetLastError() != ERROR_PIPE_CONNECTED) {
            CloseHandle(pipe);
            continue;
        }
        HANDLE t = CreateThread(NULL, 0, pipe_worker, pipe, 0, NULL);
        if (!t) {
            /* CreateThread failure path: disconnect and close the connected
               pipe explicitly. */
            fprintf(stderr, "worker CreateThread failed: %lu\n", GetLastError());
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
            Sleep(100);
            continue;
        }
        /* Track the worker-thread handle so shutdown can wait on it;
           otherwise teardown would destroy shared IPC objects while workers
           are still mid-ReadFile. g_worker_slots is a small ring; a full ring
           reclaims completed workers via WaitForSingleObject with a 0 timeout
           before taking an open slot. */
        if (!track_worker(t)) {
            /* Ring full and no workers finished yet — detach and close the
               handle (worst-case regression to pre-fix behaviour, but we
               log it). */
            fprintf(stderr, "worker ring exhausted; detaching thread handle\n");
            CloseHandle(t);
        }
    }
    LocalFree(pipe_psd);
    return 0;
}

/* -------------------------- service plumbing ---------------------------- */

static void WINAPI svc_ctrl(DWORD ctrl)
{
    switch (ctrl) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        g_status.dwCurrentState  = SERVICE_STOP_PENDING;
        g_status.dwControlsAccepted = 0;
        SetServiceStatus(g_status_handle, &g_status);
        SetEvent(g_stop_event);
        return;
    case SERVICE_CONTROL_INTERROGATE:
        SetServiceStatus(g_status_handle, &g_status);
        return;
    }
}

static void WINAPI svc_main(DWORD argc, LPWSTR* argv)
{
    (void)argc; (void)argv;

    HANDLE t = NULL;
    BOOL   dispatcher_exited = TRUE;   /* vacuous when start-up aborts before
                                           the thread is created */
    BOOL   all_workers_exited = TRUE;
    DWORD  exit_code = 0;

    g_status_handle = RegisterServiceCtrlHandlerW(SERVICE_NAME, svc_ctrl);
    if (!g_status_handle) return;

    g_status.dwServiceType   = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState  = SERVICE_START_PENDING;
    g_status.dwControlsAccepted = 0;
    SetServiceStatus(g_status_handle, &g_status);

    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_stop_event) { exit_code = GetLastError(); goto fail; }

    {
        int baseline_fails = seed_registry_baseline();
        if (baseline_fails > 0) {
            /* Partial baseline means a downstream reader will get stale or
               missing values. Refuse to come up. */
            fprintf(stderr, "svc_main: seed_registry_baseline reported %d "
                    "failed writes; refusing to start\n", baseline_fails);
            exit_code = ERROR_SERVICE_START_HANG;
            goto fail;
        }
    }
    if (!create_ipc_objects()) { exit_code = ERROR_SERVICE_START_HANG; goto fail; }

    t = CreateThread(NULL, 0, pipe_server, NULL, 0, NULL);
    if (!t) { exit_code = GetLastError(); goto fail; }
    dispatcher_exited = FALSE;         /* has the thread; must be joined */

    g_status.dwCurrentState       = SERVICE_RUNNING;
    g_status.dwControlsAccepted   = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    SetServiceStatus(g_status_handle, &g_status);

    WaitForSingleObject(g_stop_event, INFINITE);

    /*
     * Shutdown — the pipe_server thread is blocked in ConnectNamedPipe
     * because the pipe was created without FILE_FLAG_OVERLAPPED (see the
     * rationale above pipe_server where PIPE_WAIT + blocking worker is
     * deliberate). To wake it, open a throwaway client connection against
     * our own pipe name; ConnectNamedPipe returns, the loop condition
     * re-checks g_stop_event, sees it signalled, and the thread exits.
     * Then wait on the thread handle before closing it so the service
     * shutdown is actually synchronous.
     */
    {
        HANDLE wake = CreateFileW(PIPE_NAME,
                                  GENERIC_READ | GENERIC_WRITE,
                                  0, NULL, OPEN_EXISTING, 0, NULL);
        if (wake != INVALID_HANDLE_VALUE) {
            CloseHandle(wake);
        }
    }
    {
        DWORD joined = WaitForSingleObject(t, 5000);
        dispatcher_exited = (joined == WAIT_OBJECT_0);
        if (joined == WAIT_TIMEOUT) {
            /* Last-ditch: the thread refused to wind down inside the budget.
             * Cancel any pending synchronous I/O on it, then wait another
             * second before giving up and leaking the handle. */
            CancelSynchronousIo(t);
            DWORD joined2 = WaitForSingleObject(t, 1000);
            dispatcher_exited = (joined2 == WAIT_OBJECT_0);
        }
        CloseHandle(t);
        t = NULL;
    }

    /* Wait on every tracked worker thread too, so destroy_ipc_objects()
       below doesn't free shared-mem / events while a worker is still
       mid-ReadFile. Bounded 5s + 1s cancel/wait budget per slot. If any
       worker refuses to exit, report it via dwWin32ExitCode below. */
    all_workers_exited = join_workers(5000, 1000);

fail:
    if (t) CloseHandle(t);
    destroy_ipc_objects();
    if (g_stop_event) CloseHandle(g_stop_event);
    g_status.dwCurrentState  = SERVICE_STOPPED;
    g_status.dwWin32ExitCode = (dispatcher_exited && all_workers_exited && exit_code == 0)
                                ? 0
                                : (exit_code ? exit_code : ERROR_SERVICE_NOT_ACTIVE);
    SetServiceStatus(g_status_handle, &g_status);
}

/* -------------------------- CLI mode ------------------------------------- */

/*
 * Install writes the caller-supplied product id into ErrRpt_LastInitProductId
 * + ErrRpt_LastProductId, not the stub seed. Verify re-reads them and
 * confirms they match the id passed on the command line; a missing /
 * mismatched / unreadable id is a non-zero exit so a batch script can
 * actually tell success from failure.
 */

/* cli_install / cli_uninstall — SCOPE NOTE:
 *
 * The real EasyAntiCheat_EOS_Setup.exe performs a full two-service install:
 *   1. CreateServiceW("EasyAntiCheat_EOS")     — user-mode service (SERVICE_WIN32_OWN_PROCESS, LocalSystem)
 *   2. CreateServiceW("EasyAntiCheat_EOSSys")  — kernel driver   (SERVICE_KERNEL_DRIVER, DEMAND_START)
 * plus:
 *   3. Drop the signed EasyAntiCheat_EOS.sys into C:\Program Files (x86)\EasyAntiCheat_EOS\
 *   4. Drop the signed EasyAntiCheat_EOS.exe into the same directory
 *   5. Register the SCM descriptors, ImagePath, Type, Start, ErrorControl, LoadOrderGroup
 *   6. Seed the Attestation subkey tree (magic 0x1eac92f3, QuoteKeyStatus handling)
 *   7. Seed the HKLM\Software\EasyAntiCheat_EOS\ErrRpt_* skeleton (what we do here)
 *
 * This emulator implements ONLY step 7 (and partial step 6 via the TPM stubs
 * in seed_registry_baseline). It does NOT register SCM services, does NOT
 * drop driver/service binaries, does NOT configure LoadOrderGroup, does NOT
 * wire up Attestation magic beyond the QuoteKeyStatus/Code pair.
 *
 * Naming this `cli_install` matches the upstream setup-CLI verb table but
 * does not reproduce the upstream installation effect. Treat it as
 * "registry-skeleton seed for an already-present service shell," not as a
 * drop-in replacement for the real setup process.
 */
static int cli_install(const wchar_t* pid)
{
    int fails = seed_registry_baseline();
    if (fails > 0) {
        fwprintf(stderr, L"install failed: %d baseline write(s) returned non-success\n", fails);
        return 2;
    }
    if (pid && *pid) {
        LONG r1 = set_str(HKEY_LOCAL_MACHINE, REG_ROOT, L"ErrRpt_LastInitProductId", pid);
        LONG r2 = set_str(HKEY_LOCAL_MACHINE, REG_ROOT, L"ErrRpt_LastProductId",     pid);
        if (r1 != ERROR_SUCCESS || r2 != ERROR_SUCCESS) {
            fwprintf(stderr, L"install failed: productId write returned %ld / %ld\n", r1, r2);
            return 3;
        }
    }
    wprintf(L"install ok (registry skeleton only — see cli_install scope warning in source)\n");
    return 0;
}

static int cli_uninstall(const wchar_t* pid)
{
    (void)pid;
    /* Only removes the registry subtrees. Does NOT stop/delete any SCM
       service, does NOT remove any dropped binary — see cli_install
       scope warning. A real EAC uninstall also issues
       DeleteService("EasyAntiCheat_EOS") + DeleteService("EasyAntiCheat_EOSSys")
       and unlinks the dropped PEs under C:\Program Files (x86)\EasyAntiCheat_EOS\.

       Registry-view note: the set and probe_value helpers all use
       KEY_WOW64_32KEY (REG_ACCESS_WOW32 / REG_READ_WOW32) because the real
       service is 32-bit. RegDeleteTreeW does not accept a KEY_WOW64_32KEY
       flag directly -- open the view with RegOpenKeyExW first, then delete
       everything under the open handle. Calling RegDeleteTreeW on
       HKEY_LOCAL_MACHINE directly leaves the 32-bit subtree behind. */
    int err = 0;
    HKEY h;
    LONG r;
    r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, REG_ROOT, 0,
                      KEY_ALL_ACCESS | KEY_WOW64_32KEY, &h);
    if (r == ERROR_SUCCESS) {
        LONG d = RegDeleteTreeW(h, NULL);          /* empties the subkey */
        RegCloseKey(h);
        if (d == ERROR_SUCCESS) {
            RegDeleteKeyExW(HKEY_LOCAL_MACHINE, REG_ROOT,
                            KEY_WOW64_32KEY, 0);   /* then deletes it */
        } else {
            fwprintf(stderr, L"uninstall: RegDeleteTree(REG_ROOT) returned %ld\n", d);
            err++;
        }
    } else if (r != ERROR_FILE_NOT_FOUND) {
        fwprintf(stderr, L"uninstall: RegOpenKeyEx(REG_ROOT) returned %ld\n", r);
        err++;
    }
    r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, REG_ATTEST, 0,
                      KEY_ALL_ACCESS | KEY_WOW64_32KEY, &h);
    if (r == ERROR_SUCCESS) {
        LONG d = RegDeleteTreeW(h, NULL);
        RegCloseKey(h);
        if (d == ERROR_SUCCESS) {
            RegDeleteKeyExW(HKEY_LOCAL_MACHINE, REG_ATTEST,
                            KEY_WOW64_32KEY, 0);
        } else {
            fwprintf(stderr, L"uninstall: RegDeleteTree(REG_ATTEST) returned %ld\n", d);
            err++;
        }
    } else if (r != ERROR_FILE_NOT_FOUND) {
        fwprintf(stderr, L"uninstall: RegOpenKeyEx(REG_ATTEST) returned %ld\n", r);
        err++;
    }
    if (err) {
        fwprintf(stderr, L"uninstall: %d subtree(s) reported errors\n", err);
        return 7;
    }
    wprintf(L"uninstall ok (registry skeleton only — SCM services and dropped binaries are untouched)\n");
    return 0;
}

/* cli_repair — SCOPE NOTE:
 * This command *does not* validate or repair the installed SCM services,
 * driver image, service executable, Authenticode signature, TPM key
 * provisioning, or any run-time state. It re-seeds the ErrRpt_* / TPM
 * registry skeleton under the WOW6432Node view. Call this a "registry
 * reseed," not a full repair.
 *
 * Returns the number of registry writes that failed (0 = all written). */
static int cli_repair(void)
{
    int fails = seed_registry_baseline();
    if (fails > 0) {
        fwprintf(stderr, L"repair (reseed) failed: %d write(s) returned non-success\n", fails);
        return 6;
    }
    wprintf(L"repair ok (registry reseed only — SCM services, driver image, and TPM provisioning are not checked)\n");
    return 0;
}

/* cli_verify_and_install semantics.
 * The documented upstream verb runs verification first and only invokes
 * install when verification reports a missing or inconsistent state:
 *   1. cli_verify(pid) — real registry-state check (exit codes 4-8).
 *   2. If verify returns 0 → nothing to do; echo "already-installed ok".
 *   3. Otherwise → cli_install(pid) and report its exit code. */
static int cli_verify(const wchar_t* pid);  /* fwd-decl */
static int cli_verify_and_install(const wchar_t* pid)
{
    int v = cli_verify(pid);
    if (v == 0) {
        wprintf(L"verify-and-install: already installed (verify returned 0); no changes made\n");
        return 0;
    }
    wprintf(L"verify-and-install: verify returned %d; running install\n", v);
    return cli_install(pid);
}

static int cli_verify(const wchar_t* pid)
{
    /* 1. Baseline presence check — any one of the expected top-level values
     *    must exist. Picks the one most likely to survive a partial install. */
    if (probe_value(HKEY_LOCAL_MACHINE, REG_ROOT, L"ErrRpt_ServiceState") != ERROR_SUCCESS) {
        fwprintf(stderr, L"verify failed: ErrRpt_ServiceState missing (did install run?)\n");
        return 4;
    }

    /* 2. Product-id match — the value stored at install time must equal the
     *    id passed on the verify command line. Empty / NULL verify arg is
     *    treated as "any id is acceptable" and only the baseline check fires. */
    if (pid && *pid) {
        HKEY h;
        LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, REG_ROOT, 0, REG_READ_WOW32, &h);
        if (r != ERROR_SUCCESS) {
            fwprintf(stderr, L"verify failed: cannot open %ls (err=%ld)\n", REG_ROOT, r);
            return 5;
        }
        wchar_t stored[256];
        DWORD sz = sizeof(stored);
        DWORD type = 0;
        r = RegQueryValueExW(h, L"ErrRpt_LastInitProductId", NULL, &type, (BYTE*)stored, &sz);
        RegCloseKey(h);
        if (r != ERROR_SUCCESS || type != REG_SZ) {
            fwprintf(stderr, L"verify failed: ErrRpt_LastInitProductId read err=%ld type=%lu\n", r, (unsigned long)type);
            return 6;
        }
        if (wcscmp(stored, pid) != 0) {
            fwprintf(stderr, L"verify failed: productId mismatch — stored=%ls requested=%ls\n", stored, pid);
            return 7;
        }
    }

    /* 3. TPM attestation stub — must have been seeded under REG_ATTEST. */
    if (probe_value(HKEY_LOCAL_MACHINE, REG_ATTEST, L"QuoteKeyStatus") != ERROR_SUCCESS) {
        fwprintf(stderr, L"verify failed: TPM QuoteKeyStatus missing\n");
        return 8;
    }

    wprintf(L"verify ok\n");
    return 0;
}

static int cli_factory_reset(void) { cli_uninstall(L""); wprintf(L"qa-factory-reset ok\n"); return 0; }

static BOOL WINAPI serve_ctrl(DWORD type)
{
    (void)type;
    if (g_stop_event) SetEvent(g_stop_event);
    return TRUE;
}

/* Foreground pipe/section/event server — no SCM, no registry writes.
   Lets a test client exercise the EACP handshake directly:
     EasyAntiCheat_EOS.exe serve
   Ctrl+C (or killing the process) tears the objects down. */
static int cli_serve(void)
{
    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_stop_event) return 1;
    SetConsoleCtrlHandler(serve_ctrl, TRUE);
    if (!create_ipc_objects()) {
        CloseHandle(g_stop_event); g_stop_event = NULL;
        return 1;
    }
    HANDLE t = CreateThread(NULL, 0, pipe_server, NULL, 0, NULL);
    if (!t) {
        destroy_ipc_objects();
        CloseHandle(g_stop_event); g_stop_event = NULL;
        return 1;
    }
    wprintf(L"[serve] \\\\.\\pipe\\EasyAntiCheat_EOS up (Ctrl+C to stop)\n");
    fflush(stdout);
    WaitForSingleObject(g_stop_event, INFINITE);
    /* wake pipe_server out of ConnectNamedPipe, then join everything */
    {
        HANDLE wake = CreateFileW(PIPE_NAME, GENERIC_READ | GENERIC_WRITE,
                                  0, NULL, OPEN_EXISTING, 0, NULL);
        if (wake != INVALID_HANDLE_VALUE) CloseHandle(wake);
    }
    WaitForSingleObject(t, 5000);
    CloseHandle(t);
    join_workers(5000, 1000);
    destroy_ipc_objects();
    CloseHandle(g_stop_event); g_stop_event = NULL;
    return 0;
}

static int wmain(int argc, wchar_t** argv)
{
    if (argc < 2) {
        /* No args → run as service */
        SERVICE_TABLE_ENTRYW ste[] = {
            { (LPWSTR)SERVICE_NAME, svc_main },
            { NULL, NULL },
        };
        if (!StartServiceCtrlDispatcherW(ste)) {
            /* Not running under SCM — fail */
            return 1;
        }
        return 0;
    }

    if (!wcscmp(argv[1], L"install") && argc >= 3)              return cli_install(argv[2]);
    if (!wcscmp(argv[1], L"uninstall") && argc >= 3)            return cli_uninstall(argv[2]);
    if (!wcscmp(argv[1], L"repair"))                            return cli_repair();
    if (!wcscmp(argv[1], L"verify-and-install") && argc >= 3)   return cli_verify_and_install(argv[2]);
    if (!wcscmp(argv[1], L"verify-installation") && argc >= 3)  return cli_verify(argv[2]);
    if (!wcscmp(argv[1], L"qa-factory-reset"))                  return cli_factory_reset();
    if (!wcscmp(argv[1], L"serve"))                             return cli_serve();

    fwprintf(stderr, L"unknown command: %ls\n", argv[1]);
    return 2;
}
