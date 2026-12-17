#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <intrin.h>   /* __readgsqword: PEB.ImageBaseAddress */
#include <stdint.h>

#include "pack_info.h"
#include "markers.h"
#include "pe_loader.h"
#include "stub_hooks.h"
#include "key_scatter.h"
#include "crypto.h"
#include "failclosed.h"    /* lethe_fail_closed / lethe_fail_closed_dll */
#include "daedalus_vm.h"   /* daedalus_x64_callout: unwind-table anchor */

#ifdef DVM_ROLLING
#include <intrin.h>            /* __fastfail                                     */
#include "daedalus_rolling.h"  /* dvm_rolling_selftest (fail-fast at init)       */

/* Recompute the pinned rolling primitive vectors (v1, and v2 under
 * DVM_ROLLING_V2) once at stub init. A nonzero result means the C codec drifted
 * from the pack-time Python oracle, so decoding would silently mis-key: brick
 * the run immediately rather than run corrupt bytecode. */
static __forceinline void lethe_rolling_selftest_or_die(void)
{
    if (dvm_rolling_selftest() != 0)
        __fastfail(FAST_FAIL_FATAL_APP_EXIT);
}
#endif

/*
 * The PackInfo sentinel that the builder scans for by magic bytes.
 * Placed in .data (writable, initialized) so find_packinfo_rva() finds
 * it among writable sections. The builder overwrites the full 192 bytes
 * after locating the magic. volatile prevents the compiler from eliding
 * or reordering accesses.
 */
volatile PackInfo g_packinfo = {
    { 'L','E','T','H','E','0','1','\0' },
    LETHE_FORMAT_VERSION
    /* remaining fields zero-initialized */
};

typedef uint32_t (__cdecl *ExeEntry_t)(void);
typedef BOOL  (WINAPI  *DllMain_t)(HINSTANCE, DWORD, LPVOID);

static volatile int       s_unpacked = 0;
/* The entry point itself is in pe_loader's read-only state page (red-team
 * RR-13); this flag only says whether one was recorded. */
static volatile int       s_has_oep  = 0;
static volatile uint32_t  s_pdata_rva   = 0;
static volatile uint32_t  s_pdata_count = 0;
static PRUNTIME_FUNCTION  s_stub_pdata  = NULL;

extern IMAGE_DOS_HEADER __ImageBase;

/* Register the grafted runtime's own unwind table.
 *
 * The packer grafts this stub's sections (including .pdata, renamed .lpdata)
 * behind the original image but publishes no exception directory: the
 * original table is registered at runtime by pe_loader. Without this, no stub
 * frame is unwindable in a packed image, so an exception raised by a native
 * callee of a virtualized function (daedalus_x64_callout) or inside the VM could
 * not propagate to the program's handlers. Grafting moves every stub RVA by one
 * constant, so the table's RVAs are exact relative to this code's own
 * RIP-relative __ImageBase. The table is identified by the entry that begins at
 * daedalus_x64_callout. Absent (an unpacked stub) or unmatched: nothing to do. */
static void stub_register_runtime_unwind(const uint8_t *module)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)module;
    const IMAGE_NT_HEADERS64 *nt;
    const IMAGE_SECTION_HEADER *section;
    DWORD64 stub_base = (DWORD64)(uintptr_t)&__ImageBase;
    DWORD anchor;
    WORD i;

    if (s_stub_pdata || stub_base == (DWORD64)(uintptr_t)module)
        return;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return;
    nt = (const IMAGE_NT_HEADERS64 *)(const void *)(module + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return;
    anchor = (DWORD)((DWORD64)(uintptr_t)&daedalus_x64_callout - stub_base);
    section = IMAGE_FIRST_SECTION(nt);
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++, section++) {
        const RUNTIME_FUNCTION *table;
        DWORD count, j;
        /* The grafted .pdata's output name is drawn per pack; the builder
         * patches the same 8 bytes into the header and g_lethe_markers. */
        {
            DWORD k;
            for (k = 0; k < 8 && section->Name[k] ==
                     g_lethe_markers.unwind_section_name[k]; ++k) {}
            if (k < 8)
                continue;
        }
        count = section->Misc.VirtualSize / (DWORD)sizeof(RUNTIME_FUNCTION);
        if (count == 0)
            continue;
        table = (const RUNTIME_FUNCTION *)(const void *)
                (module + section->VirtualAddress);
        for (j = 0; j < count; j++)
            if (table[j].BeginAddress == anchor)
                break;
        if (j == count)
            continue;
        if (RtlAddFunctionTable((PRUNTIME_FUNCTION)table, count, stub_base))
            s_stub_pdata = (PRUNTIME_FUNCTION)table;
        return;
    }
}

/* Builder/runtime capability handshake. Packed DLLs require an outer import
 * table plus pre-decrypt IAT capture; refusing older stubs prevents silently
 * falling back to LoadLibrary while Windows holds the loader lock. */
__declspec(dllexport) const char lethe_dll_preload_abi[] = "1";

__declspec(noinline) static int stash_oep(void *raw, void *image_base,
                                          uint32_t image_size)
{
    s_has_oep = 0;
    if (pe_loader_seal_entry(raw, image_base, image_size) != 0)
        return 1;
    s_has_oep = raw != NULL;
    return 0;
}

__declspec(noinline) static uint32_t invoke_exe_oep(void)
{
    volatile ExeEntry_t fn = (ExeEntry_t)pe_loader_sealed_entry();
    if (fn && (GetCurrentProcessId() | 1) != 0)
        return fn();
    return 1;
}

__declspec(noinline) static BOOL invoke_dll_oep(HINSTANCE h, DWORD r,
                                                LPVOID res)
{
    volatile DllMain_t fn = (DllMain_t)pe_loader_sealed_entry();
    if (fn && (GetCurrentProcessId() | 1) != 0)
        return fn(h, r, res);
    return FALSE;
}

static void release_dll_runtime(HINSTANCE hInst, DWORD reason, LPVOID reserved)
{
    pe_loader_tls_dll_detach(reason, reserved);
    memguard_shutdown();
    daedalus_x64_fault_shutdown();
    if (s_pdata_rva && s_pdata_count) {
        RtlDeleteFunctionTable(
            (PRUNTIME_FUNCTION)((uint8_t *)hInst + s_pdata_rva));
    }
    if (s_stub_pdata) {
        RtlDeleteFunctionTable(s_stub_pdata);
        s_stub_pdata = NULL;
    }
    key_scatter_destroy();
    s_unpacked = 0;
    (void)pe_loader_seal_entry(NULL, NULL, 0);
    s_has_oep = 0;
    s_pdata_rva = 0;
    s_pdata_count = 0;
}

/* A detection must not look like success to a launcher, CI job or user
 * (red-team RR-52), and must not run the protected program's own DLL detach or
 * TLS callbacks on the way out. ExitProcess() does both, so every EXE
 * detection goes through lethe_fail_closed(): one thread tears the process down
 * (wipe, report, memory-guard shutdown, terminate with LETHE_EXIT_DETECTED)
 * while any other detector parks. */
__declspec(noreturn) static void exit_detected(const char *source)
{
    lethe_fail_closed(source, LETHE_FC_NORMAL);
}

/* A loader failure with no detection attached exits 1, or with the status
 * the Windows loader reports for the same input when an import could not be
 * bound (0xC0000135 for a missing DLL, red-team R3-FUZZ-11). But a memory
 * guard or another detector can be ending the process on its own thread at
 * that exact moment (the guard's failure is often *why* the unpack failed),
 * and ExitProcess would then race it for the exit code. Wait for that
 * termination instead -- never return -- so a detection is never reported as a
 * plain loader error. */
__declspec(noreturn) static void exit_loader_failure(void)
{
    uint32_t status = pe_loader_failure_status();
    lethe_await_fail_closed_termination();
    ExitProcess(status ? status : 1u);
}

__declspec(noinline)
void __cdecl StubExeEntryImpl(void)
{
    /* PEB.ImageBaseAddress, read without an IAT call: the image measurement
       below must come before anything that calls through the IAT. */
    void *base = *(void *const *)((const uint8_t *)__readgsqword(0x60) + 0x10);
    int antidebug_on = (g_packinfo.flags & LETHE_FLAG_ANTIDEBUG) != 0;

    /* Code-hash key binding: measure the mapped image first (RR-8). */
    if (pe_loader_measure(base, &g_packinfo) != 0)
        ExitProcess(1);
    /* Right after the measurement (it calls through the IAT) and before any
     * detector can fire: the fail-closed path then makes no loader call. */
    lethe_fail_closed_init();

#ifdef DVM_ROLLING
    lethe_rolling_selftest_or_die();
#endif

    if (antidebug_on) {
        if (antidbg_check_extended(base, g_packinfo.stub_text_rva,
                                   g_packinfo.stub_text_size))
            exit_detected("anti-debug at start-up");
    }

    stub_register_runtime_unwind((const uint8_t *)base);
    void *oep_tmp = NULL;
    uint32_t image_size;
    if (pe_loader_run(base, &g_packinfo, &oep_tmp) != 0) {
        /* A loader-side tripwire fails the load like any other error. */
        if (antidebug_on && antidbg_detection_fired())
            exit_detected("anti-debug during unpack");
        exit_loader_failure();
    }

    s_pdata_rva   = g_packinfo.pdata_rva;
    s_pdata_count = g_packinfo.pdata_count;
    image_size    = g_packinfo.original_size_of_image;
    {
        volatile uint8_t *p = (volatile uint8_t *)&g_packinfo;
        int j; for (j = 0; j < (int)sizeof(g_packinfo); j++) p[j] = 0;
    }
    if (stash_oep(oep_tmp, base, image_size) != 0)
        exit_loader_failure();

    /* Tripwire: scattered RDTSC timing check before OEP transfer */
    if (antidebug_on && antidbg_tripwire_rdtsc())
        exit_detected("anti-debug before the entry point");

    {
        uint32_t rc = invoke_exe_oep();
        /* The program returned an exit code of its own; a detector that is
         * ending the process instead must keep its 13. */
        lethe_await_fail_closed_termination();
        ExitProcess(rc);
    }
}

__declspec(noinline)
BOOL WINAPI StubDllMainImpl(HINSTANCE hInst, DWORD reason, LPVOID reserved)
{
    /* hInst IS the correct base address of the loaded DLL. */
    void *base = (void *)hInst;

    if (reason == DLL_PROCESS_ATTACH) {
        int antidebug_on = (g_packinfo.flags & LETHE_FLAG_ANTIDEBUG) != 0;

        /* Code-hash key binding: measure the mapped image first (RR-8). */
        if (pe_loader_measure(base, &g_packinfo) != 0)
            return FALSE;

#ifdef DVM_ROLLING
        lethe_rolling_selftest_or_die();
#endif

        if (antidebug_on) {
            if (antidbg_check_extended(base, g_packinfo.stub_text_rva,
                                       g_packinfo.stub_text_size)) {
                /* Same wipe + report as the EXE path, but the host process
                 * must survive: lethe_fail_closed_dll() returns so the load
                 * can be refused. */
                (void)lethe_fail_closed_dll("anti-debug at start-up");
                return FALSE;
            }
        }

        stub_register_runtime_unwind((const uint8_t *)base);
        void *oep_tmp = NULL;
        uint32_t image_size;
        if (pe_loader_run(base, &g_packinfo, &oep_tmp) != 0) {
            if (antidebug_on && antidbg_detection_fired())
                (void)lethe_fail_closed_dll("anti-debug during unpack");
            return FALSE;
        }

        s_pdata_rva   = g_packinfo.pdata_rva;
        s_pdata_count = g_packinfo.pdata_count;
        image_size    = g_packinfo.original_size_of_image;
        {
            volatile uint8_t *p = (volatile uint8_t *)&g_packinfo;
            int j; for (j = 0; j < (int)sizeof(g_packinfo); j++) p[j] = 0;
        }
        s_unpacked = 1;
        if (stash_oep(oep_tmp, base, image_size) != 0) {
            /* Returning FALSE makes the Windows loader immediately send the
             * outer entry point PROCESS_DETACH, which owns rollback. */
            return FALSE;
        }

        /* Tripwire: scattered RDTSC timing check before OEP transfer */
        if (antidebug_on && antidbg_tripwire_rdtsc()) {
            (void)lethe_fail_closed_dll("anti-debug before the entry point");
            return FALSE;
        }

        if (!s_has_oep)
            return TRUE;   /* no DllMain (entry point 0) — load succeeds */
        if (!invoke_dll_oep(hInst, reason, reserved)) {
            /* Keep state live: Windows immediately calls this outer entry
             * point with PROCESS_DETACH after a rejected PROCESS_ATTACH. */
            return FALSE;
        }
        return TRUE;
    }

    if (reason == DLL_PROCESS_DETACH && s_unpacked) {
        BOOL result = TRUE;
        if (s_has_oep)
            result = invoke_dll_oep(hInst, reason, reserved);
        /* Native detach order is DllMain, then TLS callbacks. Dispatch while
         * protected code and its function table are still live. */
        release_dll_runtime(hInst, reason, reserved);
        return result;
    }

    if (reason == DLL_THREAD_ATTACH && s_unpacked) {
        /* The OS TLS anchor initialized the thread and dispatched protected
         * TLS callbacks before entering StubDllMain. */
        if (s_has_oep)
            return invoke_dll_oep(hInst, reason, reserved);
        return TRUE;
    }

    if (reason == DLL_THREAD_DETACH && s_unpacked) {
        BOOL result = TRUE;
        if (s_has_oep)
            result = invoke_dll_oep(hInst, reason, reserved);
        pe_loader_tls_dll_detach(reason, reserved);
        return result;
    }

    return TRUE;
}
