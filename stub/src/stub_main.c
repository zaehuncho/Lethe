#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <stdint.h>

#include "pack_info.h"
#include "pe_loader.h"
#include "stub_hooks.h"
#include "key_scatter.h"
#include "crypto.h"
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
static volatile void     *s_oep      = NULL;
static volatile uintptr_t s_oep_key  = 0;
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
        if (section->Name[0] != '.' || section->Name[1] != 'l' ||
            section->Name[2] != 'p' || section->Name[3] != 'd')
            continue;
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

__declspec(noinline) static int stash_oep(void *raw)
{
    volatile uintptr_t k = 0;
    if (!raw) {
        s_oep = NULL;
        s_oep_key = 0;
        s_has_oep = 0;
        return 0;
    }
    if (crypto_csprng((void *)&k, sizeof(k)) != 0 || k == 0) {
        s_oep = NULL;
        s_oep_key = 0;
        s_has_oep = 0;
        return 1;
    }
    s_oep_key = k;
    s_oep = (void *)((uintptr_t)raw ^ k);
    s_has_oep = 1;
    return 0;
}

__declspec(noinline) static uint32_t invoke_exe_oep(void)
{
    volatile uintptr_t addr = (uintptr_t)s_oep ^ s_oep_key;
    volatile ExeEntry_t fn = (ExeEntry_t)(void *)addr;
    if ((GetCurrentProcessId() | 1) != 0)
        return fn();
    return 1;
}

__declspec(noinline) static BOOL invoke_dll_oep(HINSTANCE h, DWORD r,
                                                LPVOID res)
{
    volatile uintptr_t addr = (uintptr_t)s_oep ^ s_oep_key;
    volatile DllMain_t fn = (DllMain_t)(void *)addr;
    if ((GetCurrentProcessId() | 1) != 0)
        return fn(h, r, res);
    return FALSE;
}

static void release_dll_runtime(HINSTANCE hInst, DWORD reason, LPVOID reserved)
{
    pe_loader_tls_dll_detach(reason, reserved);
    memguard_shutdown();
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
    s_oep = NULL;
    s_oep_key = 0;
    s_has_oep = 0;
    s_pdata_rva = 0;
    s_pdata_count = 0;
}

__declspec(noinline)
void __cdecl StubExeEntryImpl(void)
{
    void *base = (void *)GetModuleHandleW(NULL);
    int antidebug_on = (g_packinfo.flags & LETHE_FLAG_ANTIDEBUG) != 0;

#ifdef DVM_ROLLING
    lethe_rolling_selftest_or_die();
#endif

    if (antidebug_on) {
        if (antidbg_check_extended(base, g_packinfo.stub_text_rva,
                                   g_packinfo.stub_text_size))
            ExitProcess(0);
    }

    stub_register_runtime_unwind((const uint8_t *)base);
    void *oep_tmp = NULL;
    if (pe_loader_run(base, &g_packinfo, &oep_tmp) != 0)
        ExitProcess(1);

    s_pdata_rva   = g_packinfo.pdata_rva;
    s_pdata_count = g_packinfo.pdata_count;
    {
        volatile uint8_t *p = (volatile uint8_t *)&g_packinfo;
        int j; for (j = 0; j < (int)sizeof(g_packinfo); j++) p[j] = 0;
    }
    if (stash_oep(oep_tmp) != 0)
        ExitProcess(1);

    /* Tripwire: scattered RDTSC timing check before OEP transfer */
    if (antidebug_on && antidbg_tripwire_rdtsc())
        ExitProcess(0);

    ExitProcess(invoke_exe_oep());
}

__declspec(noinline)
BOOL WINAPI StubDllMainImpl(HINSTANCE hInst, DWORD reason, LPVOID reserved)
{
    /* hInst IS the correct base address of the loaded DLL. */
    void *base = (void *)hInst;

    if (reason == DLL_PROCESS_ATTACH) {
        int antidebug_on = (g_packinfo.flags & LETHE_FLAG_ANTIDEBUG) != 0;

#ifdef DVM_ROLLING
        lethe_rolling_selftest_or_die();
#endif

        if (antidebug_on) {
            if (antidbg_check_extended(base, g_packinfo.stub_text_rva,
                                       g_packinfo.stub_text_size))
                return FALSE;   /* fail the load, don't kill the host */
        }

        stub_register_runtime_unwind((const uint8_t *)base);
        void *oep_tmp = NULL;
        if (pe_loader_run(base, &g_packinfo, &oep_tmp) != 0)
            return FALSE;

        s_pdata_rva   = g_packinfo.pdata_rva;
        s_pdata_count = g_packinfo.pdata_count;
        {
            volatile uint8_t *p = (volatile uint8_t *)&g_packinfo;
            int j; for (j = 0; j < (int)sizeof(g_packinfo); j++) p[j] = 0;
        }
        s_unpacked = 1;
        if (stash_oep(oep_tmp) != 0) {
            /* Returning FALSE makes the Windows loader immediately send the
             * outer entry point PROCESS_DETACH, which owns rollback. */
            return FALSE;
        }

        /* Tripwire: scattered RDTSC timing check before OEP transfer */
        if (antidebug_on && antidbg_tripwire_rdtsc())
            return FALSE;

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
