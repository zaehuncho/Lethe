/*
 * Lethe stub -- failclosed.c
 *
 * The single fail-closed sequence. See failclosed.h for the contract and for
 * why routing every detector through it closes a whole class of bug.
 *
 * Ordering is the point, so it is spelled out here and nowhere else:
 *
 *   atomic -> wipe scattered key -> wipe PackInfo key -> report ->
 *   memguard shutdown -> terminate(13) -> fastfail
 *
 * Everything before the terminate is safe to run more than once and safe to
 * run from a thread that is inside a fault handler (no locks taken, no
 * allocation, no CRT, no loader calls).
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <intrin.h>
#include <stddef.h>
#include <stdint.h>

#include "failclosed.h"
#include "pack_info.h"
#include "stub_hooks.h"
#include "crypto.h"       /* orion_secure_wipe            */
#include "key_scatter.h"  /* key_scatter_invalidate       */

/* LF_IDLE -> LF_RUNNING by exactly one *terminating* detector. Nothing sets it
 * back: the process is over. LF_DLL is a packed DLL refusing its load; the host
 * survives, so that path clears it afterwards. A terminating detector may take
 * LF_DLL over (a load failure must never veto a real termination), and the DLL
 * path clears the word only if it still owns it. */
#define LF_IDLE     0
#define LF_RUNNING  1
#define LF_DLL      2

static volatile LONG g_lf_state = LF_IDLE;

/* The loader's persistent PackInfo sentinel (defined in stub_main.c). */
extern volatile PackInfo g_packinfo;

/* ntdll!NtTerminateProcess, resolved once. Calling it directly keeps a hook on
 * kernel32!TerminateProcess from turning a detection into a hang; __fastfail
 * behind it cannot be hooked at all. */
typedef LONG (NTAPI *NtTerminateProcessFn)(HANDLE, LONG);

static volatile PVOID g_lf_nt_terminate = NULL;

/* Park forever: another thread owns the sequence and is about to end the
 * process with LETHE_EXIT_DETECTED. Spinning would burn the CPU the owner
 * needs to finish; returning would let a second detector act on a dying
 * process. */
__declspec(noreturn) static void lf_park(void)
{
    for (;;) {
        Sleep(INFINITE);
    }
}

void lethe_fail_closed_wipe(void)
{
    key_scatter_invalidate();
    orion_secure_wipe((void *)(uintptr_t)g_packinfo.aes_key_enc,
                      sizeof(g_packinfo.aes_key_enc));
    orion_secure_wipe((void *)(uintptr_t)g_packinfo.kdf_salt,
                      sizeof(g_packinfo.kdf_salt));
}

static NtTerminateProcessFn lf_nt_terminate(void)
{
    PVOID fn = (PVOID)InterlockedCompareExchangePointer(
        (PVOID volatile *)&g_lf_nt_terminate, NULL, NULL);
    HMODULE ntdll;

    if (fn) {
        return (NtTerminateProcessFn)fn;
    }
    ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) {
        return NULL;
    }
    fn = (PVOID)GetProcAddress(ntdll, "NtTerminateProcess");
    if (fn) {
        InterlockedCompareExchangePointer((PVOID volatile *)&g_lf_nt_terminate,
                                          fn, NULL);
    }
    return (NtTerminateProcessFn)fn;
}

void lethe_fail_closed_init(void)
{
    (void)lf_nt_terminate();
}

int lethe_fail_closed_engaged(void)
{
    return InterlockedCompareExchange(&g_lf_state, LF_IDLE, LF_IDLE) == LF_RUNNING;
}

void lethe_await_fail_closed_termination(void)
{
    if (lethe_fail_closed_engaged()) {
        lf_park();
    }
}

__declspec(noreturn) void lethe_fail_closed(const char *why, unsigned flags)
{
    NtTerminateProcessFn nt_terminate;
    const char *source = why ? why : "fail-closed";
    int owned = 0;
    int took_over = 0;

    /* (1) Exactly one thread runs the sequence. A losing detector parks: it
     * must not wipe a second time, must not re-enter memguard teardown, and
     * must not have its own exit path (ExitProcess, __fastfail) replace the
     * detection's exit code. A DLL load failure in progress is TAKEN OVER:
     * that path returns to a host which may never die, and waiting for it
     * would hang this detector forever. */
    for (;;) {
        LONG prev = InterlockedCompareExchange(&g_lf_state, LF_RUNNING, LF_IDLE);
        if (prev == LF_IDLE) {
            owned = 1;
            break;
        }
        if (prev == LF_RUNNING) {
            break;   /* another terminating detector already owns it */
        }
        /* prev == LF_DLL: take over unless a terminator beat this thread to
         * it (LF_RUNNING) or the refusing load finished first (LF_IDLE). */
        prev = InterlockedCompareExchange(&g_lf_state, LF_RUNNING, LF_DLL);
        if (prev == LF_DLL) {
            owned = 1;
            took_over = 1;
            break;
        }
    }
    if (!owned) {
        lf_park();
    }

    /* (2)+(3) Key material first, so a thread that races us afterwards finds
     * nothing to lift. */
    lethe_fail_closed_wipe();

    /* (4) Say why, so a detection is never mistaken for a normal exit. */
    lethe_report_detection(source, 1);

    /* (5) Tear the memory guard down (wipes the per-page keys and the guarded
     * region). Skipped when the guard is the caller: mg_fail_closed() runs
     * inside the guard's own fault handler, and its teardown would re-enter
     * the state that is failing. Also skipped when this detector took over a
     * DLL load failure, which runs the same teardown on its own thread and is
     * not reentrant. The page keys are derivable only from the material step
     * (3) already destroyed. */
    if ((flags & LETHE_FC_IN_MEMGUARD) == 0u && !took_over) {
        memguard_shutdown();
    }

    /* (6) Deterministic termination, three layers. NtTerminateProcess runs
     * after the last user-mode instruction we control; TerminateProcess covers
     * an unresolvable ntdll; __fastfail cannot be intercepted and produces
     * 0xC0000409 only if the kernel refused both. */
    /* Resolved by lethe_fail_closed_init() at the EXE entry; read, never
     * resolved, here (no loader call from a fault handler). */
    nt_terminate = (NtTerminateProcessFn)InterlockedCompareExchangePointer(
        (PVOID volatile *)&g_lf_nt_terminate, NULL, NULL);
    if (nt_terminate) {
        (void)nt_terminate(GetCurrentProcess(), (LONG)LETHE_EXIT_DETECTED);
    }
    (void)TerminateProcess(GetCurrentProcess(), (UINT)LETHE_EXIT_DETECTED);
    __fastfail(FAST_FAIL_FATAL_APP_EXIT);
}

int lethe_fail_closed_dll(const char *why)
{
    const char *source = why ? why : "fail-closed";

    /* A host process must survive a refused load, so this path never parks and
     * never terminates. If a terminating detection already owns the process,
     * or another load failure is in progress, just fail the load. */
    if (InterlockedCompareExchange(&g_lf_state, LF_DLL, LF_IDLE) != LF_IDLE) {
        return 1;
    }

    lethe_fail_closed_wipe();
    lethe_report_detection(source, 0);
    memguard_shutdown();

    /* The host lives on: release the word so a later load reports again. Clear
     * it only if this load failure still owns it -- a terminating detector may
     * have taken the word over while the wipe ran, and resetting that would
     * let a second detector race the termination. */
    (void)InterlockedCompareExchange(&g_lf_state, LF_IDLE, LF_DLL);
    return 1;
}
