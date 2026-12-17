/*
 * Lethe stub -- failclosed.h
 *
 * ONE fail-closed path for every runtime detector.
 *
 * Before this module each detector ended the process its own way:
 *
 *   tamper monitor  -> wipe, report, memguard_shutdown, TerminateProcess(13)
 *   startup anti-debug (stub_main.c exit_detected) -> ExitProcess(13)
 *   memory guard    -> TerminateProcess(13) with no wipe and no report
 *   anti-debug wipe_master_key -> wipe only, exit left to the caller
 *
 * Those disagreed on the exit code, on whether the key was destroyed before a
 * DLL detach / TLS callback could run, and on how many threads could run the
 * sequence at once. A detection that races another detector, or that runs
 * ExitProcess() (which first runs the program's own DLL detach and TLS
 * callbacks), can end the process with the wrong code or after protected code
 * has already resumed.
 *
 * lethe_fail_closed() is now the only place that sequence exists:
 *
 *   (1) first thread wins an atomic; every other thread parks, so exactly one
 *       thread runs steps 2-7 and the exit code cannot be replaced by a
 *       concurrent detector or by a lifted call that fails because step 2
 *       revoked the key it needed;
 *   (2) key_scatter_invalidate();
 *   (3) wipe g_packinfo.aes_key_enc and g_packinfo.kdf_salt;
 *   (4) lethe_report_detection(why, 1) -- one OutputDebugString line, so a
 *       detection is never mistaken for a normal exit;
 *   (5) memguard_shutdown() (skipped when the memory guard is the caller: it
 *       would re-enter its own teardown from inside the fault handler that is
 *       failing closed);
 *   (6) NtTerminateProcess, then TerminateProcess, then __fastfail -- the
 *       first two can be blocked by a hook, __fastfail cannot;
 *   (7) exit code LETHE_EXIT_DETECTED (13) at every layer.
 *
 * The key wipe is first so that even if a later step races a faulting thread
 * the secret is already gone before the process dies.
 *
 * Freestanding / no-CRT: Win32 (kernel32) + ntdll (resolved, not imported) +
 * MSVC intrinsics only.
 */
#ifndef LETHE_FAILCLOSED_H
#define LETHE_FAILCLOSED_H

#include <stdint.h>

#include "stub_hooks.h"   /* LETHE_EXIT_DETECTED */

#ifdef __cplusplus
extern "C" {
#endif

/* The caller's view of the teardown.
 *
 * LETHE_FC_NORMAL      a detector that observed the process from outside.
 * LETHE_FC_IN_MEMGUARD the memory guard itself is failing closed; step 5 is
 *                      skipped because its teardown would re-enter the guard
 *                      from the fault handler that called this.
 */
#define LETHE_FC_NORMAL       0u
#define LETHE_FC_IN_MEMGUARD  1u

/*
 * Destroy the scattered master key fragments and the PackInfo key material
 * (aes_key_enc + kdf_salt). Idempotent and safe from a fault handler: no
 * locks, no allocation, no CRT.
 *
 * Exposed because a detector sometimes has to destroy the key at the moment
 * it fires, before control returns to a caller that may not reach the shared
 * terminator: the anti-debug tripwires return a flag to their caller, and a
 * packed DLL merely fails its load. lethe_fail_closed() calls this first;
 * nothing else should carry its own copy of the wipe.
 */
void lethe_fail_closed_wipe(void);

/*
 * Destroy remaining key material, report, shut the memory guard down and
 * terminate with LETHE_EXIT_DETECTED. NEVER RETURNS.
 *
 * ``why`` names the cause on the debug channel and must be a string literal
 * (it is read, not copied). ``flags`` is LETHE_FC_*.
 *
 * The first thread here runs the sequence; every other terminating detector
 * parks inside this function until the process ends, so a second detector
 * cannot replace the exit code and cannot re-run the teardown. A packed DLL
 * refusing its load (lethe_fail_closed_dll) does not own the process and does
 * not block this: the termination takes the word over, because the host may
 * never die on its own.
 */
__declspec(noreturn) void lethe_fail_closed(const char *why, unsigned flags);

/*
 * DLL load failures. A packed DLL must not kill its host, so this performs the
 * same wipe and report as steps 2-4 above, shuts the memory guard down, and
 * RETURNS 1 for the caller to `return FALSE` from DllMain. It never parks and
 * never terminates.
 *
 * If another thread is already running lethe_fail_closed(), or another DLL
 * load failure is in progress, this returns 1 at once: the process is ending,
 * or the second load must simply fail too.
 */
int lethe_fail_closed_dll(const char *why);

/*
 * Nonzero once a terminating detector has entered lethe_fail_closed(). A DLL
 * load failure is NOT engagement: the host survives that. Read by
 * lethe_await_fail_closed_termination(), and available to a detector that must
 * not act on a process already dying.
 */
int lethe_fail_closed_engaged(void);

/*
 * Resolve ntdll!NtTerminateProcess ahead of time. Called once at the EXE
 * entry, before any detector is armed, so lethe_fail_closed() makes no loader
 * call when it fires: the memory guard reaches it from its fault handler, where
 * a thread holding the loader's module-list lock would deadlock on
 * GetModuleHandleW and turn a detection into a hang. Idempotent.
 */
void lethe_fail_closed_init(void);

/*
 * Called by the Daedalus VM when a lifted call fails (daedalus_vm.c, builds
 * that define LETHE_TAMPER_VM_GATE). If a fail-closed termination is already
 * under way on another thread this does not return: the failure is the key
 * revocation that termination began with, so the thread waits for the process
 * to end with LETHE_EXIT_DETECTED instead of fast-failing first and replacing
 * the exit code. Otherwise it returns at once.
 *
 * This reads the SHARED flag, not the tamper monitor's: a memory-guard or
 * startup anti-debug detection must give the VM the same answer.
 */
void lethe_await_fail_closed_termination(void);

#ifdef __cplusplus
}
#endif

#endif /* LETHE_FAILCLOSED_H */
