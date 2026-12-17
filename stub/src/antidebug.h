/*
 * Lethe stub -- antidebug.h
 *
 * Module-local anti-debug declarations that are not part of the frozen
 * loader<->module boundary in stub_hooks.h. The VM runtime consumes this
 * interface; the loader continues to use the frozen hooks.
 *
 * Freestanding / no-CRT: declarations only.
 */
#ifndef LETHE_ANTIDEBUG_H
#define LETHE_ANTIDEBUG_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Runtime-environment measurement word (VM stage 4 input).
 *
 * antidbg_env_word() returns 0 for a clean environment and a nonzero bitmask
 * when any measured channel is dirty. Consumers that fold this word into key
 * material rely on the zero/nonzero distinction; the individual bits are the
 * diagnostic channel assignment and are stable ABI:
 */
#define ANTIDBG_ENV_PEB_BEING_DEBUGGED      0x0000000000000001ull /* bit 0 */
#define ANTIDBG_ENV_PEB_NTGLOBALFLAG        0x0000000000000002ull /* bit 1 */
#define ANTIDBG_ENV_DEBUG_CHANNEL_AGREE     0x0000000000000004ull /* bit 2 */
#define ANTIDBG_ENV_NTDLL_SYSCALL_SHAPE     0x0000000000000008ull /* bit 3 */
#define ANTIDBG_ENV_TG_HEARTBEAT_STALE      0x0000000000000010ull /* bit 4 */
#define ANTIDBG_ENV_TG_SUSPICION_THRESHOLD  0x0000000000000020ull /* bit 5 */

/*
 * Measured channels, evaluated in the same order as the bits above:
 *   0. PEB->BeingDebugged re-read. Catches the common late-attach case even
 *      when a tracer cleared process-creation flags before loader init.
 *   1. PEB->NtGlobalFlag heap-debug bits re-read.
 *   2. Kernel debug-channel agreement (ProcessDebugPort,
 *      ProcessDebugObjectHandle, ProcessDebugFlags): three cheap NtQIP calls
 *      that also expose single-channel spoofing.
 *   3. The consumed ntdll syscall-stub prologue shapes (memory reads only;
 *      INT3 or a jmp-hook prologue mismatches).
 *   4. Tamperguard heartbeat staleness when a monitor is installed. Monitor
 *      absence contributes zero here; install policy is the consumer's
 *      decision, not this measurement's.
 *   5. Tamperguard suspicion accumulator at or over the worker's threshold.
 *
 * Deliberately excluded so the word stays cheap enough for every VM entry:
 *   - all timing gates (noisy and milliseconds-scale relative to this path),
 *   - DR0-DR3 reads through the private threadpool (callback submission plus
 *     suspending/resuming the VM-entry thread is too invasive per entry; the
 *     tamperguard battery already samples that channel asynchronously),
 *   - parent-process/name and instrumentation-module heuristics (opt-in
 *     false-positive surface),
 *   - heap Flags/ForceFlags and CheckRemoteDebuggerPresent (startup-state or
 *     redundant with the agreement channel).
 *
 * The function is reentrant, performs no allocation, owns no state, and never
 * fails closed by itself: it only measures. Failure to read a channel is
 * inconclusive and contributes 0, matching the anti-debug module's no-false-
 * positive rule.
 */
uint64_t antidbg_env_word(void);

#ifdef __cplusplus
}
#endif

#endif /* LETHE_ANTIDEBUG_H */
