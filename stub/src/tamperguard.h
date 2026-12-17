/*
 * Lethe stub -- tamperguard.h
 *
 * Declarations for the OPT-IN runtime tamper-resistance monitor
 * (LETHE_FLAG_TAMPER_MONITOR). The authoritative, frozen signatures live in
 * stub_hooks.h (the loader<->module boundary); this header re-exposes them for
 * the module's own translation unit and documents the module-local contract.
 *
 * The monitor is EXE-only, default-OFF, and fail-closed. See tamperguard.c for
 * the design (interval, checks, guard-page layout, wipe/termination path).
 *
 * Freestanding / no-CRT: Win32 (kernel32) + crypto_csprng (crypto.c) + MSVC
 * intrinsics only. No CRT, no static writable secrets.
 */
#ifndef LETHE_TAMPERGUARD_H
#define LETHE_TAMPERGUARD_H

#include <stdint.h>
#include "pack_info.h"
#include "stub_hooks.h"   /* frozen: tamperguard_install / tamperguard_shutdown */

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Daedalus VM entry check (red-team RR-19, RR-20). Called by the stub's VM at
 * every lifted-function entry (daedalus_vm.c, dvm_x64_run, only in builds that
 * define LETHE_TAMPER_VM_GATE). A no-op unless the monitor is armed. It fails
 * closed if PEB.BeingDebugged is set. If the
 * monitor's heartbeat is stale it waits for a fresh beat and otherwise
 * fails closed (wipes key material, exits LETHE_EXIT_DETECTED), so protected
 * execution stops when the monitor is suspended, terminated or starved. On a
 * loaded machine the wait is extended once (see TG_REVIVE_LOADED_MULT), so a
 * monitor that is merely starved by CPU contention is not a detection.
 * Returns only when execution may continue.
 */
void tamperguard_vm_gate(void);

/*
 * Readers and scoring used by the Daedalus VM's environment measurement
 * (antidbg_env_word, vm-redesign Decision 5). All return 0 when the monitor is
 * not installed.
 *
 * tamperguard_heartbeat_tick()        the worker's beat counter.
 * tamperguard_heartbeat_stale(ms)     1 only when the last beat is older than
 *                                     the longest wait tamperguard_vm_gate()
 *                                     allows (its loaded deadline), or ``ms``
 *                                     if larger. The VM calls the gate first,
 *                                     so a load-starved monitor never reads
 *                                     stale here.
 * tamperguard_suspicion_add(w)        add low-confidence evidence, saturating;
 *                                     returns the score. Never terminates: the
 *                                     worker fails closed at the threshold.
 * tamperguard_suspicion_at_threshold() read-only.
 */
uint64_t tamperguard_heartbeat_tick(void);
int      tamperguard_heartbeat_stale(uint64_t max_interval_ms);
uint32_t tamperguard_suspicion_add(uint32_t weight);
int      tamperguard_suspicion_at_threshold(void);

/*
 * The "is a failure already ending this process?" wait used to live here
 * (tamperguard_await_termination). It now belongs to the one shared fail-closed
 * path, so every detector consults the same flag: see
 * lethe_await_fail_closed_termination() in failclosed.h. The Daedalus VM calls
 * the shared one directly, so a memory-guard or startup anti-debug detection
 * gives a failing lifted call the same answer the tamper monitor's would.
 */

/*
 * Integrity-MAC KAT vector (a crypto sanity check, NOT an integrity check).
 *
 * The self-integrity monitor verifies the stub's own .text with
 * crypto_integrity_mac() -- SHA256(key16 || len64le || bytes)[0:8] -- keyed by
 * a per-boot CSPRNG key that lives only in the monitor's guarded memory. That
 * keyed construction is what the RR-24/PK-3 fix forces: the CRC32 it replaces
 * is linear, so patched bytes could be repaired through four dead bytes and
 * the check would pass over attacker-chosen content.
 *
 * This KAT exists because every verification is vacuous if the SHA256/MAC
 * pipeline itself computes garbage (a build regression, a botched port).
 * tamperguard_install() runs the vector as a startup self-test and refuses to
 * arm (fail closed) on any divergence, and the pack-time parity test
 * (tests/test_tamper_flag_abi.py) pins the SAME vector against the builder's
 * Python implementation so a construction drift is caught in CI on both
 * sides. The vector supplies its own key material so no fixed key bytes ever
 * ship in the stub .text: the first 16 input bytes are the key, the remaining
 * 19 the message, and the expected value is the MAC truncated to 32 bits
 * (digest[0:4] little-endian):
 *
 *   input  = "LETHE-TAMPERGUARD-MAC-KAT-VECTOR-V1"   (35 bytes, no NUL)
 *   kat32  = MAC(input[0:16], input[16:35])[0:4]le = 0x7A635BFC
 *
 * Per-pack variance: the *shipped* vector is not this literal -- the builder
 * writes a random 35-byte input + its truncated MAC into
 * g_lethe_markers.tg_input / tg_kat, and the runtime self-test reads those.
 * The values below are the compile-time placeholders kept for an unpatched
 * (directly-launched) stub; markers.c seeds g_lethe_markers with the
 * identical vector. The 32-bit truncation is deliberate: the input is random
 * per pack, so a broken (e.g. constant-output) implementation collides with
 * the builder's correct value with probability 2^-32 per pack -- the same
 * detection strength the CRC32 contract vector had.
 */
#define TG_MAC_KAT_INPUT  "LETHE-TAMPERGUARD-MAC-KAT-VECTOR-V1"
#define TG_MAC_KAT_VALUE  0x7A635BFCu

#ifdef __cplusplus
}
#endif

#endif /* LETHE_TAMPERGUARD_H */
