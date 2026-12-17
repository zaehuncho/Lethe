/*
 * Lethe stub -- tamperguard.c
 *
 * Implements the OPT-IN runtime tamper-resistance monitor from stub_hooks.h:
 * tamperguard_install(image_base, pi) / tamperguard_shutdown(). Gated by
 * LETHE_FLAG_TAMPER_MONITOR (default OFF; builder --tamper-monitor), EXE-only,
 * and fail-closed.
 *
 * -------------------------------------------------------------------------
 * WHY
 * -------------------------------------------------------------------------
 * Lethe's anti-debug signals otherwise fire ONCE, during unpack. An analyst who
 * attaches a debugger, sets a hardware breakpoint, or patches the stub AFTER the
 * OEP is reached slips past the startup gate. This module adds a single
 * background worker that re-runs the periodic-safe subset of the existing checks
 * on a jittered interval, plus a keyed integrity check of the stub, and
 * terminates deterministically (after wiping key material) on any detection. A
 * clean run never modifies executable bytes and never touches OEP execution.
 *
 * WHAT IT DOES NOT DO (red-team RR-4, RR-40): it does not stop a tracer written
 * with this source. Such a tracer hides from the battery (one byte in the PEB,
 * one breakpoint on the ntdll export) and can stop this thread; what is left is
 * that a stopped or starved monitor now fails closed at the next VM entry (see
 * HEARTBEAT). It does not cover the protected program's own code or data, the
 * Daedalus bytecode or its page cache, or other threads' debug registers. VM
 * protection depends on the VM redesign (RT-8), not on this monitor. It does
 * not cover the stub's import address table or the system DLLs the stub calls
 * (see IMPORT ADDRESS TABLE below).
 *
 * -------------------------------------------------------------------------
 * WHAT RUNS EACH TICK (all AV-benign, all fail-closed)
 * -------------------------------------------------------------------------
 *   1. antidbg_run_runtime_battery(seed)   -- CheckRemoteDebuggerPresent,
 *      NtQIP(ProcessDebugPort / ProcessDebugObjectHandle), RDTSC timing gate
 *      (the periodic-safe subset reused from antidebug.c; order rotated by seed).
 *   2. memguard_verify_active_pages()       -- with --memory-guard only:
 *      recompute the CRC32 of every resident (PG_ACTIVE) guarded page vs its
 *      split-time baseline, under memguard's own lock. These are the program's
 *      native code pages the guard owns, not Daedalus VM pages.
 *   3. (in the battery) DR0-DR3 via the anti-debug private pool -- hardware-breakpoint probe
 *      of the OEP thread only, via GetThreadContext(THREAD_GET_CONTEXT). (This
 *      probe lives here, not in antidebug.c, because the antidebug release
 *      contract forbids a self-GetThreadContext in that translation unit.)
 *   4. tg_check_self_integrity()            -- a keyed check of the stub's own
 *      .text and .rdata (the VM opcode tables and other constants), except the
 *      import address table inside .rdata: HMAC-SHA256 (through HKDF-SHA256
 *      with a per-run random key as the salt) of each region, truncated to 128
 *      bits and XORed together, against a baseline taken at install. Unlike
 *      the unkeyed CRC32 it replaced (red-team RR-19), a patch cannot be
 *      compensated by a few bytes elsewhere without the key. The key and the
 *      reference live in their own locked allocation, apart from the TamperCtx.
 *   5. schedule check                       -- the worker wakes every
 *      TG_SLICE_MS (checks 1-4 run only when the jittered interval is due) and
 *      counts how many of its due wake-ups actually happened. Windows in which
 *      most were missed while the rest of the process kept running are a
 *      frozen schedule (a debugger's event stream starves this thread,
 *      red-team RR-20) and fail closed -- but only three in a row AND only on
 *      a system that was idle during them: under full-core load, on battery or
 *      in an oversubscribed guest the same evidence is not attributable. One
 *      long stop of the whole process (a suspend, a system sleep) is not
 *      either. See TG_SLICE_MS and TG_SYSTEM_IDLE_MIN.
 *
 * -------------------------------------------------------------------------
 * IMPORT ADDRESS TABLE (red-team RR-40, narrowed)
 * -------------------------------------------------------------------------
 * The stub's IAT sits inside its .rdata, but it is not the stub's own code or
 * data: the Windows loader writes it, and other software in the process may
 * legitimately rewrite it. Some overlay and capture DLLs, and Windows'
 * compatibility shims, patch the main module's IAT slots to point at a
 * forwarding function in their own DLL. Security products mostly hook inline,
 * in kernel32/kernelbase/ntdll, which never touches the stub's image. When the
 * keyed check covered the IAT, the first kind killed a clean program with exit
 * 13.
 *
 * What covering the IAT bought was detection of one attack: redirecting a slot
 * (CheckRemoteDebuggerPresent, say) to a function that lies. The same attacker
 * gets the same result, at the same cost, by patching the export itself in
 * kernel32 or ntdll, which this monitor has never covered (RR-4 states it). So
 * the slots are left out of the keyed check: tamperguard_note_stub_imports()
 * records where the IAT is (from the import descriptors, before
 * antidump_erase_headers() clears the directory), and tg_mac_create() covers
 * .rdata on both sides of it. Everything else stays fail-closed: the stub's
 * .text, the rest of .rdata, and the monitor's own heartbeat.
 *
 * Rejected alternatives. (a) Accept a slot whose target is inside a mapped
 * image (MEM_IMAGE) and refuse one into private memory: an attacker points the
 * slot at a "return 0" sequence in any loaded DLL, so it stops nothing, while
 * hook libraries that build their thunks in private memory (and .NET callbacks
 * exported through delegates) would still be killed. (b) Cover only the slots
 * the stub's own checks use: those are the APIs (VirtualProtect, CreateThread,
 * WaitForSingleObject, LoadLibrary, GetProcAddress) that overlays and security
 * tools hook most, and the export-level bypass applies to them too.
 *
 * -------------------------------------------------------------------------
 * HEARTBEAT (red-team RR-19, RR-20)
 * -------------------------------------------------------------------------
 * After every clean tick the worker publishes a tick count and the time of the
 * tick. tamperguard_vm_gate(), called at each Daedalus VM entry, first reads
 * PEB.BeingDebugged on the entering thread (so an ordinary debugger is caught
 * at the first virtualized call, not at the worker's next tick), then the
 * heartbeat: if the last beat is older than TG_STALE_MS it gives the monitor TG_REVIVE_MS
 * to beat again (sleeping, which also lets a starved monitor run), and fails
 * closed if it does not or if the worker thread has exited. A signalled stop
 * event outside tamperguard_shutdown(), or a failed wait, is tamper too. The
 * gate is skipped while the process is shutting down (the OS has already ended
 * the worker by then). The heartbeat lives in plain writable statics: a
 * same-user attacker who can write memory can forge it, as they can patch
 * anything; this closes the one-call attacks (suspend, terminate, set the stop
 * event), not memory forgery.
 *
 * -------------------------------------------------------------------------
 * TERMINATION / WIPE PATH (fail closed)
 * -------------------------------------------------------------------------
 * On ANY positive result this module calls lethe_fail_closed() in
 * failclosed.c, which is the stub's one termination path: (a) revoke the
 * scattered master-key fragments, (b) wipe g_packinfo's key material, (c)
 * write one OutputDebugString line naming the cause, (d) tear down memguard
 * (which wipes the per-page keys), then (e) terminate with
 * LETHE_EXIT_DETECTED = 13 (NtTerminateProcess, TerminateProcess, __fastfail).
 * The master-key wipe happens FIRST, so even if a later step races a faulting
 * thread the secret is already gone before the process dies. The shared
 * first-thread-only guard lives there too, so a VM gate firing at the same
 * time as the worker cannot replace the exit code.
 *
 * -------------------------------------------------------------------------
 * GUARD-PAGE LAYOUT (mirrors memguard.c's "guard the guard")
 * -------------------------------------------------------------------------
 * The monitor context lives in a private region reserved as
 * [ NOACCESS guard page ][ committed + VirtualLock'd data ][ NOACCESS guard
 * page ]: only the middle is committed and locked (so it never hits the
 * pagefile), and any stray touch of a flanking page faults. On shutdown the data
 * is zeroed, unlocked, and released; the worker is signalled and joined first so
 * it never dereferences freed state.
 *
 * -------------------------------------------------------------------------
 * GUARDRAILS
 * -------------------------------------------------------------------------
 * No ThreadHideFromDebugger, no int 2d / int 3, no self-modifying .text, no RWX.
 * This is tamper DETECTION that fails closed, not AV/EDR evasion.
 *
 * Freestanding / no-CRT: Win32 (kernel32) + crypto.c (bcrypt CSPRNG, HKDF /
 * HMAC-SHA256, secure wipe) (the install-time integrity-MAC self-test of
 * the CRC the memory guard still uses) + MSVC intrinsics only.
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

#include "tamperguard.h"
#include "markers.h"      /* g_lethe_markers.tg_input / tg_crc            */
#include "stub_hooks.h"    /* antidbg_run_runtime_battery, memguard_* */
#include "failclosed.h"    /* lethe_fail_closed: the one teardown path    */
#include "crypto.h"        /* crypto_csprng, orion_secure_wipe        */
#include "key_scatter.h"   /* key_scatter_invalidate                  */

#include "stub_intrin.h"

/* Per-build seed, derived from DVM_SHUFFLE_SEED by CMake (TAMPER_SEED). Mixed
 * with runtime CSPRNG entropy at install so the sampling cadence is neither
 * predictable across runs nor identical between two copies of the same build. */
#ifndef LETHE_TAMPER_SEED
#define LETHE_TAMPER_SEED 0xA5F00D1Eu
#endif

#define TG_PAGE_SIZE          4096u

/* Jittered sampling interval bounds (milliseconds). The nominal interval is
 * not a bound on an attacker's window by itself: a debugger's event stream can
 * starve this thread's wait (red-team RR-20). The schedule check and the VM
 * gate below are what bound it. */
#define TG_INTERVAL_MIN_MS    500u
#define TG_INTERVAL_MAX_MS    1500u

/* Schedule check (red-team RR-20). The worker waits in TG_SLICE_MS slices and
 * runs the checks when the jittered interval is due, so it is scheduled ten
 * times a second. Short waits matter: under a stream of debug events a long
 * timed wait almost never expires (measured: 1 of 10 expected 500 ms timeouts
 * at about 17k events/s), while 100 ms slices still wake about 1.4 times a
 * second. Every TG_WINDOW_MS the worker compares the slices it actually ran
 * with the slices that were due. A window is starved when fewer than
 * TG_WINDOW_MIN_PERCENT of the due slices ran while the rest of the process
 * kept running (it used at least TG_BUSY_PERMILLE of the window in CPU time):
 * a debugger's event stream starves this thread while the traced thread keeps
 * going, whereas a stopped process uses no CPU. TG_FREEZE_WINDOWS starved
 * windows in a row are a frozen schedule and fail closed. A single long
 * whole-process stop (a system sleep, a suspend from a job or a tool, a paused
 * VM) ends inside one window, so it can starve one window at most.
 *
 * LOAD TOLERANCE (the false-positive rule). The discriminator above assumes
 * the machine has cycles to spare: under full-core load, on a laptop on
 * battery, or in an oversubscribed guest, this thread is delayed by the
 * scheduler for exactly the reasons a debugger would delay it, and the
 * "process used CPU" test cannot tell them apart. Killing a paying user's
 * launch is worse than missing a debugger, so a starved window only counts
 * toward the freeze when the SYSTEM was demonstrably idle during it
 * (TG_SYSTEM_IDLE_MIN permille). A loaded machine resets the run instead of
 * arming it. TG_FREEZE_WINDOWS is 3, so three consecutive starved-but-idle
 * windows are required before the monitor fails closed. */
#define TG_SLICE_MS           100u
#define TG_WINDOW_MS          4000u
#define TG_WINDOW_MIN_PERCENT 25u
#define TG_FREEZE_WINDOWS     3u
#define TG_BUSY_PERMILLE      50u
#define TG_SYSTEM_IDLE_MIN    200u

/* VM gate: a heartbeat older than TG_STALE_MS sends the entering thread to the
 * slow path, which waits up to TG_REVIVE_MS (in TG_REVIVE_SLICE_MS sleeps) for
 * a fresh beat. TG_STALE_MS exceeds the longest interval by 1 s. STALE +
 * REVIVE (6.5 s) exceeds the ~4 s after which Windows boosts a starved ready
 * thread.
 *
 * A loaded machine gets TG_REVIVE_LOADED_MULT times that deadline before the
 * gate fails closed: a monitor that is merely starved by load beats inside it,
 * while a suspended one never beats at all. A worker thread that has EXITED is
 * still an immediate failure at any load, because that is unambiguous. */
#define TG_STALE_MS           2500u
#define TG_REVIVE_MS          4000u
#define TG_REVIVE_SLICE_MS    10u
#define TG_REVIVE_LOADED_MULT 4u

/* Keyed integrity check. */
#define TG_MAC_KEY_LEN        32u
#define TG_MAC_LEN            16u
#define TG_MAX_REGIONS        3u   /* .text, .rdata before the IAT, after it */

/* Bounds for reading the stub's own import descriptors (a few DLLs, a few
 * hundred slots); a walk that exceeds them records nothing, and the monitor
 * then refuses to arm. */
#define TG_IAT_MAX_DESCRIPTORS 64u
#define TG_IAT_MAX_SLOTS       4096u

typedef struct TgRegion {
    const uint8_t *base;
    uint32_t       size;
} TgRegion;

/* Key, reference value and covered regions. Lives in its own locked page, not
 * in TamperCtx, so finding the context does not find the reference. */
typedef struct TgMacState {
    uint8_t  key[TG_MAC_KEY_LEN];   /* per-run, from the CSPRNG              */
    uint8_t  ref[TG_MAC_LEN];       /* baseline taken at install              */
    TgRegion regions[TG_MAX_REGIONS];
    uint32_t region_count;
    SIZE_T   alloc_bytes;
} TgMacState;

typedef struct TamperCtx {
    void          *image_base;
    const uint8_t *self_base;     /* image_base + stub_text_rva (RX, reloc-free) */
    uint32_t       self_size;     /* stub_text_size                             */
    uint32_t       mac_regions;   /* regions under the keyed check              */
    uint32_t       seed;          /* build seed XOR runtime entropy             */
    HANDLE         worker;        /* monitor thread                             */
    HANDLE         stop_evt;      /* manual-reset shutdown signal               */
    HANDLE         oep_thread;    /* duplicated handle to the OEP thread (DR)    */
    void          *region_base;   /* VirtualAlloc reservation (leading guard)   */
    SIZE_T         region_total;  /* full reservation byte count                */
    SIZE_T         data_bytes;    /* committed + locked middle byte count       */
} TamperCtx;

/* One packed module per process -> one monitor. */
static TamperCtx * volatile g_tg = NULL;

/* Keyed-check state, in its own allocation (see TgMacState). */
static TgMacState * volatile g_tg_mac = NULL;

/* Heartbeat read by tamperguard_vm_gate(). g_tg_armed is set once the worker
 * runs; g_tg_stopping only by tamperguard_shutdown(), before it signals the
 * stop event, so a stop event signalled any other way is tamper. Times are
 * unbiased interrupt time in milliseconds (time asleep does not count).
 *
 * The "a failure is already ending the process" flag is NOT here: it lives in
 * failclosed.c so the memory guard, the startup anti-debug exit and the VM's
 * lifted-call failure path all consult the same one (lethe_fail_closed_engaged). */
static volatile LONG    g_tg_armed;
static volatile LONG    g_tg_stopping;
static volatile LONG64  g_tg_beat_count;
static volatile LONG64  g_tg_beat_ms;
static HANDLE volatile  g_tg_worker_handle;

/* Loader's persistent PackInfo sentinel (defined in stub_main.c); wiped on a
 * fail-closed termination so a resumed/dumped process finds no key. */
extern volatile PackInfo g_packinfo;

/* An IAT slot of the stub (the linker's import thunk data for an API the stub
 * already imports). Its section is the stub's .rdata in the packed image; it
 * anchors the search for that section and must lie inside the recorded IAT. */
extern void *__imp_CheckRemoteDebuggerPresent;

/* The stub's import address table as module RVAs [lo, hi), recorded by
 * tamperguard_note_stub_imports() while the import directory is still in the
 * headers. Both 0 when nothing valid was recorded: tg_mac_create() then refuses
 * to arm (fail closed). See IMPORT ADDRESS TABLE above. */
static uint32_t g_tg_iat_lo;
static uint32_t g_tg_iat_hi;

static ULONGLONG tg_now_ms(void)
{
    ULONGLONG t = 0;
    if (!QueryUnbiasedInterruptTime(&t)) {
        return GetTickCount64();
    }
    return t / 10000u;   /* 100 ns units -> ms */
}

/* CPU time (user + kernel, all threads) the process has used, in 100 ns units.
 * 0 if unavailable, which makes every window read as "process idle" (not
 * counted): the schedule check then fails open, never closed. */
static ULONGLONG tg_process_cpu_100ns(void)
{
    FILETIME c, e, k, u;
    if (!GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u)) {
        return 0;
    }
    return (((ULONGLONG)k.dwHighDateTime << 32) | k.dwLowDateTime) +
           (((ULONGLONG)u.dwHighDateTime << 32) | u.dwLowDateTime);
}

/* System-wide idle and busy time, in 100 ns units, summed over all logical
 * processors (kernel time already contains idle time). Used to tell "a
 * debugger starved this one thread" from "the machine had no cycles to give":
 * the two look identical to the process-local counters. */
typedef struct TgSystemTimes {
    ULONGLONG idle;   /* 100 ns, all CPUs */
    ULONGLONG busy;   /* 100 ns, all CPUs */
    int       ok;     /* GetSystemTimes succeeded */
} TgSystemTimes;

static void tg_system_times(TgSystemTimes *out)
{
    FILETIME i, k, u;

    out->idle = 0;
    out->busy = 0;
    out->ok = 0;
    if (!GetSystemTimes(&i, &k, &u)) {
        return;
    }
    out->ok = 1;
    out->idle = ((ULONGLONG)i.dwHighDateTime << 32) | i.dwLowDateTime;
    out->busy = ((((ULONGLONG)k.dwHighDateTime << 32) | k.dwLowDateTime) +
                 (((ULONGLONG)u.dwHighDateTime << 32) | u.dwLowDateTime))
                - out->idle;
}

/* Idle fraction, in permille, over (from, to). Returns 1000 -- "the machine
 * had cycles" -- when no interval was observed, so an unavailable sample keeps
 * the pre-load-tolerance verdict instead of silently relaxing it. */
static uint32_t tg_idle_permille(const TgSystemTimes *from,
                                 const TgSystemTimes *to)
{
    ULONGLONG di, db, total;

    /* Either sample missing, or counters that went backwards: no interval
     * (a failed sample reads as zeros and would wrap the subtraction). */
    if (!from->ok || !to->ok || to->idle < from->idle || to->busy < from->busy) {
        return 1000u;
    }
    di = to->idle - from->idle;
    db = to->busy - from->busy;
    total = di + db;
    if (total == 0) {
        return 1000u;
    }
    return (uint32_t)((di * 1000u) / total);
}

/* ---- no-CRT helpers ----------------------------------------------------- */

static void tg_zero(void *p, SIZE_T n)
{
    volatile uint8_t *vp = (volatile uint8_t *)p;
    SIZE_T i;
    if (p && n) {
        for (i = 0; i < n; ++i) vp[i] = 0;
    }
}

static SIZE_T tg_align_page(SIZE_T n)
{
    SIZE_T mask = (SIZE_T)TG_PAGE_SIZE - 1u;
    return (n + mask) & ~mask;
}


/* ---- individual checks -------------------------------------------------- */

/* Keyed digest of every covered region: for region i, HKDF-SHA256 with the
 * per-run key as salt, the region as input keying material and "tgr"||i as
 * info. The extract step is HMAC-SHA256(key, region), so each output is a
 * keyed PRF of the region's bytes; the 128-bit outputs are XORed together.
 * Returns nonzero if the digest could not be computed. */
static int tg_mac_compute(const TgMacState *m, uint8_t out[TG_MAC_LEN])
{
    uint8_t  t[TG_MAC_LEN];
    uint8_t  info[4] = { 't', 'g', 'r', 0 };
    uint32_t i, k;

    tg_zero(out, TG_MAC_LEN);
    if (!m || m->region_count == 0u) {
        return 1;
    }
    for (i = 0; i < m->region_count; ++i) {
        info[3] = (uint8_t)i;
        if (crypto_hkdf_sha256(m->regions[i].base, m->regions[i].size,
                               m->key, sizeof(m->key), info, sizeof(info),
                               t, sizeof(t)) != 0) {
            tg_zero(t, sizeof(t));
            return 1;
        }
        for (k = 0; k < TG_MAC_LEN; ++k) {
            out[k] ^= t[k];
        }
    }
    tg_zero(t, sizeof(t));
    return 0;
}

/* Keyed check of the stub's .text and .rdata against the install-time
 * baseline. The .text is the loader/monitor code itself; .rdata holds the VM
 * opcode tables and other constants. Patching either (NOP'ing this monitor's
 * exit, rewriting a VM table) is what this catches. The import address table
 * inside .rdata is not covered (see IMPORT ADDRESS TABLE). A failure to compute
 * counts as a mismatch. Returns nonzero on mismatch. */
static int tg_check_self_integrity(void)
{
    const TgMacState *m = g_tg_mac;
    uint8_t now[TG_MAC_LEN];
    uint8_t diff = 0;
    uint32_t k;

    if (!m) {
        return 1;   /* armed without its reference: treat as tamper */
    }
    if (tg_mac_compute(m, now) != 0) {
        return 1;
    }
    for (k = 0; k < TG_MAC_LEN; ++k) {
        diff |= (uint8_t)(now[k] ^ m->ref[k]);
    }
    tg_zero(now, sizeof(now));
    return diff != 0 ? 1 : 0;
}


/* Run one full battery tick. Returns nonzero on the first detection. */
static int tg_run_checks(const TamperCtx *ctx, uint32_t tick)
{
    uint32_t seed = ctx->seed ^ (tick * 0x9E3779B9u);

    /* Debug-register reads go through the anti-debug private thread pool
     * (suspend, read, resume), not GetThreadContext on a running thread. */
    if (antidbg_run_runtime_battery_with_pool(seed, ctx->oep_thread)) {
        return 1;   /* fails closed itself on a hit */
    }
    if (memguard_verify_active_pages()) {
        return 1;
    }
    if (tg_check_self_integrity()) {
        return 1;
    }
    return 0;
}

/* ---- fail-closed termination -------------------------------------------- */

/* One sequence for the whole stub (failclosed.c): wipe, report, memory-guard
 * shutdown, terminate with LETHE_EXIT_DETECTED, with a shared first-thread-only
 * guard. A second detector -- the worker and a VM entry gate can fire together
 * -- parks inside that function instead of replacing the exit code, and a
 * lifted call that fails because the wipe revoked its key parks there too.
 * ``why`` names the cause on the debug channel (red-team RR-52). */
__declspec(noreturn) static void tg_fail_closed(const char *why)
{
    lethe_fail_closed(why, LETHE_FC_NORMAL);
}

/* ---- heartbeat ---------------------------------------------------------- */

static void tg_publish_beat(void)
{
    InterlockedExchange64(&g_tg_beat_ms, (LONG64)tg_now_ms());
    InterlockedIncrement64(&g_tg_beat_count);
}

/* ntdll!RtlDllShutdownInProgress: nonzero once ExitProcess has started
 * tearing the process down. By then the OS has already ended the worker, so a
 * VM entry from a DLL or TLS detach callback must not read a stale heartbeat as
 * tamper. Resolved lazily; unresolvable reads as "not shutting down". */
static int tg_process_shutting_down(void)
{
    typedef BOOLEAN (NTAPI *ShutdownFn)(void);
    static ShutdownFn volatile fn;
    ShutdownFn f = fn;
    if (!f) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) {
            return 0;
        }
        f = (ShutdownFn)(void *)GetProcAddress(ntdll,
                                               "RtlDllShutdownInProgress");
        if (!f) {
            return 0;
        }
        fn = f;
    }
    return f() ? 1 : 0;
}

/* Slow path of the VM gate: the heartbeat is stale. Give a live monitor
 * TG_REVIVE_MS to beat (this thread sleeps, so a monitor starved by it gets the
 * CPU); fail closed if it does not, or if the worker has already exited. On a
 * loaded machine the deadline is extended once by TG_REVIVE_LOADED_MULT, since
 * starvation by CPU contention and starvation by a debugger are then
 * indistinguishable and the cost of being wrong is a dead clean process. */
__declspec(noinline) static void tg_vm_gate_slow(void)
{
    LONG64 seen = g_tg_beat_count;
    HANDLE worker = g_tg_worker_handle;
    ULONGLONG start = tg_now_ms();
    ULONGLONG deadline = TG_REVIVE_MS;
    TgSystemTimes sys0;
    int extended = 0;

    tg_system_times(&sys0);

    if (tg_process_shutting_down()) {
        return;
    }
    if (worker && WaitForSingleObject(worker, 0) != WAIT_TIMEOUT) {
        if (g_tg_stopping || tg_process_shutting_down()) {
            return;
        }
        /* Unambiguous at any load: the monitor thread no longer exists. */
        tg_fail_closed("tamper monitor thread ended");
    }
    /* Load tolerance: a monitor that is merely starved by CPU contention beats
     * inside the extended deadline; a suspended one never beats. Only the
     * starvation verdict is relaxed, and only while the machine is loaded. */
    for (;;) {
        Sleep(TG_REVIVE_SLICE_MS);
        if (g_tg_beat_count != seen || g_tg_stopping) {
            return;
        }
        if (tg_now_ms() - start >= deadline) {
            TgSystemTimes now_sys;
            uint32_t idle;

            if (extended) {
                break;
            }
            tg_system_times(&now_sys);
            idle = tg_idle_permille(&sys0, &now_sys);
            if (idle >= TG_SYSTEM_IDLE_MIN) {
                break;   /* the machine had cycles: this is starvation */
            }
            extended = 1;
            deadline = (ULONGLONG)TG_REVIVE_MS * TG_REVIVE_LOADED_MULT;
        }
    }
    if (tg_process_shutting_down()) {
        return;
    }
    tg_fail_closed("tamper monitor stopped (no heartbeat)");
}

void tamperguard_vm_gate(void)
{
    LONG64 age;

    if (!g_tg_armed || g_tg_stopping) {
        return;
    }
    /* One byte, read on the entering thread: a debugger that has not cleared
     * PEB.BeingDebugged is caught at the first virtualized call, without
     * waiting for the worker to be scheduled (red-team RR-20). Clearing the
     * byte defeats this read, as it defeats check 1 (RR-4). */
    if (((const volatile uint8_t *)__readgsqword(0x60))[2] != 0) {
        tg_fail_closed("debugger at a virtualized call");
    }
    /* Signed: a beat published after the clock read gives a negative age. */
    age = (LONG64)tg_now_ms() - g_tg_beat_ms;
    if (age <= (LONG64)TG_STALE_MS) {
        return;
    }
    tg_vm_gate_slow();
}

/* ---- worker ------------------------------------------------------------- */

/* Pseudo-random jittered interval in [TG_INTERVAL_MIN_MS, TG_INTERVAL_MAX_MS].
 * Deterministic given (seed, tick) but unpredictable to an observer without the
 * seed, so the cadence cannot be trivially paused between fixed ticks. */
static DWORD tg_next_interval(const TamperCtx *ctx, uint32_t tick)
{
    uint32_t j = ctx->seed ^ (tick * 2654435761u);
    j ^= j >> 13;
    j *= 0x5BD1E995u;
    j ^= j >> 15;
    return (DWORD)(TG_INTERVAL_MIN_MS +
                   (j % (TG_INTERVAL_MAX_MS - TG_INTERVAL_MIN_MS + 1u)));
}

static DWORD WINAPI tg_worker(LPVOID param);

/* The monitor's worker is the stub's thread, not the protected program's. The
 * loader's TLS dispatch asks this before running the program's thread
 * attach/detach TLS callbacks, so the program never observes a thread it did
 * not create. */
static volatile LONG g_tg_worker_tid;

int tamperguard_owns_current_thread(void)
{
    LONG tid = g_tg_worker_tid;
    if (tid != 0 && (DWORD)tid == GetCurrentThreadId())
        return 1;
    /* The monitor's hardware-breakpoint reads run on a private pool worker,
     * also the stub's thread. */
    return antidbg_hwbp_pool_owns_current_thread();
}

/* ---- readers and scoring for the Daedalus VM (vm-redesign Decision 5) ----
 *
 * The VM folds an environment measurement into its block keys and feeds a
 * nonzero measurement to a suspicion score here. Both read THIS monitor's
 * load-tolerant heartbeat; the redesign branch's own QPC heartbeat was not
 * carried over (see docs/VM_REDESIGN.md, "Integration with the shard-server
 * monitor"). */

/* Low-confidence evidence, saturating, no decay for the monitor's lifetime.
 * Only the worker acts on it (tg_suspicion_exceeded in tg_worker). */
#define TG_SUSPICION_THRESHOLD 3u
static volatile LONG g_tg_suspicion;

uint64_t tamperguard_heartbeat_tick(void)
{
    if (!g_tg) {
        return 0;
    }
    return (uint64_t)g_tg_beat_count;
}

/* Stale only past the longest wait tamperguard_vm_gate() itself allows (the
 * loaded deadline), so a monitor the gate has just accepted -- the VM calls the
 * gate before it measures -- never reads stale here. ``max_interval_ms`` is
 * kept for the redesign's API and only ever raises the bound. */
int tamperguard_heartbeat_stale(uint64_t max_interval_ms)
{
    uint64_t bound = (uint64_t)TG_STALE_MS +
                     (uint64_t)TG_REVIVE_MS * TG_REVIVE_LOADED_MULT;
    LONG64 age;

    if (!g_tg || !g_tg_armed || g_tg_stopping) {
        return 0;   /* not installed or shutting down: no liveness claim */
    }
    if (max_interval_ms > bound) {
        bound = max_interval_ms;
    }
    age = (LONG64)tg_now_ms() - g_tg_beat_ms;
    return age > (LONG64)bound ? 1 : 0;
}

uint32_t tamperguard_suspicion_add(uint32_t weight)
{
    LONG old, next;

    if (!g_tg || weight == 0) {
        return 0;
    }
    do {
        uint64_t sum;
        old = InterlockedCompareExchange(&g_tg_suspicion, 0, 0);
        sum = (uint64_t)(uint32_t)old + weight;
        next = (LONG)(sum > 0x7FFFFFFFull ? 0x7FFFFFFFull : sum);
    } while (InterlockedCompareExchange(&g_tg_suspicion, next, old) != old);
    return (uint32_t)next;
}

static int tg_suspicion_exceeded(void)
{
    return (uint32_t)InterlockedCompareExchange(&g_tg_suspicion, 0, 0) >=
           TG_SUSPICION_THRESHOLD;
}

int tamperguard_suspicion_at_threshold(void)
{
    if (!g_tg) {
        return 0;
    }
    return tg_suspicion_exceeded();
}

/*
 * In a process that enforces Control Flow Guard, Windows starts a thread
 * through a guarded indirect call, so the start routine must be a valid call
 * target. The packer lists only the stub's entry point and TLS callbacks in
 * the output image's guard table, not this worker; without registering it
 * here a CFG-enabled program is fast-failed (0xC0000409) the instant the
 * worker starts. Returns nonzero when the target could not be made valid.
 */
static int tg_allow_worker_call_target(void)
{
    typedef BOOL (WINAPI *GetPolicyFn)(HANDLE, PROCESS_MITIGATION_POLICY,
                                       PVOID, SIZE_T);
    typedef BOOL (WINAPI *SetValidTargetsFn)(HANDLE, PVOID, SIZE_T, ULONG,
                                             PCFG_CALL_TARGET_INFO);
    PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY policy;
    CFG_CALL_TARGET_INFO info;
    HMODULE kernelbase = GetModuleHandleW(L"kernelbase.dll");
    GetPolicyFn get_policy;
    SetValidTargetsFn set_valid_targets;
    uintptr_t target = (uintptr_t)(void *)tg_worker;
    uintptr_t page = target & ~(uintptr_t)0xFFFu;

    if (!kernelbase) {
        return 1;
    }
    get_policy = (GetPolicyFn)(void *)GetProcAddress(
        kernelbase, "GetProcessMitigationPolicy");
    tg_zero(&policy, sizeof(policy));
    if (get_policy &&
        get_policy(GetCurrentProcess(), ProcessControlFlowGuardPolicy,
                   &policy, sizeof(policy)) &&
        !policy.EnableControlFlowGuard) {
        return 0;   /* CFG is not enforced: every address is callable. */
    }
    set_valid_targets = (SetValidTargetsFn)(void *)GetProcAddress(
        kernelbase, "SetProcessValidCallTargets");
    if (!set_valid_targets) {
        return 1;
    }
    info.Offset = (ULONG_PTR)(target - page);
    info.Flags = CFG_CALL_TARGET_VALID;
    return set_valid_targets(GetCurrentProcess(), (PVOID)page, 0x1000u, 1u,
                             &info) ? 0 : 1;
}

static DWORD WINAPI tg_worker(LPVOID param)
{
    TamperCtx *ctx = (TamperCtx *)param;
    uint32_t  tick = 0;
    ULONGLONG now = tg_now_ms();
    ULONGLONG next_check = now + tg_next_interval(ctx, tick);
    ULONGLONG win_start = now;
    ULONGLONG win_cpu0 = tg_process_cpu_100ns();
    TgSystemTimes win_sys0;
    uint32_t  win_slices = 0;
    uint32_t  starved_run = 0;

    tg_system_times(&win_sys0);

    for (;;) {
        DWORD w = WaitForSingleObject(ctx->stop_evt, TG_SLICE_MS);
        if (w != WAIT_TIMEOUT) {
            /* Only tamperguard_shutdown() may stop the worker, and it sets
             * g_tg_stopping first. A stop event signalled any other way (a
             * duplicated handle and SetEvent from outside) or a failed wait (a
             * handle closed from outside) is tamper (red-team RR-19). */
            if (w == WAIT_OBJECT_0 && g_tg_stopping) {
                return 0;
            }
            tg_fail_closed("tamper monitor stop event signalled");
        }
        now = tg_now_ms();
        ++win_slices;

        /* Schedule check (red-team RR-20); see TG_SLICE_MS. */
        if (now - win_start >= TG_WINDOW_MS) {
            ULONGLONG span = now - win_start;
            ULONGLONG due_slices = span / TG_SLICE_MS;
            ULONGLONG cpu = tg_process_cpu_100ns() - win_cpu0;   /* 100 ns */
            TgSystemTimes win_sys1;
            int few = (ULONGLONG)win_slices * 100u <
                      due_slices * TG_WINDOW_MIN_PERCENT;
            /* cpu / 10000 ms used, against span ms. */
            int busy = cpu * 1000u >= span * 10000u * TG_BUSY_PERMILLE;
            int loaded;

            tg_system_times(&win_sys1);
            /* A starved window only counts on a machine that had cycles to
             * spare. Under full-core load, on battery, or in an
             * oversubscribed guest this thread is delayed for the same reason
             * a debugger would delay it, so the evidence is not attributable:
             * reset the run instead of arming it. */
            loaded = tg_idle_permille(&win_sys0, &win_sys1) < TG_SYSTEM_IDLE_MIN;
            if (few && busy && !loaded) {
                if (++starved_run >= TG_FREEZE_WINDOWS) {
                    tg_fail_closed("tamper monitor schedule frozen");
                }
            } else {
                starved_run = 0;
            }
            win_start = now;
            win_slices = 0;
            win_cpu0 = tg_process_cpu_100ns();
            win_sys0 = win_sys1;
        }

        if (now < next_check) {
            continue;
        }
        if (tg_run_checks(ctx, tick)) {
            tg_fail_closed("tamper monitor");
        }
        if (tg_suspicion_exceeded()) {
            tg_fail_closed("tamper monitor suspicion threshold");
        }
        tg_publish_beat();
        ++tick;
        next_check = tg_now_ms() + tg_next_interval(ctx, tick);
    }
}

/* ---- install / shutdown ------------------------------------------------- */

/* The section of the mapped image that contains ``addr``, from the live section
 * table (anti-dump keeps it valid). Returns nonzero if none does, or if that
 * section is writable or executable (its bytes could then change legitimately,
 * or it is .text, which is covered separately). */
static int tg_readonly_section_of(const uint8_t *image_base, const void *addr,
                                  TgRegion *out)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)image_base;
    const IMAGE_NT_HEADERS64 *nt;
    const IMAGE_SECTION_HEADER *sec;
    uintptr_t rva;
    WORD i;

    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
        return 1;
    }
    nt = (const IMAGE_NT_HEADERS64 *)(const void *)(image_base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return 1;
    }
    if ((uintptr_t)addr < (uintptr_t)image_base) {
        return 1;
    }
    rva = (uintptr_t)addr - (uintptr_t)image_base;
    sec = IMAGE_FIRST_SECTION(nt);
    for (i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        uint32_t size = sec->Misc.VirtualSize ? sec->Misc.VirtualSize
                                              : sec->SizeOfRawData;
        if (rva < sec->VirtualAddress ||
            rva - sec->VirtualAddress >= (uintptr_t)size) {
            continue;
        }
        if (sec->Characteristics &
            (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)) {
            return 1;
        }
        out->base = image_base + sec->VirtualAddress;
        out->size = size;
        return 0;
    }
    return 1;
}

static void tg_mac_release(TgMacState *m)
{
    SIZE_T n;
    if (!m) {
        return;
    }
    n = m->alloc_bytes;
    tg_zero(m, n);
    VirtualUnlock(m, n);
    VirtualFree(m, 0, MEM_RELEASE);
}

/* Record where the stub's import address table is, from the module's import
 * descriptors: the span of their FirstThunk arrays, each through its zero
 * terminator. Called by the loader before antidump_erase_headers() clears the
 * import directory. Records nothing (and the monitor then refuses to arm) if
 * the descriptors cannot be read within bounds, or if the arrays do not form
 * one block -- MSVC emits them contiguously, so a span wider than the slots it
 * holds (plus one qword of padding per DLL) would exclude read-only data that
 * is not the IAT. */
void tamperguard_note_stub_imports(const void *image_base)
{
    const uint8_t *b = (const uint8_t *)image_base;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)image_base;
    const IMAGE_NT_HEADERS64 *nt;
    const IMAGE_DATA_DIRECTORY *dir;
    const IMAGE_IMPORT_DESCRIPTOR *d;
    uint64_t soi, lo = ~(uint64_t)0, hi = 0, slots = 0;
    uint32_t count;

    g_tg_iat_lo = 0;
    g_tg_iat_hi = 0;
    if (!b || dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
        return;
    }
    nt = (const IMAGE_NT_HEADERS64 *)(const void *)(b + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_IMPORT) {
        return;
    }
    soi = nt->OptionalHeader.SizeOfImage;
    dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir->VirtualAddress == 0 || dir->Size < sizeof(*d) ||
        (uint64_t)dir->VirtualAddress + dir->Size > soi) {
        return;
    }
    d = (const IMAGE_IMPORT_DESCRIPTOR *)(const void *)(b + dir->VirtualAddress);
    for (count = 0;; ++count, ++d) {
        uint64_t ft, n = 0;

        if (count >= TG_IAT_MAX_DESCRIPTORS ||
            (uint64_t)(count + 1u) * sizeof(*d) > dir->Size) {
            return;   /* no terminator inside the directory */
        }
        if (d->Name == 0 && d->FirstThunk == 0) {
            break;
        }
        ft = d->FirstThunk;
        if (ft == 0 || (ft & 7u) != 0) {
            return;
        }
        for (;;) {
            uint64_t v;
            if (n >= TG_IAT_MAX_SLOTS || ft + 8u * (n + 1u) > soi) {
                return;
            }
            v = *(const uint64_t *)(const void *)(b + ft + 8u * n);
            ++n;
            if (v == 0) {
                break;
            }
        }
        slots += n;
        if (ft < lo) {
            lo = ft;
        }
        if (ft + 8u * n > hi) {
            hi = ft + 8u * n;
        }
    }
    if (count == 0 || hi <= lo || hi - lo > 8u * (slots + count)) {
        return;
    }
    g_tg_iat_lo = (uint32_t)lo;
    g_tg_iat_hi = (uint32_t)hi;
}

/* Build the keyed-check state: a fresh per-run key, the covered regions (stub
 * .text from PackInfo, and the read-only section holding the stub's IAT --
 * the stub's .rdata -- minus the IAT itself), and the reference digest over
 * them as they are now. Returns NULL on any failure, including an IAT that was
 * not recorded or does not lie inside that section around the anchor slot; the
 * caller then refuses to arm (fail closed). */
static TgMacState *tg_mac_create(const uint8_t *image_base, const PackInfo *pi)
{
    SIZE_T bytes = tg_align_page(sizeof(TgMacState));
    TgMacState *m = (TgMacState *)VirtualAlloc(NULL, bytes,
                                               MEM_COMMIT | MEM_RESERVE,
                                               PAGE_READWRITE);
    const uint8_t *anchor = (const uint8_t *)&__imp_CheckRemoteDebuggerPresent;
    const uint8_t *iat_lo, *iat_hi, *rdata_end;
    TgRegion rdata;
    uint32_t count;

    if (!m) {
        return NULL;
    }
    if (!VirtualLock(m, bytes)) {
        VirtualFree(m, 0, MEM_RELEASE);
        return NULL;
    }
    m->alloc_bytes = bytes;
    if (pi->stub_text_size == 0u ||
        g_tg_iat_hi <= g_tg_iat_lo ||
        crypto_csprng(m->key, sizeof(m->key)) != 0 ||
        tg_readonly_section_of(image_base, (const void *)anchor, &rdata) != 0) {
        tg_mac_release(m);
        return NULL;
    }
    iat_lo = image_base + g_tg_iat_lo;
    iat_hi = image_base + g_tg_iat_hi;
    rdata_end = rdata.base + rdata.size;
    if (iat_lo < rdata.base || iat_hi > rdata_end ||
        anchor < iat_lo || anchor >= iat_hi) {
        tg_mac_release(m);
        return NULL;
    }
    m->regions[0].base = image_base + pi->stub_text_rva;
    m->regions[0].size = pi->stub_text_size;
    count = 1u;
    if (iat_lo > rdata.base) {
        m->regions[count].base = rdata.base;
        m->regions[count].size = (uint32_t)(iat_lo - rdata.base);
        ++count;
    }
    if (rdata_end > iat_hi) {
        m->regions[count].base = iat_hi;
        m->regions[count].size = (uint32_t)(rdata_end - iat_hi);
        ++count;
    }
    m->region_count = count;
    if (tg_mac_compute(m, m->ref) != 0) {
        tg_mac_release(m);
        return NULL;
    }
    return m;
}
/* Integrity-MAC known answer: tg_input[0:16] keys the MAC over tg_input[16:]
 * (a crypto sanity check, not an integrity check; see tamperguard.h). */
static int tg_mac_kat_passes(void)
{
    const uint8_t *input = (const uint8_t *)g_lethe_markers.tg_input;
    uint64_t mac = crypto_integrity_mac(input, input + 16,
                                        LETHE_MARKER_TG_INPUT_LEN - 16u);
    return (uint32_t)mac == g_lethe_markers.tg_kat;
}


int tamperguard_install(void *image_base, const PackInfo *pi)
{
    TamperCtx *ctx;
    uint8_t   *region, *data;
    SIZE_T     data_bytes, reserve_total;
    uint32_t   rt_entropy = 0;

    if (!image_base || !pi || !(pi->flags & LETHE_FLAG_TAMPER_MONITOR)) {
        return 1;
    }
    if (pi->is_dll) {
        return 1;   /* EXE-only: a DLL cannot safely own a monitor thread */
    }
    if (g_tg) {
        return 1;   /* install exactly once */
    }

    /* Integrity-MAC known-answer self-test (from the vm-redesign lane): the
     * per-pack 35-byte marker input supplies the key (first 16 bytes) and the
     * message (the other 19); the builder writes the truncated MAC into
     * g_lethe_markers.tg_kat. A mismatch means the SHA-256/MAC pipeline the
     * keyed checks rely on is broken, so refuse to arm (fail closed). */
    if (!tg_mac_kat_passes()) {
        return 1;
    }

    /* Region: [guard page][committed+locked data][guard page]. */
    data_bytes    = tg_align_page(sizeof(TamperCtx));
    reserve_total = (SIZE_T)TG_PAGE_SIZE + data_bytes + (SIZE_T)TG_PAGE_SIZE;

    region = (uint8_t *)VirtualAlloc(NULL, reserve_total, MEM_RESERVE,
                                     PAGE_NOACCESS);
    if (!region) {
        return 1;
    }
    data = (uint8_t *)VirtualAlloc(region + TG_PAGE_SIZE, data_bytes,
                                   MEM_COMMIT, PAGE_READWRITE);
    if (!data) {
        VirtualFree(region, 0, MEM_RELEASE);
        return 1;
    }
    if (!VirtualLock(data, data_bytes)) {
        tg_zero(data, data_bytes);
        VirtualFree(region, 0, MEM_RELEASE);
        return 1;
    }

    ctx = (TamperCtx *)data;   /* committed memory is zero-filled */
    ctx->image_base   = image_base;
    ctx->self_base    = (const uint8_t *)image_base + pi->stub_text_rva;
    ctx->self_size    = pi->stub_text_size;
    ctx->region_base  = region;
    ctx->region_total = reserve_total;
    ctx->data_bytes   = data_bytes;

    /* Keyed-check baseline, taken now: every final page protection is set and
     * the stub .text and .rdata are in the state the OEP will run with. */
    g_tg_mac = tg_mac_create((const uint8_t *)image_base, pi);
    if (!g_tg_mac) {
        tg_zero(data, data_bytes);
        VirtualUnlock(data, data_bytes);
        VirtualFree(region, 0, MEM_RELEASE);
        return 1;
    }
    ctx->mac_regions = g_tg_mac->region_count;

    if (crypto_csprng(&rt_entropy, sizeof(rt_entropy)) != 0) {
        rt_entropy = (uint32_t)GetTickCount64();
    }
    ctx->seed = (uint32_t)LETHE_TAMPER_SEED ^ rt_entropy;

    /* Duplicate the current (OEP) thread handle for the DR probe. Optional: a
     * failure just makes the hardware-breakpoint check a no-op. */
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                         GetCurrentProcess(), &ctx->oep_thread,
                         THREAD_GET_CONTEXT, FALSE, 0)) {
        ctx->oep_thread = NULL;
    }

    ctx->stop_evt = CreateEventW(NULL, TRUE /* manual reset */, FALSE, NULL);
    if (!ctx->stop_evt) {
        if (ctx->oep_thread) {
            CloseHandle(ctx->oep_thread);
        }
        tg_mac_release(g_tg_mac);
        g_tg_mac = NULL;
        tg_zero(data, data_bytes);
        VirtualUnlock(data, data_bytes);
        VirtualFree(region, 0, MEM_RELEASE);
        return 1;
    }

    /* Publish before starting the worker so the worker sees a complete ctx. */
    g_tg = ctx;

    /* Start suspended so the worker's thread id is published before its
     * thread-attach TLS dispatch runs (see tamperguard_owns_current_thread). */
    {
        DWORD worker_tid = 0;
        ctx->worker = tg_allow_worker_call_target() == 0
            ? CreateThread(NULL, 0, tg_worker, ctx, CREATE_SUSPENDED,
                           &worker_tid)
            : NULL;
        if (ctx->worker) {
            InterlockedExchange(&g_tg_worker_tid, (LONG)worker_tid);
            /* The worker sleeps almost all the time; a higher priority keeps a
             * busy program from delaying its wake-ups into the late-tick
             * margin. Best effort: the margin was set to hold without it. */
            (void)SetThreadPriority(ctx->worker, THREAD_PRIORITY_HIGHEST);
            /* Arm the heartbeat BEFORE the worker can run, so a worker that
             * never runs (suspended at creation) still goes stale at the VM
             * gate. */
            g_tg_worker_handle = ctx->worker;
            tg_publish_beat();
            InterlockedExchange(&g_tg_armed, 1);
            if (ResumeThread(ctx->worker) == (DWORD)-1) {
                InterlockedExchange(&g_tg_armed, 0);
                g_tg_worker_handle = NULL;
                InterlockedExchange(&g_tg_worker_tid, 0);
                (void)TerminateThread(ctx->worker, 1);
                CloseHandle(ctx->worker);
                ctx->worker = NULL;
            }
        }
    }
    if (!ctx->worker) {
        g_tg = NULL;
        CloseHandle(ctx->stop_evt);
        if (ctx->oep_thread) {
            CloseHandle(ctx->oep_thread);
        }
        tg_mac_release(g_tg_mac);
        g_tg_mac = NULL;
        tg_zero(data, data_bytes);
        VirtualUnlock(data, data_bytes);
        VirtualFree(region, 0, MEM_RELEASE);
        return 1;
    }

    return 0;
}

void tamperguard_shutdown(void)
{
    TamperCtx *ctx = g_tg;
    HANDLE worker, stop_evt, oep_thread;
    void  *region;
    SIZE_T data_bytes;

    if (!ctx) {
        return;
    }
    g_tg = NULL;

    worker     = ctx->worker;
    stop_evt   = ctx->stop_evt;
    oep_thread = ctx->oep_thread;
    region     = ctx->region_base;
    data_bytes = ctx->data_bytes;

    /* Mark the stop as ours (the worker and the VM gate treat any other stop
     * as tamper), then signal + join the worker before freeing what it reads. */
    InterlockedExchange(&g_tg_stopping, 1);
    InterlockedExchange(&g_tg_armed, 0);
    if (stop_evt) {
        SetEvent(stop_evt);
    }
    if (worker) {
        (void)WaitForSingleObject(worker, 5000);
        g_tg_worker_handle = NULL;
        CloseHandle(worker);
        InterlockedExchange(&g_tg_worker_tid, 0);
    }
    if (stop_evt) {
        CloseHandle(stop_evt);
    }
    if (oep_thread) {
        CloseHandle(oep_thread);
    }
    tg_mac_release(g_tg_mac);
    g_tg_mac = NULL;

    /* ctx lives INSIDE the region: wipe, unlock, release. */
    tg_zero((void *)ctx, data_bytes);
    VirtualUnlock((void *)ctx, data_bytes);
    if (region) {
        VirtualFree(region, 0, MEM_RELEASE);
    }
}
