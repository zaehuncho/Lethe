/*
 * Lethe stub -- antidebug.c
 *
 * Implements antidbg_check() from stub_hooks.h: gated, AV-benign debugger /
 * analysis-environment detection. Called EARLY by the loader (before
 * decryption) only when LETHE_FLAG_ANTIDEBUG is set. On a nonzero return the
 * EXE entry exits with LETHE_EXIT_DETECTED (13) after an OutputDebugString
 * line (lethe_report_detection), and a DLL refuses its load -- this module
 * never crashes and never exits itself, EXCEPT that on detection it first
 * destroys the key material in g_packinfo (see wipe_master_key) so an analyst
 * who NOPs the loader's exit and resumes finds no key to lift.
 *
 * Freestanding / no-CRT context: the stub's import table names only KnownDLLs
 * (kernel32, and bcryptprimitives for ProcessPrng in crypto.c). This file uses
 * Win32 (kernel32) + ntdll (dynamically resolved) + MSVC intrinsics
 * (__readgsqword, __rdtsc, _mm_lfence) only. No CRT calls, no allocations; its
 * only writable static is the one-bit "a check fired" latch read by the EXE
 * entry (antidbg_detection_fired). The ntdll / API / module / process names are
 * XOR-obfuscated in daedalus_str_data.h and decrypted onto a short-lived stack
 * buffer that is wiped after use. That keeps them out of a plain string scan
 * only: the keys sit next to the data, so this is not secrecy.
 *
 * NOT a defence against a tracer written with the source (red-team RR-4):
 * every check here is a documented query or a PEB byte, and a debugger that
 * clears BeingDebugged at creation and answers the NtQueryInformationProcess
 * calls from a breakpoint passes all of them. They stop casual debugging only.
 *
 * Checks (all AV-benign), in the order antidbg_check() runs them (cheapest and
 * highest-signal first, timing gates last):
 *   1.  PEB->BeingDebugged              (PEB + 0x02, via gs:[0x60])
 *   2.  (removed) PEB->NtGlobalFlag heap bits. 3. (removed) heap Flags /
 *       ForceFlags. Both are set by the loader when a process is CREATED under
 *       a debugger and stay set after that debugger detaches, so they fired with
 *       no debugger present (red-team RR-42); an environment variable
 *       (_NO_DEBUG_HEAP) also cleared them, and check 3 read 0/0 on segment-heap
 *       processes. They added nothing over check 1.
 *   4.  CheckRemoteDebuggerPresent(GetCurrentProcess())
 *   5.  Hardware breakpoints            (DR0-DR3 via a suspended probe thread;
 *       a thread may not read its own context, so a helper suspends the caller,
 *       reads and resumes; absent in DLL mode. The runtime battery uses the
 *       less fingerprintable threadpool channel documented below instead.
 *       Only a slot DR7 enables counts, and a data watch on the export data
 *       of ntdll/kernel32/kernelbase does not: ad_debug_registers_armed.)
 *   6.  NtQueryInformationProcess(ProcessDebugPort)        [dynamic resolve]
 *   7.  NtQueryInformationProcess(ProcessDebugObjectHandle)[dynamic resolve]
 *   8.  DBI / instrumentation modules   (Frida/Pin/DynamoRIO/ScyllaHide)
 *   9.  Parent process is a known debugger (NtQIP(ProcessBasicInformation) ->
 *       parent PID -> QueryFullProcessImageNameA -> basename match; a parent
 *       created after this process holds a reused PID and is not matched;
 *       devenv.exe is not on the list)
 *   10. RDTSC timing gate around a trivial op          (min-of-N)
 *   11. RDTSC timing gate around a GetTickCount64 call  (min-of-N)
 *   12. QueryPerformanceCounter wall-clock gate         (min-of-N)
 *   13. RDTSC vs QPC crosscheck (catches a spoofed/hooked single clock; every
 *       one of XCHK_ROUNDS rounds must diverge)
 *
 * Every check was reviewed against legitimate end-user conditions (VMs and
 * Windows Sandbox, crash reporting, ETW profilers, shims, injected overlays,
 * accessibility tools, Remote Desktop, loaded machines, non-debugger
 * launchers): docs/ANTIDEBUG_FALSE_POSITIVES.md records each verdict.
 *
 * DELIBERATELY EXCLUDED (AV red flags):
 *   NtSetInformationThread(ThreadHideFromDebugger), int 2d / int 3 tricks,
 *   API-name hashing, self-modifying code.
 *
 * REMOVED (unavoidable false positive with MSVC): an INT3 (0xCC) scan of the
 * stub's own .text. MSVC Release pads the gaps between functions with 0xCC
 * (int3), so the shipped stub legitimately contains hundreds of 0xCC bytes and
 * the ">2 means a breakpoint" heuristic fired on every default-packed binary.
 * It was also low value: debuggers set breakpoints in the TARGET code, not in
 * the packer stub. antidbg_check_extended() therefore no longer scans .text.
 *
 * DELIBERATELY EXCLUDED (false-positives on Hyper-V hosts):
 *   KUSER_SHARED_DATA KdDebuggerEnabled, NtQuerySystemInformation
 *   SystemKernelDebuggerInformation -- both report a kernel debugger as present
 *   when the Hyper-V hypervisor is active (Windows 11 default), causing every
 *   packed binary to exit on the developer's machine.
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <intrin.h>
#include <stdint.h>

#include "stub_hooks.h"
#include "failclosed.h"    /* lethe_fail_closed / lethe_fail_closed_wipe */
#include "antidebug.h"    /* antidbg_env_word + stable channel bits */
#include "tamperguard.h"  /* heartbeat/suspicion readers and add */
#include "key_scatter.h"
#include "daedalus_strings.h"
#include "daedalus_str_data.h"

/*
 * x64 PEB layout offsets (stable across all shipping Windows x64):
 *   gs:[0x60]      -> PEB*
 *   PEB + 0x002    -> UCHAR  BeingDebugged
 */
#define PEB_BEINGDEBUGGED_OFF   0x002u

/*
 * ---- Timing-gate tuning ---------------------------------------------------
 *
 * Every timing gate takes the MINIMUM elapsed count across several tight
 * iterations. A random preemption / context switch inflates at most one
 * iteration, so the minimum stays small under normal execution; an active
 * single-stepping / breakpoint debugger inflates EVERY iteration, so the
 * minimum blows past the threshold.
 */

/* (10) Trivial-op RDTSC gate.
 *
 *      The measurement is the cost of one register increment between two
 *      lfence-serialized TSC reads. On real hardware that is ~50-150 cycles.
 *
 *      Threshold is now RELATIVE to a measured device floor, not an absolute
 *      cycle count. 200,000 cycles looked like a ~1000x margin when it was
 *      written, but it is only 1000x on the laptop it was written on. On a
 *      guest whose hypervisor traps rdtsc (VMware, Hyper-V, Parallels) the two
 *      TSC reads alone can cost hundreds of thousands of cycles, and on a
 *      full-core-loaded machine turbo/thermal drop inflates the same window.
 *      Both used to look exactly like a single-stepping debugger and killed a
 *      clean process, which for a shipped product is worse than missing one.
 *
 *      tsc_pair_floor() measures the device's fixed overhead (two adjacent
 *      TSC reads, no work between them). The gate then requires the observed
 *      minimum to exceed BOTH RDTSC_THRESHOLD and RDTSC_FLOOR_MARGIN * floor,
 *      and refuses to fire at all on a device whose floor is already past
 *      RDTSC_UNMEASURABLE: such a device carries no timing signal, so it is
 *      not a witness. A debugger that single-steps inflates the workload and
 *      leaves the floor alone, so the margin check still catches it.
 */
#define RDTSC_ITERATIONS     24
#define RDTSC_THRESHOLD      200000ull
#define RDTSC_FLOOR_MARGIN   4ull
#define RDTSC_UNMEASURABLE   200000ull

/* (11) RDTSC gate around a real API call (GetTickCount64 -- reads
 *      KUSER_SHARED_DATA, no syscall, so it is cheap on real hardware). This
 *      is an INDEPENDENT code path from the trivial-op gate: a debugger that
 *      special-cases the tight loop still balloons an API it traces into. The
 *      threshold is looser because an API call legitimately costs more than a
 *      register add, and it uses the same device-floor rule as (10). */
#define RDTSC_API_ITERATIONS 12
#define RDTSC_API_THRESHOLD  500000ull

/* (12) QueryPerformanceCounter wall-clock gate: an independent clock source, so
 *      it survives a spoof that only touches RDTSC. ~20k volatile adds run in
 *      well under 1ms on real hardware; keep the MIN of QPC_RUNS runs and flag
 *      only if the fastest still exceeds 50ms -- an enormous margin that a
 *      single-stepping debugger (seconds) blows past. */
#define QPC_RUNS             5
#define QPC_WORKLOAD_ITERS   20000
#define QPC_ELAPSED_US_MAX   50000ull

/* (13) RDTSC vs QPC crosscheck. Measure the same code twice, once with a small
 *      and once with an 8x workload, timing each with BOTH clocks. On honest
 *      hardware the tsc/qpc ratio is a machine constant independent of interval
 *      length and jitter, so tsc_a*qpc_b == tsc_b*qpc_a. A clock that has been
 *      hooked/virtualized to defeat timing gates (constant delta, clamped
 *      delta, or a single spoofed source) breaks the identity because the two
 *      workloads differ 8x. Flag only a >4x divergence.
 *
 *      The QPC reads bracket the TSC reads, so a preemption, a VM pause or a
 *      sleep/resume that lands between the two clocks' reads (or a TSC read
 *      on a core whose counter is behind, after a migration) skews ONE pair
 *      by an arbitrary amount on an honest clock. One pair was the whole
 *      verdict; now the check fires only when XCHK_ROUNDS consecutive pairs
 *      all diverge. A spoofed clock diverges on every round; a random stall
 *      does not repeat. A backwards interval is inconclusive. */
#define XCHK_ITERS_A         40000
#define XCHK_ITERS_B         320000
#define XCHK_TOLERANCE       4ull
#define XCHK_ROUNDS          3

/* Read PEB->BeingDebugged. Returns 1 if a debugger flag is set, else 0. */
static int check_being_debugged(const uint8_t *peb)
{
    if (!peb) {
        return 0;
    }
    return peb[PEB_BEINGDEBUGGED_OFF] != 0 ? 1 : 0;
}

/* Checks 2 (PEB->NtGlobalFlag heap bits) and 3 (process-heap Flags /
 * ForceFlags) were removed: they describe how the process was created, not
 * whether a debugger is attached, and stayed set after a debugger that started
 * the process detached before the entry point (red-team RR-42). See the file
 * header. */

/* CheckRemoteDebuggerPresent against our own process. */
static int check_remote_debugger(void)
{
    BOOL present = FALSE;
    /* GetCurrentProcess() returns the (-1) pseudo-handle -- no leak. */
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &present) && present) {
        return 1;
    }
    return 0;
}

/*
 * ---- Hardware breakpoints (DR0-DR3) ----------------------------------------
 *
 * DR0-DR3 hold the linear addresses of hardware breakpoints, which analysts
 * use to break on code or data without patching an INT3. Reading them means
 * reading a thread context, and the GetThreadContext documentation
 * (processthreadsapi.h) allows exactly one way to do that: a thread cannot
 * get a valid context for itself, and the target must be suspended with
 * SuspendThread before the call. So the checked thread is never the calling
 * thread: a second thread suspends it, reads the debug registers and resumes
 * it.
 *
 * Suspending a thread is safe only while that thread cannot be suspending
 * threads itself, or the two can stop each other for good. Here the target is
 * the calling thread, blocked in the join below, before any program code or
 * program dependency exists. The suspended read therefore stays private to
 * this file; the tamper monitor, which runs beside the live program, reads
 * without suspending (tamperguard.c). tests/test_stub_safety_contracts.py pins
 * both.
 */

/* Exit code of the probe thread when a breakpoint is armed. Any other code
 * (a clean read, a failed read, a thread killed from outside) is "not set". */
#define AD_HWBP_EXIT_SET  0x4C485753u

#define ANTIDBG_HWBP_CLEAN    0
#define ANTIDBG_HWBP_SET      1
#define ANTIDBG_HWBP_UNKNOWN  2   /* exited, unreadable, or the caller itself */

/*
 * Which debug-register slots are a breakpoint (docs/ANTIDEBUG_FALSE_POSITIVES.md).
 * Both readers (the startup probe and the runtime pool channel) decide here,
 * after the target thread is resumed: the module lookup below may take a
 * loader lock the suspended thread could hold.
 *
 *  - A slot counts only when DR7 enables it (its local or global enable bit,
 *    L<i>/G<i>). An address left in DR0-DR3 with the slot disabled cannot
 *    trigger, so it is not a breakpoint; DR7's LE/GE and reserved bits alone
 *    used to make such a leftover read as one.
 *  - A data watch (R/W = write or read/write) inside the export data of ntdll,
 *    kernel32 or kernelbase does not count. That is the shape of an
 *    export-address-filtering mitigation (EMET's EAF armed exactly these
 *    watches on every thread) and of security software that guards the export
 *    tables; a debugger user's watch is on the protected program, which still
 *    counts, and so does every execute breakpoint, wherever it points.
 *
 * DR7's other fields differ across Windows builds and are not read.
 */
#define AD_DR7_SLOT_ENABLED(dr7, i)  (((dr7) >> (2u * (i))) & 3u)
#define AD_DR7_SLOT_RW(dr7, i)       (((dr7) >> (16u + 4u * (i))) & 3u)
#define AD_DR7_RW_WRITE              1u
#define AD_DR7_RW_READWRITE          3u

static HMODULE ad_ntdll_module(void);

/* 1 when ``addr`` lies inside ``module``'s export data directory. Reads the
 * mapped headers of a loaded system module; any malformed field reads as 0. */
static int ad_addr_in_export_data(HMODULE module, uint64_t addr)
{
    const uint8_t *base = (const uint8_t *)module;
    const IMAGE_DOS_HEADER *dos;
    const IMAGE_NT_HEADERS64 *nt;
    const IMAGE_DATA_DIRECTORY *dir;
    uint64_t lo;

    if (!base)
        return 0;
    dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        dos->e_lfanew > 0x1000)
        return 0;
    nt = (const IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT)
        return 0;
    dir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (dir->VirtualAddress == 0 || dir->Size == 0)
        return 0;
    lo = (uint64_t)(uintptr_t)base + dir->VirtualAddress;
    return addr >= lo && addr - lo < (uint64_t)dir->Size;
}

static int ad_addr_in_system_export_data(uint64_t addr)
{
    return ad_addr_in_export_data(ad_ntdll_module(), addr) ||
           ad_addr_in_export_data(GetModuleHandleW(L"kernel32.dll"), addr) ||
           ad_addr_in_export_data(GetModuleHandleW(L"kernelbase.dll"), addr);
}

/* 1 when at least one DR0-DR3 slot is an armed breakpoint by the rules above. */
static int ad_debug_registers_armed(const uint64_t dr[4], uint64_t dr7)
{
    unsigned i;

    for (i = 0; i < 4u; ++i) {
        unsigned rw;

        if (dr[i] == 0 || AD_DR7_SLOT_ENABLED(dr7, i) == 0)
            continue;   /* empty, or an address the slot cannot trigger on */
        rw = (unsigned)AD_DR7_SLOT_RW(dr7, i);
        if ((rw == AD_DR7_RW_WRITE || rw == AD_DR7_RW_READWRITE) &&
            ad_addr_in_system_export_data(dr[i]))
            continue;   /* export-table watch: a mitigation, not a debugger */
        return 1;
    }
    return 0;
}

/* Debug-register state of ``thread``, which must not be the calling thread
 * and needs THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
 * THREAD_QUERY_LIMITED_INFORMATION. The target is never left suspended: if it
 * cannot be resumed the process is terminated. */
static int antidbg_thread_hwbp_state(HANDLE thread)
{
    CONTEXT c;
    DWORD tid;
    int readable;
    uint64_t dr[4];

    tid = GetThreadId(thread);
    if (tid == 0 || tid == GetCurrentThreadId())
        return ANTIDBG_HWBP_UNKNOWN;
    if (SuspendThread(thread) == (DWORD)-1)
        return ANTIDBG_HWBP_UNKNOWN;   /* exited, or no access */

    /* Nothing but the read sits between suspend and resume: the target may
     * hold the heap or loader lock, so no call here may take either. */
    SecureZeroMemory(&c, sizeof(c));
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    readable = GetThreadContext(thread, &c) ? 1 : 0;

    if (ResumeThread(thread) == (DWORD)-1) {
        /* A thread this stub suspended must never stay suspended. This is not a
         * debugger detection but it is unrecoverable, so it takes the same
         * fail-closed exit: wipe the key material, say why, exit with the
         * documented code. */
        lethe_fail_closed("anti-debug probe could not resume a thread",
                          LETHE_FC_NORMAL);
    }
    if (!readable)
        return ANTIDBG_HWBP_UNKNOWN;
    dr[0] = (uint64_t)c.Dr0;
    dr[1] = (uint64_t)c.Dr1;
    dr[2] = (uint64_t)c.Dr2;
    dr[3] = (uint64_t)c.Dr3;
    return ad_debug_registers_armed(dr, (uint64_t)c.Dr7)
        ? ANTIDBG_HWBP_SET : ANTIDBG_HWBP_CLEAN;
}

/* Start routine of the startup probe: the endbr64 landing pad in
 * cet_wrappers.asm, which tail-jumps to the _impl below. */
extern DWORD WINAPI antidbg_hwbp_probe_thread(LPVOID param);

/* ``param`` is a handle to the thread under test, duplicated for this thread
 * and closed here, so nothing is shared with the waiting thread's stack. */
DWORD WINAPI antidbg_hwbp_probe_thread_impl(LPVOID param)
{
    HANDLE target = (HANDLE)param;
    int state = antidbg_thread_hwbp_state(target);
    CloseHandle(target);
    return state == ANTIDBG_HWBP_SET ? AD_HWBP_EXIT_SET : 0u;
}

/*
 * Windows starts a thread through a guarded indirect call when the process
 * enforces Control Flow Guard, and the packer's guard table does not list the
 * probe's start routine: unregistered, a /guard:cf program is fast-failed
 * (0xC0000409) the moment the probe starts. Same registration as the tamper
 * monitor's and the memory guard's workers. Returns nonzero when the target
 * could not be made valid; the caller then skips the probe.
 */
static int ad_allow_probe_call_target(void)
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
    uintptr_t target = (uintptr_t)(void *)antidbg_hwbp_probe_thread;
    uintptr_t page = target & ~(uintptr_t)0xFFFu;

    if (!kernelbase)
        return 1;
    get_policy = (GetPolicyFn)(void *)GetProcAddress(
        kernelbase, "GetProcessMitigationPolicy");
    SecureZeroMemory(&policy, sizeof(policy));
    if (get_policy &&
        get_policy(GetCurrentProcess(), ProcessControlFlowGuardPolicy,
                   &policy, sizeof(policy)) &&
        !policy.EnableControlFlowGuard)
        return 0;   /* CFG is not enforced: every address is callable. */
    set_valid_targets = (SetValidTargetsFn)(void *)GetProcAddress(
        kernelbase, "SetProcessValidCallTargets");
    if (!set_valid_targets)
        return 1;
    info.Offset = (ULONG_PTR)(target - page);
    info.Flags = CFG_CALL_TARGET_VALID;
    return set_valid_targets(GetCurrentProcess(), (PVOID)page, 0x1000u, 1u,
                             &info) ? 0 : 1;
}

/*
 * Startup check of the calling thread's debug registers, through a short-lived
 * probe thread. Every failure to run the probe reads as "not detected" (the
 * module's rule: cannot read, do not false-positive).
 *
 * Not available to a DLL: its entry runs under the loader lock, which a new
 * thread needs before its start routine can run, so start-and-join would
 * deadlock (see "Dynamic-Link Library Best Practices"). No other documented
 * way to read the loader thread's debug registers exists, so in DLL mode the
 * check is absent.
 *
 * The wait is unbounded on purpose. The one stall that matters is the probe
 * stopping between suspend and resume, and there this thread is itself
 * suspended, so a timeout could not fire; anywhere else a timeout would only
 * leave a stray thread holding a handle to this one.
 */
static int check_hardware_breakpoints(int is_dll)
{
    HANDLE self = NULL;
    HANDLE probe;
    DWORD code = 0;

    if (is_dll)
        return 0;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                         GetCurrentProcess(), &self,
                         THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                         THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0))
        return 0;
    if (ad_allow_probe_call_target() != 0) {
        CloseHandle(self);
        return 0;
    }
    probe = CreateThread(NULL, 0, antidbg_hwbp_probe_thread, (LPVOID)self, 0,
                         NULL);
    if (!probe) {
        CloseHandle(self);
        return 0;
    }
    (void)WaitForSingleObject(probe, INFINITE);
    if (!GetExitCodeThread(probe, &code))
        code = 0;
    CloseHandle(probe);
    return code == AD_HWBP_EXIT_SET ? 1 : 0;
}

/*
 * ---- Runtime hardware-breakpoint channel over the threadpool ---------------
 *
 * The dedicated probe above is retained unchanged as the startup/decoy
 * channel. Its weakness is that CreateThread exposes a recognizable stub start
 * routine at exactly the measurement boundary. A pooled callback has no stub
 * thread start RVA: the OS dispatches this ordinary callback on a persistent
 * worker already owned by a private pool, so per-check CREATE_THREAD events
 * have nothing to fingerprint.
 *
 * The private pool is deliberately one persistent thread. Setting maximum and
 * minimum to one keeps the read channel serial, bounds its footprint, and
 * pre-creates the worker when tamperguard_install() calls the prewarm hook from
 * the loader/main thread before OEP transfer. We use TrySubmitThreadpoolCallback
 * rather than a work object because the context is per submission: each caller
 * supplies its own result block and completion event without allocating a new
 * TP_WORK every tick. (TpAllocWork is the documentation name; the exported
 * Vista+ API is CreateThreadpoolWork and would still fix the context at work
 * allocation time.)
 *
 * Failure semantics deliberately mirror check_hardware_breakpoints() and
 * antidbg_thread_hwbp_state(): inability to submit, suspend, or read is
 * UNKNOWN and therefore not a positive detection; the only fail-closed
 * inability is failing to resume a thread this channel suspended, because a
 * suspended target must never be left behind.
 */

typedef struct AdHwbpPoolRead {
    HANDLE         target_thread;
    HANDLE         completion_evt;
    volatile LONG  state;
    uint64_t       dr0;
    uint64_t       dr1;
    uint64_t       dr2;
    uint64_t       dr3;
    uint64_t       dr7;
} AdHwbpPoolRead;

static INIT_ONCE g_ad_hwbp_pool_once = INIT_ONCE_STATIC_INIT;
static PTP_POOL g_ad_hwbp_pool;
static TP_CALLBACK_ENVIRON g_ad_hwbp_pool_env;

/* The pool's one worker is the stub's thread, not the protected program's:
 * the loader's TLS dispatch skips the program's thread attach/detach
 * callbacks on it (antidbg_hwbp_pool_owns_current_thread). Published by every
 * callback, first by the prewarm marker. */
static volatile LONG g_ad_hwbp_pool_tid;
/* The prewarm marker's context: static, because a prewarm that stops waiting
 * returns while the callback may still run. */
static AdHwbpPoolRead g_ad_hwbp_pool_ready;
#define AD_HWBP_POOL_READY_TIMEOUT_MS 10000u

int antidbg_hwbp_pool_owns_current_thread(void)
{
    LONG tid = g_ad_hwbp_pool_tid;
    return tid != 0 && (DWORD)tid == GetCurrentThreadId();
}

static VOID NTAPI ad_hwbp_pool_callback(PTP_CALLBACK_INSTANCE instance,
                                        PVOID context)
{
    AdHwbpPoolRead *read = (AdHwbpPoolRead *)context;
    CONTEXT c;
    DWORD tid;
    LONG state = ANTIDBG_HWBP_UNKNOWN;
    int readable = 0;

    (void)instance;
    InterlockedExchange(&g_ad_hwbp_pool_tid, (LONG)GetCurrentThreadId());
    if (!read) {
        return;
    }
    /* The prewarm marker reads nothing: it only proves the worker exists. */
    if (!read->target_thread) {
        (void)SetEvent(read->completion_evt);
        return;
    }

    tid = GetThreadId(read->target_thread);
    if (tid == 0 || tid == GetCurrentThreadId()) {
        state = ANTIDBG_HWBP_UNKNOWN;
    } else if (SuspendThread(read->target_thread) == (DWORD)-1) {
        state = ANTIDBG_HWBP_UNKNOWN;
    } else {
        SecureZeroMemory(&c, sizeof(c));
        c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (GetThreadContext(read->target_thread, &c)) {
            readable = 1;
            read->dr0 = (uint64_t)c.Dr0;
            read->dr1 = (uint64_t)c.Dr1;
            read->dr2 = (uint64_t)c.Dr2;
            read->dr3 = (uint64_t)c.Dr3;
            read->dr7 = (uint64_t)c.Dr7;
        }
        if (ResumeThread(read->target_thread) == (DWORD)-1) {
            /* Same hard requirement as the dedicated probe: never leave a
             * thread suspended by this stub. */
            lethe_fail_closed("anti-debug pool could not resume a thread",
                              LETHE_FC_NORMAL);
        }
        if (readable) {
            /* Same verdict as the probe, decided after the resume: an
             * enabled slot is evidence, unless it is a system export-table
             * watch (ad_debug_registers_armed). */
            uint64_t dr[4];
            dr[0] = read->dr0;
            dr[1] = read->dr1;
            dr[2] = read->dr2;
            dr[3] = read->dr3;
            state = ad_debug_registers_armed(dr, read->dr7)
                ? ANTIDBG_HWBP_SET : ANTIDBG_HWBP_CLEAN;
        }
    }

    (void)InterlockedExchange(&read->state, state);
    if (read->completion_evt) {
        (void)SetEvent(read->completion_evt);
    }
}

/* Same CFG problem as the dedicated probe/thread starts: in a CFG-enforcing
 * process ntdll reaches this callback by a guarded indirect call, so the
 * callback must be a valid call target. Failure disables this channel rather
 * than turning a mitigation mismatch into a debugger verdict. */
static int ad_allow_pool_call_target(void)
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
    uintptr_t target = (uintptr_t)(void *)ad_hwbp_pool_callback;
    uintptr_t page = target & ~(uintptr_t)0xFFFu;

    if (!kernelbase)
        return 1;
    get_policy = (GetPolicyFn)(void *)GetProcAddress(
        kernelbase, "GetProcessMitigationPolicy");
    SecureZeroMemory(&policy, sizeof(policy));
    if (get_policy &&
        get_policy(GetCurrentProcess(), ProcessControlFlowGuardPolicy,
                   &policy, sizeof(policy)) &&
        !policy.EnableControlFlowGuard)
        return 0;
    set_valid_targets = (SetValidTargetsFn)(void *)GetProcAddress(
        kernelbase, "SetProcessValidCallTargets");
    if (!set_valid_targets)
        return 1;
    info.Offset = (ULONG_PTR)(target - page);
    info.Flags = CFG_CALL_TARGET_VALID;
    return set_valid_targets(GetCurrentProcess(), (PVOID)page, 0x1000u, 1u,
                             &info) ? 0 : 1;
}

static BOOL ad_hwbp_pool_create(void)
{
    PTP_POOL pool;

    if (ad_allow_pool_call_target() != 0) {
        return FALSE;
    }
    pool = CreateThreadpool(NULL);
    if (!pool) {
        return FALSE;
    }
    SetThreadpoolThreadMaximum(pool, 1u);
    if (!SetThreadpoolThreadMinimum(pool, 1u)) {
        CloseThreadpool(pool);
        return FALSE;
    }
    InitializeThreadpoolEnvironment(&g_ad_hwbp_pool_env);
    SetThreadpoolCallbackPool(&g_ad_hwbp_pool_env, pool);
    g_ad_hwbp_pool = pool;
    return TRUE;
}

/* InitOnceBeginInitialize/InitOnceComplete, not InitOnceExecuteOnce: the
 * latter reaches its callback by a CFG-guarded indirect call, and in a
 * /guard:cf process a stub function is not a valid target until
 * ad_allow_pool_call_target has run, which happened inside that callback.
 * Every CFG program fast-failed (0xC0000409) under --tamper-monitor
 * (red-team R3-M-3). Same semantics: a failed attempt is retried by the next
 * caller. */
static int ad_hwbp_pool_initialize(void)
{
    BOOL pending = FALSE;
    PVOID context = NULL;

    if (!InitOnceBeginInitialize(&g_ad_hwbp_pool_once, 0, &pending, &context)) {
        return 1;
    }
    if (!pending) {
        return context ? 0 : 1;
    }
    if (!ad_hwbp_pool_create()) {
        (void)InitOnceComplete(&g_ad_hwbp_pool_once, INIT_ONCE_INIT_FAILED, NULL);
        return 1;
    }
    /* The context only marks success; a pool handle is pointer-aligned, so
     * its low INIT_ONCE_CTX_RESERVED_BITS are clear. */
    return InitOnceComplete(&g_ad_hwbp_pool_once, 0, (PVOID)g_ad_hwbp_pool) ? 0 : 1;
}

/* Prewarm the one persistent worker from the installing/loader thread. After
 * this returns, a per-tick submission is queue-only: no stub-controlled thread
 * creation happens at the measurement boundary. Failure is not detection.
 *
 * SetThreadpoolThreadMinimum only asks the OS for the worker; the OS creates
 * it later, and under CPU load that was after the program's TLS callbacks were
 * live, so the program saw a thread attach for a thread it never created (the
 * sample EXE's TLS fixture failed 74 of 80 runs under load). Running one
 * marker callback and waiting for it makes the worker exist -- its OS thread
 * attach already past the stub TLS anchor while s_tls_active is still false --
 * before the loader goes on, and publishes its thread id for the dispatch
 * filter. A wait that times out leaves the event open for the late callback
 * (one handle, by design) and the check falls back as before. */
void antidbg_hwbp_pool_prewarm(void)
{
    HANDLE ready;

    if (ad_hwbp_pool_initialize() != 0) {
        return;
    }
    if (g_ad_hwbp_pool_tid != 0) {
        return;
    }
    ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ready) {
        return;
    }
    SecureZeroMemory(&g_ad_hwbp_pool_ready, sizeof(g_ad_hwbp_pool_ready));
    g_ad_hwbp_pool_ready.completion_evt = ready;
    if (!TrySubmitThreadpoolCallback(ad_hwbp_pool_callback, &g_ad_hwbp_pool_ready,
                                     &g_ad_hwbp_pool_env)) {
        CloseHandle(ready);
        return;
    }
    if (WaitForSingleObject(ready, AD_HWBP_POOL_READY_TIMEOUT_MS) == WAIT_OBJECT_0) {
        CloseHandle(ready);
    }
}

int antidbg_hwbp_check_via_pool(HANDLE target_thread)
{
    AdHwbpPoolRead read;

    if (!target_thread) {
        return 0;
    }
    if (ad_hwbp_pool_initialize() != 0) {
        return 0;
    }

    SecureZeroMemory(&read, sizeof(read));
    read.target_thread = target_thread;
    read.completion_evt = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!read.completion_evt) {
        return 0;
    }
    if (!TrySubmitThreadpoolCallback(ad_hwbp_pool_callback, &read,
                                     &g_ad_hwbp_pool_env)) {
        CloseHandle(read.completion_evt);
        return 0;
    }

    /* The read context is this stack frame, so the wait is unbounded just as
     * it is for the dedicated probe: the dangerous stall is a callback stopped
     * between suspend and resume, in which case the target is already frozen
     * and a timeout could not repair that state. */
    (void)WaitForSingleObject(read.completion_evt, INFINITE);
    CloseHandle(read.completion_evt);
    return read.state == ANTIDBG_HWBP_SET ? 1 : 0;
}

/*
 * ---- ntdll / NtQueryInformationProcess ------------------------------------
 * Resolved dynamically (GetModuleHandleW + GetProcAddress) from obfuscated
 * strings so neither "ntdll.dll" nor "NtQueryInformationProcess" appears in the
 * import table or as a greppable literal.
 */
typedef LONG (NTAPI *NtQueryInformationProcess_t)(
    HANDLE, ULONG, PVOID, ULONG, PULONG);

#define PROCESSDEBUGPORT_CLASS          7      /* ProcessDebugPort */
#define PROCESSDEBUGOBJECTHANDLE_CLASS  0x1Eu  /* ProcessDebugObjectHandle */
#define PROCESSDEBUGFLAGS_CLASS         0x1Fu  /* ProcessDebugFlags */
#define PROCESSBASICINFORMATION_CLASS   0      /* ProcessBasicInformation */
#define AD_STATUS_PORT_NOT_SET          ((LONG)0xC0000353)
/* 0 = recorded nowhere: security products hook these stubs on clean machines,
 * and at weight 1 three monitor ticks reached the fail-closed threshold. Raise
 * it only with field data on how often clean machines show the shape. */
#define AD_STUB_SHAPE_SUSPICION_WEIGHT  0u

static HMODULE ad_ntdll_module(void)
{
    wchar_t _ntdll[10];
    HMODULE ntdll;

    vstr_dec_w(_vs_ntdll_w, _ntdll, VSTR_NTDLL_W_LEN,
               VSTR_NTDLL_W_KEY, VSTR_NTDLL_W_MUL);
    ntdll = GetModuleHandleW(_ntdll);
    vstr_zero(_ntdll, sizeof(_ntdll));
    return ntdll;
}

static FARPROC ad_resolve_ntdll_function(const uint8_t *enc, int len,
                                         uint8_t key, uint8_t mul)
{
    char name[32];
    HMODULE ntdll = ad_ntdll_module();
    FARPROC fn;

    if (!ntdll || len <= 0 || len >= (int)sizeof(name)) {
        return NULL;
    }
    vstr_dec(enc, name, len, key, mul);
    fn = GetProcAddress(ntdll, name);
    vstr_zero(name, sizeof(name));
    return fn;
}

static NtQueryInformationProcess_t resolve_nqip(void)
{
    return (NtQueryInformationProcess_t)(void *)ad_resolve_ntdll_function(
        _vs_nqip, VSTR_NQIP_LEN, VSTR_NQIP_KEY, VSTR_NQIP_MUL);
}

/*
 * AD-H2: verify only the tiny set of ntdll stubs whose answers the runtime
 * consumes. On native x64 the legitimate syscall-stub shape is deliberately a
 * singleton: ``mov r10,rcx; mov eax,imm32`` (4C 8B D1 B8). The syscall number
 * itself varies by build and is not checked. A first-byte INT3 is a debugger
 * plant; E9 / FF25 jmp-hook prologues mismatch. Anything else is merely
 * low-confidence evidence because a future ntdll could legitimately change
 * its stub layout, so callers feed the suspicion accumulator instead of
 * hard-failing.
 */
static int ad_syscall_stub_shape_valid(const void *stub)
{
    const uint8_t *p = (const uint8_t *)stub;

    if (!p || p[0] == 0xCCu) {
        return 0;
    }
    if (p[0] == 0xE9u || (p[0] == 0xFFu && p[1] == 0x25u)) {
        return 0;
    }
    return p[0] == 0x4Cu && p[1] == 0x8Bu &&
           p[2] == 0xD1u && p[3] == 0xB8u;
}

static int ad_check_one_stub_shape(const uint8_t *enc, int len,
                                   uint8_t key, uint8_t mul)
{
    FARPROC fn = ad_resolve_ntdll_function(enc, len, key, mul);
    if (!fn) {
        return 0;   /* unresolved is inconclusive, not evidence */
    }
    return ad_syscall_stub_shape_valid((const void *)fn) ? 0 : 1;
}

static int ad_check_ntdll_stub_shape(void)
{
    /* NtQueryInformationProcess feeds the debug channels below;
     * NtQueryInformationThread is consumed by pe_loader's TLS staging. */
    if (ad_check_one_stub_shape(_vs_nqip, VSTR_NQIP_LEN,
                                VSTR_NQIP_KEY, VSTR_NQIP_MUL)) {
        return 1;
    }
    if (ad_check_one_stub_shape(_vs_nqit, VSTR_NQIT_LEN,
                                VSTR_NQIT_KEY, VSTR_NQIT_MUL)) {
        return 1;
    }
    return 0;
}

/*
 * NtQueryInformationProcess(ProcessDebugPort): asks the kernel whether a debug
 * port is attached, so it still fires after a plugin zeroes
 * PEB->BeingDebugged. The answer comes back through the ntdll export, so a
 * debugger that breaks on that export (or a user-mode hook on it) can rewrite
 * it; it is not tamper-proof (red-team RR-4).
 */
static int check_debug_port(void)
{
    NtQueryInformationProcess_t fn = resolve_nqip();
    ULONG_PTR port = 0;
    LONG st;
    if (!fn)
        return 0;
    st = fn(GetCurrentProcess(), PROCESSDEBUGPORT_CLASS,
            &port, sizeof(port), NULL);
    if (st >= 0 && port != 0)
        return 1;
    return 0;
}

/*
 * NtQueryInformationProcess(ProcessDebugObjectHandle): the kernel creates a
 * debug object when a debugger attaches. A second view of the same fact as
 * the debug-port query; it goes through the same ntdll export, so the same
 * breakpoint or hook that rewrites one rewrites both.
 */
static int check_debug_object(void)
{
    NtQueryInformationProcess_t fn = resolve_nqip();
    HANDLE obj = NULL;
    LONG st;
    if (!fn)
        return 0;
    st = fn(GetCurrentProcess(), PROCESSDEBUGOBJECTHANDLE_CLASS,
            &obj, sizeof(obj), NULL);
    /* success + valid handle = a debug object exists (STATUS_PORT_NOT_SET,
       0xC0000353, is the no-debugger case and is negative). */
    if (st >= 0 && obj != NULL)
        return 1;
    return 0;
}

/* Tri-state channel accounting: >0 dirty, 0 known-clean, <0 inconclusive. */
static void ad_debug_channel_vote(int state, int *dirty, int *clean)
{
    if (state > 0) {
        ++*dirty;
    } else if (state == 0) {
        ++*clean;
    }
}

/*
 * AD-H3 cross-channel agreement. ProcessDebugPort, ProcessDebugObjectHandle,
 * and ProcessDebugFlags describe the same kernel debug state through three
 * different answer paths. A single-class spoof commonly fixes one answer and
 * leaves another honest (port clean while a debug object exists, or flags
 * claiming no debugger while the port is set). Dirty+clean disagreement is
 * therefore high-confidence spoof evidence and takes the same instant-fail
 * path as ordinary positive detection. All readable channels dirty is the
 * existing detection; all clean is clean; unreadable channels do not vote.
 */
static int antidbg_check_debug_channels_agree(void)
{
    NtQueryInformationProcess_t fn = resolve_nqip();
    ULONG_PTR port = 0;
    HANDLE obj = NULL;
    ULONG flags = 0;
    LONG st;
    int port_state = -1;
    int object_state = -1;
    int flags_state = -1;
    int dirty = 0;
    int clean = 0;

    if (!fn) {
        return 0;
    }

    st = fn(GetCurrentProcess(), PROCESSDEBUGPORT_CLASS,
            &port, sizeof(port), NULL);
    if (st >= 0) {
        port_state = port != 0 ? 1 : 0;
    }

    st = fn(GetCurrentProcess(), PROCESSDEBUGOBJECTHANDLE_CLASS,
            &obj, sizeof(obj), NULL);
    if (st >= 0) {
        object_state = obj != NULL ? 1 : 0;
    } else if (st == AD_STATUS_PORT_NOT_SET) {
        object_state = 0;
    }

    st = fn(GetCurrentProcess(), PROCESSDEBUGFLAGS_CLASS,
            &flags, sizeof(flags), NULL);
    if (st >= 0) {
        /* ProcessDebugFlags returns zero while a debugger is attached and a
         * nonzero no-debug flag when it is not. */
        flags_state = flags == 0 ? 1 : 0;
    }
    /* ProcessDebugFlags is sticky: a process a debugger CREATED with
     * DEBUG_ONLY_THIS_PROCESS keeps NoDebugInherit, so it reads "debugged" for
     * life, also after that debugger detached. Alone it cannot tell a detached
     * debugger from a hidden one, so it only corroborates: it votes dirty only
     * when the port or the object channel is dirty too, and never creates a
     * disagreement on its own (native test
     * test_detach_at_loader_breakpoint_runs_normally). */
    if (flags_state == 1 && port_state != 1 && object_state != 1) {
        flags_state = -1;
    }

    ad_debug_channel_vote(port_state, &dirty, &clean);
    ad_debug_channel_vote(object_state, &dirty, &clean);
    ad_debug_channel_vote(flags_state, &dirty, &clean);

    if (dirty != 0 && clean != 0) {
        return 1;   /* contradictory kernel answers: spoofed channel */
    }
    if (dirty != 0) {
        return 1;   /* every readable channel agrees the process is debugged */
    }
    return 0;
}

/*
 * ---- DBI / instrumentation framework detection ----------------------------
 * Dynamic binary instrumentation engines (Frida, Intel Pin, DynamoRIO) and
 * the ScyllaHide hook library load a known DLL into the target. A rename, or
 * injecting after start-up, defeats it. x64dbg.dll and x32dbg.dll were
 * dropped: x64dbg.dll is the debugger's own DLL, not one it injects into the
 * debuggee, and x32dbg.dll cannot load into a 64-bit process (red-team
 * RR-53). Names
 * are decrypted onto the stack and wiped immediately.
 */
static int daedalus_module_present(const uint8_t *enc, int len,
                                 uint8_t key, uint8_t mul)
{
    char nm[24];   /* longest name ("HookLibraryx64.dll") is 18 + NUL */
    HMODULE h;
    vstr_dec(enc, nm, len, key, mul);
    h = GetModuleHandleA(nm);
    vstr_zero(nm, sizeof(nm));
    return h != NULL ? 1 : 0;
}

static int check_instrumentation(void)
{
    if (daedalus_module_present(_vs_frida_agent,  VSTR_FRIDA_AGENT_LEN,  VSTR_FRIDA_AGENT_KEY,  VSTR_FRIDA_AGENT_MUL))  return 1;
    if (daedalus_module_present(_vs_frida_gadget, VSTR_FRIDA_GADGET_LEN, VSTR_FRIDA_GADGET_KEY, VSTR_FRIDA_GADGET_MUL)) return 1;
    if (daedalus_module_present(_vs_dynamorio,    VSTR_DYNAMORIO_LEN,    VSTR_DYNAMORIO_KEY,    VSTR_DYNAMORIO_MUL))    return 1;
    if (daedalus_module_present(_vs_pinvm,        VSTR_PINVM_LEN,        VSTR_PINVM_KEY,        VSTR_PINVM_MUL))        return 1;
    if (daedalus_module_present(_vs_hooklib,      VSTR_HOOKLIB_LEN,      VSTR_HOOKLIB_KEY,      VSTR_HOOKLIB_MUL))      return 1;
    return 0;
}

/*
 * ---- Parent process check -------------------------------------------------
 * A process launched under a debugger inherits that debugger as its parent.
 * NtQueryInformationProcess(ProcessBasicInformation) gives the parent PID;
 * QueryFullProcessImageNameA gives its path; we compare the basename (case-
 * insensitively) against a set of known debugger executables. Catches
 * "launched under debugger" only. It is a name heuristic: a renamed debugger
 * or any intermediate launcher defeats it, and a renamed launcher that happens
 * to carry a listed name trips it with no debugger.
 *
 * False-positive review (docs/ANTIDEBUG_FALSE_POSITIVES.md):
 *  - devenv.exe is not on the list. Visual Studio's "Start Without Debugging"
 *    and its external-tool launches make devenv the parent of a program that
 *    no debugger is attached to; when Visual Studio does debug, its debugger
 *    attaches, and checks 1, 4, 6 and 7 see that directly.
 *  - The parent PID is the creating process's ID, which Windows hands out
 *    again once that process has exited. A parent that started AFTER this
 *    process is therefore not our parent but a later process reusing the ID
 *    (a launcher that exited, then a debugger opened on a developer's
 *    machine), and it is not matched.
 * A debugger attached AFTER
 * start-up is not caught by anything in this battery: the start-up checks
 * have already run. Only the tamper monitor looks again: its periodic battery
 * (antidbg_run_runtime_battery) and the PEB read at each virtualized call
 * (red-team RR-53).
 */

/* x64 PROCESS_BASIC_INFORMATION (locally defined; winternl.h is not pulled in
 * by WIN32_LEAN_AND_MEAN). InheritedFromUniqueProcessId sits at offset 0x28. */
typedef struct _PBI_LOCAL {
    LONG      ExitStatus;
    PVOID     PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG      BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PBI_LOCAL;

/* Case-insensitive ASCII compare (no CRT). Returns 1 on equal. */
static int ci_ascii_eq(const char *a, const char *b)
{
    for (;;) {
        char ca = *a++;
        char cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 0x20);
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 0x20);
        if (ca != cb) return 0;
        if (ca == 0)  return 1;
    }
}

/* Pointer to the filename component of a path (after the last \ or /). */
static const char *basename_of(const char *path)
{
    const char *base = path;
    const char *p;
    for (p = path; *p != 0; ++p) {
        if (*p == '\\' || *p == '/')
            base = p + 1;
    }
    return base;
}

/* Decrypt one obfuscated debugger basename and compare it to `base`. */
static int name_is_debugger(const char *base, const uint8_t *enc, int len,
                            uint8_t key, uint8_t mul)
{
    char nm[24];   /* longest name ("ollydbg.exe") is 11 + NUL */
    int r;
    vstr_dec(enc, nm, len, key, mul);
    r = ci_ascii_eq(base, nm);
    vstr_zero(nm, sizeof(nm));
    return r;
}

/* 1 when ``parent`` was created no later than this process. The creation
 * times share one clock; equal values (two processes created in one system
 * time tick) count as "before". Unreadable times read as 0: the caller then
 * makes no match, the module's cannot-read, do-not-false-positive rule. */
static int ad_process_created_before_self(HANDLE parent)
{
    FILETIME parent_created, self_created, unused_exit, unused_kernel,
             unused_user;
    ULARGE_INTEGER a, b;

    if (!GetProcessTimes(parent, &parent_created, &unused_exit,
                         &unused_kernel, &unused_user))
        return 0;
    if (!GetProcessTimes(GetCurrentProcess(), &self_created, &unused_exit,
                         &unused_kernel, &unused_user))
        return 0;
    a.LowPart = parent_created.dwLowDateTime;
    a.HighPart = parent_created.dwHighDateTime;
    b.LowPart = self_created.dwLowDateTime;
    b.HighPart = self_created.dwHighDateTime;
    return a.QuadPart <= b.QuadPart ? 1 : 0;
}

static int check_parent_process(void)
{
    NtQueryInformationProcess_t fn = resolve_nqip();
    PBI_LOCAL pbi;
    LONG st;
    DWORD ppid;
    HANDLE hp;
    char  path[MAX_PATH];
    DWORD sz = MAX_PATH;
    const char *base;
    int hit = 0;

    if (!fn)
        return 0;

    pbi.InheritedFromUniqueProcessId = 0;
    st = fn(GetCurrentProcess(), PROCESSBASICINFORMATION_CLASS,
            &pbi, sizeof(pbi), NULL);
    if (st < 0)
        return 0;

    ppid = (DWORD)pbi.InheritedFromUniqueProcessId;
    if (ppid == 0)
        return 0;

    /* PROCESS_QUERY_LIMITED_INFORMATION is enough for QueryFullProcessImageName
       and is grantable even for cross-integrity parents. Failure -> no hit. */
    hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ppid);
    if (!hp)
        return 0;

    /* A process that started after us holds a reused parent PID. */
    if (ad_process_created_before_self(hp) &&
        QueryFullProcessImageNameA(hp, 0, path, &sz) && sz > 0) {
        base = basename_of(path);
        if      (name_is_debugger(base, _vs_x64dbg_exe,  VSTR_X64DBG_EXE_LEN,  VSTR_X64DBG_EXE_KEY,  VSTR_X64DBG_EXE_MUL))  hit = 1;
        else if (name_is_debugger(base, _vs_x32dbg_exe,  VSTR_X32DBG_EXE_LEN,  VSTR_X32DBG_EXE_KEY,  VSTR_X32DBG_EXE_MUL))  hit = 1;
        else if (name_is_debugger(base, _vs_x96dbg_exe,  VSTR_X96DBG_EXE_LEN,  VSTR_X96DBG_EXE_KEY,  VSTR_X96DBG_EXE_MUL))  hit = 1;
        else if (name_is_debugger(base, _vs_ollydbg_exe, VSTR_OLLYDBG_EXE_LEN, VSTR_OLLYDBG_EXE_KEY, VSTR_OLLYDBG_EXE_MUL)) hit = 1;
        else if (name_is_debugger(base, _vs_windbg_exe,  VSTR_WINDBG_EXE_LEN,  VSTR_WINDBG_EXE_KEY,  VSTR_WINDBG_EXE_MUL))  hit = 1;
        else if (name_is_debugger(base, _vs_ida_exe,     VSTR_IDA_EXE_LEN,     VSTR_IDA_EXE_KEY,     VSTR_IDA_EXE_MUL))     hit = 1;
        else if (name_is_debugger(base, _vs_ida64_exe,   VSTR_IDA64_EXE_LEN,   VSTR_IDA64_EXE_KEY,   VSTR_IDA64_EXE_MUL))   hit = 1;
    }

    CloseHandle(hp);
    vstr_zero(path, sizeof(path));
    return hit;
}

/*
 * The device's fixed TSC-read overhead, in cycles: the minimum of
 * RDTSC_ITERATIONS measurements of two adjacent lfence-serialized TSC reads
 * with no work between them.
 *
 * On bare metal it is a few tens of cycles. On a guest whose hypervisor traps
 * rdtsc it can be six figures, which is why an absolute threshold cannot be
 * shipped: on such a device every clean window looks like a stepped one.
 */
static uint64_t tsc_pair_floor(void)
{
    uint64_t best = ~0ull;
    int i;

    for (i = 0; i < RDTSC_ITERATIONS; ++i) {
        uint64_t t0, t1, delta;

        _mm_lfence();
        t0 = __rdtsc();
        _mm_lfence();
        t1 = __rdtsc();
        _mm_lfence();

        delta = t1 - t0;
        if (delta < best)
            best = delta;
    }
    return best;
}

/*
 * Effective limit for a timing gate, or 0 when this device cannot witness
 * timing at all. Returning 0 means the gate never fires: a machine whose best
 * case already exceeds RDTSC_UNMEASURABLE cannot distinguish a stepped
 * instruction from its own TSC cost, and killing a clean process on such a
 * machine is worse than missing a debugger.
 */
static uint64_t rdtsc_limit(uint64_t floor, uint64_t threshold)
{
    uint64_t scaled;

    if (floor >= RDTSC_UNMEASURABLE)
        return 0;
    scaled = floor * RDTSC_FLOOR_MARGIN;
    return scaled > threshold ? scaled : threshold;
}

/*
 * (10) Trivial-op RDTSC gate. Keep the smallest delta across N iterations; flag
 *      only if that minimum beats the device-relative limit.
 */
static int check_rdtsc_timing(void)
{
    uint64_t best = ~0ull;
    uint64_t limit;
    int i;

    limit = rdtsc_limit(tsc_pair_floor(), RDTSC_THRESHOLD);
    if (limit == 0)
        return 0;

    for (i = 0; i < RDTSC_ITERATIONS; ++i) {
        uint64_t t0, t1, delta;
        volatile int trivial = i;

        _mm_lfence();
        t0 = __rdtsc();
        _mm_lfence();

        trivial = trivial + 1;   /* the trivial, un-elidable operation */

        _mm_lfence();
        t1 = __rdtsc();
        _mm_lfence();

        delta = t1 - t0;
        if (delta < best)
            best = delta;
    }

    return best > limit ? 1 : 0;
}

/*
 * (11) RDTSC gate around a GetTickCount64 call -- a second, independent timing
 *      probe over a different code path (an actual imported API rather than a
 *      register op). Min-of-N against the same device-relative limit.
 */
static int check_rdtsc_api_timing(void)
{
    uint64_t best = ~0ull;
    uint64_t limit;
    int i;

    limit = rdtsc_limit(tsc_pair_floor(), RDTSC_API_THRESHOLD);
    if (limit == 0)
        return 0;

    for (i = 0; i < RDTSC_API_ITERATIONS; ++i) {
        uint64_t t0, t1, delta;

        _mm_lfence();
        t0 = __rdtsc();
        _mm_lfence();

        (void)GetTickCount64();  /* imported call -> not elided; balloons if traced */

        _mm_lfence();
        t1 = __rdtsc();
        _mm_lfence();

        delta = t1 - t0;
        if (delta < best)
            best = delta;
    }

    return best > limit ? 1 : 0;
}

/*
 * (12) QueryPerformanceCounter wall-clock gate. Independent clock source from
 *      RDTSC. Min-of-QPC_RUNS to shrug off a stray preemption; flag only if the
 *      fastest run's elapsed microseconds exceed QPC_ELAPSED_US_MAX.
 */
static int check_qpc_timing(void)
{
    LARGE_INTEGER f;
    uint64_t freq, best_us = ~0ull;
    int r;

    if (!QueryPerformanceFrequency(&f) || f.QuadPart == 0)
        return 0;   /* no usable QPC -> cannot judge, do not false-positive */
    freq = (uint64_t)f.QuadPart;

    for (r = 0; r < QPC_RUNS; ++r) {
        LARGE_INTEGER q0, q1;
        volatile uint64_t sink = 0;
        uint64_t us;
        int i;

        QueryPerformanceCounter(&q0);
        for (i = 0; i < QPC_WORKLOAD_ITERS; ++i)
            sink += (uint64_t)i;
        QueryPerformanceCounter(&q1);

        us = ((uint64_t)(q1.QuadPart - q0.QuadPart) * 1000000ull) / freq;
        if (us < best_us)
            best_us = us;
    }

    return best_us > QPC_ELAPSED_US_MAX ? 1 : 0;
}

/* hi:lo of a*b, unsigned 128-bit. */
static void xchk_mul128(uint64_t a, uint64_t b, uint64_t *hi, uint64_t *lo)
{
    *lo = _umul128(a, b, hi);
}

/* (x_hi:x_lo) > XCHK_TOLERANCE * (y_hi:y_lo). Both products are below 2^126
 * (each factor is a 63-bit interval), so the scaled value cannot overflow. */
static int xchk_exceeds_tolerance(uint64_t x_hi, uint64_t x_lo,
                                  uint64_t y_hi, uint64_t y_lo)
{
    uint64_t s_hi = (y_hi << 2) | (y_lo >> 62);
    uint64_t s_lo = y_lo << 2;   /* XCHK_TOLERANCE == 4 */

    if (x_hi != s_hi)
        return x_hi > s_hi;
    return x_lo > s_lo;
}

/* One round: 1 when the two workloads' clock ratios diverge past the
 * tolerance, 0 when they agree, -1 when the round cannot be judged. */
static int xchk_round(void)
{
    LARGE_INTEGER a0, a1, b0, b1;
    uint64_t ta0, ta1, tb0, tb1;
    uint64_t tsc_a, tsc_b, qpc_a, qpc_b;
    uint64_t c1_hi, c1_lo, c2_hi, c2_lo;
    volatile uint64_t sink = 0;
    int i;

    /* Measurement A: small workload. */
    QueryPerformanceCounter(&a0);
    _mm_lfence(); ta0 = __rdtsc(); _mm_lfence();
    for (i = 0; i < XCHK_ITERS_A; ++i)
        sink += (uint64_t)i;
    _mm_lfence(); ta1 = __rdtsc(); _mm_lfence();
    QueryPerformanceCounter(&a1);

    /* Measurement B: 8x workload, identical bracketing. */
    QueryPerformanceCounter(&b0);
    _mm_lfence(); tb0 = __rdtsc(); _mm_lfence();
    for (i = 0; i < XCHK_ITERS_B; ++i)
        sink += (uint64_t)i;
    _mm_lfence(); tb1 = __rdtsc(); _mm_lfence();
    QueryPerformanceCounter(&b1);

    /* A clock that ran backwards, or an interval of zero (granularity too
     * coarse, or a stalled clock), cannot be judged. */
    if (ta1 <= ta0 || tb1 <= tb0 ||
        a1.QuadPart <= a0.QuadPart || b1.QuadPart <= b0.QuadPart)
        return -1;
    tsc_a = ta1 - ta0;
    tsc_b = tb1 - tb0;
    qpc_a = (uint64_t)(a1.QuadPart - a0.QuadPart);
    qpc_b = (uint64_t)(b1.QuadPart - b0.QuadPart);

    /* Honest hardware: tsc_a*qpc_b == tsc_b*qpc_a. Flag a >4x divergence,
     * compared in 128 bits so a long stall cannot wrap a product. */
    xchk_mul128(tsc_a, qpc_b, &c1_hi, &c1_lo);
    xchk_mul128(tsc_b, qpc_a, &c2_hi, &c2_lo);
    if (xchk_exceeds_tolerance(c1_hi, c1_lo, c2_hi, c2_lo) ||
        xchk_exceeds_tolerance(c2_hi, c2_lo, c1_hi, c1_lo))
        return 1;
    return 0;
}

/*
 * (13) RDTSC vs QPC crosscheck. See the XCHK_* comment above for the theory.
 *      Preemption INSIDE a bracket inflates that measurement's tsc AND qpc
 *      together, preserving the ratio identity; a stall BETWEEN the clocks'
 *      reads does not, which is why every one of XCHK_ROUNDS rounds must
 *      diverge before this reports.
 */
static int check_timing_crosscheck(void)
{
    LARGE_INTEGER f;
    int r;

    if (!QueryPerformanceFrequency(&f) || f.QuadPart == 0)
        return 0;
    for (r = 0; r < XCHK_ROUNDS; ++r) {
        if (xchk_round() != 1)
            return 0;   /* an agreeing or unjudgeable round: not a spoof */
    }
    return 1;
}

/*
 * The loader's PackInfo sentinel (defined in stub_main.c). On detection we
 * destroy the key material here, BEFORE the loader's ExitProcess, so that an
 * analyst who patches out the exit and resumes finds only zeros in .data.
 */
extern volatile PackInfo g_packinfo;

/* Set once any check in this file fires. The loader's tripwires return a
 * plain failure through pe_loader_run, and the EXE entry reads this latch to
 * tell a detection (exit LETHE_EXIT_DETECTED) from a load failure (exit 1). */
static volatile LONG g_antidbg_fired;

int antidbg_detection_fired(void)
{
    return g_antidbg_fired != 0;
}

/*
 * One OutputDebugString line naming what fired and the exit code, so a launcher,
 * CI job or user can tell a detection from a successful run (red-team RR-52).
 * No CRT: the line is assembled by hand on the stack. The text says nothing a
 * reader of the source does not already know.
 */
void lethe_report_detection(const char *source, int exiting)
{
    static const char head[] = "Lethe: ";
    static const char tail_exit[] =
        ": debugger or tampering detected, exiting with code 13\n";
    static const char tail_dll[] =
        ": debugger or tampering detected, refusing the DLL load\n";
    const char *tail = exiting ? tail_exit : tail_dll;
    char line[192];
    size_t n = 0, i;

    for (i = 0; head[i] && n < sizeof(line) - 1; ++i)
        line[n++] = head[i];
    for (i = 0; source && source[i] && n < sizeof(line) - sizeof(tail_dll); ++i)
        line[n++] = source[i];
    for (i = 0; tail[i] && n < sizeof(line) - 1; ++i)
        line[n++] = tail[i];
    line[n] = '\0';
    OutputDebugStringA(line);
}

static void wipe_master_key(void)
{
    InterlockedExchange(&g_antidbg_fired, 1);
    /* Destroy the code-hash-bound master key and its salt through the shared
       fail-closed wipe (failclosed.c), so there is one implementation of "the
       key is gone". A tripwire returns detection to its caller rather than
       exiting here, and a packed DLL merely fails its load, so the wipe has
       to happen at the moment the check fires. */
    lethe_fail_closed_wipe();
}

/*
 * ---- Scattered tripwire checks (defense-in-depth) -------------------------
 *
 * Each tripwire uses a DIFFERENT anti-debug technique and independently wipes
 * key material + returns detection to its caller. Called at multiple points
 * during the unpack flow (pe_loader.c, stub_main.c) so that NOP'ing the main
 * antidbg_check() prologue ("xor eax,eax; ret") does NOT defeat all detection.
 *
 * __declspec(noinline) prevents MSVC from merging or inlining the call sites;
 * each tripwire must be a distinct call target to force an attacker to find and
 * patch every one individually.
 */

/* Tripwire 1: PEB->BeingDebugged (placed after section decryption). */
__declspec(noinline) int antidbg_tripwire_peb(void)
{
    const uint8_t *peb = (const uint8_t *)__readgsqword(0x60);
    if (peb && peb[PEB_BEINGDEBUGGED_OFF] != 0) {
        wipe_master_key();
        return 1;
    }
    return 0;
}

/* Tripwire 2 (placed after import resolution). The name is historical: it
 * read the NtGlobalFlag heap bits, which stay set after a debugger that
 * started the process detaches, so it killed launches with no debugger
 * present (red-team RR-42). It now asks for the debug port (check 6), which
 * is set only while a debugger is attached. The symbol is kept because the
 * loader's call site and the stub_hooks.h boundary name it. */
__declspec(noinline) int antidbg_tripwire_ntgf(void)
{
    if (check_debug_port()) {
        wipe_master_key();
        return 1;
    }
    return 0;
}

/* Tripwire 3: RDTSC timing gate (placed before OEP transfer in stub_main).
 * Uses the same device-relative limit as check_rdtsc_timing(): a guest that
 * traps rdtsc, or a machine whose turbo state changed under load, must not be
 * killed for measuring slow. */
__declspec(noinline) int antidbg_tripwire_rdtsc(void)
{
    uint64_t best = ~0ull;
    uint64_t limit;
    int i;

    limit = rdtsc_limit(tsc_pair_floor(), RDTSC_THRESHOLD);
    if (limit == 0)
        return 0;

    for (i = 0; i < RDTSC_ITERATIONS; ++i) {
        uint64_t t0, t1, delta;
        volatile int trivial = i;
        _mm_lfence();
        t0 = __rdtsc();
        _mm_lfence();
        trivial = trivial + 1;
        _mm_lfence();
        t1 = __rdtsc();
        _mm_lfence();
        delta = t1 - t0;
        if (delta < best)
            best = delta;
    }
    if (best > limit) {
        wipe_master_key();
        return 1;
    }
    return 0;
}

/* Tripwire 4: Hardware breakpoints DR0-DR3 (placed after relocation). */
__declspec(noinline) int antidbg_tripwire_hwbp(void)
{
    /* Placed after relocation, still on the loader's thread; the read is the
     * suspended cross-thread probe, so it is absent in DLL mode (a probe's
     * start routine would wait on the loader lock this thread holds). */
    if (check_hardware_breakpoints((int)g_packinfo.is_dll)) {
        wipe_master_key();
        return 1;
    }
    return 0;
}

/*
 * Public hook. Returns nonzero only on confident detection. Runs the layered
 * checks cheapest-first and short-circuits on the first hit; on any hit it
 * destroys the key material before returning so the loader's clean exit leaves
 * nothing to recover.
 */
int antidbg_check(void)
{
    const uint8_t *peb = (const uint8_t *)__readgsqword(0x60);
    int detected = 0;

    if      (check_being_debugged(peb))     detected = 1;
    else if (check_remote_debugger())       detected = 1;
    else if (check_hardware_breakpoints((int)g_packinfo.is_dll))
                                            detected = 1;
    else if (check_debug_port())            detected = 1;
    else if (check_debug_object())          detected = 1;
    else if (check_instrumentation())       detected = 1;
    else if (check_parent_process())        detected = 1;
    else if (check_rdtsc_timing())          detected = 1;
    else if (check_rdtsc_api_timing())      detected = 1;
    else if (check_qpc_timing())            detected = 1;
    else if (check_timing_crosscheck())     detected = 1;

    if (detected) {
        wipe_master_key();
        return 1;
    }
    return 0;
}

/*
 * Extended check. Historically this added an INT3 (0xCC) self-scan of the
 * stub's .text on top of antidbg_check(); that scan was removed because MSVC
 * Release inter-function padding (0xCC) made it fire on every packed binary
 * (see the file header). The signature is frozen (stub_hooks.h), and the
 * loader / stub_main.c still call this with the stub .text bounds, so the
 * parameters are retained but intentionally unused. It now runs exactly the
 * same checks as antidbg_check() (which includes the key wipe on detection).
 */
int antidbg_check_extended(const void *image_base, uint32_t text_rva,
                           uint32_t text_size)
{
    (void)image_base;
    (void)text_rva;
    (void)text_size;
    return antidbg_check();
}

/*
 * Periodic-safe runtime battery for the tamper monitor (stub_hooks.h).
 *
 * This is ADDITIVE and does not alter antidbg_check()'s dispatch. It reuses only
 * the existing static checks that remain correct when re-run repeatedly after
 * startup and that catch attach-after-start:
 *   - CheckRemoteDebuggerPresent   (check_remote_debugger)
 *   - ProcessDebugPort/ObjectHandle/Flags agreement
 *                                  (antidbg_check_debug_channels_agree)
 *   - RDTSC timing gate            (check_rdtsc_timing)
 * It also checks the consumed ntdll syscall-stub shapes each tick, but that
 * low-confidence result only adds suspicion weight and never changes this
 * function's return value by itself.
 * The process-creation-time PEB/heap/NtGlobalFlag flags are intentionally
 * excluded here: they describe how the process was launched, not a live attach,
 * so they belong to the one-shot startup path. The ``_with_pool`` variant also
 * reads the OEP thread's DR0-DR3 (+DR7, recorded) through the private pool
 * channel above; a NULL target preserves the original four-check battery.
 *
 * ``seed`` rotates the evaluation order each tick so patching one fixed prologue
 * does not silently defeat the whole battery over the process lifetime. On a hit
 * the key material is destroyed (as the tripwires do) before returning nonzero.
 */
static int antidbg_run_runtime_battery_impl(uint32_t seed,
                                            HANDLE hwbp_target)
{
    int detected = 0;
    unsigned i;
    unsigned slots = hwbp_target ? 4u : 3u;
    unsigned rot = (unsigned)(seed % slots);

    for (i = 0; i < slots && !detected; ++i) {
        unsigned which = (i + rot) % slots;
        switch (which) {
        case 0: detected = check_remote_debugger(); break;
        case 1: detected = antidbg_check_debug_channels_agree(); break;
        case 2: detected = check_rdtsc_timing();    break;
        default:
            detected = antidbg_hwbp_check_via_pool(hwbp_target);
            break;
        }
    }

    /* A mismatched ntdll stub is evidence, not proof: feed the guarded
     * suspicion score and let the tamper worker's threshold decide. With no
     * monitor installed the add is a no-op and this battery still returns 0. */
    if (!detected && ad_check_ntdll_stub_shape()) {
        (void)tamperguard_suspicion_add(AD_STUB_SHAPE_SUSPICION_WEIGHT);
    }

    /* The battery runs only inside the EXE tamper monitor, while the program's
     * threads are live. Wiping here and returning would leave a window before
     * the monitor claims the shared fail-closed flag, in which a virtualized
     * call fails on the revoked key and fast-fails (0xC0000409) ahead of the
     * detection's 13. lethe_fail_closed() claims the flag first, then wipes. */
    if (detected)
        lethe_fail_closed("anti-debug at runtime", LETHE_FC_NORMAL);
    return 0;
}

__declspec(noinline) int antidbg_run_runtime_battery(uint32_t seed)
{
    return antidbg_run_runtime_battery_impl(seed, NULL);
}

/* Runtime variant for the tamper monitor: the OEP thread handle is supplied by
 * that monitor, and its DRs are read through the private threadpool instead of
 * a dedicated thread. The existing probe path remains for startup/decoy use. */
__declspec(noinline) int antidbg_run_runtime_battery_with_pool(
    uint32_t seed, HANDLE target_thread)
{
    return antidbg_run_runtime_battery_impl(seed, target_thread);
}

/*
 * VM-entry environment measurement (stage 4 input). Every channel is read on
 * every call so the returned word is a complete diagnostic mask, not merely
 * the first dirty bit. This function deliberately keeps the microsecond-cost
 * set: two PEB fields, three NtQIP calls, a few ntdll prologue bytes, and two
 * atomic tamperguard reads. It owns no state, performs no allocation, and
 * never wipes or terminates: nonzero is evidence for the key-folding consumer,
 * not an action.
 */
uint64_t antidbg_env_word(void)
{
    const uint8_t *peb = (const uint8_t *)__readgsqword(0x60);
    uint64_t word = 0;

    if (check_being_debugged(peb)) {
        word |= ANTIDBG_ENV_PEB_BEING_DEBUGGED;
    }
    /* Not folded, though their bits stay reserved in antidebug.h:
     *  - ANTIDBG_ENV_PEB_NTGLOBALFLAG: the heap-debug bits stay set after a
     *    debugger that started the process detaches, and under heap-debugging
     *    IFEO / Application Verifier settings, so they killed launches with no
     *    debugger (the red-team lane removed the check for that reason).
     *  - ANTIDBG_ENV_NTDLL_SYSCALL_SHAPE: security products commonly hook the
     *    ntdll stubs this inspects, so the shape differs on clean machines that
     *    run them. In the key, either one turns a false positive into every
     *    virtualized call failing, with nothing to tune. */
    if (antidbg_check_debug_channels_agree()) {
        word |= ANTIDBG_ENV_DEBUG_CHANNEL_AGREE;
    }
    /* Zero asks tamperguard_heartbeat_stale() for its documented built-in
     * maximum tick interval (clamped up when necessary) and three-interval
     * staleness bound. A missing monitor contributes 0 by that API's design:
     * whether absence is fatal is a policy decision for the consumer. */
    if (tamperguard_heartbeat_stale(0)) {
        word |= ANTIDBG_ENV_TG_HEARTBEAT_STALE;
    }
    if (tamperguard_suspicion_at_threshold()) {
        word |= ANTIDBG_ENV_TG_SUSPICION_THRESHOLD;
    }
    return word;
}
