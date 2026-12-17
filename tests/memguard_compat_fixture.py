"""Native application-compatibility fixture for the memory guard.

Generates and builds (CMake + MSVC, static CRT, C++ with /EHsc) a first-party
x64 console program that behaves the way real applications do around the
memory guard's machinery -- exceptions, handlers, run-time code, threads -- so
a test can pack it with ``--memory-guard`` (with and without
``--memory-guard-evict``) and require exactly the output of the unpacked
program.

Every handler, filter, callback and thread procedure the scenarios rely on sits
in its own executable section (``#pragma code_seg``), so the first time it runs
its page is still encrypted and ``PAGE_NOACCESS``: the guard must activate it
*from inside* exception dispatch, the unhandled-exception filter, the thread
pool, a fiber switch, a TLS callback and so on. 64 generated leaf functions of
about one page each in ``.text`` give the eviction sweep many pages to re-arm
and the workloads many pages to fault back in.

Line protocol (stdin -> stdout, one ``DONE <hex>`` per command, as in
``memguard_native_fixture``; ``ROUNDS``/``THREADS`` are decimal, THREADS <= 16):

  veh R T        program VEHs: a FIRST handler repairs read faults on the
                 program's own NOACCESS pages, a LAST handler repairs write
                 faults on read-only pages and claims PAGE_GUARD hits, a
                 vectored CONTINUE handler counts resumptions
  vehchurn R T   one thread registers/removes a first VEH and a first VCH in a
                 loop while T threads run cold code, C++ throws and SEH faults
  uef R T        SetUnhandledExceptionFilter filter that repairs faults on
                 worker threads that have no handler of their own
  seh R T        __try/__except (AV, RaiseException), __finally run by unwind,
                 an __except filter returning EXCEPTION_CONTINUE_EXECUTION
  cxx R T        C++ throw across frames in three sections, RAII destructors,
                 rethrow, std::exception_ptr
  jit R T        VirtualAlloc RW -> write code -> RX -> execute; the JIT frame
                 has RtlAddFunctionTable unwind data and calls a guarded
                 function that raises through it; W^X re-patch; free
  early          join the threads started by a C++ static initializer and by
                 the program's TLS callback (DLL_PROCESS_ATTACH)
  late R T       CreateThread, _beginthreadex, CREATE_SUSPENDED + resume, and
                 ExitThread from inside a guarded function
  pool N         TrySubmitThreadpoolCallback, CreateThreadpoolWork and
                 QueueUserWorkItem callbacks in a cold section
  fiber R T      per thread: ConvertThreadToFiber, 4 fibers round-robin
                 (cold code, C++ and SEH exceptions inside fibers), FLS
                 callback on DeleteFiber
  stress I T     T threads x I iterations mixing all of the above plus thread
                 churn and short idle gaps
  counter K      value of handler counter K (see ``COUNTERS``)
  hsum           low 32 bits of the handlers' work checksum
  crash M        install a crash-reporter filter and crash (write to address
                 0x40..): M bit 0 = crash on a worker thread while four threads
                 run guarded code, bit 1 = also write a minidump to
                 %LETHE_COMPAT_DUMP%. The filter prints
                 ``CRASH <code> <flags> <bytes-hash>`` [``DUMP <ok>``] and
                 returns EXCEPTION_EXECUTE_HANDLER (exit code = the exception)
  sleep MS / quit

All results are deterministic (per-thread results are combined in thread order,
handler counters only count events the script itself causes).
"""

from __future__ import annotations

import random
from pathlib import Path

from tests import memguard_native_fixture as fx

NF = 64
STATEMENTS = 200

# Indices for ``counter K``. The *_IMAGE_AV counters must stay 0: they count
# access violations on an address inside the program image that reached a
# program handler -- i.e. a guard fault leaking into program code.
COUNTERS = {
    "first_repair": 0,
    "last_readonly": 1,
    "last_guard_page": 2,
    "vch_own": 3,
    "first_image_av": 4,
    "last_image_av": 5,
    "vch_image_av": 6,
    "uef_repair": 7,
    "seh_repair": 8,
    "churn_image_av": 9,
    "finally_runs": 10,
    "dtors": 11,
    "fls_callbacks": 12,
    "first_calls": 13,
}


def _function(index: int, rng: random.Random) -> str:
    body = []
    for _ in range(STATEMENTS):
        a = rng.getrandbits(32) | 1
        b = rng.getrandbits(32)
        body.append(f"    s = (s ^ 0x{b:08x}u) * 0x{a:08x}u;")
    return (f"__declspec(noinline) uint32_t f{index:03d}(uint32_t x)\n{{\n"
            f"    volatile uint32_t s = x + {index}u;\n" + "\n".join(body) +
            "\n    return s;\n}\n")


_SOURCE = r'''
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dbghelp.h>
#include <process.h>
#include <stdint.h>
#include <string.h>
#include <exception>
#include <stdexcept>

#pragma comment(lib, "dbghelp.lib")

#define NF @@NF@@
#define SLOTS 64
typedef uint32_t (*fn_t)(uint32_t);

extern "C" {
@@FUNCS@@
}

static fn_t const g_fn[NF] = {
    @@TABLE@@
};

/* ---- output ------------------------------------------------------------- */

static HANDLE g_out;
static SRWLOCK g_out_lock = SRWLOCK_INIT;

static int put_hex(char *buf, int n, uint32_t v)
{
    int i;
    buf[n++] = ' ';
    for (i = 7; i >= 0; --i) {
        uint32_t d = (v >> (i * 4)) & 0xFu;
        buf[n++] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
    }
    return n;
}

static void out_vals(const char *prefix, const uint32_t *v, int count)
{
    char buf[128];
    int n = 0, i;
    DWORD w = 0;
    while (prefix[n] && n < 40) { buf[n] = prefix[n]; ++n; }
    for (i = 0; i < count; ++i) n = put_hex(buf, n, v[i]);
    buf[n++] = '\r'; buf[n++] = '\n';
    AcquireSRWLockExclusive(&g_out_lock);
    WriteFile(g_out, buf, (DWORD)n, &w, NULL);
    ReleaseSRWLockExclusive(&g_out_lock);
}

static void out_line(const char *prefix, uint32_t v) { out_vals(prefix, &v, 1); }

/* ---- shared state ------------------------------------------------------- */

static ULONG_PTR g_img_lo, g_img_hi;
static void * volatile g_lazy[SLOTS];      /* read faults: FIRST VEH repairs   */
static void * volatile g_ro[SLOTS];        /* write faults: LAST VEH repairs   */
static void * volatile g_gp[SLOTS];        /* PAGE_GUARD: LAST VEH claims      */
static void * volatile g_uefp[SLOTS];      /* top-level filter repairs         */
static void * volatile g_sehp[SLOTS];      /* __except filter repairs          */
static volatile LONG g_cnt[16];
static volatile LONG64 g_hsum;
static volatile LONG g_churn_stop;

enum { C_FIRST_REPAIR, C_LAST_RO, C_LAST_GUARD, C_VCH_OWN, C_FIRST_IMAGE_AV,
       C_LAST_IMAGE_AV, C_VCH_IMAGE_AV, C_UEF_REPAIR, C_SEH_REPAIR,
       C_CHURN_IMAGE_AV, C_FINALLY, C_DTORS, C_FLS, C_FIRST_CALLS };

static uint32_t run_fn(uint32_t lo, uint32_t count, uint32_t seed)
{
    uint32_t acc = seed, i;
    for (i = 0; i < count; ++i)
        acc = acc * 31u + g_fn[(lo + i) % NF](acc + i);
    return acc;
}

static int in_pages(void * volatile const *t, ULONG_PTR a)
{
    int i;
    for (i = 0; i < SLOTS; ++i) {
        ULONG_PTR p = (ULONG_PTR)t[i];
        if (p && a >= p && a < p + 4096u) return 1;
    }
    return 0;
}

static int owned_page(ULONG_PTR a)
{
    return in_pages(g_lazy, a) || in_pages(g_ro, a) || in_pages(g_gp, a) ||
           in_pages(g_uefp, a) || in_pages(g_sehp, a);
}

static int in_image(ULONG_PTR a) { return a >= g_img_lo && a < g_img_hi; }

static uint8_t *page_alloc(DWORD prot)
{
    uint8_t *p = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, prot);
    if (!p) ExitProcess(92);
    return p;
}

static void page_protect(void *p, DWORD prot)
{
    DWORD old = 0;
    if (!VirtualProtect(p, 4096, prot, &old)) ExitProcess(93);
}

static void work_add(ULONG_PTR a, uint32_t salt)
{
    InterlockedAdd64(&g_hsum, (LONG64)run_fn((uint32_t)(a & 0xFFFu) % NF, 2, salt));
}

/* ---- program vectored handlers (each in its own cold section) ----------- */

#pragma code_seg(push, ".xa1")
extern "C" __declspec(noinline) LONG CALLBACK app_veh_first(PEXCEPTION_POINTERS ep)
{
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    ULONG_PTR a;
    if (er->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || er->NumberParameters < 2)
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_cnt[C_FIRST_CALLS]);
    a = er->ExceptionInformation[1];
    if (in_image(a)) {
        InterlockedIncrement(&g_cnt[C_FIRST_IMAGE_AV]);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (er->ExceptionInformation[0] == 0 && in_pages(g_lazy, a)) {
        work_add(a, 0x51u);
        page_protect((void *)(a & ~(ULONG_PTR)0xFFF), PAGE_READWRITE);
        InterlockedIncrement(&g_cnt[C_FIRST_REPAIR]);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#pragma code_seg(pop)

#pragma code_seg(push, ".xa2")
extern "C" __declspec(noinline) LONG CALLBACK app_veh_last(PEXCEPTION_POINTERS ep)
{
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    ULONG_PTR a;
    if (er->NumberParameters < 2) return EXCEPTION_CONTINUE_SEARCH;
    a = er->ExceptionInformation[1];
    if (er->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION && in_pages(g_gp, a)) {
        work_add(a, 0x52u);
        InterlockedIncrement(&g_cnt[C_LAST_GUARD]);
        return EXCEPTION_CONTINUE_EXECUTION;   /* the guard bit is gone: retry */
    }
    if (er->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    if (in_image(a)) {
        InterlockedIncrement(&g_cnt[C_LAST_IMAGE_AV]);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (er->ExceptionInformation[0] == 1 && in_pages(g_ro, a)) {
        work_add(a, 0x53u);
        page_protect((void *)(a & ~(ULONG_PTR)0xFFF), PAGE_READWRITE);
        InterlockedIncrement(&g_cnt[C_LAST_RO]);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#pragma code_seg(pop)

#pragma code_seg(push, ".xa3")
extern "C" __declspec(noinline) LONG CALLBACK app_vch(PEXCEPTION_POINTERS ep)
{
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    if ((er->ExceptionCode == EXCEPTION_ACCESS_VIOLATION ||
         er->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) && er->NumberParameters >= 2) {
        ULONG_PTR a = er->ExceptionInformation[1];
        if (in_image(a)) InterlockedIncrement(&g_cnt[C_VCH_IMAGE_AV]);
        else if (owned_page(a)) InterlockedIncrement(&g_cnt[C_VCH_OWN]);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#pragma code_seg(pop)

#pragma code_seg(push, ".xa4")
extern "C" __declspec(noinline) LONG CALLBACK churn_veh(PEXCEPTION_POINTERS ep)
{
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    if (er->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && er->NumberParameters >= 2 &&
        in_image(er->ExceptionInformation[1]))
        InterlockedIncrement(&g_cnt[C_CHURN_IMAGE_AV]);
    return EXCEPTION_CONTINUE_SEARCH;
}
extern "C" __declspec(noinline) LONG CALLBACK churn_vch(PEXCEPTION_POINTERS ep)
{
    return churn_veh(ep);
}
#pragma code_seg(pop)

static PVOID g_h_first, g_h_last, g_h_vch;

static void install_app_handlers(void)
{
    if (g_h_first) return;
    g_h_first = AddVectoredExceptionHandler(1, app_veh_first);
    g_h_last = AddVectoredExceptionHandler(0, app_veh_last);
    g_h_vch = AddVectoredContinueHandler(1, app_vch);
    if (!g_h_first || !g_h_last || !g_h_vch) ExitProcess(94);
}

/* ---- threads ------------------------------------------------------------ */

typedef uint32_t (*job_fn)(uint32_t slot, uint32_t rounds);
struct Job { job_fn fn; uint32_t slot, rounds, result; };

static DWORD WINAPI job_thread(LPVOID p)
{
    Job *j = (Job *)p;
    j->result = j->fn(j->slot, j->rounds);
    return 0;
}

static uint32_t run_threads(job_fn fn, uint32_t rounds, uint32_t threads, uint32_t slot_base)
{
    Job jobs[16];
    HANDLE th[16];
    uint32_t t, acc = 0;
    if (threads == 0) threads = 1;
    if (threads > 16) threads = 16;
    for (t = 0; t < threads; ++t) {
        jobs[t].fn = fn; jobs[t].slot = slot_base + t; jobs[t].rounds = rounds;
        jobs[t].result = 0;
        th[t] = CreateThread(NULL, 0, job_thread, &jobs[t], 0, NULL);
        if (!th[t]) ExitProcess(91);
    }
    WaitForMultipleObjects(threads, th, TRUE, INFINITE);
    for (t = 0; t < threads; ++t) {
        CloseHandle(th[t]);
        acc = acc * 131u + jobs[t].result;
    }
    return acc;
}

/* ---- veh ---------------------------------------------------------------- */

static uint32_t veh_step(uint8_t *lazy, uint8_t *ro, uint8_t *gp, uint32_t k, uint32_t acc)
{
    volatile uint32_t *p = (volatile uint32_t *)(lazy + ((k * 52u) & 0xFFCu));
    acc = acc * 31u + *p;                       /* read fault -> FIRST VEH */
    *p = run_fn(k % NF, 2, acc);
    page_protect(lazy, PAGE_NOACCESS);
    page_protect(gp, PAGE_READWRITE | PAGE_GUARD);
    acc += *(volatile uint32_t *)(gp + 8);      /* guard page -> LAST VEH */
    *(volatile uint32_t *)(gp + 8) = acc;
    page_protect(ro, PAGE_READONLY);
    *(volatile uint32_t *)(ro + 16) = acc ^ k;  /* write fault -> LAST VEH */
    acc ^= *(volatile uint32_t *)(ro + 16) * 3u;
    return acc;
}

static uint32_t veh_job(uint32_t slot, uint32_t rounds)
{
    uint8_t *lazy = page_alloc(PAGE_NOACCESS);
    uint8_t *ro = page_alloc(PAGE_READONLY);
    uint8_t *gp = page_alloc(PAGE_READWRITE);
    uint32_t acc = slot * 0x9E3779B9u, k;
    g_lazy[slot] = lazy; g_ro[slot] = ro; g_gp[slot] = gp;
    for (k = 0; k < rounds; ++k) {
        acc = veh_step(lazy, ro, gp, k, acc);
        if ((k & 7u) == 7u) Sleep(20);          /* let idle pages age out */
    }
    g_lazy[slot] = NULL; g_ro[slot] = NULL; g_gp[slot] = NULL;
    VirtualFree(lazy, 0, MEM_RELEASE); VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(gp, 0, MEM_RELEASE);
    return acc;
}

/* ---- seh ---------------------------------------------------------------- */

#pragma code_seg(push, ".xd1")
extern "C" __declspec(noinline) uint32_t seh_fault_read(volatile uint32_t *p) { return *p + 1u; }
extern "C" __declspec(noinline) void seh_raise(uint32_t v)
{
    ULONG_PTR args[2];
    args[0] = v; args[1] = v ^ 0xA5A5u;
    RaiseException(0xE0005345u, 0, 2, args);
}
#pragma code_seg(pop)

#pragma code_seg(push, ".xd2")
extern "C" __declspec(noinline) int seh_filter(DWORD code, PEXCEPTION_POINTERS ep, uint32_t *out)
{
    if (code == EXCEPTION_ACCESS_VIOLATION) {
        *out = (uint32_t)ep->ExceptionRecord->ExceptionInformation[1];
        return EXCEPTION_EXECUTE_HANDLER;
    }
    if (code == 0xE0005345u) {
        *out = (uint32_t)(ep->ExceptionRecord->ExceptionInformation[0] +
                          ep->ExceptionRecord->ExceptionInformation[1]);
        return EXCEPTION_EXECUTE_HANDLER;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
extern "C" __declspec(noinline) int seh_repair_filter(PEXCEPTION_POINTERS ep)
{
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    if (er->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && er->NumberParameters >= 2 &&
        in_pages(g_sehp, er->ExceptionInformation[1])) {
        page_protect((void *)(er->ExceptionInformation[1] & ~(ULONG_PTR)0xFFF), PAGE_READWRITE);
        InterlockedIncrement(&g_cnt[C_SEH_REPAIR]);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#pragma code_seg(pop)

#pragma code_seg(push, ".xd3")
extern "C" __declspec(noinline) uint32_t seh_inner_finally(uint32_t v)
{
    __try {
        seh_raise(v);
    } __finally {
        InterlockedIncrement(&g_cnt[C_FINALLY]);   /* run by the unwind */
    }
    return 0;
}

extern "C" __declspec(noinline) uint32_t seh_round(uint32_t k, uint8_t *page)
{
    uint32_t r = 0, info = 0;
    __try {
        r += seh_fault_read((volatile uint32_t *)(uintptr_t)(0x100u + (k & 0xFu) * 8u));
    } __except (seh_filter(GetExceptionCode(), GetExceptionInformation(), &info)) {
        r += info * 3u + 1u;
    }
    __try {
        seh_raise(k);
    } __except (seh_filter(GetExceptionCode(), GetExceptionInformation(), &info)) {
        r += info;
    }
    __try {
        r += seh_inner_finally(k * 5u);
    } __except (seh_filter(GetExceptionCode(), GetExceptionInformation(), &info)) {
        r += info ^ 0x77u;
    }
    __try {
        r += *(volatile uint32_t *)(page + ((k * 4u) & 0xFFCu));
        *(volatile uint32_t *)(page + ((k * 4u) & 0xFFCu)) = r;
    } __except (seh_repair_filter(GetExceptionInformation())) {
        r = 0xDEADu;
    }
    page_protect(page, PAGE_NOACCESS);
    return r;
}
#pragma code_seg(pop)

static uint32_t seh_job(uint32_t slot, uint32_t rounds)
{
    uint8_t *page = page_alloc(PAGE_NOACCESS);
    uint32_t acc = slot, k;
    g_sehp[slot] = page;
    for (k = 0; k < rounds; ++k) {
        acc = acc * 33u + seh_round(k + slot, page);
        if ((k & 7u) == 7u) Sleep(20);
    }
    g_sehp[slot] = NULL;
    VirtualFree(page, 0, MEM_RELEASE);
    return acc;
}

/* ---- C++ exceptions ----------------------------------------------------- */

struct Guarded {
    uint32_t v;
    explicit Guarded(uint32_t x);
    ~Guarded();
};

struct CompatError : std::runtime_error {
    uint32_t code;
    CompatError(const char *m, uint32_t c) : std::runtime_error(m), code(c) {}
};

#pragma code_seg(push, ".xe2")
__declspec(noinline) Guarded::Guarded(uint32_t x) : v(x) {}
__declspec(noinline) Guarded::~Guarded() { InterlockedAdd(&g_cnt[C_DTORS], (LONG)(v & 0xFFu) + 1); }
#pragma code_seg(pop)

#pragma code_seg(push, ".xe1")
__declspec(noinline) uint32_t cxx_thrower(uint32_t k)
{
    Guarded g(k);
    if (k % 3u == 0u) throw CompatError("compat", k * 7u);
    if (k % 3u == 1u) throw std::out_of_range("range");
    return g_fn[k % NF](k) + g.v;
}
#pragma code_seg(pop)

#pragma code_seg(push, ".xe4")
__declspec(noinline) uint32_t cxx_middle(uint32_t k)
{
    Guarded g(k + 1u);
    try {
        return cxx_thrower(k) + 1u;
    } catch (const std::out_of_range &) {
        throw;                                   /* rethrow through this frame */
    }
}
#pragma code_seg(pop)

#pragma code_seg(push, ".xe3")
__declspec(noinline) uint32_t cxx_round(uint32_t k)
{
    uint32_t r = 0;
    std::exception_ptr held;
    try {
        r = cxx_middle(k);
    } catch (const CompatError &e) {
        r = e.code + (uint32_t)strlen(e.what());
    } catch (const std::exception &e) {
        r = 0x100u + (uint32_t)strlen(e.what());
    } catch (...) {
        r = 0xFFFFu;
    }
    try {
        cxx_thrower(k * 3u);
    } catch (...) {
        held = std::current_exception();
    }
    if (held) {
        try {
            std::rethrow_exception(held);
        } catch (const CompatError &e) {
            r += e.code;
        } catch (...) {
            r += 3u;
        }
    }
    return r;
}
#pragma code_seg(pop)

static uint32_t cxx_job(uint32_t slot, uint32_t rounds)
{
    uint32_t acc = slot, k;
    for (k = 0; k < rounds; ++k) {
        acc = acc * 37u + cxx_round(k * 7u + slot);
        if ((k & 15u) == 15u) Sleep(20);
    }
    return acc;
}

/* ---- JIT ---------------------------------------------------------------- */

#pragma code_seg(push, ".xj1")
extern "C" __declspec(noinline) uint32_t jit_callee(uint32_t x)
{
    if ((x & 7u) == 5u) {
        ULONG_PTR a[1];
        a[0] = x;
        RaiseException(0xE0004A49u, 0, 1, a);   /* unwinds through the JIT frame */
    }
    return g_fn[x % NF](x) ^ 0x4A49u;
}
#pragma code_seg(pop)

typedef uint32_t (*jit_fn)(uint32_t);

#pragma code_seg(push, ".xj2")
extern "C" __declspec(noinline) uint32_t jit_call_guarded(jit_fn f, uint32_t x, uint32_t *raised)
{
    __try {
        return f(x);
    } __except (GetExceptionCode() == 0xE0004A49u ? EXCEPTION_EXECUTE_HANDLER
                                                    : EXCEPTION_CONTINUE_SEARCH) {
        *raised += 1u;
        return 0xA11u;
    }
}

static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

extern "C" __declspec(noinline) uint32_t jit_round(uint32_t k)
{
    uint8_t *mem = page_alloc(PAGE_READWRITE);
    uint32_t imm = k * 0x10001u, r = 0, raised = 0, i;
    RUNTIME_FUNCTION rf;
    /* non-leaf: sub rsp,28h; add ecx,imm; mov rax,jit_callee; call rax;
     * add rsp,28h; ret  (27 bytes) */
    static const uint8_t prologue[4] = { 0x48, 0x83, 0xEC, 0x28 };
    memcpy(mem, prologue, 4);
    mem[4] = 0x81; mem[5] = 0xC1; put32(mem + 6, imm);
    mem[10] = 0x48; mem[11] = 0xB8; put64(mem + 12, (uint64_t)(uintptr_t)&jit_callee);
    mem[20] = 0xFF; mem[21] = 0xD0;
    mem[22] = 0x48; mem[23] = 0x83; mem[24] = 0xC4; mem[25] = 0x28; mem[26] = 0xC3;
    /* UNWIND_INFO v1: prolog 4 bytes, one code: UWOP_ALLOC_SMALL (0x28) at 4 */
    mem[0x40] = 0x01; mem[0x41] = 0x04; mem[0x42] = 0x01; mem[0x43] = 0x00;
    mem[0x44] = 0x04; mem[0x45] = 0x42; mem[0x46] = 0x00; mem[0x47] = 0x00;
    /* leaf at 0x80: lea eax,[rcx+imm32]; ret */
    mem[0x80] = 0x8D; mem[0x81] = 0x81; put32(mem + 0x82, k ^ 0x5555u); mem[0x86] = 0xC3;
    page_protect(mem, PAGE_EXECUTE_READ);
    FlushInstructionCache(GetCurrentProcess(), mem, 4096);
    rf.BeginAddress = 0; rf.EndAddress = 27; rf.UnwindData = 0x40;
    if (!RtlAddFunctionTable(&rf, 1, (DWORD64)(uintptr_t)mem)) ExitProcess(95);
    for (i = 0; i < 8u; ++i)
        r = r * 33u + jit_call_guarded((jit_fn)(void *)mem, k * 8u + i, &raised);
    r += ((jit_fn)(void *)(mem + 0x80))(k);
    /* W^X re-JIT: back to RW, patch, back to RX, run again */
    page_protect(mem, PAGE_READWRITE);
    put32(mem + 0x82, k * 3u + 1u);
    page_protect(mem, PAGE_EXECUTE_READ);
    FlushInstructionCache(GetCurrentProcess(), mem, 4096);
    r += ((jit_fn)(void *)(mem + 0x80))(k) * 5u;
    RtlDeleteFunctionTable(&rf);
    VirtualFree(mem, 0, MEM_RELEASE);
    return r + raised * 1000u;
}
#pragma code_seg(pop)

static uint32_t jit_job(uint32_t slot, uint32_t rounds)
{
    uint32_t acc = slot, k;
    for (k = 0; k < rounds; ++k) {
        acc = acc * 41u + jit_round(k * 5u + slot);
        if ((k & 15u) == 15u) Sleep(20);
    }
    return acc;
}

/* ---- unhandled-exception filter ---------------------------------------- */

#pragma code_seg(push, ".xb1")
static LONG WINAPI uef_repair(PEXCEPTION_POINTERS ep)
{
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    if (er->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && er->NumberParameters >= 2 &&
        in_pages(g_uefp, er->ExceptionInformation[1])) {
        work_add(er->ExceptionInformation[1], 0x54u);
        page_protect((void *)(er->ExceptionInformation[1] & ~(ULONG_PTR)0xFFF), PAGE_READWRITE);
        InterlockedIncrement(&g_cnt[C_UEF_REPAIR]);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#pragma code_seg(pop)

static uint32_t uef_job(uint32_t slot, uint32_t rounds)
{
    uint8_t *page = page_alloc(PAGE_NOACCESS);
    uint32_t acc = slot, k;
    g_uefp[slot] = page;
    for (k = 0; k < rounds; ++k) {
        volatile uint32_t *p = (volatile uint32_t *)(page + ((k * 12u) & 0xFFCu));
        acc = acc * 29u + *p;                  /* no handler on this thread */
        *p = run_fn((k + slot) % NF, 1, acc);
        page_protect(page, PAGE_NOACCESS);
        if ((k & 7u) == 7u) Sleep(20);
    }
    g_uefp[slot] = NULL;
    VirtualFree(page, 0, MEM_RELEASE);
    return acc;
}

/* ---- crash reporter ----------------------------------------------------- */

#pragma code_seg(push, ".xc1")
extern "C" __declspec(noinline) void crash_now(uint32_t k)
{
    *(volatile uint32_t *)(uintptr_t)(0x40u + (k & 0xFu) * 4u) = k;
}
#pragma code_seg(pop)

static volatile LONG g_dump_wanted;

#pragma code_seg(push, ".xc2")
static LONG WINAPI uef_report(PEXCEPTION_POINTERS ep)
{
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    ULONG_PTR ea = (ULONG_PTR)er->ExceptionAddress;
    ULONG_PTR lo = (ULONG_PTR)(void *)&crash_now;
    uint32_t v[3], h = 2166136261u, i;
    /* A crash reporter reads the faulting instruction bytes. */
    for (i = 0; i < 8u; ++i) h = (h ^ ((volatile const uint8_t *)ea)[i]) * 16777619u;
    v[0] = er->ExceptionCode;
    v[1] = (ea >= lo && ea < lo + 64u ? 1u : 0u) |
           (er->NumberParameters >= 2 ? (uint32_t)er->ExceptionInformation[0] << 4 : 0u) |
           (er->NumberParameters >= 2 ? (uint32_t)er->ExceptionInformation[1] << 8 : 0u);
    v[2] = h;
    out_vals("CRASH", v, 3);
    if (g_dump_wanted) {
        WCHAR path[MAX_PATH];
        DWORD n = GetEnvironmentVariableW(L"LETHE_COMPAT_DUMP", path, MAX_PATH);
        uint32_t ok = 0;
        if (n > 0 && n < MAX_PATH) {
            HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                   FILE_ATTRIBUTE_NORMAL, NULL);
            if (f != INVALID_HANDLE_VALUE) {
                MINIDUMP_EXCEPTION_INFORMATION mei;
                mei.ThreadId = GetCurrentThreadId();
                mei.ExceptionPointers = ep;
                mei.ClientPointers = FALSE;
                ok = MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), f,
                                       MiniDumpNormal, &mei, NULL, NULL) ? 1u : 0u;
                CloseHandle(f);
            }
        }
        out_line("DUMP", ok);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}
#pragma code_seg(pop)

static DWORD WINAPI busy_main(LPVOID p)
{
    uint32_t acc = (uint32_t)(uintptr_t)p, k = 0;
    for (;;) {
        acc = run_fn((acc + k) % NF, 3, acc);
        if ((++k & 31u) == 0u) Sleep(1);
    }
}

static DWORD WINAPI crash_thread(LPVOID p)
{
    Sleep(50);
    crash_now((uint32_t)(uintptr_t)p);
    return 0;
}

/* ---- early threads ------------------------------------------------------ */

static __declspec(thread) uint32_t t_attach_mark;
static HANDLE g_early_tls, g_early_static;
static uint32_t g_early_tls_result, g_early_static_result;

#pragma code_seg(push, ".xf1")
/* Started from the TLS callback before the CRT is initialised: no CRT here. */
static DWORD WINAPI early_tls_main(LPVOID p)
{
    uint32_t acc = 0x1234u, r, info = 0;
    for (r = 0; r < 300u; ++r) {
        acc = run_fn(r % NF, 4, acc);
        if (r % 50u == 7u) {
            __try {
                seh_raise(r);
            } __except (seh_filter(GetExceptionCode(), GetExceptionInformation(), &info)) {
                acc += info;
            }
        }
        if ((r & 31u) == 31u) Sleep(5);
    }
    *(uint32_t *)p = acc ^ t_attach_mark;
    return 0;
}

static DWORD WINAPI early_static_main(LPVOID p)
{
    uint32_t acc = 0x4321u, r;
    for (r = 0; r < 300u; ++r) {
        acc = run_fn((r * 3u) % NF, 4, acc);
        if (r % 50u == 9u) acc += cxx_round(r);
        if ((r & 31u) == 31u) Sleep(5);
    }
    *(uint32_t *)p = acc ^ t_attach_mark;
    return 0;
}

struct EarlyStarter {
    __declspec(noinline) EarlyStarter()
    {
        g_early_static = CreateThread(NULL, 0, early_static_main, &g_early_static_result, 0, NULL);
    }
};
#pragma code_seg(pop)

static EarlyStarter g_early_starter;   /* C++ dynamic initialiser */

#pragma code_seg(push, ".xf2")
static void NTAPI compat_tls_callback(PVOID module, DWORD reason, PVOID reserved)
{
    (void)module; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH || reason == DLL_THREAD_ATTACH)
        t_attach_mark = g_fn[11](0xA77Au);       /* guarded code from the loader */
    if (reason == DLL_PROCESS_ATTACH && !g_early_tls)
        g_early_tls = CreateThread(NULL, 0, early_tls_main, &g_early_tls_result, 0, NULL);
}
#pragma code_seg(pop)

#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:compat_tls_callback_ptr")
#pragma const_seg(push, ".CRT$XLB")
extern "C" const PIMAGE_TLS_CALLBACK compat_tls_callback_ptr = compat_tls_callback;
#pragma const_seg(pop)

/* ---- late threads ------------------------------------------------------- */

#pragma code_seg(push, ".xg1")
static unsigned __stdcall late_crt_main(void *p)
{
    Job *j = (Job *)p;
    j->result = run_fn(j->slot % NF, j->rounds, j->slot) ^ t_attach_mark;
    return 0;
}

static DWORD WINAPI late_suspended_main(LPVOID p)
{
    Job *j = (Job *)p;
    j->result = run_fn((j->slot * 5u) % NF, j->rounds, j->slot * 3u) ^ t_attach_mark;
    return 0;
}
#pragma code_seg(pop)

#pragma code_seg(push, ".xg2")
extern "C" __declspec(noinline) void late_exit_from_guarded(Job *j)
{
    j->result = run_fn((j->slot * 9u) % NF, j->rounds, 7u) ^ t_attach_mark;
    ExitThread(0);                              /* leaves from a guarded page */
}

static DWORD WINAPI late_exit_main(LPVOID p)
{
    late_exit_from_guarded((Job *)p);
    return 1;
}
#pragma code_seg(pop)

static uint32_t late_threads(uint32_t rounds, uint32_t threads)
{
    Job jobs[48];
    HANDLE th[48];
    uint32_t t, n = 0, acc = 0;
    if (threads == 0) threads = 1;
    if (threads > 16) threads = 16;
    for (t = 0; t < threads; ++t) {
        Job *a = &jobs[n];
        a->slot = t; a->rounds = rounds; a->result = 0;
        th[n++] = (HANDLE)_beginthreadex(NULL, 0, late_crt_main, a, 0, NULL);
        a = &jobs[n];
        a->slot = t; a->rounds = rounds; a->result = 0;
        th[n++] = CreateThread(NULL, 0, late_suspended_main, a, CREATE_SUSPENDED, NULL);
        a = &jobs[n];
        a->slot = t; a->rounds = rounds; a->result = 0;
        th[n++] = CreateThread(NULL, 0, late_exit_main, a, 0, NULL);
    }
    for (t = 0; t < n; ++t) if (!th[t]) ExitProcess(96);
    Sleep(30);
    for (t = 1; t < n; t += 3) ResumeThread(th[t]);
    WaitForMultipleObjects(n, th, TRUE, INFINITE);
    for (t = 0; t < n; ++t) {
        DWORD code = 0;
        GetExitCodeThread(th[t], &code);
        CloseHandle(th[t]);
        acc = acc * 131u + jobs[t].result + code;
    }
    return acc;
}

/* ---- thread pool -------------------------------------------------------- */

struct PoolState {
    uint32_t results[96];
    volatile LONG next;
    volatile LONG left;
    HANDLE done;
};

#pragma code_seg(push, ".xp1")
static void pool_item(PoolState *s)
{
    LONG i = InterlockedIncrement(&s->next) - 1;
    if (i >= 0 && i < 96) s->results[i] = run_fn((uint32_t)i % NF, 3, (uint32_t)i);
    if (InterlockedDecrement(&s->left) == 0) SetEvent(s->done);
}

static VOID CALLBACK pool_simple_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst;
    pool_item((PoolState *)ctx);
}

static VOID CALLBACK pool_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    pool_item((PoolState *)ctx);
}

static DWORD WINAPI pool_legacy_cb(LPVOID ctx)
{
    pool_item((PoolState *)ctx);
    return 0;
}
#pragma code_seg(pop)

static uint32_t pool_run(uint32_t items)
{
    static PoolState s;
    PTP_WORK work;
    uint32_t i, a, b, acc = 0;
    if (items < 3u) items = 3u;
    if (items > 96u) items = 96u;
    a = items / 3u; b = items / 3u;
    memset((void *)&s, 0, sizeof(s));
    s.left = (LONG)items;
    s.done = CreateEventW(NULL, TRUE, FALSE, NULL);
    work = CreateThreadpoolWork(pool_work_cb, &s, NULL);
    if (!s.done || !work) ExitProcess(97);
    for (i = 0; i < a; ++i)
        if (!TrySubmitThreadpoolCallback(pool_simple_cb, &s, NULL)) ExitProcess(97);
    for (i = 0; i < b; ++i) SubmitThreadpoolWork(work);
    for (i = a + b; i < items; ++i)
        if (!QueueUserWorkItem(pool_legacy_cb, &s, WT_EXECUTEDEFAULT)) ExitProcess(97);
    WaitForSingleObject(s.done, INFINITE);
    WaitForThreadpoolWorkCallbacks(work, FALSE);
    CloseThreadpoolWork(work);
    CloseHandle(s.done);
    for (i = 0; i < items; ++i) acc = acc * 131u + s.results[i];
    return acc;
}

/* ---- fibers ------------------------------------------------------------- */

struct FiberCtx {
    LPVOID sched;
    uint32_t id, rounds, acc, cookie;
};

static DWORD g_fls = FLS_OUT_OF_INDEXES;

#pragma code_seg(push, ".xh2")
static VOID WINAPI fls_cb(PVOID p)
{
    if (p) InterlockedAdd(&g_cnt[C_FLS], (LONG)*(uint32_t *)p);
}
#pragma code_seg(pop)

#pragma code_seg(push, ".xh1")
static __declspec(noinline) void fiber_cxx(FiberCtx *c, uint32_t r)
{
    try {
        if (r % 8u == 1u) throw CompatError("fiber", r);
        c->acc += cxx_thrower(r * 3u + 2u);
    } catch (const CompatError &e) {
        c->acc += e.code;
    }
}

static __declspec(noinline) void fiber_seh(FiberCtx *c, uint32_t r)
{
    uint32_t info = 0;
    __try {
        seh_raise(r + c->id);
    } __except (seh_filter(GetExceptionCode(), GetExceptionInformation(), &info)) {
        c->acc ^= info;
    }
}

static VOID WINAPI fiber_main(LPVOID p)
{
    FiberCtx *c = (FiberCtx *)p;
    uint32_t r;
    FlsSetValue(g_fls, &c->cookie);
    for (r = 0;; ++r) {
        c->acc = run_fn((c->id * 11u + r) % NF, 2, c->acc);
        if (r % 4u == 1u) fiber_cxx(c, r);
        if (r % 4u == 3u) fiber_seh(c, r);
        SwitchToFiber(c->sched);
    }
}
#pragma code_seg(pop)

static uint32_t fiber_job(uint32_t slot, uint32_t rounds)
{
    FiberCtx ctx[4];
    LPVOID fibers[4];
    uint32_t i, r, acc = 0;
    LPVOID sched = ConvertThreadToFiber(NULL);
    if (!sched) ExitProcess(98);
    for (i = 0; i < 4u; ++i) {
        ctx[i].sched = sched; ctx[i].id = slot * 4u + i; ctx[i].rounds = rounds;
        ctx[i].acc = ctx[i].id; ctx[i].cookie = ctx[i].id + 1u;
        fibers[i] = CreateFiber(64 * 1024, fiber_main, &ctx[i]);
        if (!fibers[i]) ExitProcess(98);
    }
    for (r = 0; r < rounds; ++r) {
        for (i = 0; i < 4u; ++i) SwitchToFiber(fibers[(i + r) % 4u]);
        if ((r & 15u) == 15u) Sleep(20);
    }
    for (i = 0; i < 4u; ++i) {
        DeleteFiber(fibers[i]);                 /* runs the FLS callback */
        acc = acc * 131u + ctx[i].acc;
    }
    ConvertFiberToThread();
    return acc;
}

/* ---- stress ------------------------------------------------------------- */

struct StressPool { HANDLE ev; uint32_t in, out; };

#pragma code_seg(push, ".xp2")
static VOID CALLBACK stress_pool_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    StressPool *s = (StressPool *)ctx;
    (void)inst;
    s->out = run_fn(s->in % NF, 2, s->in);
    SetEvent(s->ev);
}
#pragma code_seg(pop)

static DWORD WINAPI churn_child(LPVOID p)
{
    uint32_t *v = (uint32_t *)p;
    *v = run_fn(*v % NF, 3, *v) ^ t_attach_mark;
    return 0;
}

static uint32_t stress_job(uint32_t slot, uint32_t iters)
{
    uint8_t *lazy = page_alloc(PAGE_NOACCESS);
    uint8_t *ro = page_alloc(PAGE_READONLY);
    uint8_t *gp = page_alloc(PAGE_READWRITE);
    uint8_t *seh = page_alloc(PAGE_NOACCESS);
    StressPool sp;
    uint32_t acc = slot * 0x01000193u, k;
    sp.ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!sp.ev) ExitProcess(99);
    g_lazy[slot] = lazy; g_ro[slot] = ro; g_gp[slot] = gp; g_sehp[slot] = seh;
    for (k = 0; k < iters; ++k) {
        switch ((k + slot) % 8u) {
        /* The hot window drifts over the 64 page-sized functions every
         * 256 iterations, so under eviction idle pages are re-armed and
         * faulted back in throughout the run. */
        case 0: acc = run_fn(((k >> 8) * 8u + slot) % NF, 6, acc); break;
        case 1: acc = acc * 7u + cxx_round(k + slot); break;
        case 2: acc = acc * 9u + seh_round(k + slot, seh); break;
        case 3: acc = veh_step(lazy, ro, gp, k, acc); break;
        case 4: acc = acc * 11u + jit_round(k + slot); break;
        case 5:
            sp.in = acc;
            if (!TrySubmitThreadpoolCallback(stress_pool_cb, &sp, NULL)) ExitProcess(99);
            WaitForSingleObject(sp.ev, INFINITE);
            acc ^= sp.out;
            break;
        case 6: {
            uint32_t v = acc + k;
            HANDLE h = CreateThread(NULL, 0, churn_child, &v, 0, NULL);
            if (!h) ExitProcess(99);
            WaitForSingleObject(h, INFINITE);
            CloseHandle(h);
            acc = acc * 13u + v;
            break;
        }
        default:
            Sleep(k % 3u);
            acc = run_fn(((k >> 8) * 8u + 4u + slot) % NF, 2, acc);
            break;
        }
    }
    g_lazy[slot] = NULL; g_ro[slot] = NULL; g_gp[slot] = NULL; g_sehp[slot] = NULL;
    VirtualFree(lazy, 0, MEM_RELEASE); VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(gp, 0, MEM_RELEASE); VirtualFree(seh, 0, MEM_RELEASE);
    CloseHandle(sp.ev);
    return acc;
}

/* ---- VEH registration churn -------------------------------------------- */

static DWORD WINAPI churn_main(LPVOID p)
{
    volatile LONG *loops = (volatile LONG *)p;
    while (!g_churn_stop) {
        PVOID h = AddVectoredExceptionHandler(1, churn_veh);
        PVOID v = AddVectoredContinueHandler(1, churn_vch);
        if (!h || !v) ExitProcess(90);
        RemoveVectoredExceptionHandler(h);
        RemoveVectoredContinueHandler(v);
        InterlockedIncrement(loops);
    }
    return 0;
}

static uint32_t churn_work_job(uint32_t slot, uint32_t rounds)
{
    uint32_t acc = slot, k, info = 0;
    for (k = 0; k < rounds; ++k) {
        acc = run_fn((slot * 7u + k * 13u) % NF, 8, acc);
        if ((k & 3u) == 1u) acc += cxx_round(k + slot);
        if ((k & 3u) == 3u) {
            __try {
                acc += seh_fault_read((volatile uint32_t *)(uintptr_t)(0x200u + (k & 7u) * 8u));
            } __except (seh_filter(GetExceptionCode(), GetExceptionInformation(), &info)) {
                acc ^= info;
            }
        }
        if ((k & 7u) == 7u) Sleep(30);
    }
    return acc;
}

/* ---- command loop ------------------------------------------------------- */

static uint32_t parse_u32(const char **p)
{
    uint32_t v = 0;
    while (**p == ' ') ++*p;
    while (**p >= '0' && **p <= '9') { v = v * 10u + (uint32_t)(**p - '0'); ++*p; }
    return v;
}

static int starts(const char *s, const char *w)
{
    while (*w) { if (*s++ != *w++) return 0; }
    return 1;
}

int main(void)
{
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    char line[256];
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)GetModuleHandleW(NULL);
    const IMAGE_NT_HEADERS64 *nt = (const IMAGE_NT_HEADERS64 *)((const uint8_t *)dos + dos->e_lfanew);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    g_img_lo = (ULONG_PTR)dos;
    g_img_hi = g_img_lo + nt->OptionalHeader.SizeOfImage;
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    g_fls = FlsAlloc(fls_cb);
    if (g_fls == FLS_OUT_OF_INDEXES) return 89;
    out_line("READY", GetCurrentProcessId());
    for (;;) {
        int n = 0;
        for (;;) {
            char c; DWORD got = 0;
            if (!ReadFile(in, &c, 1, &got, NULL) || got == 0) ExitProcess(0);
            if (c == '\n') break;
            if (c != '\r' && n < (int)sizeof(line) - 1) line[n++] = c;
        }
        line[n] = 0;
        {
            const char *p = line;
            uint32_t r = 0, a, b;
            if (starts(p, "vehchurn")) {
                volatile LONG loops = 0;
                HANDLE h;
                p += 8; a = parse_u32(&p); b = parse_u32(&p);
                g_churn_stop = 0;
                h = CreateThread(NULL, 0, churn_main, (LPVOID)&loops, 0, NULL);
                if (!h) ExitProcess(90);
                r = run_threads(churn_work_job, a, b, 0);
                InterlockedExchange(&g_churn_stop, 1);
                WaitForSingleObject(h, INFINITE);
                CloseHandle(h);
                if (loops == 0) r = 0xBAD0u;
            } else if (starts(p, "veh")) {
                p += 3; a = parse_u32(&p); b = parse_u32(&p);
                install_app_handlers();
                r = run_threads(veh_job, a, b, 0);
            } else if (starts(p, "uef")) {
                LPTOP_LEVEL_EXCEPTION_FILTER prev;
                p += 3; a = parse_u32(&p); b = parse_u32(&p);
                prev = SetUnhandledExceptionFilter(uef_repair);
                r = run_threads(uef_job, a, b, 0);
                SetUnhandledExceptionFilter(prev);
            } else if (starts(p, "seh")) {
                p += 3; a = parse_u32(&p); b = parse_u32(&p);
                r = run_threads(seh_job, a, b, 0);
            } else if (starts(p, "cxx")) {
                p += 3; a = parse_u32(&p); b = parse_u32(&p);
                r = run_threads(cxx_job, a, b, 0);
            } else if (starts(p, "jit")) {
                p += 3; a = parse_u32(&p); b = parse_u32(&p);
                r = run_threads(jit_job, a, b, 0);
            } else if (starts(p, "early")) {
                if (!g_early_tls || !g_early_static) {
                    r = 0xBAD1u;
                } else {
                    WaitForSingleObject(g_early_tls, INFINITE);
                    WaitForSingleObject(g_early_static, INFINITE);
                    r = g_early_tls_result * 131u + g_early_static_result;
                }
            } else if (starts(p, "late")) {
                p += 4; a = parse_u32(&p); b = parse_u32(&p);
                r = late_threads(a, b);
            } else if (starts(p, "pool")) {
                p += 4; a = parse_u32(&p);
                r = pool_run(a);
            } else if (starts(p, "fiber")) {
                p += 5; a = parse_u32(&p); b = parse_u32(&p);
                r = run_threads(fiber_job, a, b, 0);
            } else if (starts(p, "stress")) {
                p += 6; a = parse_u32(&p); b = parse_u32(&p);
                install_app_handlers();
                r = run_threads(stress_job, a, b, 32);
            } else if (starts(p, "counter")) {
                p += 7; a = parse_u32(&p);
                r = a < 16u ? (uint32_t)g_cnt[a] : 0xFFFFFFFFu;
            } else if (starts(p, "hsum")) {
                r = (uint32_t)g_hsum;
            } else if (starts(p, "crash")) {
                uint32_t mode, t;
                p += 5; mode = parse_u32(&p);
                g_dump_wanted = (mode & 2u) ? 1 : 0;
                SetUnhandledExceptionFilter(uef_report);
                if (mode & 1u) {
                    HANDLE h;
                    for (t = 0; t < 4u; ++t)
                        if (!CreateThread(NULL, 0, busy_main, (LPVOID)(uintptr_t)(t * 17u), 0, NULL))
                            ExitProcess(88);
                    h = CreateThread(NULL, 0, crash_thread, (LPVOID)(uintptr_t)mode, 0, NULL);
                    if (!h) ExitProcess(88);
                    WaitForSingleObject(h, INFINITE);
                    ExitProcess(87);             /* not reached: the crash ends us */
                }
                crash_now(mode);
                ExitProcess(86);
            } else if (starts(p, "sleep")) {
                p += 5; Sleep(parse_u32(&p));
            } else if (starts(p, "quit")) {
                ExitProcess(0);
            } else {
                r = 0xFFFFFFFFu;
            }
            out_line("DONE", r);
        }
    }
}
'''


def fixture_source() -> str:
    rng = random.Random(0xC0FFEE)
    funcs = "\n".join(_function(i, rng) for i in range(NF))
    table = ",\n    ".join(f"f{i:03d}" for i in range(NF))
    return (_SOURCE.replace("@@NF@@", str(NF))
            .replace("@@FUNCS@@", funcs)
            .replace("@@TABLE@@", table))


_CMAKE = """
cmake_minimum_required(VERSION 3.20)
project(lethe_memguard_compat CXX)
add_executable(compat_fixture compat.cpp)
set_property(TARGET compat_fixture PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")
target_compile_options(compat_fixture PRIVATE /W3 /O2 /EHsc /guard:cf-)
target_link_options(compat_fixture PRIVATE
    /INCREMENTAL:NO {base_flags} /NXCOMPAT /SUBSYSTEM:CONSOLE /GUARD:NO
    /OPT:NOICF /OPT:NOREF)
target_link_libraries(compat_fixture PRIVATE kernel32.lib dbghelp.lib)
"""


def build_fixture(work: Path, *, dynamic_base: bool = True) -> Path:
    tag = "aslr" if dynamic_base else "fixed"
    source = work / f"compat_{tag}"
    build = work / f"compatb_{tag}"
    source.mkdir(parents=True, exist_ok=True)
    (source / "compat.cpp").write_text(fixture_source(), encoding="ascii")
    base_flags = ("/DYNAMICBASE /HIGHENTROPYVA" if dynamic_base
                  else "/FIXED /DYNAMICBASE:NO /HIGHENTROPYVA:NO")
    (source / "CMakeLists.txt").write_text(_CMAKE.format(base_flags=base_flags),
                                           encoding="ascii")
    fx.run_checked(["cmake", "-S", str(source), "-B", str(build),
                    "-G", "Visual Studio 17 2022", "-A", "x64"], cwd=work)
    fx.run_checked(["cmake", "--build", str(build), "--config", "Release"], cwd=work)
    exe = build / "Release" / "compat_fixture.exe"
    assert exe.is_file()
    return exe
