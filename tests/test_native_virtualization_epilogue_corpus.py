"""Opt-in native corpus: native calls that return straight into an epilogue.

MSVC-compiled functions with each language handler the Tier-1 policy accepts
(``__CxxFrameHandler4``, ``__C_specific_handler`` with ``__finally`` only,
``__GSHandlerCheck``, ``__GSHandlerCheck_EH4``) end in a call that is
immediately followed by ``add rsp, N; pop ...; ret``. Natively the unwinder
decodes those bytes at the call's return address, treats the frame as already
exiting and does not call its language handler. The production packer keeps
exactly those bytes native (lifter/exception_policy.py), and the packed
program must print what the original prints:

* a stack walk from the throwing callee to the function's frame: the PC, the
  handler RtlVirtualUnwind reports (or none), the establisher frame and the
  caller's context after unwinding (RIP, RSP, every nonvolatile GPR,
  XMM6-XMM15);
* how often the real language handler was called for that frame in each pass
  (the fixture hooks its own IAT slots for the two imported handlers);
* for the two /GS functions, whose only such call is
  ``__security_check_cookie`` (which never raises), what RtlVirtualUnwind
  reports at that return address on a synthetic frame;
* destructor and ``__finally`` side effects.

The call-then-epilogue layout is checked in the compiled binary before
packing: if the compiler stops emitting it, the test fails.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import test_native_virtualization_corpus as corpus  # noqa: E402
from lifter import (  # noqa: E402
    direct_control_flow, exception_policy, function_discovery, virtualization_plan,
    x64_lifter,
)
from packer import orchestrator, pe_analyze, virtualize  # noqa: E402

# Selected function -> (language handler, what its kept return site follows).
_SELECTED = {
    "?cxx_fn@@YAHH@Z": ("__CxxFrameHandler4", "thrower"),
    "fin_fn": ("__C_specific_handler", "thrower"),
    "?gs_fn@@YAHPEBDH@Z": ("__GSHandlerCheck", "cookie"),
    "?gs_raii_fn@@YAHPEBDH@Z": ("__GSHandlerCheck_EH4", "cookie"),
}
_GS_ORDER = ("?gs_fn@@YAHPEBDH@Z", "?gs_raii_fn@@YAHPEBDH@Z")

_FIXTURE_CPP = r"""
// /EHsc
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdexcept>

extern "C" {
// probe.asm: sets every nonvolatile GPR and XMM6-XMM15 to known values and
// calls fn(a, b). Returns 0 when they came back intact, 2 otherwise.
int nv_call(void *fn, uint64_t a, uint64_t b);

volatile int g_log[256];
volatile int g_count;

__declspec(noinline) void note(int value)
{
    if (g_count < 256) {
        g_log[g_count++] = value;
    }
}

// The function whose frame the walk and the handler counters describe.
uintptr_t g_target;
const char *g_case = "";
static uintptr_t g_anchor;
static volatile long g_handler_calls[2][2];   // [fh4, csh][first, unwind]

void walk_to_target(void);
int fin_fn(int x);
int call_fin(int x);
}

typedef EXCEPTION_DISPOSITION (*Handler)(
    PEXCEPTION_RECORD, PVOID, PCONTEXT, PDISPATCHER_CONTEXT);
extern "C" {
extern void *__imp___CxxFrameHandler4;
extern void *__imp___C_specific_handler;
}
static Handler g_real[2];

static void count(int which, PEXCEPTION_RECORD record, PDISPATCHER_CONTEXT dispatch)
{
    if ((uintptr_t)dispatch->ImageBase + dispatch->FunctionEntry->BeginAddress
            != g_target) {
        return;
    }
    int pass = (record->ExceptionFlags
                & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)) ? 1 : 0;
    InterlockedIncrement(&g_handler_calls[which][pass]);
}

static EXCEPTION_DISPOSITION hook_fh4(
    PEXCEPTION_RECORD record, PVOID frame, PCONTEXT context,
    PDISPATCHER_CONTEXT dispatch)
{
    count(0, record, dispatch);
    return g_real[0](record, frame, context, dispatch);
}

static EXCEPTION_DISPOSITION hook_csh(
    PEXCEPTION_RECORD record, PVOID frame, PCONTEXT context,
    PDISPATCHER_CONTEXT dispatch)
{
    count(1, record, dispatch);
    return g_real[1](record, frame, context, dispatch);
}

static void hook(void **slot, Handler replacement, Handler *original)
{
    DWORD old = 0;
    if (!VirtualProtect(slot, sizeof(*slot), PAGE_READWRITE, &old)) {
        printf("hook-failed\n");
        exit(3);
    }
    *original = (Handler)*slot;
    *slot = (void *)replacement;
    VirtualProtect(slot, sizeof(*slot), old, &old);
}

static void print_place(const char *label, DWORD64 value, uintptr_t image)
{
    // Image addresses as RVAs, stack addresses relative to main's anchor.
    if (value >= image && value < image + 0x4000000) {
        printf(" %s=img+%llx", label, (unsigned long long)(value - image));
    } else if (value <= g_anchor && g_anchor - value < 0x100000) {
        printf(" %s=stk-%llx", label, (unsigned long long)(g_anchor - value));
    } else {
        printf(" %s=%llx", label, (unsigned long long)value);
    }
}

static void print_context(const CONTEXT &context, uintptr_t image)
{
    const DWORD64 gpr[8] = {context.Rbx, context.Rbp, context.Rsi, context.Rdi,
                            context.R12, context.R13, context.R14, context.R15};
    print_place("rip", context.Rip, image);
    print_place("rsp", context.Rsp, image);
    printf(" gpr=");
    for (int index = 0; index < 8; ++index) {
        printf("%llx%s", (unsigned long long)gpr[index], index == 7 ? "" : ",");
    }
    const M128A *xmm = &context.Xmm6;
    printf(" xmm=");
    for (int index = 0; index < 10; ++index) {
        printf("%016llx%016llx%s", (unsigned long long)xmm[index].High,
               (unsigned long long)xmm[index].Low, index == 9 ? "" : ",");
    }
}

// A plain stack walk from a callee to the frame of the function under test.
extern "C" __declspec(noinline) void walk_to_target(void)
{
    CONTEXT context;
    uintptr_t image = (uintptr_t)GetModuleHandleW(nullptr);
    RtlCaptureContext(&context);
    for (int depth = 0; depth < 64; ++depth) {
        DWORD64 image_base = 0, establisher = 0;
        PVOID handler_data = nullptr;
        PRUNTIME_FUNCTION entry =
            RtlLookupFunctionEntry(context.Rip, &image_base, nullptr);
        if (!entry) {
            context.Rip = *(DWORD64 *)context.Rsp;
            context.Rsp += 8;
            continue;
        }
        bool target = image_base + entry->BeginAddress == g_target;
        DWORD64 pc = context.Rip;
        PEXCEPTION_ROUTINE handler = RtlVirtualUnwind(
            UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER, image_base, context.Rip,
            entry, &context, &handler_data, &establisher, nullptr);
        if (target) {
            printf("walk case=%s pc=img+%llx", g_case,
                   (unsigned long long)(pc - image));
            if (handler) {
                print_place("handler", (DWORD64)(uintptr_t)handler, image);
            } else {
                printf(" handler=none");
            }
            print_place("establisher", establisher, image);
            print_context(context, image);
            printf("\n");
            return;
        }
    }
    printf("walk case=%s not-found\n", g_case);
}

// What the unwinder reports at an arbitrary PC of this image, on a synthetic
// frame: used for return addresses no exception can be raised at.
static void query_site(const char *label, uintptr_t rva)
{
    static uint64_t stack[1024];
    uintptr_t image = (uintptr_t)GetModuleHandleW(nullptr);
    DWORD64 image_base = 0, establisher = 0;
    PVOID handler_data = nullptr;
    CONTEXT context;
    PRUNTIME_FUNCTION entry =
        RtlLookupFunctionEntry(image + rva, &image_base, nullptr);
    if (!entry) {
        printf("site case=%s no-function-entry\n", label);
        return;
    }
    memset(&context, 0, sizeof(context));
    for (int index = 0; index < 1024; ++index) {
        stack[index] = 0x5AC0000000000000ull | (unsigned)index;
    }
    context.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    context.Rip = image + rva;
    context.Rsp = (DWORD64)(uintptr_t)&stack[16];
    context.Rbx = 0x1111; context.Rbp = 0x2222; context.Rsi = 0x3333;
    context.Rdi = 0x4444; context.R12 = 0x5555; context.R13 = 0x6666;
    context.R14 = 0x7777; context.R15 = 0x8888;
    PEXCEPTION_ROUTINE handler = RtlVirtualUnwind(
        UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER, image_base, context.Rip, entry,
        &context, &handler_data, &establisher, nullptr);
    printf("site case=%s function=img+%llx", label,
           (unsigned long long)entry->BeginAddress);
    if (handler) {
        print_place("handler", (DWORD64)(uintptr_t)handler, image);
    } else {
        printf(" handler=none");
    }
    printf(" establisher=%llx rsp=%llx rip=%llx gpr=%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llx\n",
           (unsigned long long)(establisher - (DWORD64)(uintptr_t)stack),
           (unsigned long long)(context.Rsp - (DWORD64)(uintptr_t)stack),
           (unsigned long long)context.Rip,
           (unsigned long long)context.Rbx, (unsigned long long)context.Rbp,
           (unsigned long long)context.Rsi, (unsigned long long)context.Rdi,
           (unsigned long long)context.R12, (unsigned long long)context.R13,
           (unsigned long long)context.R14, (unsigned long long)context.R15);
}

// C++ linkage: may throw as far as /EHsc is concerned.
__declspec(noinline) void maythrow(int value)
{
    if (value == 7) {
        walk_to_target();
        throw std::runtime_error("inside a state");
    }
    note(value);
}

__declspec(noinline) int thrower(int *value)
{
    walk_to_target();
    if (*value == 0) {
        throw std::runtime_error("at the epilogue");
    }
    note(*value);
    return *value + 1;
}

extern "C" __declspec(noinline) int raiser(int *value)
{
    walk_to_target();
    if (*value == 0) {
        RaiseException(0xE0001234u, 0, 0, nullptr);
    }
    note(*value);
    return *value + 1;
}

extern "C" __declspec(noinline) void maybe_raise(int value)
{
    if (value == 7) {
        walk_to_target();
        RaiseException(0xE0001234u, 0, 0, nullptr);
    }
    note(value);
}

// Takes the buffer's address, so the caller's array gets a /GS cookie.
__declspec(noinline) int consume(const char *buffer, int size)
{
    int sum = 0;
    for (int index = 0; index < size && buffer[index]; ++index) {
        sum = sum * 31 + buffer[index];
    }
    return sum & 0x7FFF;
}

struct Guard {
    int id;
    explicit Guard(int value) : id(value) { note(100 + value); }
    ~Guard() { note(200 + id); }
};

// __CxxFrameHandler4, destructor-only. The last call is outside every EH
// state and is followed directly by the epilogue. (One nonvolatile register:
// with two, MSVC spills one to the home space and reloads it after the call.)
__declspec(dllexport, noinline) int cxx_fn(int x)
{
    {
        Guard guard(1);
        maythrow(x);
    }
    int value = x - 2;
    return thrower(&value);
}

// __GSHandlerCheck: the cookie check is the last call before the epilogue.
__declspec(dllexport, noinline) int gs_fn(const char *text, int value)
{
    char buffer[64];
    int index = 0;
#pragma loop(no_vector)
    for (; index < 63 && text[index]; ++index) {
        buffer[index] = (char)(text[index] + value);
    }
    buffer[index] = 0;
    return consume(buffer, 64);
}

// __GSHandlerCheck_EH4: a cookie and a destructor. The guard is constructed
// after the loop so that only `value` lives across a call.
__declspec(dllexport, noinline) int gs_raii_fn(const char *text, int value)
{
    char buffer[64];
    int index = 0;
#pragma loop(no_vector)
    for (; index < 63 && text[index]; ++index) {
        buffer[index] = (char)(text[index] ^ value);
    }
    buffer[index] = 0;
    Guard guard(3);
    maythrow(value);
    return consume(buffer, 64);
}

// The probe is called through a C++-linkage pointer: under /EHsc a direct
// call to an extern "C" function is assumed not to throw.
typedef int (*Probe)(void *, uint64_t, uint64_t);
static volatile Probe g_probe = &nv_call;

static void report(const char *label, int result)
{
    printf("done case=%s result=%d fh4=%ld/%ld csh=%ld/%ld\n", label, result,
           g_handler_calls[0][0], g_handler_calls[0][1],
           g_handler_calls[1][0], g_handler_calls[1][1]);
    memset((void *)g_handler_calls, 0, sizeof(g_handler_calls));
}

static void run_cxx(const char *label, void *fn, uint64_t a, uint64_t b)
{
    int result;
    g_case = label;
    g_target = (uintptr_t)fn;
    try {
        result = g_probe(fn, a, b);
    } catch (const std::exception &) {
        result = -100;
    }
    report(label, result);
}

static void run_fin(const char *label, int x)
{
    g_case = label;
    g_target = (uintptr_t)&fin_fn;
    report(label, call_fin(x));
}

int main(int argc, char **argv)
{
    volatile int anchor = 0;
    g_anchor = (uintptr_t)&anchor;
    hook(&__imp___CxxFrameHandler4, hook_fh4, &g_real[0]);
    hook(&__imp___C_specific_handler, hook_csh, &g_real[1]);

    run_cxx("cxx-normal", (void *)&cxx_fn, 1, 0);
    run_cxx("cxx-state", (void *)&cxx_fn, 7, 0);
    run_cxx("cxx-epilogue", (void *)&cxx_fn, 2, 0);
    run_fin("fin-normal", 1);
    run_fin("fin-try", 7);
    run_fin("fin-epilogue", 2);
    run_cxx("gs", (void *)&gs_fn, (uint64_t)(uintptr_t)"cookie-guarded", 2);
    run_cxx("gs-raii", (void *)&gs_raii_fn, (uint64_t)(uintptr_t)"lethe", 5);
    run_cxx("gs-raii-state", (void *)&gs_raii_fn, (uint64_t)(uintptr_t)"lethe", 7);
    for (int index = 1; index < argc; ++index) {
        char label[32];
        sprintf_s(label, "site%d", index);
        query_site(label, (uintptr_t)strtoull(argv[index], nullptr, 16));
    }
    for (int index = 0; index < g_count; ++index) {
        printf("%d,", g_log[index]);
    }
    printf("end\n");
    return 0;
}
""".lstrip()

_FINALLY_C = r"""
/* SEH: a __finally-only frame whose last call is outside the __try. */
#include <windows.h>
#include <stdint.h>

void note(int value);
void maybe_raise(int value);
int raiser(int *value);
int nv_call(void *fn, uint64_t a, uint64_t b);

volatile int g_sink;

__declspec(dllexport) __declspec(noinline) int fin_fn(int x)
{
    int value;
    __try {
        note(10);
        maybe_raise(x);
        note(11);
    } __finally {
        note(AbnormalTermination() ? 13 : 12);
    }
    value = x - 2;
    return raiser(&value);
}

int call_fin(int x)
{
    __try {
        return nv_call((void *)(uintptr_t)&fin_fn, (uint64_t)x, 0);
    } __except (GetExceptionCode() == 0xE0001234u ? EXCEPTION_EXECUTE_HANDLER
                                                   : EXCEPTION_CONTINUE_SEARCH) {
        return -200;
    }
}
""".lstrip()

_PROBE_ASM = r"""
OPTION CASEMAP:NONE
PUBLIC nv_call

.data
ALIGN 16
nv_xmm_values LABEL XMMWORD
%(XMM_VALUES)s

.code

; int nv_call(fn, a, b): every nonvolatile GPR and XMM6-XMM15 holds a known
; value across fn(a, b). 0 = they came back intact, 2 = they did not. An
; exception passing through restores the caller's values from this frame.
nv_call PROC FRAME
    push    rbx
    .pushreg rbx
    push    rbp
    .pushreg rbp
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    push    r15
    .pushreg r15
    sub     rsp, 0C8h
    .allocstack 0C8h
%(XMM_SAVES)s
    .endprolog
    mov     rax, rcx
    mov     rcx, rdx
    mov     rdx, r8
    mov     rbx, 1111h
    mov     rbp, 2222h
    mov     rsi, 3333h
    mov     rdi, 4444h
    mov     r12, 5555h
    mov     r13, 6666h
    mov     r14, 7777h
    mov     r15, 8888h
%(XMM_LOADS)s
    call    rax
    cmp     rbx, 1111h
    jne     nv_bad
    cmp     rbp, 2222h
    jne     nv_bad
    cmp     rsi, 3333h
    jne     nv_bad
    cmp     rdi, 4444h
    jne     nv_bad
    cmp     r12, 5555h
    jne     nv_bad
    cmp     r13, 6666h
    jne     nv_bad
    cmp     r14, 7777h
    jne     nv_bad
    cmp     r15, 8888h
    jne     nv_bad
%(XMM_CHECKS)s
    jmp     nv_done
nv_bad:
    mov     eax, 2
nv_done:
%(XMM_RESTORES)s
    add     rsp, 0C8h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret
nv_call ENDP

END
"""

_CMAKE = r"""
cmake_minimum_required(VERSION 3.20)
project(lethe_vm_epilogue_corpus LANGUAGES C CXX ASM_MASM)
string(REPLACE "/EHsc" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
add_executable(vm_epilogue fixture.cpp finally.c probe.asm)
set_property(TARGET vm_epilogue PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreadedDLL")
set_source_files_properties(fixture.cpp PROPERTIES COMPILE_OPTIONS "/O2;/GS;/EHsc;/W3")
set_source_files_properties(finally.c PROPERTIES COMPILE_OPTIONS "/O2;/GS;/W3")
target_link_options(vm_epilogue PRIVATE /INCREMENTAL:NO /OPT:REF /OPT:NOICF /CETCOMPAT "/MAP:$<TARGET_FILE_DIR:vm_epilogue>/vm_epilogue.map")
""".lstrip()

_XMM_PATTERN = [bytes([0x60 + index] * 8 + [0xA0 + index] * 8) for index in range(10)]


def _probe_asm() -> str:
    offsets = [0x20 + 16 * index for index in range(10)]
    return _PROBE_ASM % {
        "XMM_VALUES": "\n".join(
            "    db " + ", ".join(f"0{b:02X}h" for b in pattern)
            for pattern in _XMM_PATTERN),
        "XMM_SAVES": "\n".join(
            f"    movaps  XMMWORD PTR [rsp + 0{offset:X}h], xmm{6 + index}\n"
            f"    .savexmm128 xmm{6 + index}, 0{offset:X}h"
            for index, offset in enumerate(offsets)),
        "XMM_LOADS": "\n".join(
            f"    movaps  xmm{6 + index}, XMMWORD PTR [nv_xmm_values + {16 * index}]"
            for index in range(10)),
        "XMM_CHECKS": "\n".join(
            f"    movaps  xmm0, xmm{6 + index}\n"
            f"    pcmpeqb xmm0, XMMWORD PTR [nv_xmm_values + {16 * index}]\n"
            "    pmovmskb edx, xmm0\n"
            "    cmp     edx, 0FFFFh\n"
            "    jne     nv_bad"
            for index in range(10)),
        "XMM_RESTORES": "\n".join(
            f"    movaps  xmm{6 + index}, XMMWORD PTR [rsp + 0{offset:X}h]"
            for index, offset in enumerate(offsets)),
    }


def _build_fixture(work: Path) -> Path:
    source = work / "epilogue_source"
    build = work / "epilogue_build"
    source.mkdir()
    (source / "fixture.cpp").write_text(_FIXTURE_CPP, encoding="ascii")
    (source / "finally.c").write_text(_FINALLY_C, encoding="ascii")
    (source / "probe.asm").write_text(_probe_asm(), encoding="ascii")
    (source / "CMakeLists.txt").write_text(_CMAKE, encoding="ascii")
    corpus._run_checked(
        ["cmake", "-S", str(source), "-B", str(build),
         "-G", "Visual Studio 17 2022", "-A", "x64"],
        cwd=work,
    )
    corpus._run_checked(
        ["cmake", "--build", str(build), "--config", "Release"], cwd=work
    )
    executable = build / "Release" / "vm_epilogue.exe"
    assert executable.is_file()
    return executable


def _select(parsed: pe_analyze.ParsedPE):
    """Specs for the selected functions and, per function, the return-site
    epilogues the production policy keeps. Fails when the compiler did not
    emit the call-then-epilogue layout this corpus exists to test."""
    report = function_discovery.discover_functions(parsed)
    by_name = {candidate.name: candidate for candidate in report.candidates}
    sections = function_discovery._validate_image(parsed)
    read = exception_policy.image_reader(sections)
    names = exception_policy.import_names_of(parsed)
    identifier = exception_policy.identifier_for(read, names)
    records = {record.begin_rva: record for record in parsed.runtime_functions}
    policy = virtualize._source_policy(parsed)

    specs = []
    kept = {}
    for name, (handler, follows) in _SELECTED.items():
        candidate = by_name.get(name)
        assert candidate is not None, f"fixture export {name} missing"
        assert candidate.liftable, (name, candidate.rejection_reason)
        record = records[candidate.rva]
        verdict = exception_policy.classify_unwind(
            read, record.unwind_info_rva, names, identifier)
        assert verdict.accepted and verdict.handler == handler, (name, verdict)
        spec = virtualization_plan.FunctionSpec(
            name, candidate.rva, candidate.size, candidate.ranges)
        code = b"".join(
            function_discovery._read_executable(sections, rva, size, name)
            for rva, size in spec.ranges)
        analysis = x64_lifter.analyze_internal_calls(
            code, base=spec.rva, ranges=spec.ranges)
        decision = policy(
            spec, record.unwind_info_rva, record.unwind_flags, analysis,
            tuple(virtualization_plan._decode_exact(spec, code)))
        assert decision.reason is None, (name, decision.reason)
        assert decision.preserved, (
            f"{name}: MSVC no longer emits a native call that returns straight "
            "into the epilogue; this corpus would test nothing")
        sites = {site.rva: site for site in analysis.external_calls}
        cookie_calls = 0
        for item in decision.preserved:
            site = sites[item.call_rva]
            is_cookie = site.kind == "direct" and exception_policy._matches(
                read(site.target_rva, len(exception_policy._SECURITY_CHECK_COOKIE) // 2),
                exception_policy._SECURITY_CHECK_COOKIE)
            cookie_calls += is_cookie
        if follows == "cookie":
            assert cookie_calls == len(decision.preserved) == 1, (name, decision)
        else:
            assert cookie_calls == 0, (name, decision)
        kept[name] = decision.preserved
        specs.append(spec)
    return tuple(specs), kept


def _lines(stdout: bytes, kind: str) -> dict[str, dict[str, str]]:
    found = {}
    for line in stdout.decode("ascii").splitlines():
        head, *fields = line.split()
        if head != kind:
            continue
        values = dict(field.split("=", 1) for field in fields if "=" in field)
        found[values.pop("case")] = values
    return found


def _check_output(stdout: bytes, kept, by_name) -> None:
    """Structural facts about one run, independent of compiler-chosen RVAs."""
    walks = _lines(stdout, "walk")
    done = _lines(stdout, "done")
    sites = _lines(stdout, "site")
    expected_xmm = ",".join(
        pattern[8:][::-1].hex() + pattern[:8][::-1].hex() for pattern in _XMM_PATTERN)
    for case, name in (("cxx-epilogue", "?cxx_fn@@YAHH@Z"),
                       ("fin-epilogue", "fin_fn")):
        walk = walks[case]
        # The callee's return address is the kept epilogue, the unwinder
        # reports no handler there, and the real handler never ran for it.
        assert int(walk["pc"].removeprefix("img+"), 16) in {
            item.rva for item in kept[name]}, (case, walk)
        assert walk["handler"] == "none", (case, walk)
        assert done[case]["fh4"] == "0/0" and done[case]["csh"] == "0/0", done[case]
        assert walk["gpr"] == "1111,2222,3333,4444,5555,6666,7777,8888", walk
        assert walk["xmm"] == expected_xmm, walk
    assert done["cxx-epilogue"]["result"] == "-100"
    assert done["fin-epilogue"]["result"] == "-200"
    # Inside an EH state / a __try the handler is reported and runs.
    assert walks["cxx-state"]["handler"] != "none"
    assert done["cxx-state"]["fh4"] not in ("0/0",) and done["cxx-state"]["result"] == "-100"
    assert walks["fin-try"]["handler"] != "none"
    assert done["fin-try"]["csh"] != "0/0" and done["fin-try"]["result"] == "-200"
    assert walks["gs-raii-state"]["handler"] != "none"
    # Normal returns leave every nonvolatile intact.
    for case in ("cxx-normal", "fin-normal", "gs", "gs-raii"):
        assert int(done[case]["result"]) not in (2, -100, -200), (case, done[case])
    # The /GS return sites: no handler at the cookie check's return address.
    for index, name in enumerate(_GS_ORDER, start=1):
        site = sites[f"site{index}"]
        assert site["function"] == f"img+{by_name[name]:x}", site
        assert site["handler"] == "none", site


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
def test_epilogue_return_sites_unwind_like_the_original(monkeypatch) -> None:
    if os.environ.get(corpus._RUN_GATE) != "1":
        pytest.skip(f"set {corpus._RUN_GATE}=1 to run the native virtualization corpus")
    pytest.importorskip("lief")
    pytest.importorskip("iced_x86")
    if not shutil.which("cmake") or not corpus._visual_studio_available():
        pytest.skip("CMake + the Visual Studio C/C++ x64 toolchain are required")

    root = ROOT.resolve()
    work = Path(tempfile.mkdtemp(prefix=".native_vm_epilogue_corpus_", dir=root)).resolve()
    if work.parent != root or not work.name.startswith(".native_vm_epilogue_corpus_"):
        pytest.fail(f"native corpus directory escaped repository root: {work}")
    try:
        source = _build_fixture(work)
        parsed = pe_analyze.analyze_pe(str(source))
        specs, kept = _select(parsed)
        by_name = {spec.name: spec.rva for spec in specs}
        site_args = [f"{kept[name][0].rva:x}" for name in _GS_ORDER]

        def run(path: Path):
            return subprocess.run(
                [str(path), *site_args], capture_output=True, timeout=120,
                check=False)

        original_run = run(source)
        assert original_run.returncode == 0, (
            original_run.returncode, original_run.stdout, original_run.stderr)
        _check_output(original_run.stdout, kept, by_name)

        proof = direct_control_flow.analyze_direct_control_flow(
            parsed, specs, production=False)
        gap_acknowledgements = tuple(
            orchestrator.VirtualizationGapAcknowledgement(
                gap.rva, gap.size,
                "exact first-party native epilogue corpus executable gap",
            )
            for gap in proof.coverage_gaps
        )

        stub = corpus._build_stub(work)
        captured = {}
        materialize = virtualize.materialize_selected_functions

        def capture_materialization(*args, **kwargs):
            result = materialize(*args, **kwargs)
            captured["result"] = result
            return result

        monkeypatch.setattr(
            virtualize, "materialize_selected_functions", capture_materialization
        )
        monkeypatch.setenv(corpus._VIRTUALIZATION_GATE, "1")
        packed = work / "vm_epilogue.packed.exe"
        result = orchestrator.pack_file(
            str(source),
            orchestrator.PackOptions(
                output_path=str(packed),
                is_dll=False,
                stub_path=str(stub),
                virtualization_specs=tuple(
                    orchestrator.VirtualizationSpec(spec.name, spec.rva, spec.size)
                    for spec in specs
                ),
                virtualization_gap_acknowledgements=gap_acknowledgements,
                acknowledge_unproven_indirect_targets=True,
            ),
            lambda _line: None,
        )
        assert result.ok, result.error
        materialized = captured["result"]
        manifest = materialized.manifest
        assert len(manifest.functions) == len(specs)
        retained = {record.begin_rva for record in manifest.exception_table.retained}
        assert {spec.rva for spec in specs} <= retained
        for _ in range(3):
            packed_run = run(packed)
            assert packed_run.returncode == original_run.returncode, packed_run.stderr
            assert packed_run.stdout == original_run.stdout
            assert packed_run.stderr == original_run.stderr

        for function in manifest.functions:
            ranges = function.target_entry_patch.preserved_native_ranges
            # The manifest keeps exactly the policy's sites, the committed
            # image holds the original bytes there and INT3 everywhere else.
            assert [(item.rva, item.size) for item in ranges] == [
                (item.rva, item.size) for item in kept[function.name]]
            original_bytes = pe_analyze._slice_at_rva(
                parsed.sections, function.target_rva, function.target_size,
                what="original")
            patched = pe_analyze._slice_at_rva(
                materialized.parsed.sections, function.target_rva,
                function.target_size, what="patched")
            expected = bytearray(b"\xCC" * function.target_size)
            expected[:5] = patched[:5]
            for item in ranges:
                local = item.rva - function.target_rva
                expected[local:local + item.size] = original_bytes[
                    local:local + item.size]
            assert patched == bytes(expected), function.name
            assert patched[0] == 0xE9
    finally:
        if (
            work.parent == root
            and work.name.startswith(".native_vm_epilogue_corpus_")
            and work.exists()
        ):
            shutil.rmtree(work)
