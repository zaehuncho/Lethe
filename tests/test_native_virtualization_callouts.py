"""Opt-in packed-binary corpus for native call-outs from virtualized functions.

The fixture is built by the MSVC toolchain, packed by the production pipeline
(orchestrator.pack_file -> plan -> materializer -> fresh paged/shuffled stub),
and run. Selected functions CALL kernel32 through the IAT (`call [rip+disp]`),
CALL first-party C helpers directly, use a frame deeper than the shim's 48
bytes (pushes + locals: the pre-reservation bridge corrupted or crashed here),
pass and return XMM values through the VM, and raise an exception from a
native callee through a virtualized frame into a language handler above it
that verifies every nonvolatile register. Packed output must equal the
original binary's output byte for byte.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

from lifter import direct_control_flow, virtualization_plan, x64_lifter
from packer import assemble, orchestrator, pe_analyze, virtualize

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import test_native_virtualization_corpus as corpus  # noqa: E402

_SELECTED = ("vm_calls", "vm_deep", "vm_raise", "vm_double", "vm_tick", "vm_fault")
_EXPECTED_STDOUT = (
    b"calls=000000000000054D deep=0000000000001345 "
    b"double=0000000000001F40 tick=0000000000000001 "
    b"nv=0/0/0/1/1/1 again=000000000000054D\r\n"
)

_FIXTURE_C = r"""
#include <stdint.h>
#include <windows.h>

int _fltused = 0;   /* floating point without the CRT */

uint64_t vm_calls(uint64_t a, uint64_t b);
uint64_t vm_deep(uint64_t a, uint64_t b);
uint64_t vm_raise(void);
double vm_double(double x);
uint64_t vm_tick(void);
uint64_t vm_fault(const uint64_t *p);
int nv_probe(void *fn, uint64_t a, uint64_t b);
void nv_probe_resume(void);

__declspec(noinline) uint64_t c_mix6(uint64_t a, uint64_t b, uint64_t c,
                                     uint64_t d, uint64_t e, uint64_t f)
{ return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f; }
__declspec(noinline) uint64_t c_store(uint64_t *p, uint64_t v)
{ *p += v; return 0x100; }
__declspec(noinline) void c_raise(void)
{ RaiseException(0xE0001234u, 0, 0, NULL); }
__declspec(noinline) double c_scale(double x, uint64_t k)
{ return x * (double)k; }

EXCEPTION_DISPOSITION nv_handler(PEXCEPTION_RECORD record, PVOID frame,
                                 PCONTEXT context, PDISPATCHER_CONTEXT dispatch)
{
    if (record->ExceptionFlags & (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND))
        return ExceptionContinueSearch;
    if (record->ExceptionCode != 0xE0001234u &&
            record->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return ExceptionContinueSearch;
    RtlUnwindEx(frame, (PVOID)(uintptr_t)&nv_probe_resume, record,
                (PVOID)(uintptr_t)1, context, dispatch->HistoryTable);
    return ExceptionContinueSearch;
}

static char *put_hex(char *out, uint64_t value)
{
    int i;
    for (i = 15; i >= 0; i--) {
        unsigned nibble = (unsigned)((value >> (i * 4)) & 0xF);
        *out++ = (char)(nibble < 10 ? '0' + nibble : 'A' + nibble - 10);
    }
    return out;
}

static char *put_text(char *out, const char *text)
{
    while (*text)
        *out++ = *text++;
    return out;
}

__declspec(noreturn) void corpus_entry(void)
{
    char line[256];
    char *cursor = line;
    DWORD written = 0;
    const uint64_t calls = vm_calls(0x101, 0x202);
    const uint64_t deep = vm_deep(0x1000, 0x345);
    const uint64_t scaled = (uint64_t)vm_double(2.5);
    const uint64_t tick = vm_tick();
    const int nv0 = nv_probe((void *)(uintptr_t)&vm_calls, 1, 2);
    const int nv1 = nv_probe((void *)(uintptr_t)&vm_deep, 3, 4);
    const int nv2 = nv_probe((void *)(uintptr_t)&vm_tick, 0, 0);
    const int nv3 = nv_probe((void *)(uintptr_t)&vm_raise, 0, 0);
    const int nv4 = nv_probe((void *)(uintptr_t)&vm_raise, 0, 0);
    const int nv5 = nv_probe((void *)(uintptr_t)&vm_fault, 0, 0);
    const uint64_t again = vm_calls(0x101, 0x202);

    cursor = put_text(cursor, "calls=");
    cursor = put_hex(cursor, calls);
    cursor = put_text(cursor, " deep=");
    cursor = put_hex(cursor, deep);
    cursor = put_text(cursor, " double=");
    cursor = put_hex(cursor, scaled);
    cursor = put_text(cursor, " tick=");
    cursor = put_hex(cursor, tick);
    cursor = put_text(cursor, " nv=");
    *cursor++ = (char)('0' + nv0); *cursor++ = '/';
    *cursor++ = (char)('0' + nv1); *cursor++ = '/';
    *cursor++ = (char)('0' + nv2); *cursor++ = '/';
    *cursor++ = (char)('0' + nv3); *cursor++ = '/';
    *cursor++ = (char)('0' + nv4); *cursor++ = '/';
    *cursor++ = (char)('0' + nv5);
    cursor = put_text(cursor, " again=");
    cursor = put_hex(cursor, again);
    cursor = put_text(cursor, "\r\n");
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line,
              (DWORD)(cursor - line), &written, NULL);
    ExitProcess(0);
}
"""

_FIXTURE_ASM = r"""
OPTION CASEMAP:NONE

EXTERN c_mix6:PROC
EXTERN c_store:PROC
EXTERN c_raise:PROC
EXTERN c_scale:PROC
EXTERN nv_handler:PROC
EXTERN __imp_GetCurrentProcessId:QWORD
EXTERN __imp_GetCurrentThreadId:QWORD

.code

; calls: IAT calls (call [rip+disp]) and a direct call with two stack arguments.
PUBLIC vm_calls
vm_calls PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov rbx, rcx
    mov rsi, rdx
    call QWORD PTR __imp_GetCurrentProcessId
    mov r8d, eax
    mov [rsp+30h], r8
    call QWORD PTR __imp_GetCurrentProcessId
    cmp rax, [rsp+30h]
    sete al
    movzx eax, al
    mov QWORD PTR [rsp+20h], rax
    mov QWORD PTR [rsp+28h], 7
    mov rcx, rbx
    mov rdx, rsi
    mov r8d, 3
    mov r9d, 4
    call c_mix6
    add rsp, 38h
    pop rsi
    pop rbx
    ret
vm_calls ENDP

; deep: six pushes plus a frame; writes at the very bottom of its frame and
; passes a pointer to a local.
PUBLIC vm_deep
vm_deep PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    sub rsp, 128h
    .allocstack 128h
    .endprolog
    mov rbx, rcx
    mov rsi, rdx
    mov QWORD PTR [rsp], 11h
    mov QWORD PTR [rsp+120h], 22h
    mov [rsp+40h], rbx
    lea rcx, [rsp+40h]
    mov rdx, rsi
    call c_store
    mov rdi, rax
    mov rax, [rsp+40h]
    add rax, rdi
    sub rax, [rsp+120h]
    add rax, 22h
    sub rax, 100h
    add rsp, 128h
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
vm_deep ENDP

; raise: modifies saved nonvolatiles, then a native callee raises.
PUBLIC vm_raise
vm_raise PROC FRAME
    push rbx
    .pushreg rbx
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, 0B0Bh
    mov rdi, 0D0Dh
    mov r12, 1212h
    call c_raise
    int 3
vm_raise ENDP

; double: XMM0 argument passes into a native callee; its XMM0 result returns.
PUBLIC vm_double
vm_double PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov edx, 3200
    call c_scale
    add rsp, 28h
    ret
vm_double ENDP

; tick: a second import, result folded deterministically.
PUBLIC vm_tick
vm_tick PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    call QWORD PTR __imp_GetCurrentThreadId
    test eax, eax
    setnz al
    movzx eax, al
    add rsp, 28h
    ret
vm_tick ENDP

; fault: a guest memory fault raised inside the interpreter.
PUBLIC vm_fault
vm_fault PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, 5555h
    mov rax, [rcx]
    add rsp, 20h
    pop rbx
    ret
vm_fault ENDP

PUBLIC nv_probe
PUBLIC nv_probe_resume
nv_probe PROC FRAME:nv_handler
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
    sub     rsp, 28h
    .allocstack 28h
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
    call    rax
    xor     ecx, ecx
    jmp     nv_check
nv_probe_resume::
    mov     ecx, 1
nv_check:
    mov     eax, ecx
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
    jmp     nv_done
nv_bad:
    add     eax, 2
nv_done:
    add     rsp, 28h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret
nv_probe ENDP

END
"""


def _build_fixture(work: Path) -> Path:
    source = work / "callout_source"
    build = work / "callout_build"
    source.mkdir()
    (source / "fixture.c").write_text(_FIXTURE_C.lstrip(), encoding="ascii")
    (source / "fixture.asm").write_text(_FIXTURE_ASM.lstrip(), encoding="ascii")
    exports = " ".join(f"/EXPORT:{name}" for name in _SELECTED)
    (source / "CMakeLists.txt").write_text(
        f"""
cmake_minimum_required(VERSION 3.20)
project(lethe_native_vm_callouts LANGUAGES C ASM_MASM)
add_executable(vm_callouts fixture.c fixture.asm)
set_source_files_properties(fixture.c PROPERTIES
    COMPILE_OPTIONS "/W4;/WX;/O2;/GS-")
target_link_options(vm_callouts PRIVATE
    /INCREMENTAL:NO /OPT:NOICF /FIXED /DYNAMICBASE:NO /NXCOMPAT
    /CETCOMPAT:NO /NODEFAULTLIB /ENTRY:corpus_entry /SUBSYSTEM:CONSOLE
    {exports})
target_link_libraries(vm_callouts PRIVATE kernel32.lib)
""".lstrip(),
        encoding="ascii",
    )
    corpus._run_checked(
        ["cmake", "-S", str(source), "-B", str(build),
         "-G", "Visual Studio 17 2022", "-A", "x64"],
        cwd=work,
    )
    corpus._run_checked(
        ["cmake", "--build", str(build), "--config", "Release"], cwd=work
    )
    executable = build / "Release" / "vm_callouts.exe"
    assert executable.is_file()
    return executable


def _function_specs(executable: Path):
    parsed = pe_analyze.analyze_pe(str(executable))
    image = assemble._StubImage(executable.read_bytes())
    specs = []
    for name in _SELECTED:
        export_rva = image.find_export_rva(name)
        assert export_rva is not None, f"missing fixture export {name}"
        records = tuple(
            item for item in parsed.runtime_functions if item.begin_rva == export_rva
        )
        assert len(records) == 1
        specs.append(virtualization_plan.FunctionSpec(
            name, records[0].begin_rva, records[0].end_rva - records[0].begin_rva))
    return parsed, tuple(specs)


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
def test_packed_callouts_match_original(monkeypatch) -> None:
    if os.environ.get(corpus._RUN_GATE) != "1":
        pytest.skip(f"set {corpus._RUN_GATE}=1 to run the native virtualization corpus")
    pytest.importorskip("lief")
    pytest.importorskip("iced_x86")
    if not shutil.which("cmake") or not corpus._visual_studio_available():
        pytest.skip("CMake + the Visual Studio C/ML64 x64 toolchain are required")

    root = ROOT.resolve()
    work = Path(tempfile.mkdtemp(prefix=".native_vm_corpus_", dir=root)).resolve()
    if work.parent != root or not work.name.startswith(".native_vm_corpus_"):
        pytest.fail(f"native corpus directory escaped repository root: {work}")
    try:
        source = _build_fixture(work)
        parsed, specs = _function_specs(source)
        native_calls = {}
        faultable = {}
        for spec in specs:
            raw = pe_analyze._slice_at_rva(
                parsed.sections, spec.rva, spec.size, what=spec.name)
            analysis = x64_lifter.analyze_internal_calls(raw, base=spec.rva)
            x64_lifter.lift_function(raw, base=spec.rva, strict_frame=True)
            native_calls[spec.name] = analysis.external_calls
            faultable[spec.name] = analysis.published_fault_rvas
        assert {site.kind for site in native_calls["vm_calls"]} == {"direct", "rip_memory"}
        assert len(native_calls["vm_calls"]) == 3
        assert native_calls["vm_raise"][0].kind == "direct"
        assert [site.kind for site in native_calls["vm_tick"]] == ["rip_memory"]
        assert faultable["vm_fault"] and not native_calls["vm_fault"]

        proof = direct_control_flow.analyze_direct_control_flow(
            parsed, specs, production=False)
        gap_acknowledgements = tuple(
            orchestrator.VirtualizationGapAcknowledgement(
                gap.rva, gap.size,
                "exact first-party native corpus linker/compiler executable gap")
            for gap in proof.coverage_gaps
        )

        original_run = corpus._run(source)
        assert original_run.returncode == 0
        assert original_run.stdout == _EXPECTED_STDOUT
        assert original_run.stderr == b""

        stub = corpus._build_stub(work)
        captured = {}
        materialize = virtualize.materialize_selected_functions

        def capture_materialization(*args, **kwargs):
            result = materialize(*args, **kwargs)
            captured["result"] = result
            return result

        monkeypatch.setattr(
            virtualize, "materialize_selected_functions", capture_materialization)
        monkeypatch.setenv(corpus._VIRTUALIZATION_GATE, "1")
        packed = work / "vm_callouts.packed.exe"
        progress: list[str] = []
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
            progress.append,
        )
        assert result.ok, result.error
        manifest = captured["result"].manifest
        assert len(manifest.functions) == len(specs)
        # Every selected function whose frame the runtime can present keeps
        # its source unwind record: one with call-outs, or one with a guest
        # memory access that may fault inside the interpreter (vm_fault, whose
        # fault is now presented in its own frame). Only call-free, fault-free
        # functions are replaced as before.
        retained = {record.begin_rva for record in manifest.exception_table.retained}
        removed = {record.begin_rva for record in manifest.exception_table.removed}
        for spec in specs:
            if native_calls[spec.name] or faultable[spec.name]:
                assert spec.rva in retained and spec.rva not in removed
            else:
                assert spec.rva in removed and spec.rva not in retained
        for function in manifest.functions:
            assert function.capabilities["external_calls_supported"] is bool(
                native_calls[function.name])
        json.dumps(manifest.to_dict())

        packed_run = corpus._run(packed)
        assert packed_run.returncode == original_run.returncode, packed_run
        assert packed_run.stdout == original_run.stdout
        assert packed_run.stderr == original_run.stderr
    finally:
        if work.parent == root and work.name.startswith(".native_vm_corpus_") and work.exists():
            shutil.rmtree(work)
