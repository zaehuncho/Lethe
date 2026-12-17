"""Opt-in native proof for the large bridge entry (`__chkstk` frames).

A CRT-linked MSVC fixture has one function with a ~40 KB frame, so the
compiler emits the `mov eax, N; call __chkstk; sub rsp, rax` prologue. It is
packed with that function virtualized. The packed program must print exactly
what the original prints when it:

* calls the function on the main thread;
* calls it on a fresh thread, whose stack below the first page is still
  uncommitted, so the large entry's page-by-page probe has to grow the stack
  through the guard page;
* makes it fault on its first guest load, inside `__try`, so the exception is
  presented in the function's own probed frame and unwinds through the
  retained unwind data (UWOP_ALLOC_LARGE) to the caller's `__except`.
"""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

import pytest

from lifter import direct_control_flow, function_discovery, virtualization_plan
from lifter import x64_lifter
from packer import assemble, orchestrator, pe_analyze, virtualize
from tests import test_native_virtualization_runtime as runtime


ROOT = Path(__file__).resolve().parents[1]
_RUN_GATE = "LETHE_RUN_NATIVE_VM_E2E"
_VIRTUALIZATION_GATE = "LETHE_ENABLE_EXPERIMENTAL_VIRTUALIZATION"
_FRAME_BYTES = 40000

_SOURCE = r"""
#include <stdint.h>
#include <windows.h>

#pragma optimize("", off)
__declspec(dllexport) __declspec(noinline)
uint64_t vm_big(const uint8_t *seed, uint32_t n)
{
    uint8_t buf[@FRAME@];
    uint64_t acc = 0;
    uint32_t i;
    for (i = 0; i < sizeof(buf); ++i)
        buf[i] = (uint8_t)(seed[i & 15u] + i);
    for (i = 0; i < n; ++i)
        acc = acc * 31u + buf[(i * 977u) % sizeof(buf)];
    return acc ^ buf[sizeof(buf) - 1u];
}
#pragma optimize("", on)

static const uint8_t g_seed[16] = {
    3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3,
};
static volatile uint64_t g_thread_result;

static DWORD WINAPI fresh_thread(LPVOID parameter)
{
    (void)parameter;
    g_thread_result = vm_big(g_seed, 5000u);
    return 0;
}

static int faulting_call(void)
{
    __try {
        return (int)vm_big((const uint8_t *)(uintptr_t)8u, 1u);
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION
                    ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return 7;
    }
}

static char *put_u64(char *out, uint64_t value)
{
    char digits[24];
    int count = 0;
    do {
        digits[count++] = (char)('0' + (value % 10u));
        value /= 10u;
    } while (value != 0u);
    while (count > 0)
        *out++ = digits[--count];
    *out++ = ' ';
    return out;
}

__declspec(noreturn) void fixture_entry(void)
{
    char line[96];
    char *cursor = line;
    DWORD written = 0;
    HANDLE thread;
    const uint64_t main_result = vm_big(g_seed, 5000u);
    thread = CreateThread(NULL, 0, fresh_thread, NULL, 0, NULL);
    if (thread == NULL)
        ExitProcess(2);
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
    cursor = put_u64(cursor, main_result);
    cursor = put_u64(cursor, g_thread_result);
    cursor = put_u64(cursor, (uint64_t)faulting_call());
    *cursor++ = '\r';
    *cursor++ = '\n';
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, (DWORD)(cursor - line),
              &written, NULL);
    ExitProcess(main_result == g_thread_result ? 0u : 3u);
}
""".replace("@FRAME@", str(_FRAME_BYTES)).lstrip()

# The fixture links no CRT; this is the CRT's x64 __chkstk, byte for byte, so
# the probe recognition sees exactly what a CRT-linked program contains.
_CHKSTK_ASM = (
    "OPTION CASEMAP:NONE\n.code\n__chkstk PROC\n"
    + "".join(f"    db 0{byte:02X}h\n" for byte in x64_lifter.MSVC_CHKSTK_X64)
    + "__chkstk ENDP\nEND\n"
)


def _build_fixture(work: Path) -> Path:
    source = work / "fixture_source"
    build = work / "fixture_build"
    source.mkdir()
    (source / "fixture.c").write_text(_SOURCE, encoding="ascii")
    (source / "chkstk.asm").write_text(_CHKSTK_ASM, encoding="ascii")
    (source / "CMakeLists.txt").write_text(
        """
cmake_minimum_required(VERSION 3.20)
project(lethe_native_large_frame C ASM_MASM)
add_executable(vm_large fixture.c chkstk.asm)
set_source_files_properties(fixture.c PROPERTIES
    COMPILE_OPTIONS "/W4;/WX;/O2;/GS-;/guard:cf-")
target_link_options(vm_large PRIVATE
    /INCREMENTAL:NO /FIXED /DYNAMICBASE:NO /NXCOMPAT /HIGHENTROPYVA:NO
    /CETCOMPAT:NO /NODEFAULTLIB /ENTRY:fixture_entry /SUBSYSTEM:CONSOLE)
target_link_libraries(vm_large PRIVATE kernel32.lib vcruntime.lib)
""".lstrip(),
        encoding="ascii",
    )
    runtime._run_checked(
        ["cmake", "-S", str(source), "-B", str(build),
         "-G", "Visual Studio 17 2022", "-A", "x64"],
        cwd=work,
    )
    runtime._run_checked(
        ["cmake", "--build", str(build), "--config", "Release"], cwd=work
    )
    executable = build / "Release" / "vm_large.exe"
    assert executable.is_file()
    return executable


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
def test_packed_large_frame_function_matches_original(monkeypatch) -> None:
    if os.environ.get(_RUN_GATE) != "1":
        pytest.skip(f"set {_RUN_GATE}=1 to run the native virtualization proof")
    pytest.importorskip("lief")
    pytest.importorskip("iced_x86")
    if not shutil.which("cmake") or not runtime._visual_studio_available():
        pytest.skip("CMake + the Visual Studio x64 toolchain are required")

    root = ROOT.resolve()
    work = Path(tempfile.mkdtemp(prefix=".native_vm_large_", dir=root)).resolve()
    if work.parent != root or not work.name.startswith(".native_vm_large_"):
        pytest.fail(f"native test directory escaped repository root: {work}")
    try:
        source = _build_fixture(work)
        parsed = pe_analyze.analyze_pe(str(source))
        image = assemble._StubImage(source.read_bytes())
        rva = image.find_export_rva("vm_big")
        assert rva is not None
        (record,) = [item for item in parsed.runtime_functions
                     if item.begin_rva == rva]
        spec = virtualization_plan.FunctionSpec(
            "vm_big", rva, record.end_rva - rva)

        # The fixture really has the probe prologue, and the lift proves it.
        code = pe_analyze._slice_at_rva(
            parsed.sections, spec.rva, spec.size, what="large-frame fixture")
        probes = function_discovery.stack_probe_rvas(
            parsed.sections, code, spec.rva, None)
        assert len(probes) == 1, "MSVC did not emit the CRT __chkstk prologue"
        analysis = x64_lifter.analyze_internal_calls(
            code, base=spec.rva, stack_probe_rvas=probes)
        assert analysis.stack_probe_call_rvas
        assert analysis.guest_stack_bytes == x64_lifter.GUEST_STACK_BYTES_LARGE
        assert analysis.max_stack_bytes >= _FRAME_BYTES

        original = runtime._run(source)
        assert original.returncode == 0, original
        assert original.stdout.endswith(b" 7 \r\n"), original.stdout

        proof = direct_control_flow.analyze_direct_control_flow(
            parsed, (spec,), production=False)
        gap_acknowledgements = tuple(
            orchestrator.VirtualizationGapAcknowledgement(
                gap.rva, gap.size,
                "exact native fixture linker/compiler executable gap")
            for gap in proof.coverage_gaps
        )
        stub = runtime._build_stub(work)

        captured = {}
        materialize = virtualize.materialize_selected_functions

        def capture_materialization(*args, **kwargs):
            result = materialize(*args, **kwargs)
            captured["result"] = result
            return result

        monkeypatch.setattr(
            virtualize, "materialize_selected_functions", capture_materialization)
        monkeypatch.setenv(_VIRTUALIZATION_GATE, "1")
        packed = work / "vm_large.packed.exe"
        result = orchestrator.pack_file(
            str(source),
            orchestrator.PackOptions(
                output_path=str(packed),
                is_dll=False,
                stub_path=str(stub),
                virtualization_specs=(
                    orchestrator.VirtualizationSpec(spec.name, spec.rva, spec.size),
                ),
                virtualization_gap_acknowledgements=gap_acknowledgements,
                acknowledge_unproven_indirect_targets=True,
            ),
            lambda _line: None,
        )
        assert result.ok, result.error
        (function,) = captured["result"].manifest.functions
        assert function.guest_stack_bytes == x64_lifter.GUEST_STACK_BYTES_LARGE
        assert function.required_relocations[0].target_symbol == (
            virtualization_plan.STUB_COMMON_LARGE_ENTRY_EXPORT)

        packed_run = runtime._run(packed)
        assert packed_run.returncode == original.returncode
        assert packed_run.stdout == original.stdout
        assert packed_run.stderr == original.stderr
    finally:
        if (work.parent == root and work.name.startswith(".native_vm_large_")
                and work.exists()):
            shutil.rmtree(work)
