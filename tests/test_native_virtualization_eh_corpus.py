"""Opt-in native corpus: exceptions through virtualized frames (Tier 1).

A CRT-linked (/MD) C++ and C program is compiled by MSVC, its exception-bearing
functions are virtualized by the production packer, and the packed program
must print exactly what the original prints. The selected functions cover
every language-handler class the Tier-1 policy accepts
(``lifter/exception_policy.py``):

* ``__CxxFrameHandler4`` destructor-only frames: a C++ exception thrown by a
  native callee (/EHsc), and an access violation raised INSIDE the VM (/EHa,
  caught by ``catch (...)``) -- the destructors of the virtualized frame run;
* ``__GSHandlerCheck`` (GS cookie, SEH exception from a native callee) and
  ``__GSHandlerCheck_EH4`` (GS cookie plus destructors, C++ exception): the
  handler re-checks the cookie against the presented frame, so a wrong
  EstablisherFrame fails fast;
* ``__C_specific_handler`` with ``__finally``-only scopes: the termination
  handler runs with ``AbnormalTermination()`` for an in-VM fault and for a
  callee's SEH exception.

A function with a C++ ``catch`` is rejected by discovery (a catch resumes
inside the tombstoned function), and stays native.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import test_native_virtualization_corpus as corpus  # noqa: E402
from daedalus import shuffle_opcodes  # noqa: E402
from lifter import (  # noqa: E402
    direct_control_flow, exception_policy, function_discovery, virtualization_plan,
    x64_lifter,
)
from packer import orchestrator, pe_analyze, virtualize  # noqa: E402

_EXPECTED_STDOUT = (
    b"101,2,102,1,202,201,6,101,1,102,202,201,501,101,201,500,"
    b"103,22570,5,105,203,1384,103,18977,203,600,"
    b"23878,2,119,746,22008,34,-3,"
    b"104,43,204,43,104,204,900,-1,"
    b"10,11,12,41,10,13,14,-1,"
    b"20,4,21,22,20,20,23,24,-2,"
    b"1,1,77,2,"
    b"9,12,94,116,11,end\r\n"
)

# Selected function -> the language handler the policy must identify.
_SELECTED = {
    "?vm_raii_throw@@YAHH@Z": "__CxxFrameHandler4",
    "vm_raii_fault": "__CxxFrameHandler4",
    "?vm_gs_plain@@YAHPEBDH@Z": "__GSHandlerCheck",
    "?vm_gs_raii@@YAHPEBDH@Z": "__GSHandlerCheck_EH4",
    "vm_finally": "__C_specific_handler",
    "vm_finally_raise": "__C_specific_handler",
}
_REJECTED = {"?vm_try_catch@@YAHH@Z": "try-block map"}
# Tail calls (no language handler): a direct `jmp` to another function, which
# production packing accepts only with an approved edge, and `jmp [__imp_..]`.
_TAIL_CALLS = {"vm_tail": "direct", "vm_tail_import": "rip_memory"}

_FIXTURE_CPP = r"""
// /EHsc: synchronous C++ exceptions through virtualized frames.
#include <windows.h>
#include <stdio.h>
#include <stdexcept>

extern "C" {
volatile int g_log[512];
volatile int g_count;

__declspec(noinline) void note(int value)
{
    if (g_count < 512) {
        g_log[g_count++] = value;
    }
}

__declspec(noinline) void maybe_raise(int value)
{
    if (value == 0) {
        RaiseException(0xE0001234u, 0, 0, nullptr);
    }
    note(value);
}

int call_fault(volatile int *pointer, int value);
int call_finally(volatile int *pointer, int value);
int call_finally_raise(int value);
}

// C++ linkage: under /EHsc an extern "C" function is assumed not to throw.
__declspec(noinline) void maybe_throw(int value)
{
    if (value == 0) {
        throw std::runtime_error("boom");
    }
    note(value);
}

// C++ linkage: may throw (SEH) as far as /EHsc is concerned.
__declspec(noinline) void maybe_raise_cpp(int value)
{
    if (value == 0) {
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

// Destructor-only frame: __CxxFrameHandler4 without a try-block map.
__declspec(dllexport, noinline) int vm_raii_throw(int value)
{
    Guard first(1);
    maybe_throw(value);
    Guard second(2);
    maybe_throw(value - 1);
    return value * 3;
}

// GS buffer plus destructors: __GSHandlerCheck_EH4.
__declspec(dllexport, noinline) int vm_gs_raii(const char *text, int value)
{
    char buffer[96];
    Guard guard(3);
    int sum = 0;
    int index = 0;
#pragma loop(no_vector)
    for (; index < 95 && text[index]; ++index) {
        buffer[index] = (char)(text[index] ^ value);
        sum += buffer[index];
    }
    buffer[95] = 0;
    if (index < 95) {
        buffer[index] = 0;
    }
    note(consume(buffer, 96));
    maybe_throw(value);
    note(buffer[0]);
    return sum;
}

// GS buffer, no destructors: __GSHandlerCheck.
__declspec(dllexport, noinline) int vm_gs_plain(const char *text, int value)
{
    char buffer[64];
    int sum = 0;
    int index = 0;
#pragma loop(no_vector)
    for (; index < 63 && text[index]; ++index) {
        buffer[index] = (char)(text[index] + value);
        sum += buffer[index];
    }
    buffer[63] = 0;
    if (index < 63) {
        buffer[index] = 0;
    }
    note(consume(buffer, 64));
    maybe_raise_cpp(value);
    note(buffer[1]);
    return sum;
}

// Has a catch: must stay native (discovery rejects it).
__declspec(dllexport, noinline) int vm_try_catch(int value)
{
    try {
        maybe_throw(value);
        return 1;
    } catch (const std::exception &) {
        note(77);
        return 2;
    }
}

__declspec(noinline) int tail_target(int a, int b)
{
    note(a);
    return a * 7 + b;
}

// Tail calls: a direct `jmp` to another function and `jmp [__imp_...]`.
extern "C" __declspec(dllexport, noinline) int vm_tail(int a, int b)
{
    note(b);
    return tail_target(a * 3, b + 1);
}

extern "C" __declspec(dllexport, noinline) int vm_tail_import(const char *text)
{
    note(text[0]);
    return lstrlenA(text);
}

static int call_gs_plain(const char *text, int value)
{
    __try {
        return vm_gs_plain(text, value);
    } __except (GetExceptionCode() == 0xE0001234u ? EXCEPTION_EXECUTE_HANDLER
                                                   : EXCEPTION_CONTINUE_SEARCH) {
        note(34);
        return -3;
    }
}

static void run_raii_throw(int value)
{
    try {
        note(vm_raii_throw(value));
    } catch (const std::exception &) {
        note(500 + value);
    }
}

static void run_gs_raii(const char *text, int value)
{
    try {
        note(vm_gs_raii(text, value));
    } catch (const std::exception &) {
        note(600 + value);
    }
}

int main(void)
{
    volatile int cell = 40;
    run_raii_throw(2);
    run_raii_throw(1);
    run_raii_throw(0);
    run_gs_raii("lethe-daedalus", 5);
    run_gs_raii("unwind", 0);
    note(call_gs_plain("guarded", 2));
    note(call_gs_plain("raised", 0));
    note(call_fault(&cell, 3));
    note(call_fault(nullptr, 3));
    note(call_finally(&cell, 1));
    note(call_finally(nullptr, 1));
    note(call_finally_raise(4));
    note(call_finally_raise(0));
    note(vm_try_catch(1));
    note(vm_try_catch(0));
    note(vm_tail(4, 9));
    note(vm_tail_import("tail-import"));
    for (int index = 0; index < g_count; ++index) {
        printf("%d,", g_log[index]);
    }
    printf("end\n");
    return 0;
}
""".lstrip()

_FAULT_CPP = r"""
// /EHa: an access violation raised inside a virtualized frame runs its
// destructors and is caught by catch(...) in a native caller.
extern "C" void note(int value);

struct FaultGuard {
    int id;
    explicit FaultGuard(int value) : id(value) { note(100 + value); }
    ~FaultGuard() { note(200 + id); }
};

extern "C" __declspec(dllexport, noinline) int vm_raii_fault(volatile int *pointer, int value)
{
    FaultGuard guard(4);
    int result = *pointer + value;
    note(result);
    return result;
}

extern "C" int call_fault(volatile int *pointer, int value)
{
    try {
        return vm_raii_fault(pointer, value);
    } catch (...) {
        note(900);
        return -1;
    }
}
""".lstrip()

_FINALLY_C = r"""
/* SEH: __finally-only scopes (__C_specific_handler). */
#include <windows.h>

void note(int value);
void maybe_raise(int value);

__declspec(dllexport) __declspec(noinline) int vm_finally(volatile int *pointer, int value)
{
    int result = value;
    __try {
        note(10);
        result += *pointer;
        note(11);
    } __finally {
        note(AbnormalTermination() ? 13 : 12);
    }
    return result;
}

__declspec(dllexport) __declspec(noinline) int vm_finally_raise(int value)
{
    int result = value * 5;
    __try {
        note(20);
        maybe_raise(value);
        note(21);
    } __finally {
        note(AbnormalTermination() ? 23 : 22);
    }
    return result;
}

static int filter(unsigned long code, unsigned long expected)
{
    return code == expected ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}

int call_finally(volatile int *pointer, int value)
{
    __try {
        return vm_finally(pointer, value);
    } __except (filter(GetExceptionCode(), EXCEPTION_ACCESS_VIOLATION)) {
        note(14);
        return -1;
    }
}

int call_finally_raise(int value)
{
    __try {
        return vm_finally_raise(value);
    } __except (filter(GetExceptionCode(), 0xE0001234u)) {
        note(24);
        return -2;
    }
}
""".lstrip()

_CMAKE = r"""
cmake_minimum_required(VERSION 3.20)
project(lethe_vm_eh_corpus LANGUAGES C CXX)
string(REPLACE "/EHsc" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
add_executable(vm_eh fixture.cpp fault.cpp finally.c)
set_property(TARGET vm_eh PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreadedDLL")
set_source_files_properties(fixture.cpp PROPERTIES COMPILE_OPTIONS "/O2;/GS;/EHsc;/W3")
set_source_files_properties(fault.cpp PROPERTIES COMPILE_OPTIONS "/O2;/GS;/EHa;/W3")
set_source_files_properties(finally.c PROPERTIES COMPILE_OPTIONS "/O2;/GS;/W3")
target_link_options(vm_eh PRIVATE /INCREMENTAL:NO /OPT:REF /OPT:NOICF /CETCOMPAT "/MAP:$<TARGET_FILE_DIR:vm_eh>/vm_eh.map")
""".lstrip()


def _build_fixture(work: Path) -> Path:
    source = work / "eh_source"
    build = work / "eh_build"
    source.mkdir()
    (source / "fixture.cpp").write_text(_FIXTURE_CPP, encoding="ascii")
    (source / "fault.cpp").write_text(_FAULT_CPP, encoding="ascii")
    (source / "finally.c").write_text(_FINALLY_C, encoding="ascii")
    (source / "CMakeLists.txt").write_text(_CMAKE, encoding="ascii")
    corpus._run_checked(
        ["cmake", "-S", str(source), "-B", str(build),
         "-G", "Visual Studio 17 2022", "-A", "x64"],
        cwd=work,
    )
    corpus._run_checked(
        ["cmake", "--build", str(build), "--config", "Release"], cwd=work
    )
    executable = build / "Release" / "vm_eh.exe"
    assert executable.is_file()
    return executable


def _select(parsed: pe_analyze.ParsedPE):
    report = function_discovery.discover_functions(parsed)
    by_name = {candidate.name: candidate for candidate in report.candidates}
    sections = function_discovery._validate_image(parsed)
    read = exception_policy.image_reader(sections)
    names = exception_policy.import_names_of(parsed)
    identifier = exception_policy.identifier_for(read, names)
    records = {record.begin_rva: record for record in parsed.runtime_functions}

    for name, reason in _REJECTED.items():
        candidate = by_name[name]
        assert not candidate.liftable
        assert reason in candidate.rejection_reason

    specs = []
    for name, handler in _SELECTED.items():
        candidate = by_name.get(name)
        assert candidate is not None, f"fixture export {name} missing"
        assert candidate.liftable, (name, candidate.rejection_reason)
        record = records[candidate.rva]
        assert record.unwind_flags, f"{name} lost its language handler"
        verdict = exception_policy.classify_unwind(
            read, record.unwind_info_rva, names, identifier
        )
        assert verdict.accepted and verdict.handler == handler, (name, verdict)
        specs.append(
            virtualization_plan.FunctionSpec(name, candidate.rva, candidate.size)
        )
    approvals = []
    for name, kind in _TAIL_CALLS.items():
        candidate = by_name[name]
        assert candidate.liftable, (name, candidate.rejection_reason)
        code = function_discovery._read_executable(
            sections, candidate.rva, candidate.size, name)
        analysis = x64_lifter.analyze_internal_calls(code, base=candidate.rva)
        (jmp_rva, tail_kind, target), = analysis.tail_exits
        assert tail_kind == kind
        if kind == "direct":
            approvals.append(orchestrator.VirtualizationTailExitApproval(
                candidate.rva, jmp_rva, target,
                "first-party corpus: tail call to tail_target"))
        specs.append(
            virtualization_plan.FunctionSpec(name, candidate.rva, candidate.size)
        )
    return tuple(specs), tuple(approvals)


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
def test_exceptions_through_virtualized_frames_match_original(monkeypatch) -> None:
    if os.environ.get(corpus._RUN_GATE) != "1":
        pytest.skip(f"set {corpus._RUN_GATE}=1 to run the native virtualization corpus")
    pytest.importorskip("lief")
    pytest.importorskip("iced_x86")
    if not shutil.which("cmake") or not corpus._visual_studio_available():
        pytest.skip("CMake + the Visual Studio C/C++ x64 toolchain are required")

    root = ROOT.resolve()
    work = Path(tempfile.mkdtemp(prefix=".native_vm_eh_corpus_", dir=root)).resolve()
    if work.parent != root or not work.name.startswith(".native_vm_eh_corpus_"):
        pytest.fail(f"native corpus directory escaped repository root: {work}")
    try:
        source = _build_fixture(work)
        original_run = corpus._run(source)
        assert original_run.returncode == 0, original_run.stderr
        assert original_run.stdout == _EXPECTED_STDOUT

        parsed = pe_analyze.analyze_pe(str(source))
        specs, tail_approvals = _select(parsed)
        proof = direct_control_flow.analyze_direct_control_flow(
            parsed, specs, production=False,
            tail_exit_policy=direct_control_flow.TailExitPolicy(tuple(
                direct_control_flow.TailExitApproval(
                    item.function_rva, item.instruction_rva, item.target_rva,
                    item.rationale)
                for item in tail_approvals
            )),
        )
        gap_acknowledgements = tuple(
            orchestrator.VirtualizationGapAcknowledgement(
                gap.rva, gap.size,
                "exact first-party native EH corpus linker/compiler executable gap",
            )
            for gap in proof.coverage_gaps
        )

        stub = corpus._build_stub(work)
        (_bytes, _sha, opcode_table, handler_variant_sha256, rolling) = (
            orchestrator._load_virtualization_build(str(stub))
        )
        shuffled = shuffle_opcodes.generate_shuffle(bytes.fromhex(corpus._SHUFFLE_SEED))
        assert not opcode_table.is_canonical
        assert handler_variant_sha256 == shuffled["handler_variant_sha256"]
        assert rolling is False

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
        packed = work / "vm_eh.packed.exe"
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
                virtualization_tail_exit_approvals=tail_approvals,
                acknowledge_unproven_indirect_targets=True,
            ),
            progress.append,
        )
        assert result.ok, result.error
        manifest = captured["result"].manifest
        assert len(manifest.functions) == len(specs)
        # Every selected function keeps its source RUNTIME_FUNCTION (and so
        # its language handler) in the output exception table.
        retained = {record.begin_rva for record in manifest.exception_table.retained}
        assert {spec.rva for spec in specs} <= retained
        assert not manifest.exception_table.removed

        for _ in range(3):
            packed_run = corpus._run(packed)
            assert packed_run.returncode == original_run.returncode, packed_run.stderr
            assert packed_run.stdout == original_run.stdout
            assert packed_run.stderr == original_run.stderr
    finally:
        if (
            work.parent == root
            and work.name.startswith(".native_vm_eh_corpus_")
            and work.exists()
        ):
            shutil.rmtree(work)


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
def test_selection_tool_output_packs_and_matches_original(monkeypatch, tmp_path) -> None:
    """Work item 6 end to end: the selection tool, with its default filters,
    picks every eligible function of the whole CRT-linked program (CRT startup
    and helpers included), and packing exactly its emitted arguments yields a
    program whose output is identical to the original."""
    if os.environ.get(corpus._RUN_GATE) != "1":
        pytest.skip(f"set {corpus._RUN_GATE}=1 to run the native virtualization corpus")
    pytest.importorskip("lief")
    if not shutil.which("cmake") or not corpus._visual_studio_available():
        pytest.skip("CMake + the Visual Studio C/C++ x64 toolchain are required")
    import lethe
    from lifter import selection
    from tools import virtualization_select

    root = ROOT.resolve()
    work = Path(tempfile.mkdtemp(prefix=".native_vm_eh_corpus_", dir=root)).resolve()
    if work.parent != root or not work.name.startswith(".native_vm_eh_corpus_"):
        pytest.fail(f"native corpus directory escaped repository root: {work}")
    try:
        source = _build_fixture(work)
        original_run = corpus._run(source)
        assert original_run.stdout == _EXPECTED_STDOUT

        selection_json = tmp_path / "selection.json"
        args_file = tmp_path / "args.txt"
        assert virtualization_select.main([
            str(source), "--output", str(selection_json),
            "--emit-args", str(args_file),
        ]) == 0
        document = json.loads(selection_json.read_text(encoding="utf-8"))
        selected = {item["name"]: item for item in document["ranking"]}
        # The hand-picked exception corpus is part of the default selection,
        # the catch function is not, and wrappers were filtered.
        for name in (*_SELECTED, *_TAIL_CALLS):
            assert name in selected, name
        assert "?vm_try_catch@@YAHH@Z" not in selected
        assert len(selected) > len(_SELECTED) + len(_TAIL_CALLS)   # CRT code too
        assert document["cost"]["sealed_envelope_bytes"] > 0
        assert any(item["reason"].startswith("one-call wrapper")
                   for item in document["excluded"])

        target_json = tmp_path / "target.json"
        assert virtualization_select.main([
            str(source), "--all-eligible", "--section", ".text",
            "--target-functions-percent", "50", "--require-target", "--output", str(target_json),
        ]) == 0
        target = json.loads(target_json.read_text(encoding="utf-8"))["coverage"]
        assert target["target"]["met"]
        assert target["selected_functions"] == (target["scoped_functions"] + 1) // 2

        module_json = tmp_path / "module.json"
        assert virtualization_select.main([
            str(source), "--map", str(source.with_suffix(".map")), "--module", "*finally.obj",
            "--only", "vm_finally*", "--target-code-percent", "50", "--output", str(module_json),
        ]) == 0
        module = json.loads(module_json.read_text(encoding="utf-8"))
        assert module["ranking"]
        assert all(item["module"].casefold().endswith("finally.obj") for item in module["ranking"])
        assert all(item["source_name"].startswith("vm_finally") for item in module["ranking"])
        assert module["coverage"]["target"]["met"]

        shortfall_json = tmp_path / "shortfall.json"
        assert virtualization_select.main([
            str(source), "--only", "vm_finally*", "--target-code-percent", "100", "--require-target",
            "--max-generated-bytes", "0", "--output", str(shortfall_json),
            "--emit-args", str(tmp_path / "shortfall.args"),
        ]) == 1
        shortfall = json.loads(shortfall_json.read_text(encoding="utf-8"))
        assert not shortfall["coverage"]["target"]["met"]
        assert not (tmp_path / "shortfall.args").exists()

        budget = document["cost"]["total_added_bytes"] * 3 // 4
        bounded_json = tmp_path / "bounded.json"
        bounded_args = tmp_path / "bounded.args"
        assert virtualization_select.main([
            str(source), "--map", str(source.with_suffix(".map")),
            "--output", str(bounded_json), "--max-generated-bytes", str(budget),
            "--emit-args", str(bounded_args),
        ]) == 0
        bounded = json.loads(bounded_json.read_text(encoding="utf-8"))
        assert 0 < bounded["cost"]["total_added_bytes"] <= budget
        assert 0 < bounded["statistics"]["selected"] < len(selected)
        assert any(item["reason"] == "beyond the generated text/data budget"
                   for item in bounded["excluded"])

        # Feed the emitted arguments through the packer CLI's own parsers.
        header, *lines = args_file.read_text(encoding="utf-8").splitlines()
        assert header == f"# lethe-selection-v1 {document['source_sha256']}"
        assert lines == document["cli_arguments"]
        functions, tails = [], []
        for flag, value in zip(lines[0::2], lines[1::2]):
            if flag == "--virtualize-function":
                functions.append(lethe._virtualization_spec(value))
            else:
                assert flag == "--virtualization-tail-exit"
                tails.append(lethe._virtualization_tail_exit(value))
        assert len(functions) == len(selected)

        parsed = pe_analyze.analyze_pe(str(source))
        specs = tuple(virtualization_plan.FunctionSpec(*item) for item in functions)
        proof = direct_control_flow.analyze_direct_control_flow(
            parsed, specs, production=False,
            tail_exit_policy=direct_control_flow.TailExitPolicy(tuple(
                direct_control_flow.TailExitApproval(*item) for item in tails)),
        )
        assert {(gap.rva, gap.size) for gap in proof.coverage_gaps} == {
            (gap["rva"], gap["size"])
            for gap in document["coverage_gaps_requiring_acknowledgement"]}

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
        packed = work / "vm_eh.selected.exe"
        result = orchestrator.pack_file(
            str(source),
            orchestrator.PackOptions(
                output_path=str(packed),
                is_dll=False,
                stub_path=str(stub),
                virtualization_specs=tuple(
                    orchestrator.VirtualizationSpec(*item) for item in functions),
                virtualization_gap_acknowledgements=tuple(
                    orchestrator.VirtualizationGapAcknowledgement(
                        gap.rva, gap.size,
                        "exact first-party native EH corpus executable gap")
                    for gap in proof.coverage_gaps),
                virtualization_tail_exit_approvals=tuple(
                    orchestrator.VirtualizationTailExitApproval(*item) for item in tails),
                acknowledge_unproven_indirect_targets=True,
            ),
            lambda _line: None,
        )
        assert result.ok, result.error
        manifest = captured["result"].manifest
        assert len(manifest.functions) == len(functions)
        # The planner's exact generated sizes are what the tool reported.
        assert manifest.generated_data_size == document["cost"]["generated_data_bytes"]
        assert manifest.generated_text_size == document["cost"]["generated_text_bytes"]

        for _ in range(3):
            packed_run = corpus._run(packed)
            assert packed_run.returncode == original_run.returncode, packed_run.stderr
            assert packed_run.stdout == original_run.stdout
            assert packed_run.stderr == original_run.stderr

        bounded_output = work / "vm_eh.bounded.exe"
        gap_args = [
            arg
            for gap in bounded["coverage_gaps_requiring_acknowledgement"]
            for arg in ("--virtualization-gap",
                        f"0x{gap['rva']:X}:0x{gap['size']:X}:first-party test fixture")
        ]
        assert lethe.main([
            str(source), str(bounded_output), "--stub-path", str(stub),
            "--enable-experimental-virtualization", "--acknowledge-unproven-indirect-targets",
            "--selection-args", str(bounded_args), "--max-output-bytes", str(packed.stat().st_size),
            "--selection-map", str(source.with_suffix(".map")),
            *gap_args,
        ]) == 0
        bounded_manifest = captured["result"].manifest
        assert bounded_manifest.generated_text_size + bounded_manifest.generated_data_size <= budget
        bounded_run = corpus._run(bounded_output)
        assert bounded_run.returncode == original_run.returncode
        assert bounded_run.stdout == original_run.stdout
        assert bounded_run.stderr == original_run.stderr
        assert isinstance(selection.SELECTION_VERSION, int)
    finally:
        if (
            work.parent == root
            and work.name.startswith(".native_vm_eh_corpus_")
            and work.exists()
        ):
            shutil.rmtree(work)
