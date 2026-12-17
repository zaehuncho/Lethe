"""Opt-in native corpus: application-shaped first-party code through the VM.

``tests/sample/vm_app_corpus.c`` and ``vm_app_corpus.cpp`` are a first-party
program of 50 exported ``app_*`` functions of the kinds publishers protect:
CRC/Adler/FNV and avalanche hashing, bit manipulation, table lookups, a
tokenizer and shunting-yard evaluator, an HTTP status-line state machine, a
UTF-8 decoder, a bytecode interpreter, string search and transformation,
run-length coding, struct-heavy account bookkeeping, a BST, native callbacks
(``qsort`` comparator, a caller-supplied visitor), Win32 API calls,
licence-key derivation and verification, 64-bit division, scalar double and
single precision, SEH (``__finally`` and ``__except``) and C++ (destructors,
``catch``, virtual calls). MSVC builds it ``/O2 /GS /MD`` (``/EHsc`` for the
C++ file), linked with a MAP, as a publisher's release build would be.

``main()`` drives every function over thousands of deterministic inputs and
prints one digest line per area; ``vm_app <seed>`` reseeds every random input.
The packed program must print exactly what the original prints, for the pinned
seed and for the extra seeds below, in both bytecode formats.

What is virtualized, in three pinned tiers (``lifter/BAIL_INVENTORY.md``,
"Application corpus"):

1. **Selector envelope.** ``lifter.selection.select_functions`` scoped to
   ``app_*`` (the selection tool's ``--only``) must choose exactly
   ``_SELECTOR_ACCEPTS`` with the language handler named there, and refuse
   every other ``app_*`` symbol for the reason in ``_SELECTOR_REFUSES``.
2. **Frameless leaves.** MSVC gives a leaf that never touches RSP no
   ``RUNTIME_FUNCTION``, so discovery cannot size it exactly and the selector
   never offers it. The test derives each one's exact extent (recursive
   descent from the export, every byte reachable code, INT3 padding after)
   and packs it as an explicit ``--virtualize-function NAME:RVA:SIZE`` would.
   ``_LEAF_REFUSES`` pins the two that cannot be packed that way.
3. **Switch-table variant** (``-DAPP_CORPUS_SWITCH_TABLE``): the interpreter
   is a dense ``switch``. MSVC splits the function into chained fragments and
   leaves the jump table in a different fragment from its ``jmp reg``; the
   whole-image direct-control proof cannot explain those bytes and refuses
   every function in the image. That is fail-closed, not a mis-lift, and is
   pinned so a fix shows up here.

Pinned against MSVC 19.44 (Visual Studio 2022 17.14). Another compiler release
can move a function between tiers (for example by vectorizing a loop); update
the pins and BAIL_INVENTORY.md together.

Opt-in like the other native virtualization corpora:
``LETHE_RUN_NATIVE_VM_CORPUS=1``. It builds the fixture and a fresh shuffled
stub (``test_native_virtualization_corpus._build_stub``).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))

import test_native_virtualization_corpus as corpus  # noqa: E402

_SOURCES = (
    ROOT / "tests" / "sample" / "vm_app_corpus.c",
    ROOT / "tests" / "sample" / "vm_app_corpus.cpp",
)
_EXTRA_SEEDS = ("9e3779b97f4a7c15", "0000000000c0ffee")
_PREFIX = ".native_vm_app_corpus_"

_EXPECTED_LINES = (
    "seed=243f6a8885a308d3",
    "crc32_bitwise=c12c1580f29815d1",
    "crc32_build_table=ecfcd0280dfd7aa6",
    "crc32_table=08d41b71faed14c3",
    "adler32=430f472e5c1bdc12",
    "fnv1a64=af3879659b470b5d",
    "mix64=e445a8f4b9a3bfad",
    "bits=fca2c40a9952304a",
    "rotate_pack=1df9a9ef80ae5ffe",
    "base64_hex=f80efcefe512542b",
    "binary_search=032abfc15324aef2",
    "day_number=59d9df4785ded5ec",
    "tokenize_evaluate=1a2feee843bfeb39",
    "status_line=d43dd6bd5ae99999",
    "utf8_count=9d32ec7ccab9eff3",
    "bytecode_run=c152c9f0b645d8c2",
    "find=5147aed01d8a00d6",
    "wildcard_match=8e8dd99a138855fe",
    "normalize_name=85f8c83f79181386",
    "rle=cd9b0963739d2769",
    "accounts=33a8b8bad2a0b18d",
    "matrix3=dfda4236e77b7d21",
    "tree=a5c5a7b4eb85b842",
    "fold=304df6257692478c",
    "windows_api=4fa8047a55ec0393",
    "license=27fbf7d0a9e6ff5d",
    "gcd_isqrt=5820e47f80057413",
    "rms=73aa403c7566cd47",
    "lerp_clamped=6dd2f9e50b3724ac",
    "seh=666059d8b0ce8940",
    "cpp=06565293937e8a2b",
    "notes=aea6e2f1a859082c",
    "end",
)
_EXPECTED_STDOUT = "".join(line + "\r\n" for line in _EXPECTED_LINES).encode("ascii")

# Digest label -> the app_* functions whose results feed it. A packed-output
# difference names the functions to investigate as a possible mis-lift.
_DIGEST_FUNCTIONS = {
    "crc32_bitwise": ("app_crc32_bitwise",),
    "crc32_build_table": ("app_crc32_build_table",),
    "crc32_table": ("app_crc32_table", "app_crc32_bitwise"),
    "adler32": ("app_adler32",),
    "fnv1a64": ("app_fnv1a64",),
    "mix64": ("app_mix64",),
    "bits": ("app_popcount64", "app_reverse_bits32", "app_highest_bit",
             "app_gray_roundtrip"),
    "rotate_pack": ("app_rotate_mix", "app_pack_rgb565a1"),
    "base64_hex": ("app_base64_encode", "app_hex_decode", "app_fnv1a64"),
    "binary_search": ("app_binary_search",),
    "day_number": ("app_day_number",),
    "tokenize_evaluate": ("app_tokenize", "app_evaluate"),
    "status_line": ("app_parse_status_line",),
    "utf8_count": ("app_utf8_count",),
    "bytecode_run": ("app_bytecode_run",),
    "find": ("app_find",),
    "wildcard_match": ("app_wildcard_match",),
    "normalize_name": ("app_normalize_name", "app_fnv1a64"),
    "rle": ("app_rle_encode", "app_rle_decode"),
    "accounts": ("app_apply_transfers", "app_sort_accounts", "app_qsort_accounts",
                 "app_compare_accounts"),
    "matrix3": ("app_matrix3_multiply",),
    "tree": ("app_tree_insert", "app_tree_height", "app_tree_checksum"),
    "fold": ("app_fold",),
    "windows_api": ("app_wide_roundtrip", "app_heap_roundtrip", "app_compare_names"),
    "license": ("app_license_derive", "app_license_format_ok", "app_license_verify",
                "app_fnv1a64"),
    "gcd_isqrt": ("app_gcd", "app_isqrt", "app_highest_bit"),
    "rms": ("app_rms",),
    "lerp_clamped": ("app_lerp_clamped",),
    "seh": ("app_guarded_sum", "app_guarded_sum$fin$0", "app_safe_read",
            "app_safe_read$filt$0"),
    "cpp": ("app_cpp_scoped", "app_cpp_catching", "app_cpp_shape_total"),
    "notes": ("app_guarded_sum$fin$0", "app_cpp_scoped", "app_cpp_catching"),
}

# Tier 1: what the selector virtualizes (source name -> language handler).
_SELECTOR_ACCEPTS = {
    "?app_cpp_scoped@@YAHH@Z": "__CxxFrameHandler4",
    "app_apply_transfers": "none",
    "app_base64_encode": "none",
    "app_bytecode_run": "__GSHandlerCheck",
    "app_compare_names": "none",
    "app_day_number": "none",
    "app_evaluate": "__GSHandlerCheck",
    "app_find": "none",
    "app_guarded_sum": "__C_specific_handler",
    "app_heap_roundtrip": "none",
    "app_hex_decode": "none",
    "app_isqrt": "none",
    "app_license_derive": "none",
    "app_license_format_ok": "none",
    "app_license_verify": "__GSHandlerCheck",
    "app_matrix3_multiply": "none",
    "app_normalize_name": "none",
    "app_parse_status_line": "none",
    "app_rle_decode": "none",
    "app_rle_encode": "none",
    "app_safe_read$filt$0": "none",
    "app_sort_accounts": "none",
    "app_tokenize": "none",
    "app_tree_checksum": "__GSHandlerCheck",
    "app_utf8_count": "none",
    "app_wide_roundtrip": "__GSHandlerCheck",
}

# Tier 1 refusals: source name -> (substring of the selector's reason, the
# instruction or construct that causes it; None when the reason says it).
_NO_RECORD = "export has no exact runtime range"
_HEURISTIC = "not an exact runtime-function extent"
_SELECTOR_REFUSES = {
    "app_fold": ("indirect / non-near call", "call r14"),
    "?app_cpp_shape_total@@YA_JPEBQEBUShape@@H@Z": (
        "indirect / non-near call", "call qword ptr [rax+10h]"),
    "app_qsort_accounts": ("punpckldq xmm3,xmm0", None),
    "app_tree_height": ("recursive internal call", None),
    "app_safe_read": ("__except handler (resumes in the function)", None),
    "?app_cpp_catching@@YAHH@Z": ("try-block map (catch resumes in the function)", None),
    "app_guarded_sum$fin$0": (
        "does not target a known decoded range entry", "jmp corpus_note"),
    "app_highest_bit": (_HEURISTIC, None),
    "app_mix64": (_HEURISTIC, None),
    "app_reverse_bits32": (_HEURISTIC, None),
    **{
        name: (_NO_RECORD, None)
        for name in (
            "app_adler32", "app_binary_search", "app_compare_accounts",
            "app_crc32_bitwise", "app_crc32_build_table", "app_crc32_table",
            "app_fnv1a64", "app_gcd", "app_gray_roundtrip", "app_lerp_clamped",
            "app_pack_rgb565a1", "app_popcount64", "app_rms", "app_rotate_mix",
            "app_tree_insert", "app_wildcard_match",
        )
    },
}

# Tier 2: frameless leaves packed from an exact explicit extent.
_LEAF_ACCEPTS = (
    "app_adler32", "app_binary_search", "app_compare_accounts",
    "app_crc32_bitwise", "app_crc32_build_table", "app_crc32_table",
    "app_fnv1a64", "app_gcd", "app_gray_roundtrip", "app_highest_bit",
    "app_mix64", "app_pack_rgb565a1", "app_popcount64", "app_reverse_bits32",
    "app_rotate_mix", "app_tree_insert", "app_wildcard_match",
)
# Frameless leaves that still cannot be packed: name -> blocker.
_LEAF_REFUSES = {
    # Scalar single precision: comiss, then minss/maxss/subss/mulss/addss.
    "app_lerp_clamped": "lift: comiss",
    # The negative-input path of the inlined sqrt tail-jumps to the CRT.
    "app_rms": "extent: jmp leaves the function",
}

_FUNCTION_PATTERN = re.compile(
    r"^(?:APP|__declspec\(dllexport, noinline\))\s+[\w ]+?[\s*]+(app_\w+)\(",
    re.MULTILINE,
)


def _source_functions() -> set[str]:
    names = set()
    for path in _SOURCES:
        names.update(_FUNCTION_PATTERN.findall(path.read_text(encoding="ascii")))
    return names


def _plain(name: str) -> str:
    """Source-level name of an MSVC symbol (C++ decoration, funclet suffix)."""
    match = re.match(r"\?(app_\w+?)@@", name)
    return match.group(1) if match else name


def test_app_corpus_pins_cover_every_fixture_function() -> None:
    """Toolchain-free: every app_* function in the fixture is pinned to exactly
    one tier outcome and feeds at least one digest line."""
    functions = _source_functions()
    assert len(functions) >= 25, sorted(functions)
    tier1 = {_plain(name) for name in _SELECTOR_ACCEPTS if "$" not in name}
    refused = {_plain(name) for name in _SELECTOR_REFUSES if "$" not in name}
    assert not tier1 & refused
    assert tier1 | refused == functions
    assert set(_LEAF_ACCEPTS) | set(_LEAF_REFUSES) == {
        name for name, (reason, _) in _SELECTOR_REFUSES.items()
        if reason in (_NO_RECORD, _HEURISTIC)
    }
    assert not set(_LEAF_ACCEPTS) & set(_LEAF_REFUSES)
    fed = {_plain(name) for names in _DIGEST_FUNCTIONS.values() for name in names}
    assert functions <= fed
    labels = [line.split("=", 1)[0] for line in _EXPECTED_LINES[1:-1]]
    assert labels == list(_DIGEST_FUNCTIONS)


def _cmake_lists(switch_table: bool) -> str:
    return (
        "cmake_minimum_required(VERSION 3.20)\n"
        "project(lethe_vm_app_corpus LANGUAGES C CXX)\n"
        'string(REPLACE "/EHsc" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")\n'
        "add_executable(vm_app vm_app_corpus.c vm_app_corpus.cpp)\n"
        'set_property(TARGET vm_app PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreadedDLL")\n'
        "set_source_files_properties(vm_app_corpus.c PROPERTIES\n"
        '    COMPILE_OPTIONS "/O2;/GS;/W4")\n'
        "set_source_files_properties(vm_app_corpus.cpp PROPERTIES\n"
        '    COMPILE_OPTIONS "/O2;/GS;/EHsc;/W4")\n'
        + ("target_compile_definitions(vm_app PRIVATE APP_CORPUS_SWITCH_TABLE=1)\n"
           if switch_table else "")
        + "target_link_libraries(vm_app PRIVATE user32.lib)\n"
        "target_link_options(vm_app PRIVATE /INCREMENTAL:NO /OPT:REF /OPT:NOICF\n"
        '    /CETCOMPAT "/MAP:$<TARGET_FILE_DIR:vm_app>/vm_app.map")\n'
    )


def _build_fixture(work: Path, *, switch_table: bool = False) -> Path:
    label = "switch" if switch_table else "app"
    source = work / f"{label}_source"
    build = work / f"{label}_build"
    source.mkdir()
    for path in _SOURCES:
        shutil.copyfile(path, source / path.name)
    (source / "CMakeLists.txt").write_text(_cmake_lists(switch_table), encoding="ascii")
    corpus._run_checked(
        ["cmake", "-S", str(source), "-B", str(build),
         "-G", "Visual Studio 17 2022", "-A", "x64"],
        cwd=work,
    )
    corpus._run_checked(
        ["cmake", "--build", str(build), "--config", "Release"], cwd=work
    )
    executable = build / "Release" / "vm_app.exe"
    assert executable.is_file()
    return executable


def _run(executable: Path, seed: str | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [str(executable), *(() if seed is None else (seed,))],
        cwd=str(executable.parent),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=600,
        check=False,
    )


def _assert_same_output(label: str, original, packed) -> None:
    if packed.stdout != original.stdout:
        before = original.stdout.decode("ascii", "replace").splitlines()
        after = packed.stdout.decode("ascii", "replace").splitlines()
        differing = sorted(
            {line.split("=", 1)[0] for line in set(before) ^ set(after)}
        )
        suspects = sorted({
            name for key in differing for name in _DIGEST_FUNCTIONS.get(key, ())
        })
        pytest.fail(
            f"{label}: packed output differs from the original "
            f"(returncode {original.returncode} -> {packed.returncode}) in "
            f"{differing}; possible mis-lift among {suspects}\n"
            f"stderr: {packed.stderr[-400:]!r}"
        )
    assert packed.returncode == original.returncode, (label, packed.stderr)
    assert packed.stderr == original.stderr, label


def _discover(executable: Path):
    from lifter import function_discovery
    from packer import pe_analyze

    parsed = pe_analyze.analyze_pe(str(executable))
    map_text = executable.with_suffix(".map").read_text(
        encoding="utf-8", errors="replace")
    report = function_discovery.discover_functions(parsed, map_text=map_text)
    return parsed, map_text, report


def _select(parsed, map_text, report):
    """Tier 1: the selector's own choice, pinned function by function."""
    from lifter import selection

    result = selection.select_functions(
        parsed,
        options=selection.SelectionOptions(only=("app_*", "?app_*")),
        map_text=map_text,
        report=report,
    )
    chosen = {item.source_name: item.handler for item in result.selected}
    assert chosen == _SELECTOR_ACCEPTS
    refused = {item.name: item.reason for item in result.excluded}
    assert set(refused) == set(_SELECTOR_REFUSES)
    by_name = {candidate.name: candidate for candidate in report.candidates}
    for name, (reason, construct) in _SELECTOR_REFUSES.items():
        assert reason in refused[name], (name, refused[name])
        if construct is not None and reason == "indirect / non-near call":
            # The bail names only the address; pin the instruction there.
            address = int(re.search(r"at 0x([0-9A-F]+)", refused[name]).group(1), 16)
            assert _instruction_text(parsed, address) == construct, name
        elif construct is not None:
            # The __finally funclet ends in a tail `jmp` to a frameless leaf:
            # no RUNTIME_FUNCTION starts at the target.
            target_name = construct.split()[1]
            symbol = re.search(
                rf"^\s*\S+\s+{re.escape(target_name)}\s+([0-9a-fA-F]{{16}})\s+f\b",
                map_text, re.MULTILINE)
            assert symbol, target_name
            target = int(symbol.group(1), 16) - parsed.image_base
            candidate = by_name[name]
            last = [line for line in _instruction_texts(
                parsed, candidate.rva, candidate.size).splitlines()
                if line != "int 3"][-1]
            assert last.startswith("jmp "), (name, last)
            assert int(re.search(r"([0-9A-F]+)h$", last).group(1), 16) == target
            assert all(record.begin_rva != target for record in parsed.runtime_functions)
    return result


def _instruction_texts(parsed, rva: int, size: int) -> str:
    from iced_x86 import Decoder, Formatter, FormatterSyntax
    from packer import pe_analyze

    code = pe_analyze._slice_at_rva(parsed.sections, rva, size, what="app corpus")
    formatter = Formatter(FormatterSyntax.MASM)
    return "\n".join(formatter.format(item) for item in Decoder(64, code, ip=rva))


def _instruction_text(parsed, rva: int) -> str:
    return _instruction_texts(parsed, rva, 15).splitlines()[0]


def _leaf_extent(parsed, rva: int, limit: int) -> int:
    """Exact extent of a function without a RUNTIME_FUNCTION.

    Recursive descent from the export entry: every branch stays inside
    [rva, limit) (limit = the next known function start), every byte from the
    entry to the last reachable instruction is reachable code, and the byte
    after it is INT3 padding or the next function. Anything else raises.
    """
    from iced_x86 import Decoder, FlowControl
    from packer import pe_analyze

    code = pe_analyze._slice_at_rva(parsed.sections, rva, limit - rva, what="leaf")
    decoded = {}
    pending = [rva]
    while pending:
        ip = pending.pop()
        while ip not in decoded:
            instruction = next(iter(Decoder(64, code[ip - rva:], ip=ip)))
            if instruction.code == 0 or instruction.len <= 0:
                raise ValueError(f"undecodable byte at RVA 0x{ip:X}")
            decoded[ip] = instruction
            flow = instruction.flow_control
            if flow == FlowControl.RETURN:
                break
            if flow in (FlowControl.CONDITIONAL_BRANCH, FlowControl.UNCONDITIONAL_BRANCH):
                target = instruction.near_branch_target
                if not rva <= target < limit:
                    raise ValueError(
                        f"jmp leaves the function at RVA 0x{ip:X} (to 0x{target:X})")
                pending.append(target)
                if flow == FlowControl.UNCONDITIONAL_BRANCH:
                    break
            elif flow != FlowControl.NEXT:
                raise ValueError(f"{instruction} at RVA 0x{ip:X} is not leaf code")
            ip += instruction.len
    end = max(ip + item.len for ip, item in decoded.items())
    covered = sum(item.len for item in decoded.values())
    if covered != end - rva:
        raise ValueError("unreachable bytes inside the extent")
    if end < limit and code[end - rva] != 0xCC:
        raise ValueError(f"no INT3 padding after the extent at RVA 0x{end:X}")
    return end - rva


def _frameless_leaves(parsed, report):
    """Tier 2: exact extents for the frameless leaves, pinned."""
    from lifter import virtualization_plan, x64_lifter
    from packer import pe_analyze

    starts = sorted(
        {record.begin_rva for record in parsed.runtime_functions}
        | {candidate.rva for candidate in report.candidates}
    )
    by_name = {candidate.name: candidate for candidate in report.candidates}
    accepted = []
    refused = {}
    for name in (*_LEAF_ACCEPTS, *_LEAF_REFUSES):
        candidate = by_name[name]
        assert not candidate.exact_extent, name
        assert not any(record.begin_rva == candidate.rva
                       for record in parsed.runtime_functions), name
        limit = next(start for start in starts if start > candidate.rva)
        try:
            size = _leaf_extent(parsed, candidate.rva, limit)
        except ValueError as exc:
            refused[name] = f"extent: {exc}"
            continue
        if candidate.size:
            # Discovery's straight-line heuristic agrees where it applies.
            assert candidate.size == size, name
        code = pe_analyze._slice_at_rva(parsed.sections, candidate.rva, size, what=name)
        try:
            x64_lifter.lift_function(code, candidate.rva)
        except x64_lifter.LiftUnsupported as exc:
            address = int(re.search(r"at 0x([0-9A-F]+)", str(exc)).group(1), 16)
            refused[name] = f"lift: {_instruction_text(parsed, address).split()[0]}"
            continue
        accepted.append(virtualization_plan.FunctionSpec(name, candidate.rva, size))
    assert {spec.name for spec in accepted} == set(_LEAF_ACCEPTS)
    assert set(refused) == set(_LEAF_REFUSES)
    for name, blocker in _LEAF_REFUSES.items():
        assert refused[name].startswith(blocker), (name, refused[name])
    return tuple(accepted)


def _require_toolchain() -> None:
    if os.environ.get(corpus._RUN_GATE) != "1":
        pytest.skip(f"set {corpus._RUN_GATE}=1 to run the native virtualization corpus")
    pytest.importorskip("lief")
    pytest.importorskip("iced_x86")
    if not shutil.which("cmake") or not corpus._visual_studio_available():
        pytest.skip("CMake + the Visual Studio C/C++ x64 toolchain are required")


def _work_dir() -> Path:
    root = ROOT.resolve()
    work = Path(tempfile.mkdtemp(prefix=_PREFIX, dir=root)).resolve()
    if work.parent != root or not work.name.startswith(_PREFIX):
        pytest.fail(f"native corpus directory escaped repository root: {work}")
    return work


def _remove_work(work: Path) -> None:
    if work.parent == ROOT.resolve() and work.name.startswith(_PREFIX) and work.exists():
        shutil.rmtree(work)


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
def test_app_corpus_virtualized_matches_original(monkeypatch) -> None:
    _require_toolchain()
    from lifter import direct_control_flow, virtualization_plan
    from packer import orchestrator, virtualize

    work = _work_dir()
    try:
        source = _build_fixture(work)
        originals = {seed: _run(source, seed) for seed in (None, *_EXTRA_SEEDS)}
        assert originals[None].returncode == 0, originals[None].stderr
        assert originals[None].stdout == _EXPECTED_STDOUT
        for seed in _EXTRA_SEEDS:
            run = originals[seed]
            assert run.returncode == 0 and run.stdout != _EXPECTED_STDOUT, seed
            assert run.stdout.startswith(f"seed={seed[:-1]}".encode("ascii")), seed

        parsed, map_text, report = _discover(source)
        assert report.direct_control_analysis_status == "passed"
        selected = _select(parsed, map_text, report)
        leaves = _frameless_leaves(parsed, report)
        selector_specs = tuple(
            virtualization_plan.FunctionSpec(
                item.name, item.rva, item.size, ranges=item.ranges)
            for item in selected.selected
        )
        tail_approvals = tuple(
            orchestrator.VirtualizationTailExitApproval(
                item.function_rva, item.instruction_rva, item.target_rva,
                item.rationale)
            for item in selected.tail_approvals
        )
        everything = tuple(sorted(selector_specs + leaves, key=lambda spec: spec.rva))

        stub = corpus._build_stub(work)
        captured = []
        materialize = virtualize.materialize_selected_functions

        def capture_materialization(*args, **kwargs):
            result = materialize(*args, **kwargs)
            captured.append((result, kwargs))
            return result

        monkeypatch.setattr(
            virtualize, "materialize_selected_functions", capture_materialization)
        monkeypatch.setenv(corpus._VIRTUALIZATION_GATE, "1")

        # (label, specs, block format, seeds run). The block format is the
        # default and about six times slower to run, so it gets the pinned
        # seed only.
        cases = (
            ("selector-block", selector_specs, True, (None,)),
            ("selector+leaves-paged", everything, False, (None, *_EXTRA_SEEDS)),
            ("selector+leaves-block", everything, True, (None,)),
        )
        for label, specs, block, seeds in cases:
            proof = direct_control_flow.analyze_direct_control_flow(
                parsed, specs, production=False,
                tail_exit_policy=direct_control_flow.TailExitPolicy(tuple(
                    direct_control_flow.TailExitApproval(
                        item.function_rva, item.instruction_rva, item.target_rva,
                        item.rationale)
                    for item in tail_approvals)),
            )
            packed = work / f"vm_app.{label}.exe"
            progress: list[str] = []
            result = orchestrator.pack_file(
                str(source),
                orchestrator.PackOptions(
                    output_path=str(packed),
                    is_dll=False,
                    stub_path=str(stub),
                    virtualization_specs=tuple(
                        orchestrator.VirtualizationSpec(
                            spec.name, spec.rva, spec.size,
                            spec.ranges if len(spec.ranges) > 1 else ())
                        for spec in specs
                    ),
                    virtualization_gap_acknowledgements=tuple(
                        orchestrator.VirtualizationGapAcknowledgement(
                            gap.rva, gap.size,
                            "exact first-party native app corpus executable gap")
                        for gap in proof.coverage_gaps
                    ),
                    virtualization_tail_exit_approvals=tail_approvals,
                    acknowledge_unproven_indirect_targets=True,
                    use_block_vm=block,
                ),
                progress.append,
            )
            assert result.ok, (label, result.error)
            materialized, kwargs = captured[-1]
            functions = materialized.manifest.functions
            assert kwargs["block_format"] is block, label
            assert sorted(function.target_rva for function in functions) == sorted(
                spec.rva for spec in specs), label
            expected_format = "blocks-v1" if block else "paged-v1"
            assert all(function.program_format == expected_format
                       for function in functions), label
            assert any(f"virtualized {len(specs)} selected function" in line
                       for line in progress), (label, progress)
            for seed in seeds:
                _assert_same_output(
                    f"{label} seed={seed or 'pinned'}", originals[seed],
                    _run(packed, seed))
    finally:
        _remove_work(work)


@pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")
def test_switch_table_in_a_chained_fragment_refuses_the_whole_image() -> None:
    """Tier 3, pinned envelope boundary (fail-closed, not a mis-lift)."""
    _require_toolchain()
    from iced_x86 import Decoder, FlowControl, OpKind
    from lifter import direct_control_flow, selection, virtualization_plan
    from packer import pe_analyze

    work = _work_dir()
    try:
        source = _build_fixture(work, switch_table=True)
        original = _run(source)
        assert original.returncode == 0, original.stderr
        # Same program semantics as the if-chain interpreter.
        assert original.stdout == _EXPECTED_STDOUT

        parsed, map_text, report = _discover(source)
        assert report.direct_control_analysis_status == "rejected"
        match = re.search(
            r"runtime function 0x([0-9A-F]+) has unexplained bytes at RVA 0x([0-9A-F]+)",
            report.direct_control_analysis_error or "")
        assert match, report.direct_control_analysis_error
        fragment_rva, table_rva = (int(item, 16) for item in match.groups())

        # The unexplained bytes are app_bytecode_run's jump table, in a
        # CHAININFO fragment that does not hold the dispatching `jmp reg`.
        by_name = {candidate.name: candidate for candidate in report.candidates}
        interpreter = by_name["app_bytecode_run"]
        records = {record.begin_rva: record for record in parsed.runtime_functions}
        fragment = records[fragment_rva]
        assert fragment.chain_parent is not None
        root = fragment
        while root.chain_parent is not None:
            root = root.chain_parent
        assert root.begin_rva == interpreter.rva
        assert fragment.begin_rva < table_rva < fragment.end_rva
        dispatch_fragments = []
        for record in parsed.runtime_functions:
            owner = record
            while owner.chain_parent is not None:
                owner = owner.chain_parent
            if owner.begin_rva != interpreter.rva or record is fragment:
                continue
            code = pe_analyze._slice_at_rva(
                parsed.sections, record.begin_rva,
                record.end_rva - record.begin_rva, what="fragment")
            if any(item.flow_control == FlowControl.INDIRECT_BRANCH
                   and item.op_kind(0) == OpKind.REGISTER
                   for item in Decoder(64, code, ip=record.begin_rva)):
                dispatch_fragments.append(record.begin_rva)
        assert dispatch_fragments, "no fragment holds the switch dispatch"

        # Every candidate is refused, including ones the main build packs.
        result = selection.select_functions(
            parsed, options=selection.SelectionOptions(only=("app_*", "?app_*")),
            map_text=map_text, report=report)
        assert not result.selected
        find = by_name["app_find"]
        assert find.exact_extent and find.liftable
        with pytest.raises(direct_control_flow.DirectControlFlowError,
                           match="unexplained bytes"):
            direct_control_flow.analyze_direct_control_flow(
                parsed,
                (virtualization_plan.FunctionSpec(
                    "app_find", find.rva, find.size, ranges=find.ranges),),
                production=False,
            )
    finally:
        _remove_work(work)
