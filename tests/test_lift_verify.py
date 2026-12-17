"""Pack-time lift verification (lifter/lift_verify.py) and its coverage report.

The synthetic image below holds small hand-assembled functions. Each is
verified for real (original x64 on the reference engine, lifted bytecode on
the reference VM); the mis-lift tests corrupt the lifter's output the way a
lifter bug would and require the verification, and the pack, to refuse it.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import lethe
from lifter import direct_control_flow, lift_verify
from packer import orchestrator, pe_analyze, virtualize


ROOT = Path(__file__).resolve().parents[1]
IMAGE_BASE = 0x140000000

try:
    import unicorn  # noqa: F401  (the x64 reference engine, dev dependency)
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover - the dev environment has it
    HAVE_UNICORN = False

needs_engine = pytest.mark.skipif(
    not HAVE_UNICORN, reason="the x64 reference engine (unicorn) is not installed")

# name: (RVA, code). Hand-assembled; the comments are the instructions.
FUNCTIONS = {
    # lea rax,[rcx+rdx*2]; add rax,[r8]; mov [r9],rax; ret
    "lea_store": (0x1000, "488d04514903004d8901c3"),
    # sub rsp,28h; call 0x1800; add rax,1; add rsp,28h; ret
    "call_out": (0x1010, "4883ec28e8e70700004883c0014883c428c3"),
    # mov rax,rcx; cmp rcx,12345678h; jne done; imul rax,rdx; done: ret
    "magic": (0x1030, "4889c84881f9785634127504480fafc2c3"),
    # mov rax,rcx; xor edx,edx; div r8; ret
    "divide": (0x1050, "4889c831d249f7f0c3"),
    # xor eax,eax; and ecx,0Fh; je done; l: add rax,rcx; dec rcx; jne l; done: ret
    "loop": (0x1060, "31c083e10f74084801c848ffc975f8c3"),
    # movaps xmm0,[rcx]; ret  (#GP when RCX is not 16-byte aligned)
    "aligned_load": (0x1080, "0f2801c3"),
    # mov rax,[rcx+rdx]; ret  (non-canonical sums fault natively)
    "indexed_load": (0x1090, "488b0411c3"),
    # sub rsp,28h; mov ecx,10h; call 0x1800; mov qword [rax],0;
    # add rsp,28h; ret  (the stub's RAX is never a valid pointer: every
    # state faults after the call, the malloc-then-use shape)
    "deref_call": (0x10A0, "4883ec28b910000000e85207000048c700000000004883c428c3"),
    # sub rsp,28h; mov ecx,7; call 0x1800; int3  (a no-return call and the
    # MSVC padding behind it: every state traps after the call)
    "noreturn_call": (0x10C0, "4883ec28b907000000e832070000cc"),
    # mov qword [rcx],55h; xor eax,eax; mov rax,[rax]; ret  (a store, then
    # a fault in every state)
    "store_then_fault": (0x10E0, "48c7015500000031c0488b00c3"),
    # mov ecx,100000h; l: dec ecx; jne l; mov eax,5; ret  (longer than the
    # x64 budget in every state: nothing can be compared)
    "long_loop": (0x1110, "b900001000ffc975fcb805000000c3"),
    # or rcx,1; bsr rax,rcx; ret  (BSR leaves CF, OF, SF and PF undefined:
    # the engines may differ there, and the comparison must skip them)
    "bit_scan": (0x1130, "4883c901480fbdc1c3"),
    # or rcx,1; bsr rax,rcx; cmp rax,20h; ret  (CMP defines every flag
    # again, so all of them are compared)
    "bit_scan_then_cmp": (0x1140, "4883c901480fbdc14883f820c3"),
}
# Every state of these is inconclusive; the rest verify.
NEVER_COMPARED = ("long_loop",)


def _code(name: str) -> bytes:
    return bytes.fromhex(FUNCTIONS[name][1])


def _parsed() -> SimpleNamespace:
    text = bytearray(b"\xCC" * 0x1000)
    for rva, code in FUNCTIONS.values():
        blob = bytes.fromhex(code)
        text[rva - 0x1000:rva - 0x1000 + len(blob)] = blob
    text[0x800] = 0xC3                         # the native callee at 0x1800
    return SimpleNamespace(
        path=None, is_dll=False, image_base=IMAGE_BASE, size_of_image=0x3000,
        sections=[
            pe_analyze.ParsedSection(".text", 0x1000, 0x1000, bytes(text),
                                     0x60000020),
            pe_analyze.ParsedSection(".data", 0x2000, 0x1000, bytes(0x200),
                                     0xC0000040),
        ])


def _spec(name: str):
    rva, code = FUNCTIONS[name]
    return SimpleNamespace(name=name, rva=rva, size=len(bytes.fromhex(code)),
                           ranges=((rva, len(bytes.fromhex(code))),))


def _tamper(monkeypatch, name: str, old: str, new: str) -> None:
    """Make the lifter emit ``new`` where it emits ``old`` in function
    ``name`` only: a lifter bug."""
    original = lift_verify.L.lift_function
    target = FUNCTIONS[name][0]

    def mislift(code, base=0x1000, *args, **kwargs):
        assembly = original(code, base, *args, **kwargs)
        if base != target:
            return assembly
        assert old in assembly, "tamper point not found in the lift"
        return assembly.replace(old, new, 1)

    monkeypatch.setattr(lift_verify.L, "lift_function", mislift)


# --- verification ------------------------------------------------------------

@needs_engine
def test_correct_lifts_verify_and_report_coverage():
    names = [name for name in FUNCTIONS if name not in NEVER_COMPARED]
    report = lift_verify.verify_selected_functions(
        _parsed(), [_spec(name) for name in names])
    lift_verify.require_verified(report)
    by_name = {item.name: item for item in report.functions}
    assert [item.verdict for item in report.functions] == ["verified"] * len(names)

    # Every state runs on both sides; none is inconclusive for these.
    for item in report.functions:
        assert item.states["requested"] == lift_verify.DEFAULT_STATES
        assert item.states["run"] == lift_verify.DEFAULT_STATES
        assert item.states["compared"] == lift_verify.DEFAULT_STATES

    loop = by_name["loop"].coverage
    assert loop["instructions_covered"] == loop["instructions_total"] == 7
    assert loop["instructions_covered_by_completed_states"] == 7
    # Every state of deref_call stops at the fault after its call: its
    # instructions ran in compared states, but none in a state compared in
    # full, and the report says so.
    deref = by_name["deref_call"].coverage
    assert deref["instructions_covered"] == deref["instructions_total"] - 2
    assert deref["instructions_covered_by_completed_states"] == 0
    assert deref["blocks_covered_by_completed_states"] == 0
    assert loop["blocks_covered"] == loop["blocks_total"]
    assert loop["unexercised_classes"] == []

    # The IMUL runs only when RCX is the magic constant, which no generated
    # state contains: the report names the accepted-but-unexercised form.
    magic = by_name["magic"].coverage
    assert magic["instructions_covered"] == magic["instructions_total"] - 1
    assert magic["unexercised_classes"] == ["imul r64,r64"]
    assert magic["instruction_classes"]["imul r64,r64"] == {
        "instructions": 1, "exercised": False}
    assert magic["uncovered_rvas"] == [0x103C]

    call_out = by_name["call_out"]
    assert call_out.lifted["native_calls"] == 1
    assert call_out.states.get("completed") == lift_verify.DEFAULT_STATES

    # Faulting states are compared too: the same #DE (zero divisor), the
    # same #GP for an unaligned MOVAPS operand, the same fault for a
    # non-canonical address.
    assert by_name["divide"].states.get("faulted_divide", 0) >= 1
    assert by_name["aligned_load"].states.get("faulted_memory", 0) >= 1
    assert by_name["aligned_load"].states.get("completed", 0) >= 1
    assert by_name["lea_store"].lifted["instructions"] == 4

    document = report.to_dict()
    assert document["schema"] == lift_verify.SCHEMA
    assert document["ran"] is True
    assert document["engine"]["name"] == "unicorn"
    assert "GPL-2.0" in document["engine"]["license"]
    assert document["summary"]["functions"] == len(names)
    assert document["summary"]["diverged"] == 0
    assert document["summary"]["unverified"] == 0
    json.dumps(document)                            # JSON-serializable

    text = lift_verify.render_text(report)
    assert f"{len(names)} of {len(names)} function(s) verified" in text
    assert "accepted but not exercised: imul r64,r64" in text
    assert lift_verify.render_text(document) == text


@needs_engine
def test_verification_is_deterministic():
    specs = [_spec("magic"), _spec("call_out")]
    first = lift_verify.verify_selected_functions(_parsed(), specs).to_dict()
    second = lift_verify.verify_selected_functions(_parsed(), specs).to_dict()
    assert first == second


@needs_engine
@pytest.mark.parametrize("name, old, new, expected", [
    # LEA scale 2 lifted as 3.
    ("lea_store", "push_imm64 0x0000000000000002\n  mul",
     "push_imm64 0x0000000000000003\n  mul", "register rax"),
    # The native call-out sent to the wrong target.
    ("call_out", "push_imm64 0x0000000000001800",
     "push_imm64 0x0000000000001804", "native call #0"),
    # ADD RAX,1 lifted as ADD RAX,2.
    ("call_out", "push_imm64 0x0000000000000001\n  local_addr 168",
     "push_imm64 0x0000000000000002\n  local_addr 168", "register rax"),
])
def test_mislifted_function_is_refused(monkeypatch, name, old, new, expected):
    _tamper(monkeypatch, name, old, new)
    report = lift_verify.verify_selected_functions(
        _parsed(), [_spec("loop"), _spec(name)])
    verdicts = {item.name: item.verdict for item in report.functions}
    assert verdicts == {"loop": "verified", name: "diverged"}
    diverged = report.diverged[0]
    assert expected in diverged.divergence["difference"]
    assert diverged.states["diverged"] == 1
    state = diverged.divergence["state"]
    assert set(state) >= {"index", "profile", "seed", "regs", "flags", "xmm"}

    with pytest.raises(lift_verify.LiftVerificationError) as raised:
        lift_verify.require_verified(report)
    message = str(raised.value)
    assert f"{name!r}" in message
    assert f"generated state {state['index']}" in message
    assert expected in message
    assert raised.value.lethe_error_code == "lift_verification_failed"
    assert raised.value.report is report
    assert "DIVERGED" in lift_verify.render_text(report)


@needs_engine
def test_mislift_in_a_rare_branch_is_only_reported_as_uncovered(monkeypatch):
    # Corrupt the IMUL that no generated state reaches: verification cannot
    # see it, and the coverage report must say that this form went untested.
    _tamper(monkeypatch, "magic", "  mul\n", "  add\n")
    report = lift_verify.verify_selected_functions(_parsed(), [_spec("magic")])
    item = report.functions[0]
    assert item.verdict == "verified"
    assert item.coverage["unexercised_classes"] == ["imul r64,r64"]


# --- engine availability and options -------------------------------------------

def test_missing_engine_is_a_clear_refusal(monkeypatch):
    monkeypatch.setitem(sys.modules, "unicorn", None)
    with pytest.raises(lift_verify.LiftVerificationUnavailable) as raised:
        lift_verify.load_reference()
    assert raised.value.lethe_error_code == "lift_verification_unavailable"
    assert "--require-lift-verification" in str(raised.value)
    assert "GPL-2.0" in str(raised.value)
    with pytest.raises(lift_verify.LiftVerificationUnavailable):
        lift_verify.verify_selected_functions(_parsed(), [_spec("loop")])


def test_unknown_engine_and_bad_state_counts_are_rejected():
    with pytest.raises(lift_verify.LiftVerificationUnavailable):
        lift_verify.load_reference("qemu")
    for states in (0, 257, True, "3"):
        with pytest.raises(ValueError):
            lift_verify.verify_selected_functions(
                _parsed(), [_spec("loop")], reference=object(), states=states)


def test_not_run_report_renders():
    report = lift_verify.not_run("skipped by explicit opt-out")
    assert report.to_dict()["ran"] is False
    assert report.to_dict()["summary"] is None
    assert lift_verify.render_text(report) == (
        "lift verification: NOT RUN (skipped by explicit opt-out)\n")


def test_instruction_classes_name_operand_forms():
    from iced_x86 import Decoder

    def form(hex_code: str) -> str:
        return lift_verify.instruction_class(
            next(iter(Decoder(64, bytes.fromhex(hex_code), ip=0x1000))))

    assert form("490300") == "add r64,m64"
    assert form("480fafc2") == "imul r64,r64"
    assert form("0f2801") == "movaps xmm,m128"
    assert form("f348ab") == "rep stosq str,r64"
    assert form("7504") == "jne rel"


# --- the pack ------------------------------------------------------------------

def _pack(monkeypatch, tmp_path, **option_overrides):
    """Run pack_file with the real verification on the synthetic image; the
    stages after verification are replaced by a recorder."""
    from tests.test_virtualization_orchestration import _write_candidate

    source = tmp_path / "app.exe"
    output = tmp_path / "app.packed.exe"
    source.write_bytes(b"source")
    stub, _stub_bytes, _manifest = _write_candidate(tmp_path, rolling=False)
    parsed = _parsed()
    calls = []
    monkeypatch.setenv(orchestrator._VIRTUALIZATION_GATE, "1")
    monkeypatch.setattr(pe_analyze, "analyze_pe", lambda _path: parsed)
    monkeypatch.setattr(
        direct_control_flow, "analyze_direct_control_flow",
        lambda *_a, **_k: SimpleNamespace(
            direct_transfers=(), coverage_gaps=(), acknowledged_coverage_gaps=(),
            indirect_transfers=()))

    def materialize(*_args, **_kwargs):
        calls.append("materialize")
        raise RuntimeError("materialization reached")

    monkeypatch.setattr(virtualize, "materialize_selected_functions", materialize)
    options = dict(
        output_path=str(output), is_dll=False, stub_path=str(stub),
        virtualization_specs=(
            orchestrator.VirtualizationSpec("loop", 0x1060, 16),
            orchestrator.VirtualizationSpec("lea_store", 0x1000, 11),
        ),
        acknowledge_unproven_indirect_targets=True,
    )
    options.update(option_overrides)
    progress = []
    result = orchestrator.pack_file(
        str(source), orchestrator.PackOptions(**options), progress.append)
    return result, calls, output, progress


@needs_engine
def test_pack_refuses_a_mislifted_function_before_materializing(
        monkeypatch, tmp_path):
    _tamper(monkeypatch, "lea_store", "push_imm64 0x0000000000000002\n  mul",
            "push_imm64 0x0000000000000003\n  mul")
    result, calls, output, _progress = _pack(monkeypatch, tmp_path)
    assert not result.ok
    assert result.error_code == "lift_verification_failed"
    assert "'lea_store' at RVA 0x1000 diverges" in result.error
    assert "Traceback" not in result.error
    assert calls == []
    assert not output.exists()
    assert list(tmp_path.glob("*.pending")) == []
    report = result.lift_verification
    assert report["schema"] == lift_verify.SCHEMA and report["ran"] is True
    verdicts = {item["name"]: item["verdict"] for item in report["functions"]}
    assert verdicts == {"loop": "verified", "lea_store": "diverged"}


@needs_engine
def test_pack_verifies_then_materializes(monkeypatch, tmp_path):
    result, calls, _output, progress = _pack(monkeypatch, tmp_path,
                                             lift_verification_states=4)
    # Verification passed; the recorder then stops the pack.
    assert calls == ["materialize"]
    assert "materialization reached" in result.error
    report = result.lift_verification
    assert report["ran"] is True and report["states_per_function"] == 4
    assert report["summary"]["verified"] == 2
    assert any("lift verification: 2 of 2 function(s) verified" in line
               for line in progress)


def test_pack_skip_is_recorded_and_warned(monkeypatch, tmp_path):
    result, calls, _output, _progress = _pack(
        monkeypatch, tmp_path, lift_verification="skip")
    assert calls == ["materialize"]
    assert result.lift_verification == {
        "schema": lift_verify.SCHEMA, "ran": False,
        "reason": "skipped by explicit opt-out (--skip-lift-verification)",
        "engine": None, "states_per_function": 0, "x64_budget": 0,
        "summary": None, "functions": []}


def test_pack_without_engine_packs_unverified_by_default(monkeypatch, tmp_path):
    # Packing does not depend on the GPL-2.0 engine: without it the default
    # mode records and warns that nothing was verified, and packs.
    monkeypatch.setitem(sys.modules, "unicorn", None)
    warnings = []
    original_verify = orchestrator._verify_lifts

    def recording(parsed, specs, options, progress, warn):
        return original_verify(parsed, specs, options, progress,
                               lambda text: (warnings.append(text), warn(text)))

    monkeypatch.setattr(orchestrator, "_verify_lifts", recording)
    result, calls, _output, _progress = _pack(monkeypatch, tmp_path)
    assert calls == ["materialize"]
    report = result.lift_verification
    assert report["ran"] is False and report["functions"] == []
    assert "no x64 reference engine is installed" in report["reason"]
    assert "--require-lift-verification" in report["reason"]
    assert len(warnings) == 1 and "NOT verified" in warnings[0]


def test_pack_without_engine_is_refused_when_required(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "unicorn", None)
    result, calls, output, _progress = _pack(
        monkeypatch, tmp_path, lift_verification="required")
    assert not result.ok
    assert result.error_code == "lift_verification_unavailable"
    assert calls == [] and not output.exists()


def _release_options(**values):
    return SimpleNamespace(v1_release=True, lift_verification_states=2, **values)


def test_v1_release_always_requires_verification(monkeypatch):
    # v1_release refuses selected functions today; once virtualization is
    # promoted, a release build may carry one only if verification proves it.
    monkeypatch.setitem(sys.modules, "unicorn", None)
    with pytest.raises(lift_verify.LiftVerificationUnavailable):
        orchestrator._verify_lifts(
            _parsed(), [_spec("loop")], _release_options(lift_verification="auto"),
            None, lambda _text: None)
    with pytest.raises(ValueError, match="--skip-lift-verification is not allowed"):
        orchestrator._verify_lifts(
            _parsed(), [_spec("loop")], _release_options(lift_verification="skip"),
            None, lambda _text: None)


@needs_engine
def test_v1_release_verification_runs_and_refuses_unverified():
    report = orchestrator._verify_lifts(
        _parsed(), [_spec("loop")], _release_options(lift_verification="auto"),
        None, lambda _text: None)
    assert report.ran and [item.verdict for item in report.functions] == ["verified"]
    with pytest.raises(lift_verify.LiftVerificationInconclusive):
        orchestrator._verify_lifts(
            _parsed(), [_spec("long_loop")],
            _release_options(lift_verification="auto"), None, lambda _text: None)


@pytest.mark.parametrize("overrides, message", [
    ({"lift_verification": "maybe"}, "lift_verification must be one of"),
    ({"lift_verification_states": 0}, "lift_verification_states"),
    ({"lift_verification_states": 300}, "lift_verification_states"),
])
def test_pack_rejects_invalid_verification_options(
        monkeypatch, tmp_path, overrides, message):
    result, calls, _output, _progress = _pack(monkeypatch, tmp_path, **overrides)
    assert not result.ok and message in result.error and calls == []


# --- the command line ----------------------------------------------------------

_SELECTION = [
    "--virtualize-function", "Init:0x1000:16",
    "--enable-experimental-virtualization",
    "--acknowledge-unproven-indirect-targets",
    "--stub-path", "fresh.dll",
]


@pytest.fixture
def input_exe(tmp_path):
    path = tmp_path / "input.exe"
    path.write_bytes(b"fixture")
    return path


def _fake_result(report, ok=True):
    return SimpleNamespace(
        input_path="input.exe", output_path="output.exe" if ok else None, ok=ok,
        error=None if ok else "LiftVerificationError: refused",
        error_code=None if ok else "lift_verification_failed",
        original_size=100, packed_size=125, ratio=1.25, elapsed_ms=2.0,
        build_id="a" * 64, warnings=(), lift_verification=report)


@pytest.mark.parametrize("flags, code", [
    (["--skip-lift-verification"], "lift_verification_without_selection"),
    (["--lift-verification-states", "3"], "lift_verification_without_selection"),
    (["--lift-verification-report", "r.json"], "lift_verification_without_selection"),
    (_SELECTION + ["--skip-lift-verification", "--lift-verification-states", "3"],
     "lift_verification_conflict"),
    (_SELECTION + ["--skip-lift-verification", "--lift-verification-report", "r.json"],
     "lift_verification_conflict"),
    (["--require-lift-verification"], "lift_verification_without_selection"),
    (_SELECTION + ["--skip-lift-verification", "--require-lift-verification"],
     "lift_verification_conflict"),
])
def test_cli_rejects_misused_verification_flags(input_exe, capsys, flags, code):
    assert lethe.main([str(input_exe), "--json", *flags]) == lethe.EXIT_USAGE
    assert json.loads(capsys.readouterr().out)["error"]["code"] == code


@pytest.mark.parametrize("value", ["0", "257", "x"])
def test_cli_rejects_bad_state_counts(input_exe, capsys, value):
    assert lethe.main([str(input_exe), "--json", *_SELECTION,
                       "--lift-verification-states", value]) == lethe.EXIT_USAGE
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "bad_arguments"


def test_cli_forwards_options_and_reports(monkeypatch, input_exe, tmp_path, capsys):
    report = lift_verify.not_run("example").to_dict()
    report.update(ran=True, reason="verified at pack time", functions=[],
                  engine={"name": "unicorn", "version": "2", "license": "GPL-2.0"},
                  summary={"functions": 0, "verified": 0, "diverged": 0,
                           "no_completing_state": 0, "instructions_total": 0,
                           "instructions_covered": 0, "blocks_total": 0,
                           "blocks_covered": 0,
                           "functions_with_unexercised_classes": 0})
    seen = {}

    def fake_pack(_path, options, progress=None):
        seen["options"] = options
        return _fake_result(report)

    monkeypatch.setattr(orchestrator, "pack_file", fake_pack)
    destination = tmp_path / "lift.json"
    assert lethe.main([str(input_exe), "--json", *_SELECTION,
                       "--lift-verification-states", "5",
                       "--lift-verification-report", str(destination)]) == lethe.EXIT_OK
    document = json.loads(capsys.readouterr().out)
    assert document["lift_verification"] == report
    assert seen["options"].lift_verification == "auto"
    assert seen["options"].lift_verification_states == 5
    assert json.loads(destination.read_text(encoding="utf-8")) == report
    assert (tmp_path / "lift.txt").read_text(encoding="utf-8") == \
        lift_verify.render_text(report)


def test_cli_require_flag_selects_the_required_mode(monkeypatch, input_exe, capsys):
    seen = {}

    def fake_pack(_path, options, progress=None):
        seen["options"] = options
        return _fake_result(lift_verify.not_run("x").to_dict())

    monkeypatch.setattr(orchestrator, "pack_file", fake_pack)
    assert lethe.main([str(input_exe), "--json", *_SELECTION,
                       "--require-lift-verification"]) == lethe.EXIT_OK
    assert seen["options"].lift_verification == "required"


def test_cli_skip_and_text_mode(monkeypatch, input_exe, capsys):
    seen = {}
    report = lift_verify.not_run("skipped by explicit opt-out").to_dict()

    def fake_pack(_path, options, progress=None):
        seen["options"] = options
        return _fake_result(report)

    monkeypatch.setattr(orchestrator, "pack_file", fake_pack)
    assert lethe.main([str(input_exe), *_SELECTION,
                       "--skip-lift-verification"]) == lethe.EXIT_OK
    out = capsys.readouterr().out
    assert seen["options"].lift_verification == "skip"
    assert "  lift verification: NOT RUN (skipped by explicit opt-out)" in out


def test_cli_writes_the_report_when_verification_refuses(
        monkeypatch, input_exe, tmp_path, capsys):
    report = lift_verify.not_run("x").to_dict()
    monkeypatch.setattr(orchestrator, "pack_file",
                        lambda *_a, **_k: _fake_result(report, ok=False))
    destination = tmp_path / "refused-report"
    assert lethe.main([str(input_exe), "--json", *_SELECTION,
                       "--lift-verification-report", str(destination)]) \
        == lethe.EXIT_PACK_FAIL
    document = json.loads(capsys.readouterr().out)
    assert document["error"]["code"] == "lift_verification_failed"
    assert json.loads(destination.read_text(encoding="utf-8")) == report
    assert (tmp_path / "refused-report.txt").is_file()


def test_pack_json_without_virtualization_has_null_report(
        monkeypatch, input_exe, capsys):
    monkeypatch.setattr(orchestrator, "pack_file",
                        lambda *_a, **_k: _fake_result(None))
    assert lethe.main([str(input_exe), "--json"]) == lethe.EXIT_OK
    assert json.loads(capsys.readouterr().out)["lift_verification"] is None


# --- a real compiler-built image -------------------------------------------------

@needs_engine
def test_every_liftable_function_of_the_sample_exe_verifies():
    """No false refusal on MSVC output: every function discovery calls
    liftable in the prebuilt sample program verifies."""
    from lifter import function_discovery

    path = os.environ.get("LETHE_NATIVE_SAMPLE_EXE") or str(
        ROOT / "tests" / "build" / "sample_exe.exe")
    if not os.path.isfile(path):
        pytest.skip("sample_exe.exe is not built (set LETHE_NATIVE_SAMPLE_EXE)")
    parsed = pe_analyze.analyze_pe(path)
    discovered = function_discovery.discover_functions(parsed)
    candidates = [candidate for candidate in discovered.candidates
                  if candidate.liftable and candidate.exact_extent]
    assert candidates
    specs = [SimpleNamespace(name=candidate.name, rva=candidate.rva,
                             size=candidate.size, ranges=candidate.ranges)
             for candidate in candidates]
    report = lift_verify.verify_selected_functions(parsed, specs)
    assert report.diverged == [], lift_verify.render_text(report)
    summary = report.summary()
    assert summary["instructions_covered"] > summary["instructions_total"] // 2


def test_doctor_reports_the_verification_engine(monkeypatch):
    from cli import doctor

    if HAVE_UNICORN:
        assert doctor._lift_verification().status == "ok"
    monkeypatch.setitem(sys.modules, "unicorn", None)
    check = doctor._lift_verification()
    assert check.status == "warn" and "UNVERIFIED" in check.detail
    assert "--require-lift-verification" in check.detail


def test_unliftable_function_is_a_clear_error():
    spec = SimpleNamespace(name="padding", rva=0x1100, size=8,
                           ranges=((0x1100, 8),))        # INT3 bytes only
    with pytest.raises(ValueError, match="'padding' at RVA 0x1100 cannot be lifted"):
        lift_verify.verify_selected_functions(
            _parsed(), [spec], reference=SimpleNamespace(
                name="none", version="0", license="none"))


@needs_engine
def test_standalone_tool(monkeypatch, tmp_path, capsys):
    from tools import lift_verify as tool

    parsed = _parsed()
    monkeypatch.setattr(pe_analyze, "analyze_pe", lambda _path: parsed)
    destination = tmp_path / "report.json"
    assert tool.main(["image.exe", "--function", "loop:0x1060:16",
                      "--function", "magic:0x1030:17", "--format", "json",
                      "--output", str(destination)]) == 0
    document = json.loads(destination.read_text(encoding="utf-8"))
    assert [item["name"] for item in document["functions"]] == ["loop", "magic"]
    _tamper(monkeypatch, "magic", "push_imm64 0x0000000012345678",
            "push_imm64 0x0000000012345679")
    assert tool.main(["image.exe", "--function", "magic:0x1030:17"]) == 1
    assert "DIVERGED" in capsys.readouterr().out
    assert tool.main(["image.exe", "--function", "bad:0x1100:8"]) == 2


# --- what a stopped run must still agree on ------------------------------------

@needs_engine
@pytest.mark.parametrize("name, old, new, kind, expected", [
    # The call before the fault sent to the wrong target.
    ("deref_call", "push_imm64 0x0000000000001800",
     "push_imm64 0x0000000000001804", "memory", "native call #0: x64 target"),
    # The call before the fault passed the wrong first argument.
    ("deref_call", "push_imm64 0x0000000000000010",
     "push_imm64 0x0000000000000011", "memory", "argument RCX"),
    # A no-return call (CALL + INT3 padding) with the wrong target.
    ("noreturn_call", "push_imm64 0x0000000000001800",
     "push_imm64 0x0000000000001804", "trap", "native call #0: x64 target"),
    # A no-return call with the wrong first argument.
    ("noreturn_call", "push_imm64 0x0000000000000007",
     "push_imm64 0x0000000000000008", "trap", "argument RCX"),
    # A store before the fault writes the wrong value.
    ("store_then_fault", "push_imm64 0x0000000000000055",
     "push_imm64 0x0000000000000056", "memory", "memory at 0x"),
])
def test_a_stopped_run_still_compares_calls_and_memory(
        monkeypatch, name, old, new, kind, expected):
    # Untampered, every state stops and still verifies.
    clean = lift_verify.verify_selected_functions(_parsed(), [_spec(name)])
    assert clean.functions[0].verdict == "verified"
    assert set(clean.functions[0].states) - {"requested", "run", "compared"} \
        <= {f"faulted_{kind}"}

    _tamper(monkeypatch, name, old, new)
    report = lift_verify.verify_selected_functions(_parsed(), [_spec(name)])
    item = report.functions[0]
    assert item.verdict == "diverged", item.states
    difference = item.divergence["difference"]
    assert difference.startswith(f"before the {kind} stop at RVA 0x")
    assert expected in difference
    with pytest.raises(lift_verify.LiftVerificationError):
        lift_verify.require_verified(report)


def test_call_records_name_the_differing_argument():
    regs = list(range(16))
    native = lift_verify.Outcome(kind="return", calls=[
        lift_verify._call_record(0x1800, 0x1010, regs, [0xAA, 0xBB])])
    lifted_regs = list(regs)
    lifted_regs[9] = 0x99                       # R9
    lifted = lift_verify.Outcome(kind="return", calls=[
        lift_verify._call_record(0x1800, 0x1010, lifted_regs, [0xAA, 0xBB])])
    assert "argument R9 x64 0x0000000000000009, lifted 0x0000000000000099" in \
        lift_verify._calls_difference(native, lifted)
    window = lift_verify.Outcome(kind="return", calls=[
        lift_verify._call_record(0x1800, 0x1010, regs, [0xAA, 0xBC])])
    assert "argument window qword 1 ([RSP+0x8])" in \
        lift_verify._calls_difference(native, window)
    assert lift_verify._calls_difference(native, native) is None
    shorter = lift_verify.Outcome(kind="return", calls=[])
    assert "native call count: x64 1, lifted 0" in \
        lift_verify._calls_difference(native, shorter)


# --- a function no state could be compared for --------------------------------

@needs_engine
@pytest.mark.parametrize("tampered", [False, True])
def test_function_with_no_compared_state_is_unverified_and_refused(
        monkeypatch, tampered):
    if tampered:
        # MOV EAX,5 lifted as MOV EAX,6: no state reaches the comparison.
        _tamper(monkeypatch, "long_loop", "push_imm64 0x0000000000000005",
                "push_imm64 0x0000000000000006")
    report = lift_verify.verify_selected_functions(
        _parsed(), [_spec("loop"), _spec("long_loop")])
    verdicts = {item.name: item.verdict for item in report.functions}
    assert verdicts == {"loop": "verified", "long_loop": "unverified"}
    item = report.unverified[0]
    assert item.states == {
        "requested": lift_verify.DEFAULT_STATES,
        "run": lift_verify.DEFAULT_STATES, "compared": 0,
        "inconclusive_budget": lift_verify.DEFAULT_STATES}
    assert item.coverage["instructions_covered"] == 0
    summary = report.summary()
    assert (summary["verified"], summary["diverged"], summary["unverified"]) \
        == (1, 0, 1)

    with pytest.raises(lift_verify.LiftVerificationInconclusive) as raised:
        lift_verify.require_verified(report)
    message = str(raised.value)
    assert "no generated state of virtualized function 'long_loop'" in message
    assert "budget 14" in message
    assert raised.value.lethe_error_code == "lift_verification_inconclusive"
    assert raised.value.report is report
    text = lift_verify.render_text(report)
    assert "1 of 2 function(s) verified, 0 diverged, 1 unverified" in text
    assert "UNVERIFIED long_loop @0x1110" in text
    assert "UNVERIFIED: no generated state could be compared" in text


@needs_engine
def test_a_divergence_is_reported_before_an_unverified_function(monkeypatch):
    _tamper(monkeypatch, "lea_store", "push_imm64 0x0000000000000002\n  mul",
            "push_imm64 0x0000000000000003\n  mul")
    report = lift_verify.verify_selected_functions(
        _parsed(), [_spec("long_loop"), _spec("lea_store")])
    with pytest.raises(lift_verify.LiftVerificationError) as raised:
        lift_verify.require_verified(report)
    assert not isinstance(raised.value, lift_verify.LiftVerificationInconclusive)
    assert raised.value.lethe_error_code == "lift_verification_failed"


@needs_engine
def test_pack_refuses_a_function_with_no_compared_state(monkeypatch, tmp_path):
    result, calls, output, _progress = _pack(
        monkeypatch, tmp_path, virtualization_specs=(
            orchestrator.VirtualizationSpec("loop", 0x1060, 16),
            orchestrator.VirtualizationSpec("long_loop", 0x1110, 15)))
    assert not result.ok
    assert result.error_code == "lift_verification_inconclusive"
    assert "'long_loop' at RVA 0x1110" in result.error
    assert calls == [] and not output.exists()
    verdicts = {item["name"]: item["verdict"]
                for item in result.lift_verification["functions"]}
    assert verdicts == {"loop": "verified", "long_loop": "unverified"}


@needs_engine
def test_standalone_tool_fails_an_unverified_function(monkeypatch, capsys):
    from tools import lift_verify as tool

    parsed = _parsed()
    monkeypatch.setattr(pe_analyze, "analyze_pe", lambda _path: parsed)
    assert tool.main(["image.exe", "--function", "long_loop:0x1110:15"]) == 1
    assert "UNVERIFIED" in capsys.readouterr().out


@needs_engine
def test_flags_an_instruction_leaves_undefined_are_not_compared(monkeypatch):
    """BSR leaves CF/OF/SF/PF undefined; the x64 engine and the lift may pick
    different values, and no correct program reads them (found by the
    application corpus on app_highest_bit). A flag a later instruction
    defines again is compared as usual."""
    report = lift_verify.verify_selected_functions(
        _parsed(), [_spec("bit_scan"), _spec("bit_scan_then_cmp")])
    lift_verify.require_verified(report)

    real_compare = lift_verify.compare
    seen = {}

    def spy(job, machine, native, lifted):
        seen.setdefault(job.rva, set()).update(native.undefined_flags)
        return real_compare(job, machine, native, lifted)

    monkeypatch.setattr(lift_verify, "compare", spy)
    lift_verify.verify_selected_functions(
        _parsed(), [_spec("bit_scan"), _spec("bit_scan_then_cmp")])
    assert seen[FUNCTIONS["bit_scan"][0]] == {"CF", "OF", "SF", "PF"}
    assert seen[FUNCTIONS["bit_scan_then_cmp"][0]] == set()
