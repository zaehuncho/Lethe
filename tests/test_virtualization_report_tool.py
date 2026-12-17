"""CLI contracts for the read-only virtualization report tool."""
from __future__ import annotations

import json
from types import SimpleNamespace

from lifter import function_discovery
from tools import virtualization_report


def test_tool_writes_report_and_safe_starter_manifest(monkeypatch, tmp_path):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"input remains unchanged")
    before = input_path.read_bytes()
    output = tmp_path / "report.json"
    selection = tmp_path / "selection.json"
    candidate = function_discovery.FunctionCandidate(
        name="exact",
        source="pdata",
        rva=0x1000,
        size=6,
        extent_kind="runtime_function",
        exact_extent=True,
        heuristic=False,
        unwind_flags=0,
        unwind_flag_names=(),
        liftable=True,
        rejection_reason=None,
        first_unsupported_instruction=None,
        direct_control_proof_status="passed",
        direct_control_rejection_reason=None,
        direct_reference_gate_passed=False,
        executable_coverage_gaps=(),
        indirect_target_closure_proven=False,
    )
    report = function_discovery.FunctionDiscoveryReport(
        image_path=str(input_path), image_base=0x140000000, size_of_image=0x3000,
        candidates=(candidate,), executable_coverage_gaps=(),
        direct_control_analysis_status="passed", direct_control_analysis_error=None,
    )
    monkeypatch.setattr(
        virtualization_report.pe_analyze, "analyze_pe",
        lambda path: SimpleNamespace(path=path),
    )
    monkeypatch.setattr(
        virtualization_report.function_discovery, "discover_functions",
        lambda _parsed, **_kwargs: report,
    )

    rc = virtualization_report.main([
        str(input_path), "--format", "json", "--output", str(output),
        "--emit-selection-manifest", str(selection),
    ])

    assert rc == 0
    assert input_path.read_bytes() == before
    assert json.loads(output.read_text(encoding="utf-8"))["schema"] == \
        function_discovery.REPORT_SCHEMA
    manifest = json.loads(selection.read_text(encoding="utf-8"))
    assert manifest["functions"] == [{"name": "exact", "rva": 0x1000, "size": 6}]


def _candidate(index: int, gaps) -> function_discovery.FunctionCandidate:
    return function_discovery.FunctionCandidate(
        name=f"fn_{index}", source="pdata", rva=0x1000 + 0x40 * index, size=0x20,
        extent_kind="runtime_function", exact_extent=True, heuristic=False,
        unwind_flags=index % 4, unwind_flag_names=("EHANDLER",) if index % 2 else (),
        liftable=bool(index % 3), rejection_reason=None if index % 3 else "unsupported",
        first_unsupported_instruction=(
            None if index % 3 else function_discovery.UnsupportedInstruction(0x1010, "cpuid")),
        direct_control_proof_status="passed", direct_control_rejection_reason=None,
        direct_reference_gate_passed=True, executable_coverage_gaps=gaps,
        indirect_target_closure_proven=False, aliases=(f"alias_{index}",),
        ranges=((0x1000 + 0x40 * index, 0x10), (0x9000 + index, 0x10)) if index == 2 else (),
    )


def _large_report(count: int = 25) -> function_discovery.FunctionDiscoveryReport:
    gaps = (function_discovery.CoverageGap(0x2000, 0x10, ".text"),
            function_discovery.CoverageGap(0x2100, 0x8, ".text"))
    return function_discovery.FunctionDiscoveryReport(
        image_path="C:/in.exe", image_base=0x140000000, size_of_image=0x30000,
        candidates=tuple(_candidate(index, gaps) for index in range(count)),
        executable_coverage_gaps=gaps, direct_control_analysis_status="passed",
        direct_control_analysis_error=None, indirect_target_closure_proven=True,
    )


def test_streamed_json_is_byte_identical_to_the_in_memory_rendering():
    import io

    for report in (_large_report(), _large_report(0)):
        stream = io.StringIO()
        virtualization_report.write_report_json(report, stream)
        assert stream.getvalue() == report.to_json()


def test_json_output_is_streamed_one_candidate_at_a_time(monkeypatch, tmp_path):
    report = _large_report(40)
    expected = report.to_json()
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"fixture")
    output = tmp_path / "report.json"
    events: list[str] = []
    original = function_discovery.FunctionCandidate.to_dict

    def recording_to_dict(self):
        events.append("candidate")
        return original(self)

    class RecordingStream:
        def __init__(self) -> None:
            self.parts: list[str] = []

        def write(self, text: str) -> int:
            events.append("write")
            self.parts.append(text)
            return len(text)

    monkeypatch.setattr(virtualization_report, "_FLUSH_CHARS", 1)
    monkeypatch.setattr(function_discovery.FunctionCandidate, "to_dict", recording_to_dict)
    stream = RecordingStream()
    virtualization_report.write_report_json(report, stream)
    assert "".join(stream.parts) == expected
    # Output reaches the stream between candidates: nothing waits for the
    # whole report to be built.
    first, last = events.index("candidate"), len(events) - 1 - events[::-1].index("candidate")
    assert "write" in events[first:last]

    monkeypatch.setattr(virtualization_report.pe_analyze, "analyze_pe",
                        lambda path: SimpleNamespace(path=path))
    monkeypatch.setattr(virtualization_report.function_discovery, "discover_functions",
                        lambda _parsed, **_kwargs: report)
    monkeypatch.setattr(function_discovery.FunctionDiscoveryReport, "to_json",
                        lambda self: (_ for _ in ()).throw(AssertionError("built in memory")))
    rc = virtualization_report.main([str(input_path), "--format", "json",
                                     "--output", str(output)])
    assert rc == 0
    assert output.read_bytes().decode("utf-8") == expected


def test_tool_reports_map_read_failure_cleanly(tmp_path, capsys):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"fixture")

    rc = virtualization_report.main([
        str(input_path), "--map", str(tmp_path / "missing.map"),
    ])

    assert rc == 1
    assert "error:" in capsys.readouterr().err


def test_tool_refuses_to_overwrite_inspected_image(tmp_path, capsys):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"fixture")

    rc = virtualization_report.main([
        str(input_path), "--output", str(input_path),
    ])

    assert rc == 1
    assert input_path.read_bytes() == b"fixture"
    assert "must not overwrite" in capsys.readouterr().err
