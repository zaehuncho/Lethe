"""Selection tool contracts (lifter/selection.py, tools/virtualization_select.py).

The end-to-end proof -- select from a real MSVC binary with the default
filters, pack exactly the emitted selection with the production packer, and
compare the packed program's output with the original -- is
tests/test_native_virtualization_eh_corpus.py::
test_selection_tool_output_packs_and_matches_original.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

pytest.importorskip("iced_x86")
pytest.importorskip("keystone")

from iced_x86 import Decoder  # noqa: E402
from keystone import KS_ARCH_X86, KS_MODE_64, Ks  # noqa: E402

import lethe  # noqa: E402
from lifter import selection  # noqa: E402
from tools import virtualization_select  # noqa: E402

_KS = Ks(KS_ARCH_X86, KS_MODE_64)


def _decode(source: str):
    encoded, _ = _KS.asm(source, addr=0x1000)
    return list(Decoder(64, bytes(encoded), ip=0x1000))


@pytest.mark.parametrize(
    ("token", "name", "rva", "expected"),
    [
        ("0x1200", "anything", 0x1200, True),
        ("0X1200", "anything", 0x1201, False),
        ("Init*", "InitWorld", 0x10, True),
        ("init*", "InitWorld", 0x10, False),          # case sensitive
        ("?vm_*@@*", "?vm_tail@@YAHH@Z", 0x10, True),
        ("sub_0000????", "sub_00001000", 0x1000, True),
    ],
)
def test_filter_tokens_are_exact_rvas_or_case_sensitive_globs(token, name, rva, expected):
    assert selection.matches(token, name, rva) is expected


def test_plumbing_is_frame_and_argument_shuffling_only():
    plumbing = _decode(
        "push rbx; sub rsp, 0x20; mov rbx, rcx; mov rcx, rdx; mov edx, 5; "
        "lea r8, [rsp+0x30]; mov [rsp+0x28], rax; mov rax, [rsp+0x28]; "
        "xor r9d, r9d; movzx eax, cl; call 0x9000; add rsp, 0x20; pop rbx; ret")
    assert all(selection.is_plumbing(ins) for ins in plumbing)
    work = _decode("add rax, rcx; imul rax, rdx; cmp rax, 5; mov [rcx], rax; "
                   "mov rax, [rcx+8]; xor eax, ecx; shl rax, 3")
    assert not any(selection.is_plumbing(ins) for ins in work)


def test_cli_names_are_unique_and_parse_with_the_packer_cli():
    used: set[str] = set()
    names = [
        selection._cli_name("Init", 0x1000, used),
        selection._cli_name("Init", 0x2000, used),
        selection._cli_name("ns::Type::method", 0x3000, used),
        selection._cli_name("x" * 200, 0x4000, used),
    ]
    assert len(set(names)) == 4
    for name, rva in zip(names, (0x1000, 0x2000, 0x3000, 0x4000)):
        parsed = lethe._virtualization_spec(f"{name}:0x{rva:X}:0x20")
        assert parsed == (name, rva, 0x20)


def test_selected_function_range_plumbing_serializes_only_when_multi_range():
    single = selection.SelectedFunction(
        name="Leaf", source_name="Leaf", rva=0x1000, size=0x20,
        score=1, work_instructions=2, native_calls=0, internal_calls=0,
        tail_exits=0, handler="-", program_bytes=10, envelope_bytes=16,
    )
    assert single.ranges == ((0x1000, 0x20),)
    assert single.cli_spec() == "Leaf:0x1000:0x20"
    assert "ranges" not in single.to_dict()

    multi = selection.SelectedFunction(
        name="Chain", source_name="Chain", rva=0x1200, size=0x30,
        score=1, work_instructions=2, native_calls=0, internal_calls=0,
        tail_exits=0, handler="-", program_bytes=10, envelope_bytes=16,
        ranges=((0x2000, 0x18), (0x1200, 0x30)),
    )
    assert multi.ranges == ((0x1200, 0x30), (0x2000, 0x18))
    assert multi.cli_spec() == (
        "Chain:0x1200:0x30:0x1200+0x30,0x2000+0x18"
    )
    assert lethe._virtualization_spec(multi.cli_spec()) == (
        "Chain", 0x1200, 0x30, multi.ranges,
    )
    assert multi.to_dict()["ranges"] == [
        {"rva": 0x1200, "size": 0x30},
        {"rva": 0x2000, "size": 0x18},
    ]


def test_tool_writes_json_and_argument_file(monkeypatch, tmp_path):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"input remains unchanged")
    map_path = tmp_path / "input.map"
    map_bytes = b"\xef\xbb\xbfsample\r\n"
    map_path.write_bytes(map_bytes)
    hot = tmp_path / "hot.txt"
    hot.write_text("# perf-critical\nFrameTick\n0x4000  # by RVA\n", encoding="utf-8")
    seen = {}

    def fake_select(parsed, *, options, map_text, image_path):
        seen["options"] = options
        seen["snapshot"] = Path(parsed.path)
        assert seen["snapshot"] != input_path
        assert seen["snapshot"].read_bytes() == input_path.read_bytes()
        assert map_text.splitlines() == ["sample"]
        result = selection.SelectionResult(image_path=image_path, page_size=256)
        result.selected.append(selection.SelectedFunction(
            "Work", "Work", 0x1000, 0x80, 40, 10, 2, 0, 1, "__CxxFrameHandler4",
            300, 420, preserved_native_bytes=6))
        result.tail_approvals.append(selection.TailApproval(
            0x1000, 0x107B, 0x2000, "selection tool: proven top-level tail call"))
        result.excluded.append(selection.Exclusion("Tiny", 0x3000, 8, "smaller than 16 bytes"))
        result.generated_text_bytes = 64
        result.generated_data_bytes = 512
        return result

    monkeypatch.setattr(virtualization_select.pe_analyze, "analyze_pe",
                        lambda path: SimpleNamespace(path=path))
    monkeypatch.setattr(virtualization_select.selection, "select_functions", fake_select)
    output = tmp_path / "selection.json"
    args_file = tmp_path / "args.txt"
    rc = virtualization_select.main([
        str(input_path), "--output", str(output), "--emit-args", str(args_file),
        "--map", str(map_path),
        "--hot-list", str(hot), "--exclude", "Debug*", "--include", "0x5000",
        "--min-size", "32", "--limit", "10", "--max-bytecode", "0x10000",
        "--max-generated-bytes", "0x20000",
    ])
    assert rc == 0
    assert input_path.read_bytes() == b"input remains unchanged"
    assert not seen["snapshot"].exists()
    options = seen["options"]
    assert options.hot == ("FrameTick", "0x4000")
    assert options.exclude == ("Debug*",) and options.include == ("0x5000",)
    assert (options.min_size, options.limit, options.max_envelope_bytes) == (32, 10, 0x10000)
    assert options.max_generated_bytes == 0x20000
    document = json.loads(output.read_text(encoding="utf-8"))
    assert document["schema"] == selection.SELECTION_SCHEMA
    assert document["functions"] == [{"name": "Work", "rva": 0x1000, "size": 0x80}]
    assert document["cost"]["total_added_bytes"] == 576
    assert document["cost"]["sealed_envelope_bytes"] == 420
    # Epilogue bytes that stay native are reported per function and in total.
    assert document["cost"]["preserved_native_bytes"] == 6
    assert document["ranking"][0]["preserved_native_bytes"] == 6
    source_sha256 = hashlib.sha256(input_path.read_bytes()).hexdigest()
    map_sha256 = hashlib.sha256(map_bytes).hexdigest()
    assert document["source_sha256"] == source_sha256
    assert document["map_sha256"] == map_sha256
    lines = args_file.read_text(encoding="utf-8").splitlines()
    assert lines[0] == f"# lethe-selection-v1 {source_sha256} {map_sha256}"
    assert lines[1:] == document["cli_arguments"] == [
        "--virtualize-function", "Work:0x1000:0x80",
        "--virtualization-tail-exit",
        "0x1000:0x107B:0x2000:selection tool: proven top-level tail call",
    ]
    # Every emitted argument parses with the packer CLI's own parsers.
    assert lethe._virtualization_spec(lines[2]) == ("Work", 0x1000, 0x80)
    assert lethe._virtualization_tail_exit(lines[4])[:3] == (0x1000, 0x107B, 0x2000)


def test_tool_refuses_to_overwrite_its_input(tmp_path):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"x")
    assert virtualization_select.main([str(input_path), "--output", str(input_path)]) == 1
    assert input_path.read_bytes() == b"x"


def test_tool_rejects_hardlink_aliases_and_duplicate_outputs(tmp_path, capsys):
    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"original contents")
    alias = tmp_path / "hardlink.json"
    os.link(input_path, alias)
    assert virtualization_select.main([str(input_path), "--output", str(alias)]) == 1
    assert "overwrite the inspected PE" in capsys.readouterr().err
    assert alias.read_bytes() == input_path.read_bytes() == b"original contents"

    output = tmp_path / "result"
    assert virtualization_select.main([
        str(input_path), "--output", str(output), "--emit-args", str(output),
    ]) == 1
    assert "different files" in capsys.readouterr().err
    assert not output.exists()


def test_tool_acknowledges_only_verified_padding_gaps(monkeypatch, tmp_path, capsys):
    """--acknowledge-padding-gaps writes acknowledgements for the gaps the
    padding check verifies, and only those; every other gap stays the owner's
    and is printed as a ready flag, never written to the argument file."""
    from lifter.direct_control_flow import CoverageGap

    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"input")
    filler = CoverageGap(0x1800, 0x8, ".text")
    code = CoverageGap(0x1000, 0x110, ".text")

    def fake_select(parsed, *, options, map_text, image_path):
        result = selection.SelectionResult(image_path=image_path, page_size=256)
        result.selected.append(selection.SelectedFunction(
            "Work", "Work", 0x2000, 0x80, 40, 10, 2, 0, 1, "none", 300, 420))
        result.coverage_gaps = (code, filler)
        return result

    seen_gaps = []

    def fake_padding(parsed, gaps):
        seen_gaps.append(tuple(gaps))
        return (filler,)

    monkeypatch.setattr(virtualization_select.pe_analyze, "analyze_pe",
                        lambda path: SimpleNamespace(path=path))
    monkeypatch.setattr(virtualization_select.selection, "select_functions", fake_select)
    monkeypatch.setattr(virtualization_select.selection, "padding_only_gaps", fake_padding)
    output = tmp_path / "selection.json"
    args_file = tmp_path / "args.txt"
    assert virtualization_select.main([
        str(input_path), "--output", str(output), "--emit-args", str(args_file),
        "--acknowledge-padding-gaps"]) == 0
    assert seen_gaps == [(code, filler)]
    lines = args_file.read_text(encoding="utf-8").splitlines()[1:]
    ack = f"0x1800:0x8:{selection.PADDING_GAP_RATIONALE}"
    assert lines == ["--virtualize-function", "Work:0x2000:0x80",
                     "--virtualization-gap", ack]
    assert lethe._virtualization_gap(ack) == (0x1800, 0x8, selection.PADDING_GAP_RATIONALE)
    document = json.loads(output.read_text(encoding="utf-8"))
    assert document["cli_arguments"] == lines
    assert document["padding_gaps_acknowledged"] == [{"rva": 0x1800, "size": 0x8}]
    assert document["coverage_gaps_requiring_acknowledgement"] == [
        {"rva": 0x1000, "size": 0x110}]
    out = capsys.readouterr().out
    assert "--virtualization-gap 0x1000:0x110:REASON" in out
    assert "0x1800:0x8:REASON" not in out

    # Without the flag nothing is acknowledged and the padding check never runs.
    seen_gaps.clear()
    assert virtualization_select.main([
        str(input_path), "--emit-args", str(args_file)]) == 0
    assert seen_gaps == []
    assert "--virtualization-gap" not in args_file.read_text(encoding="utf-8")
