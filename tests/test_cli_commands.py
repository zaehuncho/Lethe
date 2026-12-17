"""lethe.py commands and the machine-readable contract in docs/CLI.md."""
from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

import lethe
from cli import commands, doctor
from packer import orchestrator

ROOT = Path(__file__).resolve().parents[1]
CLI_DOC = (ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")


def _result(**overrides):
    fields = {
        "input_path": "input.exe", "output_path": "output.exe", "ok": True,
        "error": None, "original_size": 100, "packed_size": 125, "ratio": 1.25,
        "elapsed_ms": 2.0, "build_id": "a" * 64,
    }
    fields.update(overrides)
    return SimpleNamespace(**fields)


def _json_stdout(capsys) -> dict:
    captured = capsys.readouterr()
    return json.loads(captured.out)


@pytest.fixture
def input_exe(tmp_path):
    path = tmp_path / "input.exe"
    path.write_bytes(b"fixture")
    return path


# --- dispatch ---------------------------------------------------------------

def test_command_tables_agree():
    assert set(lethe.COMMANDS) == set(commands.COMMANDS)
    assert "pack" not in lethe.COMMANDS


def test_commands_json_lists_every_command(capsys):
    assert lethe.main(["commands", "--json"]) == 0
    document = _json_stdout(capsys)
    assert document["schema"] == "lethe.commands/1"
    names = [row["name"] for row in document["commands"]]
    assert names[0] == "pack" and set(names[1:]) == set(commands.COMMANDS)
    for row in document["commands"]:
        assert row["summary"] and row["json_output"] and "0" in row["exit_codes"]
        assert f"`{row['name']}" in CLI_DOC


def test_explicit_pack_is_the_default_command(monkeypatch, input_exe, capsys):
    monkeypatch.setattr(orchestrator, "pack_file", lambda *_a, **_k: _result())
    assert lethe.main([str(input_exe), "out.exe"]) == lethe.EXIT_OK
    implicit = capsys.readouterr().out
    assert lethe.main(["pack", str(input_exe), "out.exe"]) == lethe.EXIT_OK
    assert capsys.readouterr().out == implicit


# --- pack --json ------------------------------------------------------------

def test_pack_json_success_keeps_stdout_for_the_document(monkeypatch, input_exe, capsys):
    def fake_pack(_path, _options, progress=None):
        progress("stage one")
        return _result(input_path=str(input_exe))

    monkeypatch.setattr(orchestrator, "pack_file", fake_pack)
    assert lethe.main([str(input_exe), "out.exe", "--json", "--verbose"]) == lethe.EXIT_OK
    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert document["schema"] == "lethe.pack/1"
    assert document["ok"] is True and document["exit_code"] == 0
    assert document["error"] is None
    assert (document["original_size"], document["packed_size"]) == (100, 125)
    assert document["percent_of_original"] == 125.0
    assert document["build_id"] == "a" * 64
    assert "[pack] stage one" in captured.err


def test_pack_json_reports_a_failed_result_with_its_first_line(monkeypatch, input_exe, capsys):
    message = "AssembleError: refused\n  File \"x.py\", line 1\n    boom"
    monkeypatch.setattr(orchestrator, "pack_file",
                        lambda *_a, **_k: _result(ok=False, error=message, output_path=None))
    assert lethe.main([str(input_exe), "--json"]) == lethe.EXIT_PACK_FAIL
    document = _json_stdout(capsys)
    assert document["ok"] is False and document["output"] is None
    assert document["error"] == {"code": "pack_failed", "message": "AssembleError: refused",
                                 "detail": message}


def test_pack_json_reports_an_exception(monkeypatch, input_exe, capsys):
    def boom(*_a, **_k):
        raise RuntimeError("core exploded")

    monkeypatch.setattr(orchestrator, "pack_file", boom)
    assert lethe.main([str(input_exe), "--json"]) == lethe.EXIT_PACK_FAIL
    document = _json_stdout(capsys)
    assert document["error"] == {"code": "pack_failed", "message": "core exploded"}


def test_pack_json_usage_error_has_a_code(capsys):
    assert lethe.main(["missing-input.exe", "--json"]) == lethe.EXIT_USAGE
    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert document["error"]["code"] == "input_not_found"
    assert document["input"] == "missing-input.exe"
    assert captured.err == ""


def test_pack_json_argument_error_is_a_document(capsys):
    assert lethe.main(["--json"]) == lethe.EXIT_USAGE
    document = _json_stdout(capsys)
    assert document["error"]["code"] == "bad_arguments"
    assert lethe.main(["x.exe", "--json", "--level", "12"]) == lethe.EXIT_USAGE
    assert _json_stdout(capsys)["error"]["code"] == "bad_arguments"


def test_pack_json_collects_warnings(monkeypatch, input_exe, capsys):
    monkeypatch.setattr(orchestrator, "pack_file", lambda *_a, **_k: _result())
    rc = lethe.main([str(input_exe), "--json", "--server-shard",
                     "--enable-experimental-server-shard", "--allow-static-server-shard"])
    assert rc == lethe.EXIT_OK
    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert len(document["warnings"]) == 1
    assert "static server-shard mode is deprecated" in document["warnings"][0]
    assert captured.err == ""


def test_text_mode_errors_are_unchanged(capsys):
    assert lethe.main(["missing-input.exe"]) == lethe.EXIT_USAGE
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: input file not found: missing-input.exe\n"


def test_every_error_code_is_documented_and_unique():
    source = (ROOT / "lethe.py").read_text(encoding="utf-8")
    raised = re.findall(r'_CliError\("([a-z_]+)"', source)
    assert len(raised) == len(set(raised)), "two error sites share a code"
    section = CLI_DOC.split("### Error codes", 1)[1].split("\n## ", 1)[0]
    documented = set(re.findall(r"^\| `([a-z_]+)` \|", section, flags=re.M))
    # Known refusals inside the packer carry their own code (exit 1).
    core = set()
    for folder in ("packer", "lifter"):
        for path in (ROOT / folder).glob("*.py"):
            core |= set(re.findall(r'lethe_error_code = "([a-z_]+)"',
                                   path.read_text(encoding="utf-8")))
    raised_all = set(raised) | core | {"pack_failed"}
    assert raised_all <= documented, raised_all - documented
    assert documented - raised_all == set(), "the doc names a code nothing raises"


# --- the other commands -------------------------------------------------------

def test_tool_failure_in_json_mode_is_an_error_document(tmp_path, capsys):
    missing = tmp_path / "missing.exe"
    assert lethe.main(["identify", str(missing), "--json"]) == 2
    document = _json_stdout(capsys)
    assert document["schema"] == "lethe.error/1"
    assert document["command"] == "identify" and document["exit_code"] == 2
    assert document["error"]["code"] == "command_failed"
    assert "cannot read" in document["error"]["message"]


def test_tool_argument_error_in_json_mode_is_bad_arguments(capsys):
    assert lethe.main(["report", "--json"]) == 2
    document = _json_stdout(capsys)
    assert document["error"]["code"] == "bad_arguments"


def test_tool_exception_in_json_mode_is_an_error_document(monkeypatch, capsys):
    def explode(argv):
        raise RuntimeError("unexpected")

    monkeypatch.setitem(commands.COMMANDS, "report",
                        commands.COMMANDS["report"].__class__(
                            **{**commands.COMMANDS["report"].__dict__, "run": explode}))
    assert lethe.main(["report", "x.exe", "--json"]) == 1
    assert _json_stdout(capsys)["error"]["message"] == "RuntimeError: unexpected"


def test_text_mode_argument_error_returns_two(capsys):
    assert lethe.main(["report"]) == 2
    assert "required" in capsys.readouterr().err


@pytest.mark.parametrize("argv,expected", [
    (["x.exe", "--json"], ["x.exe", "--format", "json"]),
    (["x.exe", "--format", "table", "--json"], ["x.exe", "--format", "json"]),
    (["x.exe", "--format=table", "--json"], ["x.exe", "--format", "json"]),
    (["x.exe", "--format", "table"], ["x.exe", "--format", "table"]),
])
def test_report_json_means_format_json(monkeypatch, argv, expected):
    from tools import virtualization_report
    seen = {}
    monkeypatch.setattr(virtualization_report, "main",
                        lambda a: seen.setdefault("argv", a) and 0)
    commands._report(argv)
    assert seen["argv"] == expected


def test_select_json_prints_the_selection_document(monkeypatch, tmp_path, capsys):
    from lifter import selection
    from tools import virtualization_select

    input_path = tmp_path / "input.exe"
    input_path.write_bytes(b"input")

    def fake_select(parsed, *, options, map_text, image_path):
        result = selection.SelectionResult(image_path=image_path, page_size=256)
        result.selected.append(selection.SelectedFunction(
            "Work", "Work", 0x1000, 0x80, 40, 10, 2, 0, 1, "__CxxFrameHandler4", 300, 420))
        return result

    monkeypatch.setattr(virtualization_select.pe_analyze, "analyze_pe",
                        lambda path: SimpleNamespace(path=path))
    monkeypatch.setattr(virtualization_select.selection, "select_functions", fake_select)
    assert lethe.main(["select", str(input_path), "--json"]) == 0
    document = _json_stdout(capsys)
    assert document["schema"] == selection.SELECTION_SCHEMA
    assert document["functions"] == [{"name": "Work", "rva": 0x1000, "size": 0x80}]


# --- doctor -----------------------------------------------------------------

def test_doctor_json_shape(capsys):
    rc = lethe.main(["doctor", "--json"])
    document = _json_stdout(capsys)
    assert document["schema"] == "lethe.doctor/1"
    ids = [check["id"] for check in document["checks"]]
    assert ids == ["python", "dependencies", "core", "prebuilt_stub", "built_stub",
                   "lift_verification", "broker", "platform"]
    assert all(check["status"] in ("ok", "warn", "fail") for check in document["checks"])
    assert rc == (0 if document["ok"] else 1)


def test_doctor_fails_when_a_check_fails_and_survives_a_crashing_check(monkeypatch, capsys):
    def failing():
        return doctor.Check("python", "fail", "too old")

    def crashing():
        raise OSError("disk gone")

    monkeypatch.setattr(doctor, "CHECKS", (failing, crashing))
    assert doctor.main(["--json"]) == 1
    document = _json_stdout(capsys)
    assert document["ok"] is False
    assert document["checks"][1] == {"id": "crashing", "status": "fail",
                                     "detail": "OSError: disk gone"}


def test_doctor_flags_an_unpromoted_stub_and_names_the_fix(monkeypatch, tmp_path):
    stub = tmp_path / "lethe_stub_x64.dll"
    stub.write_bytes(b"stub")
    import hashlib
    manifest = tmp_path / "lethe_stub_x64.manifest.json"
    manifest.write_text(json.dumps({"sha256": hashlib.sha256(b"stub").hexdigest(),
                                    "provenance_status": "legacy-unverified"}))
    monkeypatch.setattr(doctor, "PREBUILT_STUB", str(stub))
    monkeypatch.setattr(doctor, "PREBUILT_MANIFEST", str(manifest))
    check = doctor._prebuilt_stub()
    assert check.status == "warn" and "--stub-path" in check.detail

    manifest.write_text(json.dumps({"sha256": "0" * 64, "provenance_status": "tracked"}))
    assert doctor._prebuilt_stub().status == "fail"

    # "tracked" is not what the packer accepts; doctor must agree with it.
    manifest.write_text(json.dumps({"sha256": hashlib.sha256(b"stub").hexdigest(),
                                    "provenance_status": "tracked"}))
    assert doctor._prebuilt_stub().status == "warn"


def test_doctor_accepts_exactly_what_the_packer_accepts(tmp_path, monkeypatch):
    from packer import stub_manifest
    stub = tmp_path / "lethe_stub_x64.dll"
    stub.write_bytes(b"stub")
    import hashlib
    good = {
        "schema": 1, "artifact": stub.name, "sha256": hashlib.sha256(b"stub").hexdigest(),
        "size_bytes": 4, "source_commit": "a" * 40, "source_dirty": False,
        "provenance_status": "clean", "production_scope": "v1",
        "native_roundtrip": "passed", "native_roundtrip_actual": {"passed": 3, "total": 3},
        "dvm_shuffle_seed": "0011", "native_sources_sha256": "5" * 64,
        **{field: "1" * 64 for field in stub_manifest.DVM_PROVENANCE_FIELDS},
    }
    assert stub_manifest.first_problem(good, b"stub", stub.name) is None
    manifest = tmp_path / "lethe_stub_x64.manifest.json"
    manifest.write_text(json.dumps(good))
    monkeypatch.setattr(doctor, "PREBUILT_STUB", str(stub))
    monkeypatch.setattr(doctor, "PREBUILT_MANIFEST", str(manifest))
    assert doctor._prebuilt_stub().status == "ok"
