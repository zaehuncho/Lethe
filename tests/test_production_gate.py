"""Contracts for the machine-readable EXE/DLL production readiness gate."""
from __future__ import annotations

import json
import hashlib
import struct
import subprocess
from pathlib import Path

import pytest

from tools import pe_feature_probe, production_gate


ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs" / "production_compatibility.json"


def test_repository_matrix_is_valid_and_explicitly_red() -> None:
    matrix = production_gate.load_matrix(MATRIX)
    checks = {
        check: "passed"
        for feature in matrix["features"]
        for check in feature.get("native_checks", [])
    }
    evidence = {"by_id": checks, "tracked_source_dirty": False}
    all_result = production_gate.evaluate(matrix, "all", evidence)
    exe_result = production_gate.evaluate(matrix, "exe", evidence)
    dll_result = production_gate.evaluate(matrix, "dll", evidence)

    assert not all_result["ready"]
    assert not exe_result["ready"]
    assert not dll_result["ready"]
    all_blocker_ids = {item["id"] for item in all_result["blockers"]}
    assert all_blocker_ids >= {
        "virtualization.selected_functions",
        "hardening.runtime_layers",
        "provenance.fresh_native_stub",
        "release.clean_vm_matrix",
    }
    # mitigation.load_config_cfg_xfg flipped partial -> proven once the
    # lifted-hash emission path landed; preservation is now proven by
    # test_real_xfg_virtualization_accepts_lifted_hashes.
    assert "mitigation.load_config_cfg_xfg" not in all_blocker_ids


def test_v1_profile_requires_exe_evidence_and_retains_external_gates() -> None:
    matrix = production_gate.load_matrix(MATRIX)
    checks = {
        check: "passed"
        for feature in matrix["features"]
        for check in feature.get("native_checks", [])
        if check.startswith("exe.")
    }
    evidence = {"by_id": checks, "tracked_source_dirty": False}
    result = production_gate.evaluate(matrix, "v1-exe", evidence)
    assert {item["id"] for item in result["blockers"]} == {
        "provenance.fresh_native_stub", "release.clean_vm_matrix",
    }

    del checks["exe.delay.runtime"]
    result = production_gate.evaluate(matrix, "v1-exe", evidence)
    assert any(item["id"] == "loader.delay_imports" and item["status"] == "evidence-failed"
               for item in result["blockers"])


def test_json_cli_result_is_machine_readable(capsys: pytest.CaptureFixture[str]) -> None:
    assert production_gate.main(["--scope", "exe", "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema"] == 1
    assert payload["scope"] == "exe"
    assert payload["ready"] is False
    assert payload["blocker_count"] > 0


def test_native_checks_require_clean_passing_evidence(tmp_path: Path) -> None:
    matrix = production_gate.load_matrix(MATRIX)
    missing = production_gate.evaluate(matrix, "exe")
    assert any(item["status"] == "evidence-missing" for item in missing["blockers"])

    checks = sorted({
        check
        for feature in matrix["features"]
        for check in feature.get("native_checks", [])
    })
    stub = tmp_path / "stub.dll"
    stub.write_bytes(b"native candidate")
    tests = [{"id": check, "status": "passed"} for check in checks]
    evidence_path = tmp_path / "evidence.json"
    evidence_path.write_text(json.dumps({
        "schema": 1,
        "source_commit": "a" * 40,
        "tracked_source_dirty": False,
        "stub_path": str(stub),
        "stub_sha256": hashlib.sha256(stub.read_bytes()).hexdigest(),
        "passed": len(tests),
        "total": len(tests),
        "ready": True,
        "tests": tests,
    }), encoding="utf-8")
    evidence = production_gate.load_evidence(evidence_path)
    result = production_gate.evaluate(matrix, "exe", evidence)
    assert not any(item["status"] == "evidence-missing" for item in result["blockers"])
    assert not any(item["status"] == "evidence-failed" for item in result["blockers"])

    dirty_path = tmp_path / "dirty.json"
    dirty_payload = json.loads(evidence_path.read_text(encoding="utf-8"))
    dirty_payload["tracked_source_dirty"] = True
    dirty_path.write_text(json.dumps(dirty_payload), encoding="utf-8")
    dirty = production_gate.load_evidence(dirty_path)
    dirty_result = production_gate.evaluate(matrix, "exe", dirty)
    assert any(item["id"] == "evidence.source_tree" for item in dirty_result["blockers"])


def test_empty_required_selection_is_invalid_not_ready() -> None:
    matrix = production_gate.load_matrix(MATRIX)
    for feature in matrix["features"]:
        feature["required"] = False
    with pytest.raises(production_gate.MatrixError, match="selects no required features"):
        production_gate.evaluate(matrix, "all")


def test_validate_only_checks_contract_without_false_pass(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert production_gate.main(["--validate-only", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["validated_only"] is True
    assert payload["ready"] is False


def test_required_non_proven_entry_needs_actionable_blocker(tmp_path: Path) -> None:
    matrix = json.loads(MATRIX.read_text(encoding="utf-8"))
    target = next(item for item in matrix["features"] if item["status"] != "proven")
    target.pop("blocker")
    path = tmp_path / "matrix.json"
    path.write_text(json.dumps(matrix), encoding="utf-8")

    with pytest.raises(production_gate.MatrixError, match="needs a blocker"):
        production_gate.load_matrix(path)


STUB_ROW = production_gate.STUB_PROVENANCE_FEATURE_ID


def _stub_row(matrix: dict) -> dict:
    return next(item for item in matrix["features"] if item["id"] == STUB_ROW)


def _head_commit() -> str:
    return subprocess.check_output(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()


def _write_prebuilt(tmp_path: Path, **overrides: object) -> Path:
    stub = tmp_path / "lethe_stub_x64.dll"
    stub.write_bytes(b"fresh native stub")
    manifest = {
        "schema": 1,
        "artifact": stub.name,
        "sha256": hashlib.sha256(stub.read_bytes()).hexdigest(),
        "size_bytes": stub.stat().st_size,
        "source_commit": _head_commit(),
        "source_dirty": False,
        "provenance_status": "clean",
    }
    manifest.update(overrides)
    (tmp_path / "lethe_stub_x64.manifest.json").write_text(
        json.dumps(manifest), encoding="utf-8"
    )
    return stub


def _candidate_evidence(tmp_path: Path, stub: Path, **overrides: object) -> dict:
    payload = {
        "schema": 1,
        "source_commit": _head_commit(),
        "tracked_source_dirty": False,
        "stub_path": str(stub),
        "stub_sha256": hashlib.sha256(stub.read_bytes()).hexdigest(),
        "passed": 1,
        "total": 1,
        "ready": True,
        "tests": [{"id": "exe.roundtrip", "status": "passed"}],
    }
    payload.update(overrides)
    path = tmp_path / "candidate-evidence.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return production_gate.load_evidence(path)


def test_tracked_legacy_prebuilt_keeps_stub_provenance_blocked() -> None:
    matrix = production_gate.load_matrix(MATRIX)
    # A declared "proven" must not survive a legacy manifest.
    _stub_row(matrix)["status"] = "proven"
    production_gate.apply_stub_provenance(matrix)
    row = _stub_row(matrix)
    assert row["status"] == "blocked"
    assert "legacy-unverified" in row["blocker"]


def test_clean_tracked_prebuilt_proves_stub_provenance(tmp_path: Path) -> None:
    matrix = production_gate.load_matrix(MATRIX)
    stub = _write_prebuilt(tmp_path)
    production_gate.apply_stub_provenance(matrix, prebuilt_stub=stub)
    assert _stub_row(matrix)["status"] == "proven"


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"provenance_status": "legacy-unverified"}, "legacy-unverified"),
        ({"source_dirty": True}, "cannot be used"),
        ({"source_dirty": None}, "cannot be used"),
        ({"sha256": "0" * 64}, "SHA-256 does not match"),
        ({"size_bytes": 1}, "size does not match"),
        ({"artifact": "other.dll"}, "different artifact"),
        ({"source_commit": None}, "full source commit"),
        ({"schema": 2}, "unsupported schema"),
    ],
)
def test_tracked_prebuilt_manifest_defects_block_stub_provenance(
    tmp_path: Path, overrides: dict, reason: str
) -> None:
    matrix = production_gate.load_matrix(MATRIX)
    stub = _write_prebuilt(tmp_path, **overrides)
    production_gate.apply_stub_provenance(matrix, prebuilt_stub=stub)
    row = _stub_row(matrix)
    assert row["status"] == "blocked"
    assert reason in row["blocker"]


def test_missing_prebuilt_manifest_blocks_stub_provenance(tmp_path: Path) -> None:
    matrix = production_gate.load_matrix(MATRIX)
    stub = tmp_path / "lethe_stub_x64.dll"
    stub.write_bytes(b"no manifest")
    production_gate.apply_stub_provenance(matrix, prebuilt_stub=stub)
    assert _stub_row(matrix)["status"] == "blocked"


def test_promotion_candidate_is_judged_on_its_own_evidence(tmp_path: Path) -> None:
    stub = tmp_path / "candidate.dll"
    stub.write_bytes(b"candidate stub")
    other = tmp_path / "other.dll"
    other.write_bytes(b"some other stub")

    matrix = production_gate.load_matrix(MATRIX)
    production_gate.apply_stub_provenance(
        matrix, _candidate_evidence(tmp_path, stub), candidate_stub=stub
    )
    assert _stub_row(matrix)["status"] == "proven"

    cases = [
        (None, "without the native evidence"),
        (_candidate_evidence(tmp_path, other), "different stub"),
        (_candidate_evidence(tmp_path, stub, tracked_source_dirty=True), "tracked-dirty"),
        (
            _candidate_evidence(
                tmp_path, stub, passed=0, ready=False,
                tests=[{"id": "exe.roundtrip", "status": "failed"}],
            ),
            "did not pass",
        ),
    ]
    for evidence, reason in cases:
        matrix = production_gate.load_matrix(MATRIX)
        production_gate.apply_stub_provenance(matrix, evidence, candidate_stub=stub)
        row = _stub_row(matrix)
        assert row["status"] == "blocked"
        assert reason in row["blocker"]


def test_candidate_stub_does_not_excuse_any_other_row(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    stub = tmp_path / "candidate.dll"
    stub.write_bytes(b"candidate stub")
    _candidate_evidence(tmp_path, stub)
    code = production_gate.main([
        "--scope", "all", "--format", "json",
        "--evidence", str(tmp_path / "candidate-evidence.json"),
        "--candidate-stub", str(stub),
    ])
    payload = json.loads(capsys.readouterr().out)
    blocker_ids = {item["id"] for item in payload["blockers"]}
    assert code == 1 and payload["ready"] is False
    assert STUB_ROW not in blocker_ids
    assert blocker_ids >= {
        "virtualization.selected_functions",
        "hardening.runtime_layers",
        "release.clean_vm_matrix",
    }


def test_proven_entry_still_requires_repository_evidence(tmp_path: Path) -> None:
    matrix = json.loads(MATRIX.read_text(encoding="utf-8"))
    target = next(item for item in matrix["features"] if item["status"] == "proven")
    target["evidence"][0]["path"] = "tests/does_not_exist.py"
    path = tmp_path / "matrix.json"
    path.write_text(json.dumps(matrix), encoding="utf-8")

    with pytest.raises(production_gate.MatrixError, match="missing evidence path"):
        production_gate.load_matrix(path)


def test_feature_probe_reads_bounded_pe32_plus_directory() -> None:
    blob = bytearray(0x200)
    blob[:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, 0x80)
    blob[0x80:0x84] = b"PE\0\0"
    optional = 0x80 + 24
    struct.pack_into("<H", blob, optional, 0x20B)
    struct.pack_into("<I", blob, optional + 108, 16)
    struct.pack_into("<II", blob, optional + 112 + 13 * 8, 0x3450, 0x40)

    assert pe_feature_probe._directory(bytes(blob), 13) == (0x3450, 0x40)
    assert pe_feature_probe._directory(bytes(blob), 16) == (0, 0)
    with pytest.raises(ValueError, match="DOS header"):
        pe_feature_probe._directory(b"not-a-pe", 13)
