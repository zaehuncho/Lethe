"""Contract for the per-feature ``hardening.*`` rows of the production gate.

Each hardening row is promoted dynamically, like ``release.clean_vm_matrix``:
it becomes ``proven`` only when its native corpus checks passed AND its own
clean-VM matrix (``release-evidence/vm_matrix_feature_<suffix>.json``)
validates for that feature, bound to the judged stub and to the packed EXE it
was captured for, whose PackInfo flags must carry the feature.

The validator's ``expected_feature`` limit is implemented on another branch,
so these tests replace ``scripts/vm_matrix_validate`` with a stand-in that
follows the same contract: an entry whose ``feature`` differs or is missing
is malformed.
"""
from __future__ import annotations

import copy
import hashlib
import json
import types
from pathlib import Path

import pytest

from packer import container
from tools import production_gate


ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs" / "production_compatibility.json"
ARTIFACT_HASH = "a" * 64
STUB_HASH = "b" * 64
ANTI_DEBUG = "hardening.anti_debug"
MEMORY_GUARD = "hardening.memory_guard"
BIND = "hardening.memory_guard_bind"


class _Malformed(ValueError):
    pass


class _Invalid(ValueError):
    def __init__(self, failures: list[str]) -> None:
        super().__init__("; ".join(failures))
        self.failures = failures


def _fake_validator(calls: list[dict], *, supports_feature: bool = True):
    """A stand-in for scripts/vm_matrix_validate with the per-feature contract."""

    def validate(payload, *, required_vms, max_sig_age_hours, expected_stub_sha256=None,
                 expected_artifact_sha256=None, allow_unsigned=False,
                 require_guest_hash=False, expected_artifact_kind=None,
                 max_evidence_age_hours=None, expected_feature=None):
        calls.append(dict(
            payload=payload, expected_stub_sha256=expected_stub_sha256,
            expected_artifact_sha256=expected_artifact_sha256,
            allow_unsigned=allow_unsigned, require_guest_hash=require_guest_hash,
            expected_artifact_kind=expected_artifact_kind,
            expected_feature=expected_feature))
        for entry in payload.get("vms", []):
            if expected_feature is not None and entry.get("feature") != expected_feature:
                raise _Malformed(f"{entry.get('vm_name')}: feature "
                                 f"{entry.get('feature')!r} is not {expected_feature!r}")
        failures = []
        if expected_stub_sha256 and payload.get("stub_sha256") != expected_stub_sha256:
            failures.append("matrix was captured with another stub, not the stub being judged")
        if expected_artifact_sha256 and payload.get("artifact_sha256") != expected_artifact_sha256:
            failures.append("matrix was captured for another artifact, not the release artifact")
        if failures:
            raise _Invalid(failures)

    if not supports_feature:
        def validate(payload, *, required_vms, max_sig_age_hours,  # noqa: F811
                     expected_stub_sha256=None, expected_artifact_sha256=None,
                     allow_unsigned=False, require_guest_hash=False,
                     expected_artifact_kind=None, max_evidence_age_hours=None):
            calls.append({})

    return types.SimpleNamespace(validate=validate, MatrixMalformed=_Malformed,
                                 MatrixInvalid=_Invalid)


@pytest.fixture
def calls(monkeypatch) -> list[dict]:
    recorded: list[dict] = []
    monkeypatch.setattr(production_gate, "_load_vm_matrix_validator",
                        lambda: _fake_validator(recorded))
    return recorded


@pytest.fixture
def declared() -> dict:
    return production_gate.load_matrix(MATRIX)


def _row(matrix: dict, row: str) -> dict:
    return next(item for item in matrix["features"] if item["id"] == row)


def _feature_matrix(row: str, **overrides) -> dict:
    payload = {
        "schema": 1,
        "artifact_sha256": ARTIFACT_HASH,
        "stub_sha256": STUB_HASH,
        "source_commit": "c" * 40,
        "artifact_kind": "exe",
        "feature": row,
        "vms": [{"vm_name": "W11-25H2", "feature": row, "authenticode_status": "NotSigned"}],
    }
    payload.update(overrides)
    return payload


def _write(directory: Path, row: str, payload: dict | None = None) -> Path:
    path = production_gate.feature_vm_matrix_path(row, directory)
    path.write_text(json.dumps(payload or _feature_matrix(row)), encoding="utf-8")
    return path


def _evidence(matrix: dict, *, failed: tuple[str, ...] = ()) -> dict:
    checks = {check: ("failed" if check in failed else "passed")
              for feature in matrix["features"]
              for check in feature.get("native_checks", [])}
    return {"by_id": checks, "tracked_source_dirty": False}


def _promote(matrix: dict, directory: Path, *, evidence=None, artifacts=None, **kwargs) -> dict:
    return production_gate.apply_hardening_promotion(
        matrix, _evidence(matrix) if evidence is None else evidence,
        matrix_dir=directory,
        artifact_sha256={ANTI_DEBUG: ARTIFACT_HASH} if artifacts is None else artifacts,
        expected_stub_sha256=STUB_HASH, source_commit_check=lambda commit: "",
        **kwargs)


def test_without_matrix_or_artifact_the_declared_row_is_kept(tmp_path, declared, calls):
    snapshot = copy.deepcopy(declared)
    production_gate.apply_hardening_promotion(snapshot, _evidence(snapshot), matrix_dir=tmp_path)
    for row in production_gate.HARDENING_FEATURE_IDS:
        assert _row(snapshot, row) == _row(declared, row)
    assert calls == []


def test_a_declared_proven_row_without_evidence_is_forced_back(tmp_path, declared, calls):
    _row(declared, ANTI_DEBUG)["status"] = "proven"
    production_gate.apply_hardening_promotion(declared, None, matrix_dir=tmp_path)
    row = _row(declared, ANTI_DEBUG)
    assert row["status"] == "experimental"
    assert "vm_matrix_feature_anti_debug.json" in row["blocker"]


def test_native_checks_and_feature_matrix_together_prove_the_row(tmp_path, declared, calls):
    _write(tmp_path, ANTI_DEBUG)
    _promote(declared, tmp_path)
    row = _row(declared, ANTI_DEBUG)
    assert row["status"] == "proven" and "blocker" not in row
    (call,) = calls
    assert call["expected_feature"] == ANTI_DEBUG
    assert call["expected_artifact_kind"] == "exe"
    assert call["expected_artifact_sha256"] == ARTIFACT_HASH
    assert call["expected_stub_sha256"] == STUB_HASH
    assert call["allow_unsigned"] is True and call["require_guest_hash"] is True
    # Only the row with evidence moved.
    assert _row(declared, MEMORY_GUARD)["status"] == "experimental"
    result = production_gate.evaluate(declared, "exe", _evidence(declared))
    assert ANTI_DEBUG not in {item["id"] for item in result["blockers"]}


@pytest.mark.parametrize("evidence", ["failed", "missing"])
def test_failed_or_missing_native_checks_hold_the_row(tmp_path, declared, calls, evidence):
    _write(tmp_path, ANTI_DEBUG)
    if evidence == "failed":
        supplied = _evidence(declared, failed=("dll.hardening.anti_debug.runtime",))
    else:
        supplied = {"by_id": {}, "tracked_source_dirty": False}
    _promote(declared, tmp_path, evidence=supplied)
    row = _row(declared, ANTI_DEBUG)
    assert row["status"] == "experimental"
    assert "dll.hardening.anti_debug.runtime" in row["blocker"]
    assert calls == []


def test_no_native_evidence_at_all_holds_the_row(tmp_path, declared, calls):
    _write(tmp_path, ANTI_DEBUG)
    production_gate.apply_hardening_promotion(
        declared, None, matrix_dir=tmp_path, artifact_sha256={ANTI_DEBUG: ARTIFACT_HASH})
    assert "native evidence is missing" in _row(declared, ANTI_DEBUG)["blocker"]


def test_matrix_without_its_artifact_holds_the_row(tmp_path, declared, calls):
    _write(tmp_path, ANTI_DEBUG)
    _promote(declared, tmp_path, artifacts={})
    row = _row(declared, ANTI_DEBUG)
    assert row["status"] == "experimental"
    assert f"--release-feature-artifact {ANTI_DEBUG}=PATH" in row["blocker"]


def test_artifact_without_its_matrix_holds_the_row(tmp_path, declared, calls):
    _promote(declared, tmp_path)
    row = _row(declared, ANTI_DEBUG)
    assert row["status"] == "experimental"
    assert "vm_matrix_feature_anti_debug.json is missing" in row["blocker"]


def test_a_matrix_for_another_feature_is_malformed(tmp_path, declared, calls):
    _write(tmp_path, ANTI_DEBUG, _feature_matrix(MEMORY_GUARD))
    _promote(declared, tmp_path)
    row = _row(declared, ANTI_DEBUG)
    assert row["status"] == "blocked"
    assert "vm_matrix_feature_anti_debug.json is malformed" in row["blocker"]


def test_a_matrix_with_no_feature_is_malformed(tmp_path, declared, calls):
    payload = _feature_matrix(ANTI_DEBUG)
    del payload["vms"][0]["feature"]
    _write(tmp_path, ANTI_DEBUG, payload)
    _promote(declared, tmp_path)
    assert _row(declared, ANTI_DEBUG)["status"] == "blocked"


@pytest.mark.parametrize("override, reason", [
    ({"stub_sha256": "f" * 64}, "stub being judged"),
    ({"artifact_sha256": "f" * 64}, "release artifact"),
])
def test_a_matrix_bound_to_something_else_is_partial(tmp_path, declared, calls, override, reason):
    _write(tmp_path, ANTI_DEBUG, _feature_matrix(ANTI_DEBUG, **override))
    _promote(declared, tmp_path)
    row = _row(declared, ANTI_DEBUG)
    assert row["status"] == "partial"
    assert reason in row["blocker"] and row["blocker"].startswith(ANTI_DEBUG)


def test_a_changed_source_tree_is_partial(tmp_path, declared, calls):
    _write(tmp_path, ANTI_DEBUG)
    production_gate.apply_hardening_promotion(
        declared, _evidence(declared), matrix_dir=tmp_path,
        artifact_sha256={ANTI_DEBUG: ARTIFACT_HASH}, expected_stub_sha256=STUB_HASH,
        source_commit_check=lambda commit: "source tree changed since cccccccccccc")
    row = _row(declared, ANTI_DEBUG)
    assert row["status"] == "partial" and "source tree changed" in row["blocker"]


def test_a_validator_without_per_feature_support_blocks(tmp_path, declared, monkeypatch):
    recorded: list[dict] = []
    monkeypatch.setattr(production_gate, "_load_vm_matrix_validator",
                        lambda: _fake_validator(recorded, supports_feature=False))
    _write(tmp_path, ANTI_DEBUG)
    _promote(declared, tmp_path)
    row = _row(declared, ANTI_DEBUG)
    assert row["status"] == "blocked"
    assert "expected_feature" in row["blocker"]
    assert recorded == []


def test_memory_guard_bind_is_proven_only_with_or_after_its_prerequisites(
        tmp_path, declared, calls):
    _write(tmp_path, BIND)
    _promote(declared, tmp_path, artifacts={BIND: ARTIFACT_HASH})
    row = _row(declared, BIND)
    assert row["status"] == "experimental"
    assert "with or after hardening.anti_debug, hardening.memory_guard" in row["blocker"]

    for prerequisite in (ANTI_DEBUG, MEMORY_GUARD):
        _write(tmp_path, prerequisite)
    matrix = production_gate.load_matrix(MATRIX)
    _promote(matrix, tmp_path, artifacts={ANTI_DEBUG: ARTIFACT_HASH,
                                          MEMORY_GUARD: ARTIFACT_HASH,
                                          BIND: ARTIFACT_HASH})
    assert {row: _row(matrix, row)["status"] for row in (ANTI_DEBUG, MEMORY_GUARD, BIND)} \
        == dict.fromkeys((ANTI_DEBUG, MEMORY_GUARD, BIND), "proven")

    # A prerequisite whose own matrix fails keeps bind from being proven.
    matrix = production_gate.load_matrix(MATRIX)
    _write(tmp_path, ANTI_DEBUG, _feature_matrix(ANTI_DEBUG, stub_sha256="f" * 64))
    _promote(matrix, tmp_path, artifacts={ANTI_DEBUG: ARTIFACT_HASH,
                                          MEMORY_GUARD: ARTIFACT_HASH,
                                          BIND: ARTIFACT_HASH})
    assert _row(matrix, ANTI_DEBUG)["status"] == "partial"
    assert _row(matrix, MEMORY_GUARD)["status"] == "proven"
    assert _row(matrix, BIND)["status"] == "experimental"
    assert "hardening.anti_debug" in _row(matrix, BIND)["blocker"]


def test_v1_scope_still_skips_unpromoted_rows_even_when_proven(tmp_path, declared, calls):
    _write(tmp_path, ANTI_DEBUG)
    _promote(declared, tmp_path)
    result = production_gate.evaluate(declared, "v1", _evidence(declared))
    assert result["required_features"] == len([
        feature for feature in declared["features"]
        if feature["required"] and feature["id"] not in production_gate.V1_EXCLUDED_FEATURES])


# --- command line --------------------------------------------------------------


@pytest.fixture
def cli(tmp_path, monkeypatch, calls):
    """Gate CLI wiring with the packer and git checks stubbed out."""
    stub = tmp_path / "stub.dll"
    stub.write_bytes(b"native stub")
    stub_sha = hashlib.sha256(stub.read_bytes()).hexdigest()
    flags = {"value": container.FLAG_ANTIDEBUG | container.FLAG_HAS_TLS}
    monkeypatch.setattr(production_gate, "vm_matrix_commit_problem", lambda commit: "")
    monkeypatch.setattr(production_gate, "release_artifact_stub_problem", lambda a, s: "")
    monkeypatch.setattr(production_gate, "_pe_is_dll", lambda data: data.startswith(b"DLL"))
    monkeypatch.setattr(
        production_gate.report, "validate_packed_bytes",
        lambda data, **kwargs: production_gate.report.ValidationResult(
            True, flags=flags["value"]))
    artifact = tmp_path / "sample_exe.anti_debug.packed.exe"
    artifact.write_bytes(b"anti-debug capture")
    matrix_dir = tmp_path / "release-evidence"
    matrix_dir.mkdir()
    _write(matrix_dir, ANTI_DEBUG, _feature_matrix(
        ANTI_DEBUG, stub_sha256=stub_sha,
        artifact_sha256=hashlib.sha256(artifact.read_bytes()).hexdigest()))
    matrix = production_gate.load_matrix(MATRIX)
    checks = sorted({check for feature in matrix["features"]
                     for check in feature.get("native_checks", [])})
    evidence = tmp_path / "evidence.json"
    evidence.write_text(json.dumps({
        "schema": 1, "scope": "exe", "source_commit": "d" * 40,
        "tracked_source_dirty": False, "stub_path": str(stub), "stub_sha256": stub_sha,
        "passed": len(checks), "total": len(checks), "ready": True,
        "tests": [{"id": check, "status": "passed"} for check in checks],
    }), encoding="utf-8")
    base = ["--scope", "exe", "--format", "json", "--candidate-stub", str(stub),
            "--evidence", str(evidence), "--feature-vm-matrix-dir", str(matrix_dir)]
    return types.SimpleNamespace(base=base, artifact=artifact, flags=flags,
                                 matrix_dir=matrix_dir, tmp=tmp_path)


def _run(argv, capsys):
    code = production_gate.main(argv)
    return code, json.loads(capsys.readouterr().out)


def test_cli_proves_a_row_from_its_feature_artifact(cli, capsys):
    code, payload = _run([*cli.base, "--release-feature-artifact",
                          f"{ANTI_DEBUG}={cli.artifact}"], capsys)
    assert code == 1   # other rows stay red
    ids = {item["id"] for item in payload["blockers"]}
    assert ANTI_DEBUG not in ids
    assert {MEMORY_GUARD, BIND} <= ids


def test_cli_without_the_artifact_keeps_the_row_red(cli, capsys):
    code, payload = _run(cli.base, capsys)
    row = next(item for item in payload["blockers"] if item["id"] == ANTI_DEBUG)
    assert row["status"] == "experimental"
    assert "--release-feature-artifact" in row["blocker"]


def test_cli_refuses_an_artifact_packed_without_the_feature(cli, capsys):
    cli.flags["value"] = container.FLAG_HAS_TLS
    code, payload = _run([*cli.base, "--release-feature-artifact",
                          f"{ANTI_DEBUG}={cli.artifact}"], capsys)
    assert code == 2
    assert f"lack 0x{container.FLAG_ANTIDEBUG:x}" in payload["error"]


def test_cli_requires_bind_captures_to_carry_anti_debug_and_the_guard(cli, capsys):
    cli.flags["value"] = container.FLAG_MEMGUARD | container.FLAG_MEMGUARD_BIND
    code, payload = _run([*cli.base, "--release-feature-artifact",
                          f"{BIND}={cli.artifact}"], capsys)
    assert code == 2
    assert f"lack 0x{container.FLAG_ANTIDEBUG:x}" in payload["error"]


def test_cli_refuses_a_dll_feature_artifact(cli, capsys):
    dll = cli.tmp / "sample_dll.packed.dll"
    dll.write_bytes(b"DLL capture")
    code, payload = _run([*cli.base, "--release-feature-artifact", f"{ANTI_DEBUG}={dll}"],
                         capsys)
    assert code == 2 and "must be a packed x64 EXE" in payload["error"]


@pytest.mark.parametrize("value, message", [
    ("hardening.anti_debug", "expects ROW=PATH"),
    ("hardening.runtime_layers=x.exe", "unknown hardening row"),
    ("release.clean_vm_matrix=x.exe", "unknown hardening row"),
])
def test_cli_rejects_malformed_feature_artifact_arguments(cli, capsys, value, message):
    code, payload = _run([*cli.base, "--release-feature-artifact", value], capsys)
    assert code == 2 and message in payload["error"]


def test_cli_rejects_a_row_named_twice(cli, capsys):
    item = f"{ANTI_DEBUG}={cli.artifact}"
    code, payload = _run([*cli.base, "--release-feature-artifact", item,
                          "--release-feature-artifact", item], capsys)
    assert code == 2 and "twice" in payload["error"]


def test_cli_rejects_a_guest_reporting_a_signature_the_artifact_lacks(cli, capsys):
    path = production_gate.feature_vm_matrix_path(ANTI_DEBUG, cli.matrix_dir)
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["vms"][0]["authenticode_status"] = "Valid"
    path.write_text(json.dumps(payload), encoding="utf-8")
    code, result = _run([*cli.base, "--release-feature-artifact",
                         f"{ANTI_DEBUG}={cli.artifact}"], capsys)
    assert code == 2 and "unsigned release artifact" in result["error"]
