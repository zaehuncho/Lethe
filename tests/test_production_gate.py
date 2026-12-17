"""Contracts for the machine-readable EXE/DLL production readiness gate."""
from __future__ import annotations

import json
import hashlib
import struct
import subprocess
from pathlib import Path

import pytest

from packer import stub_manifest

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
        *production_gate.HARDENING_FEATURE_IDS,
        "provenance.fresh_native_stub",
        "release.clean_vm_matrix",
    }
    # mitigation.load_config_cfg_xfg flipped partial -> proven once the
    # lifted-hash emission path landed; preservation is now proven by
    # test_real_xfg_virtualization_accepts_lifted_hashes.
    assert "mitigation.load_config_cfg_xfg" not in all_blocker_ids


def test_v1_profile_requires_exe_and_dll_evidence_and_retains_external_gates() -> None:
    matrix = production_gate.load_matrix(MATRIX)
    checks = {
        check: "passed"
        for feature in matrix["features"]
        for check in feature.get("native_checks", [])
    }
    evidence = {"by_id": checks, "tracked_source_dirty": False}
    result = production_gate.evaluate(matrix, "v1", evidence)
    # The promoted hardening rows need their own captures and packed EXEs,
    # which this evidence does not carry.
    assert {item["id"] for item in result["blockers"]} == {
        "provenance.fresh_native_stub", "release.clean_vm_matrix",
    } | set(production_gate.HARDENING_FEATURE_IDS)
    # v1 covers DLLs: their rows are selected, the experimental features are not.
    ids = {feature["id"] for feature in matrix["features"]}
    assert {"dll.dynamic_exports", "dll.static_import_exports"} <= ids
    assert result["required_features"] == len([
        feature for feature in matrix["features"]
        if feature["required"] and feature["id"] not in production_gate.V1_EXCLUDED_FEATURES])

    for missing, row in (("exe.delay.runtime", "loader.delay_imports"),
                         ("dll.static.runtime", "dll.static_import_exports")):
        partial = {"by_id": {k: v for k, v in checks.items() if k != missing},
                   "tracked_source_dirty": False}
        result = production_gate.evaluate(matrix, "v1", partial)
        assert any(item["id"] == row and item["status"] == "evidence-failed"
                   for item in result["blockers"]), row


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
        "production_scope": "all",
        "native_roundtrip": "passed-9-of-9",
        "native_roundtrip_actual": {"passed": 9, "total": 9},
        "dvm_shuffle_seed": "00112233",
        "dvm_opcode_mapping_sha256": "1" * 64,
        "dvm_handler_variant_sha256": "2" * 64,
        "dvm_python_map_sha256": "3" * 64,
        "dvm_native_map_sha256": "4" * 64,
        "native_sources_sha256": stub_manifest.native_sources_digest(ROOT),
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


def test_legacy_prebuilt_keeps_stub_provenance_blocked(tmp_path: Path) -> None:
    matrix = production_gate.load_matrix(MATRIX)
    # A declared "proven" must not survive a legacy manifest.
    _stub_row(matrix)["status"] = "proven"
    stub = _write_prebuilt(tmp_path, provenance_status="legacy-unverified")
    production_gate.apply_stub_provenance(matrix, prebuilt_stub=stub)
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
        ({"native_roundtrip": "not-run"}, "round-trip marker"),
        ({"native_roundtrip_actual": {"passed": 8, "total": 9}}, "full N/N"),
        ({"production_scope": "dll-only"}, "approved production scope"),
        ({"dvm_shuffle_seed": "abc"}, "DVM shuffle seed"),
        ({"dvm_native_map_sha256": "x"}, "dvm_native_map_sha256"),
        ({"source_commit": "0" * 40, "native_sources_sha256": None}, "native_sources_sha256"),
        ({"source_commit": "0" * 40, "native_sources_sha256": "5" * 64},
         "differ from the ones the stub was built from"),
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


def _commit_before_last_stub_source_change() -> str:
    """A commit whose stub sources differ from HEAD's (skips on shallow clones)."""
    changed = subprocess.run(
        ["git", "-C", str(ROOT), "log", "-1", "--format=%H", "HEAD", "--", "stub/src"],
        capture_output=True, text=True, check=False).stdout.strip()
    parent = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--verify", "--quiet", f"{changed}^"],
        capture_output=True, text=True, check=False).stdout.strip()
    if not changed or not parent:
        pytest.skip("history before the last stub/src change is not available")
    return parent


def test_stub_source_drift_since_the_manifest_commit_blocks_provenance(
    tmp_path: Path,
) -> None:
    old = _commit_before_last_stub_source_change()
    matrix = production_gate.load_matrix(MATRIX)
    stub = _write_prebuilt(tmp_path, source_commit=old)
    production_gate.apply_stub_provenance(matrix, prebuilt_stub=stub)
    row = _stub_row(matrix)
    assert row["status"] == "blocked"
    assert "native stub inputs changed since" in row["blocker"]
    # The blocker names the first eight changed inputs in sorted order, so
    # after a merge `daedalus/` entries can fill it before any `stub/src/`
    # file. What must hold is that stub sources really are among the drift.
    stub_changes = subprocess.run(
        ["git", "-C", str(ROOT), "diff", "--name-only", old, "HEAD", "--", "stub/src"],
        capture_output=True, text=True, check=True).stdout.split()
    assert stub_changes
    assert "stub/src/" in row["blocker"] or "more)" in row["blocker"]


def test_candidate_evidence_from_a_stale_commit_blocks_provenance(tmp_path: Path) -> None:
    old = _commit_before_last_stub_source_change()
    stub = tmp_path / "candidate.dll"
    stub.write_bytes(b"candidate stub")
    evidence = _candidate_evidence(tmp_path, stub, source_commit=old)
    matrix = production_gate.load_matrix(MATRIX)
    production_gate.apply_stub_provenance(matrix, evidence, candidate_stub=stub)
    row = _stub_row(matrix)
    assert row["status"] == "blocked"
    assert "not bound to the current source" in row["blocker"]
    assert "native stub inputs changed since" in row["blocker"]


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
        *production_gate.HARDENING_FEATURE_IDS,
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


def test_native_sources_digest_stands_in_for_a_missing_commit():
    """The public repository has none of the development history: a manifest
    whose commit is absent is checked against its digest of the stub sources
    (red-team R3-PROV-2 / publication)."""
    digest = stub_manifest.native_sources_digest(ROOT)
    assert stub_manifest.native_source_drift("0" * 40, ROOT, digest) == ""
    assert "differ" in stub_manifest.native_source_drift("0" * 40, ROOT, "5" * 64)
    assert "does not exist" in stub_manifest.native_source_drift("0" * 40, ROOT)


def _repo_with_stub_sources(path: Path, object_format: str) -> Path:
    git = ["git", "-c", "init.defaultBranch=main", "-C", str(path)]
    path.mkdir()
    subprocess.run([*git, "init", "-q", f"--object-format={object_format}"], check=True)
    (path / "stub" / "src").mkdir(parents=True)
    (path / "stub" / "src" / "a.c").write_bytes(b"int a;\n")
    (path / "stub" / "src" / "b.h").write_bytes(b"\x00binary\xff")
    (path / "stub" / "CMakeLists.txt").write_bytes(b"project(x)\n")
    (path / "daedalus").mkdir()
    (path / "daedalus" / "ops.py").write_bytes(b"")
    (path / "other.txt").write_bytes(b"not a stub input")
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    "commit", "-q", "-m", "sources"], check=True)
    return path


def test_native_sources_digest_is_the_same_in_a_sha256_repository(tmp_path):
    """The public repository uses SHA-256 object ids: the digest of the same
    stub sources must not depend on the repository's hash."""
    sha1 = _repo_with_stub_sources(tmp_path / "sha1", "sha1")
    try:
        sha256 = _repo_with_stub_sources(tmp_path / "sha256", "sha256")
    except subprocess.CalledProcessError:
        pytest.skip("this git cannot create SHA-256 repositories")
    digest = stub_manifest.native_sources_digest(sha1)
    assert stub_manifest.native_sources_digest(sha256) == digest
    tree = subprocess.run(
        ["git", "-C", str(sha1), "ls-tree", "-r", "--full-tree", "HEAD", "--",
         *stub_manifest.NATIVE_PROVENANCE_PATHS],
        capture_output=True, check=True).stdout
    expected = b"\n".join(sorted(l for l in tree.split(b"\n") if l)) + b"\n"
    assert digest == hashlib.sha256(expected).hexdigest()
    # A development commit the public repository lacks is checked by digest.
    assert stub_manifest.native_source_drift("0" * 40, sha256, digest) == ""
    head = subprocess.run(["git", "-C", str(sha256), "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=True).stdout.strip()
    assert len(head) == 64
    assert stub_manifest.native_source_drift(head, sha256, digest) == ""


def test_bootstrap_is_a_native_stub_input():
    assert "bootstrap" in stub_manifest.NATIVE_PROVENANCE_PATHS
