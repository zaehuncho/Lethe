"""Contract for ``production_gate.apply_vm_matrix_promotion``.

The clean-VM evidence pipeline is a dynamic promotion channel for
``release.clean_vm_matrix``: when a valid aggregated matrix exists the row
moves to ``proven``; when the matrix exists but fails release criteria the
row moves to ``partial`` with a diagnostic; when the matrix is absent the
row keeps its declared status.
"""
from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tools import production_gate


ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs" / "production_compatibility.json"
CLEAN_VM_FEATURE_ID = production_gate.CLEAN_VM_FEATURE_ID


SAMPLE_HASH = "a" * 64
STUB_HASH = "b" * 64
SOURCE_COMMIT = "c" * 40
# The release guest (W11-25H2) plus two optional guests, so the tests also
# cover extra guests that must pass when present.
REQUIRED_NAMES = ("W10-22H2", "W11-24H2", "W11-25H2")
WINDOWS_BUILDS = {
    "W10-22H2": "10.0.19045",
    "W11-24H2": "10.0.26100",
    "W11-25H2": "10.0.26200",
}


def _iso(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_entry(name: str) -> dict:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    return {
        "schema": 1,
        "vm_name": name,
        "vm_snapshot": "baseline-2026-11-03",
        "artifact_sha256": SAMPLE_HASH,
        "stub_sha256": STUB_HASH,
        "source_commit": SOURCE_COMMIT,
        "windows_version": WINDOWS_BUILDS[name],
        "defender_signature_date": _iso(now - timedelta(hours=4)),
        "defender_signature_age_hours": 4,
        "defender_scan_verdict": "clean",
        "defender_scan_output": "Scan finished. No threats detected.",
        "authenticode_status": "Valid",
        "authenticode_signer": "CN=Example Signing Authority",
        "authenticode_timestamp_valid": True,
        "launch_exit_code": 0,
        "launch_crash_dump_path": None,
        "launch_duration_ms": 512,
        "evidence_captured_at": _iso(now),
    }


def _clean_matrix() -> dict:
    entries = [_clean_entry(name) for name in REQUIRED_NAMES]
    return {
        "schema": 1,
        "artifact_sha256": SAMPLE_HASH,
        "stub_sha256": STUB_HASH,
        "source_commit": SOURCE_COMMIT,
        "aggregated_at": _iso(datetime.now(timezone.utc).replace(microsecond=0)),
        "vms": entries,
        "pass_count": 3,
        "fail_count": 0,
    }


@pytest.fixture
def declared_matrix() -> dict:
    return production_gate.load_matrix(MATRIX)


def _feature(matrix: dict, feature_id: str) -> dict:
    for feature in matrix["features"]:
        if feature["id"] == feature_id:
            return feature
    raise KeyError(feature_id)


class TestVmMatrixAbsent:
    def test_missing_file_leaves_row_as_declared(self, tmp_path, declared_matrix):
        snapshot = copy.deepcopy(declared_matrix)
        before = _feature(snapshot, CLEAN_VM_FEATURE_ID)["status"]
        production_gate.apply_vm_matrix_promotion(snapshot, tmp_path / "missing.json")
        after = _feature(snapshot, CLEAN_VM_FEATURE_ID)["status"]
        assert after == before == "unverified"

    def test_none_path_leaves_row_as_declared(self, declared_matrix):
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(snapshot, None)
        assert _feature(snapshot, CLEAN_VM_FEATURE_ID)["status"] == "unverified"

    def test_missing_file_downgrades_a_declared_proven_row(self, declared_matrix):
        snapshot = copy.deepcopy(declared_matrix)
        _feature(snapshot, CLEAN_VM_FEATURE_ID)["status"] = "proven"
        production_gate.apply_vm_matrix_promotion(snapshot, None)
        feature = _feature(snapshot, CLEAN_VM_FEATURE_ID)
        assert feature["status"] == "unverified"
        assert "missing" in feature["blocker"]


class TestVmMatrixClean:
    def test_clean_matrix_promotes_row_to_proven(self, tmp_path, declared_matrix):
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text(json.dumps(_clean_matrix()), encoding="utf-8")
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(snapshot, matrix_path)
        feature = _feature(snapshot, CLEAN_VM_FEATURE_ID)
        assert feature["status"] == "proven"
        assert "blocker" not in feature

    def test_clean_matrix_does_not_mutate_other_rows(self, tmp_path, declared_matrix):
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text(json.dumps(_clean_matrix()), encoding="utf-8")
        before = {f["id"]: (f["status"], f.get("blocker")) for f in declared_matrix["features"] if f["id"] != CLEAN_VM_FEATURE_ID}
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(snapshot, matrix_path)
        after = {f["id"]: (f["status"], f.get("blocker")) for f in snapshot["features"] if f["id"] != CLEAN_VM_FEATURE_ID}
        assert before == after


class TestVmMatrixInvalid:
    def test_defender_red_demotes_row_to_partial(self, tmp_path, declared_matrix):
        payload = _clean_matrix()
        payload["vms"][1]["defender_scan_verdict"] = "found"
        payload["pass_count"] = 2
        payload["fail_count"] = 1
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text(json.dumps(payload), encoding="utf-8")
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(snapshot, matrix_path)
        feature = _feature(snapshot, CLEAN_VM_FEATURE_ID)
        assert feature["status"] == "partial"
        assert "W11-24H2" in feature["blocker"]  # an optional guest still blocks
        assert "found" in feature["blocker"]

    def test_authenticode_bad_demotes_to_partial(self, tmp_path, declared_matrix):
        payload = _clean_matrix()
        payload["vms"][0]["authenticode_status"] = "HashMismatch"
        payload["pass_count"] = 2
        payload["fail_count"] = 1
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text(json.dumps(payload), encoding="utf-8")
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(snapshot, matrix_path)
        feature = _feature(snapshot, CLEAN_VM_FEATURE_ID)
        assert feature["status"] == "partial"
        assert "Authenticode" in feature["blocker"]


class TestVmMatrixMalformed:
    def test_malformed_demotes_row_to_blocked(self, tmp_path, declared_matrix):
        payload = _clean_matrix()
        del payload["artifact_sha256"]
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text(json.dumps(payload), encoding="utf-8")
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(snapshot, matrix_path)
        feature = _feature(snapshot, CLEAN_VM_FEATURE_ID)
        assert feature["status"] == "blocked"
        assert "malformed" in feature["blocker"].lower()

    def test_unreadable_json_demotes_to_blocked(self, tmp_path, declared_matrix):
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text("{this is not valid JSON", encoding="utf-8")
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(snapshot, matrix_path)
        feature = _feature(snapshot, CLEAN_VM_FEATURE_ID)
        assert feature["status"] == "blocked"
        assert "read" in feature["blocker"].lower() or "json" in feature["blocker"].lower()


class TestEvaluateAfterPromotion:
    def test_proven_promotion_makes_clean_vm_row_not_a_blocker(self, tmp_path, declared_matrix):
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text(json.dumps(_clean_matrix()), encoding="utf-8")
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(snapshot, matrix_path)
        result = production_gate.evaluate(snapshot, "all")
        blocker_ids = {b["id"] for b in result["blockers"]}
        assert CLEAN_VM_FEATURE_ID not in blocker_ids

    def test_absent_promotion_leaves_clean_vm_row_as_blocker(self, declared_matrix):
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(snapshot, None)
        result = production_gate.evaluate(snapshot, "all")
        blocker_ids = {b["id"] for b in result["blockers"]}
        assert CLEAN_VM_FEATURE_ID in blocker_ids


class TestCustomRequiredList:
    def test_two_vm_subset_still_promotes(self, tmp_path, declared_matrix):
        payload = _clean_matrix()
        payload["vms"] = payload["vms"][:2]  # drop W11-25H2
        payload["pass_count"] = 2
        payload["fail_count"] = 0
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text(json.dumps(payload), encoding="utf-8")
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(
            snapshot,
            matrix_path,
            required_vms=("w10-22h2", "w11-24h2"),
        )
        assert _feature(snapshot, CLEAN_VM_FEATURE_ID)["status"] == "proven"

    def test_default_required_rejects_subset(self, tmp_path, declared_matrix):
        payload = _clean_matrix()
        payload["vms"] = payload["vms"][:1]  # W10-22H2 only: no Windows 11 guest
        payload["pass_count"] = 1
        payload["fail_count"] = 0
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text(json.dumps(payload), encoding="utf-8")
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(snapshot, matrix_path)
        feature = _feature(snapshot, CLEAN_VM_FEATURE_ID)
        assert feature["status"] == "partial"
        assert "w11-24h2|w11-25h2" in feature["blocker"].lower()

    def test_single_release_guest_promotes_by_default(self, tmp_path, declared_matrix):
        payload = _clean_matrix()
        payload["vms"] = [e for e in payload["vms"] if e["vm_name"] == "W11-25H2"]
        payload["pass_count"] = 1
        payload["fail_count"] = 0
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text(json.dumps(payload), encoding="utf-8")
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(snapshot, matrix_path)
        assert _feature(snapshot, CLEAN_VM_FEATURE_ID)["status"] == "proven"

    @pytest.mark.parametrize("name", ["W11-24H2", "W11-25H2"])
    def test_either_windows_11_guest_promotes_by_default(self, tmp_path, declared_matrix, name):
        payload = _clean_matrix()
        payload["vms"] = [e for e in payload["vms"] if e["vm_name"] == name]
        payload["pass_count"] = 1
        payload["fail_count"] = 0
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text(json.dumps(payload), encoding="utf-8")
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(snapshot, matrix_path)
        assert _feature(snapshot, CLEAN_VM_FEATURE_ID)["status"] == "proven"

    @pytest.mark.parametrize("required, ok", [
        (("w11-24h2|w11-25h2",), True),
        (("w11-25h2",), True),               # one specific guest is stricter
        (("w11-24h2", "w10-22h2"), True),
        (("w10-22h2",), False),
        (("w11-24h2|w11-25h2|w10-22h2",), False),   # looser than the release rule
    ])
    def test_v1_release_requirement_coverage(self, required, ok):
        assert all(production_gate._requirement_covered(req, required)
                   for req in production_gate.DEFAULT_RELEASE_VMS) is ok
        from scripts import vm_matrix_validate
        assert all(vm_matrix_validate.requirement_covered(req, required)
                   for req in production_gate.DEFAULT_RELEASE_VMS) is ok

    def test_release_vm_list_matches_the_validator(self):
        from scripts import vm_matrix_validate
        assert production_gate.DEFAULT_RELEASE_VMS == tuple(
            vm_matrix_validate.DEFAULT_REQUIRED.split(","))


class TestVmMatrixBinding:
    """Round 2: the gate rejects a matrix captured for another stub, another
    artifact, or a source tree that has since changed."""

    def _write(self, tmp_path) -> Path:
        path = tmp_path / "vm_matrix.json"
        path.write_text(json.dumps(_clean_matrix()), encoding="utf-8")
        return path

    def test_matching_bindings_promote(self, tmp_path, declared_matrix):
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(
            snapshot, self._write(tmp_path), expected_stub_sha256=STUB_HASH,
            expected_artifact_sha256=SAMPLE_HASH, source_commit_check=lambda c: "")
        assert _feature(snapshot, CLEAN_VM_FEATURE_ID)["status"] == "proven"

    def test_other_stub_demotes_to_partial(self, tmp_path, declared_matrix):
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(
            snapshot, self._write(tmp_path), expected_stub_sha256="f" * 64)
        feature = _feature(snapshot, CLEAN_VM_FEATURE_ID)
        assert feature["status"] == "partial"
        assert "stub being judged" in feature["blocker"]

    def test_other_artifact_demotes_to_partial(self, tmp_path, declared_matrix):
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(
            snapshot, self._write(tmp_path), expected_artifact_sha256="f" * 64)
        assert "release artifact" in _feature(snapshot, CLEAN_VM_FEATURE_ID)["blocker"]

    def test_changed_source_demotes_to_partial(self, tmp_path, declared_matrix):
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(
            snapshot, self._write(tmp_path),
            source_commit_check=lambda commit: f"source tree changed since {commit[:12]}")
        feature = _feature(snapshot, CLEAN_VM_FEATURE_ID)
        assert feature["status"] == "partial"
        assert "source tree changed" in feature["blocker"]

    def test_commit_check_against_this_repository(self):
        import subprocess
        head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip()
        root_commit = subprocess.run(
            ["git", "-C", str(ROOT), "rev-list", "--max-parents=0", "HEAD"],
            capture_output=True, text=True, check=True).stdout.split()[0]
        count = subprocess.run(
            ["git", "-C", str(ROOT), "rev-list", "--count", "HEAD"],
            capture_output=True, text=True, check=True).stdout.strip()
        if int(count) < 2:
            pytest.skip("single-commit export: no older commit exists to compare")
        # Commits are compared, not the working tree (promotion separately
        # requires a clean tree and the corpus evidence records dirtiness).
        assert production_gate.vm_matrix_commit_problem(head) == ""
        assert "source tree changed" in production_gate.vm_matrix_commit_problem(root_commit)
        assert "not an ancestor" in production_gate.vm_matrix_commit_problem("0" * 40)

    def test_cli_accepts_unsigned_vm_evidence_only_for_v1(self, tmp_path, capsys, monkeypatch):
        stub = tmp_path / "stub.dll"
        stub.write_bytes(b"native stub")
        artifact = tmp_path / "app.packed.exe"
        artifact.write_bytes(b"test artifact")
        dll = tmp_path / "sample_dll.dll"
        dll.write_bytes(b"DLL test artifact")
        host_sha = hashlib.sha256(b"static_host.exe").hexdigest()
        monkeypatch.setattr(production_gate, "vm_matrix_commit_problem", lambda commit: "")
        monkeypatch.setattr(production_gate, "release_artifact_stub_problem", lambda a, s: "")
        monkeypatch.setattr(production_gate, "_pe_is_dll", lambda data: data.startswith(b"DLL"))
        monkeypatch.setattr(production_gate.report, "validate_packed_bytes",
                            lambda data, **kwargs: production_gate.report.ValidationResult(True))
        stub_sha = hashlib.sha256(stub.read_bytes()).hexdigest()

        def unsigned_matrix(target: Path, kind: str) -> dict:
            matrix = _clean_matrix()
            matrix["stub_sha256"] = stub_sha
            matrix["artifact_sha256"] = hashlib.sha256(target.read_bytes()).hexdigest()
            matrix["artifact_kind"] = kind
            extra = {}
            if kind == "dll":
                matrix.update(dll_name="sample_dll.dll", host_sha256=host_sha)
                extra = dict(dll_name="sample_dll.dll", host_sha256=host_sha,
                             guest_host_sha256=host_sha)
            for entry in matrix["vms"]:
                entry.update(stub_sha256=stub_sha, artifact_sha256=matrix["artifact_sha256"],
                             guest_artifact_sha256=matrix["artifact_sha256"],
                             artifact_kind=kind, authenticode_status="NotSigned",
                             authenticode_signer="", authenticode_timestamp_valid=False,
                             **extra)
            return matrix

        exe_matrix = unsigned_matrix(artifact, "exe")
        dll_matrix = unsigned_matrix(dll, "dll")
        path = tmp_path / "vm_matrix.json"
        dll_path = tmp_path / "vm_matrix_dll.json"
        path.write_text(json.dumps(exe_matrix), encoding="utf-8")
        dll_path.write_text(json.dumps(dll_matrix), encoding="utf-8")
        base = ["--format", "json", "--vm-matrix", str(path), "--dll-vm-matrix", str(dll_path),
                "--candidate-stub", str(stub), "--release-artifact", str(artifact)]
        args = [*base, "--release-dll-artifact", str(dll)]

        def vm_blockers(scope, argv=None):
            assert production_gate.main(["--scope", scope, *(argv or args)]) == 1
            payload = json.loads(capsys.readouterr().out)
            return [row["blocker"] for row in payload["blockers"]
                    if row["id"] == CLEAN_VM_FEATURE_ID]

        assert not vm_blockers("v1")
        assert "NotSigned" in vm_blockers("all", base)[0]
        # v1 qualifies both kinds: the DLL artifact and its matrix are required.
        assert "--release-dll-artifact" in vm_blockers("v1", base)[0]
        dll_path.unlink()
        assert "DLL clean-VM matrix evidence is missing" in vm_blockers("v1")[0]
        dll_path.write_text(json.dumps(exe_matrix), encoding="utf-8")
        assert "DLL clean-VM matrix did not pass" in vm_blockers("v1")[0]
        dll_path.write_text(json.dumps(dll_matrix), encoding="utf-8")
        # The EXE matrix is checked as an EXE matrix.
        path.write_text(json.dumps(dll_matrix), encoding="utf-8")
        assert "matrix qualifies a packed DLL" in vm_blockers("v1")[0]
        path.write_text(json.dumps(exe_matrix), encoding="utf-8")

        del exe_matrix["vms"][0]["guest_artifact_sha256"]
        path.write_text(json.dumps(exe_matrix), encoding="utf-8")
        assert "missing guest artifact SHA-256" in vm_blockers("v1")[0]
        exe_matrix["vms"][0]["guest_artifact_sha256"] = exe_matrix["artifact_sha256"]
        path.write_text(json.dumps(exe_matrix), encoding="utf-8")
        artifact.write_bytes(b"replacement artifact")
        assert "not the release artifact" in vm_blockers("v1")[0]
        artifact.write_bytes(b"test artifact")
        dll.write_bytes(b"DLL replacement")
        assert "DLL clean-VM matrix" in vm_blockers("v1")[0]
        assert "not the release artifact" in vm_blockers("v1")[0]

    def test_v1_cli_refuses_artifacts_of_the_wrong_kind(self, tmp_path, capsys, monkeypatch):
        stub = tmp_path / "stub.dll"
        stub.write_bytes(b"native stub")
        exe = tmp_path / "app.packed.exe"
        exe.write_bytes(b"test artifact")
        monkeypatch.setattr(production_gate, "vm_matrix_commit_problem", lambda commit: "")
        monkeypatch.setattr(production_gate, "release_artifact_stub_problem", lambda a, s: "")
        monkeypatch.setattr(production_gate.report, "validate_packed_bytes",
                            lambda data, **kwargs: production_gate.report.ValidationResult(True))
        monkeypatch.setattr(production_gate, "_pe_is_dll", lambda data: False)
        argv = ["--scope", "v1", "--format", "json", "--candidate-stub", str(stub),
                "--release-artifact", str(exe), "--release-dll-artifact", str(exe)]
        assert production_gate.main(argv) == 2
        assert "--release-dll-artifact must be a packed x64 DLL" in \
            json.loads(capsys.readouterr().out)["error"]
        assert production_gate.main(["--scope", "exe", "--format", "json",
                                     "--release-dll-artifact", str(exe)]) == 2
        assert "is for --scope v1" in json.loads(capsys.readouterr().out)["error"]

    def test_v1_cli_cannot_reduce_required_vm_coverage(self, capsys):
        assert production_gate.main([
            "--scope", "v1", "--format", "json", "--vm-matrix-required", "w10-22h2",
        ]) == 2
        assert "requires all release VMs" in json.loads(capsys.readouterr().out)["error"]

    @pytest.mark.parametrize("scope", ["exe", "all"])
    def test_no_scope_can_reduce_required_vm_coverage(self, capsys, scope):
        assert production_gate.main([
            "--scope", scope, "--format", "json", "--vm-matrix-required", "w10-22h2",
        ]) == 2
        assert "requires all release VMs" in json.loads(capsys.readouterr().out)["error"]

    def test_cli_binds_to_the_tracked_prebuilt(self, tmp_path, capsys):
        path = self._write(tmp_path)
        code = production_gate.main(["--scope", "all", "--format", "json",
                                     "--vm-matrix", str(path)])
        payload = json.loads(capsys.readouterr().out)
        assert code == 1
        row = [b for b in payload["blockers"] if b["id"] == CLEAN_VM_FEATURE_ID][0]
        assert row["status"] == "partial"
        assert "stub being judged" in row["blocker"]
