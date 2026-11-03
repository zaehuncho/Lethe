"""Contract for ``production_gate.apply_vm_matrix_promotion``.

The clean-VM evidence pipeline is a dynamic promotion channel for
``release.clean_vm_matrix``: when a valid aggregated matrix exists the row
moves to ``proven``; when the matrix exists but fails release criteria the
row moves to ``partial`` with a diagnostic; when the matrix is absent the
row keeps its declared status.
"""
from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tools import production_gate


ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "docs" / "production_compatibility.json"
CLEAN_VM_FEATURE_ID = production_gate.CLEAN_VM_FEATURE_ID


SAMPLE_HASH = "a" * 64
REQUIRED_NAMES = ("W10-22H2", "W11-23H2", "W11-24H2")
WINDOWS_BUILDS = {
    "W10-22H2": "10.0.19045",
    "W11-23H2": "10.0.22631",
    "W11-24H2": "10.0.26200",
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
        assert "W11-23H2" in feature["blocker"]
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
        payload["vms"] = payload["vms"][:2]  # drop W11-24H2
        payload["pass_count"] = 2
        payload["fail_count"] = 0
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text(json.dumps(payload), encoding="utf-8")
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(
            snapshot,
            matrix_path,
            required_vms=("w10-22h2", "w11-23h2"),
        )
        assert _feature(snapshot, CLEAN_VM_FEATURE_ID)["status"] == "proven"

    def test_default_required_rejects_subset(self, tmp_path, declared_matrix):
        payload = _clean_matrix()
        payload["vms"] = payload["vms"][:2]
        payload["pass_count"] = 2
        payload["fail_count"] = 0
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text(json.dumps(payload), encoding="utf-8")
        snapshot = copy.deepcopy(declared_matrix)
        production_gate.apply_vm_matrix_promotion(snapshot, matrix_path)
        feature = _feature(snapshot, CLEAN_VM_FEATURE_ID)
        assert feature["status"] == "partial"
        assert "w11-24h2" in feature["blocker"].lower()
