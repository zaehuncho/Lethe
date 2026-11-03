"""Unit tests for ``scripts/vm_matrix_validate.py``.

The harness builds synthetic ``vm_matrix.json`` fixtures in a temp dir and
calls ``vm_matrix_validate.validate`` directly. Each case corresponds to a
release-gate claim: a clean three-VM matrix passes; any single criterion
violation fails with a diff line that names the VM and the failing check.

The matrix contract itself is documented at
``scripts/vm_matrix_schema.json`` and consumed by
``tools/production_gate.py`` (``release.clean_vm_matrix`` row).
"""
from __future__ import annotations

import copy
import importlib.util
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
VALIDATE_SCRIPT = ROOT / "scripts" / "vm_matrix_validate.py"


@pytest.fixture(scope="module")
def validate_module():
    spec = importlib.util.spec_from_file_location("vm_matrix_validate", VALIDATE_SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _iso(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


SAMPLE_HASH = "a" * 64
REQUIRED_NAMES = ("W10-22H2", "W11-23H2", "W11-24H2")
WINDOWS_BUILDS = {
    "W10-22H2": "10.0.19045",
    "W11-23H2": "10.0.22631",
    "W11-24H2": "10.0.26200",
}


def _clean_entry(name: str, *, artifact_hash: str = SAMPLE_HASH, now: datetime | None = None) -> dict:
    now = now or _now_utc()
    sig_date = now - timedelta(hours=6)
    return {
        "schema": 1,
        "vm_name": name,
        "vm_snapshot": "baseline-2026-11-03",
        "artifact_sha256": artifact_hash,
        "windows_version": WINDOWS_BUILDS[name],
        "defender_signature_date": _iso(sig_date),
        "defender_signature_age_hours": 6,
        "defender_scan_verdict": "clean",
        "defender_scan_output": "Scan finished. No threats detected.",
        "authenticode_status": "Valid",
        "authenticode_signer": "CN=Example Signing Authority, O=Example Corp",
        "authenticode_timestamp_valid": True,
        "launch_exit_code": 0,
        "launch_crash_dump_path": None,
        "launch_duration_ms": 842,
        "evidence_captured_at": _iso(now),
    }


def _clean_matrix(artifact_hash: str = SAMPLE_HASH, now: datetime | None = None) -> dict:
    entries = [_clean_entry(name, artifact_hash=artifact_hash, now=now) for name in REQUIRED_NAMES]
    return {
        "schema": 1,
        "artifact_sha256": artifact_hash,
        "aggregated_at": _iso(now or _now_utc()),
        "vms": entries,
        "pass_count": 3,
        "fail_count": 0,
    }


def _recount(matrix: dict, *, max_sig_age_hours: int = 48) -> dict:
    passes = 0
    for entry in matrix["vms"]:
        if (
            entry["defender_scan_verdict"] == "clean"
            and entry["authenticode_status"] == "Valid"
            and entry["authenticode_timestamp_valid"] is True
            and entry["launch_exit_code"] == 0
            and 0 <= entry["defender_signature_age_hours"] <= max_sig_age_hours
        ):
            passes += 1
    matrix["pass_count"] = passes
    matrix["fail_count"] = len(matrix["vms"]) - passes
    return matrix


class TestCleanMatrixPasses:
    def test_three_clean_vms_pass(self, validate_module):
        matrix = _clean_matrix()
        validate_module.validate(
            matrix,
            required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
            max_sig_age_hours=48,
        )  # must not raise


class TestMissingVmFails:
    def test_missing_version_surfaces_name(self, validate_module):
        matrix = _clean_matrix()
        matrix["vms"] = [e for e in matrix["vms"] if e["vm_name"] != "W11-24H2"]
        matrix = _recount(matrix)
        with pytest.raises(validate_module.MatrixInvalid) as exc:
            validate_module.validate(
                matrix,
                required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
                max_sig_age_hours=48,
            )
        assert any("w11-24h2" in msg.lower() for msg in exc.value.failures)
        assert any("missing" in msg.lower() for msg in exc.value.failures)


class TestDefenderRedFails:
    def test_defender_found_fails_with_vm_name(self, validate_module):
        matrix = _clean_matrix()
        matrix["vms"][1]["defender_scan_verdict"] = "found"
        matrix["vms"][1]["defender_scan_output"] = "Threat found: Trojan:Example"
        matrix = _recount(matrix)
        with pytest.raises(validate_module.MatrixInvalid) as exc:
            validate_module.validate(
                matrix,
                required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
                max_sig_age_hours=48,
            )
        assert any("W11-23H2" in msg and "found" in msg for msg in exc.value.failures)

    def test_defender_error_also_fails(self, validate_module):
        matrix = _clean_matrix()
        matrix["vms"][0]["defender_scan_verdict"] = "error"
        matrix = _recount(matrix)
        with pytest.raises(validate_module.MatrixInvalid):
            validate_module.validate(
                matrix,
                required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
                max_sig_age_hours=48,
            )


class TestAuthenticodeInvalidFails:
    @pytest.mark.parametrize("bad_status", ["HashMismatch", "NotSigned", "UnknownError"])
    def test_non_valid_status_fails(self, validate_module, bad_status):
        matrix = _clean_matrix()
        matrix["vms"][2]["authenticode_status"] = bad_status
        if bad_status == "NotSigned":
            matrix["vms"][2]["authenticode_signer"] = ""
            matrix["vms"][2]["authenticode_timestamp_valid"] = False
        matrix = _recount(matrix)
        with pytest.raises(validate_module.MatrixInvalid) as exc:
            validate_module.validate(
                matrix,
                required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
                max_sig_age_hours=48,
            )
        assert any("Authenticode" in msg for msg in exc.value.failures)

    def test_timestamp_invalid_fails(self, validate_module):
        matrix = _clean_matrix()
        matrix["vms"][0]["authenticode_timestamp_valid"] = False
        matrix = _recount(matrix)
        with pytest.raises(validate_module.MatrixInvalid) as exc:
            validate_module.validate(
                matrix,
                required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
                max_sig_age_hours=48,
            )
        assert any("timestamp" in msg.lower() for msg in exc.value.failures)


class TestArtifactHashMismatchFails:
    def test_vm_level_hash_mismatch(self, validate_module):
        matrix = _clean_matrix()
        other_hash = "b" * 64
        matrix["vms"][1]["artifact_sha256"] = other_hash
        matrix = _recount(matrix)
        with pytest.raises(validate_module.MatrixInvalid) as exc:
            validate_module.validate(
                matrix,
                required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
                max_sig_age_hours=48,
            )
        assert any("mismatch" in msg.lower() for msg in exc.value.failures)


class TestSignatureTooOldFails:
    def test_signature_above_ceiling_fails(self, validate_module):
        matrix = _clean_matrix()
        matrix["vms"][2]["defender_signature_age_hours"] = 72
        matrix = _recount(matrix, max_sig_age_hours=48)
        with pytest.raises(validate_module.MatrixInvalid) as exc:
            validate_module.validate(
                matrix,
                required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
                max_sig_age_hours=48,
            )
        assert any("72h" in msg or "48h" in msg for msg in exc.value.failures)

    def test_configurable_ceiling_accepts_wider_window(self, validate_module):
        matrix = _clean_matrix()
        matrix["vms"][2]["defender_signature_age_hours"] = 72
        matrix = _recount(matrix, max_sig_age_hours=168)
        validate_module.validate(
            matrix,
            required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
            max_sig_age_hours=168,
        )


class TestLaunchNonZeroFails:
    def test_crash_exit_code_fails(self, validate_module):
        matrix = _clean_matrix()
        matrix["vms"][0]["launch_exit_code"] = -1073741819  # 0xC0000005 access violation
        matrix["vms"][0]["launch_crash_dump_path"] = "C:\\Users\\Example\\AppData\\Local\\CrashDumps\\MyApp.exe.1234.dmp"
        matrix = _recount(matrix)
        with pytest.raises(validate_module.MatrixInvalid) as exc:
            validate_module.validate(
                matrix,
                required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
                max_sig_age_hours=48,
            )
        assert any("exit code" in msg for msg in exc.value.failures)


class TestMalformedInput:
    """Structural violations raise MatrixMalformed (exit 3, distinct from InvalidRelease)."""

    def test_top_level_missing_field(self, validate_module):
        matrix = _clean_matrix()
        del matrix["artifact_sha256"]
        with pytest.raises(validate_module.MatrixMalformed):
            validate_module.validate(
                matrix,
                required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
                max_sig_age_hours=48,
            )

    def test_per_vm_bad_vm_name_pattern(self, validate_module):
        matrix = _clean_matrix()
        matrix["vms"][0]["vm_name"] = "has spaces"
        with pytest.raises(validate_module.MatrixMalformed):
            validate_module.validate(
                matrix,
                required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
                max_sig_age_hours=48,
            )

    def test_per_vm_bad_sha256(self, validate_module):
        matrix = _clean_matrix()
        matrix["vms"][0]["artifact_sha256"] = "NOT_HEX"
        with pytest.raises(validate_module.MatrixMalformed):
            validate_module.validate(
                matrix,
                required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
                max_sig_age_hours=48,
            )

    def test_schema_version_mismatch(self, validate_module):
        matrix = _clean_matrix()
        matrix["schema"] = 2
        with pytest.raises(validate_module.MatrixMalformed):
            validate_module.validate(
                matrix,
                required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
                max_sig_age_hours=48,
            )


class TestPassFailCountsReconciled:
    def test_declared_counts_disagree_with_observations(self, validate_module):
        matrix = _clean_matrix()
        matrix["pass_count"] = 2  # lie: pretend one failed
        matrix["fail_count"] = 1
        with pytest.raises(validate_module.MatrixInvalid) as exc:
            validate_module.validate(
                matrix,
                required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
                max_sig_age_hours=48,
            )
        assert any("counts" in msg.lower() or "drift" in msg.lower() for msg in exc.value.failures)


class TestCliEntryPoint:
    """Exercise the CLI boundary: exit codes 0 / 1 / 2 / 3 are wired."""

    def test_missing_file_returns_two(self, validate_module, tmp_path):
        bogus = tmp_path / "does-not-exist.json"
        rc = validate_module.main([
            "--matrix", str(bogus),
            "--format", "json",
        ])
        assert rc == 2

    def test_clean_matrix_returns_zero(self, validate_module, tmp_path):
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text(json.dumps(_clean_matrix()), encoding="utf-8")
        rc = validate_module.main([
            "--matrix", str(matrix_path),
            "--required", "w10-22h2,w11-23h2,w11-24h2",
            "--format", "json",
        ])
        assert rc == 0

    def test_defender_red_returns_one(self, validate_module, tmp_path, capsys):
        matrix = _clean_matrix()
        matrix["vms"][1]["defender_scan_verdict"] = "found"
        matrix = _recount(matrix)
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text(json.dumps(matrix), encoding="utf-8")
        rc = validate_module.main([
            "--matrix", str(matrix_path),
            "--required", "w10-22h2,w11-23h2,w11-24h2",
            "--format", "text",
        ])
        assert rc == 1

    def test_malformed_returns_three(self, validate_module, tmp_path):
        matrix = _clean_matrix()
        del matrix["artifact_sha256"]
        matrix_path = tmp_path / "vm_matrix.json"
        matrix_path.write_text(json.dumps(matrix), encoding="utf-8")
        rc = validate_module.main([
            "--matrix", str(matrix_path),
            "--format", "json",
        ])
        assert rc == 3
