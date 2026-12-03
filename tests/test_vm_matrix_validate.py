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

import importlib.util
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from scripts import vm_matrix_aggregate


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
STUB_HASH = "b" * 64
SOURCE_COMMIT = "c" * 40
REQUIRED_NAMES = ("W10-22H2", "W11-23H2", "W11-24H2")
WINDOWS_BUILDS = {
    "W10-22H2": "10.0.19045",
    "W11-23H2": "10.0.22631",
    "W11-24H2": "10.0.26100",
}


def _clean_entry(name: str, *, artifact_hash: str = SAMPLE_HASH, now: datetime | None = None) -> dict:
    now = now or _now_utc()
    sig_date = now - timedelta(hours=6)
    return {
        "schema": 1,
        "vm_name": name,
        "vm_snapshot": "baseline-2026-11-03",
        "artifact_sha256": artifact_hash,
        "stub_sha256": STUB_HASH,
        "source_commit": SOURCE_COMMIT,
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
        "stub_sha256": STUB_HASH,
        "source_commit": SOURCE_COMMIT,
        "aggregated_at": _iso(now or _now_utc()),
        "vms": entries,
        "pass_count": 3,
        "fail_count": 0,
    }


def _set_signature_age(entry: dict, hours: int) -> None:
    captured = datetime.fromisoformat(
        entry["evidence_captured_at"].replace("Z", "+00:00"))
    entry["defender_signature_date"] = _iso(captured - timedelta(hours=hours))
    entry["defender_signature_age_hours"] = hours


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


def test_v1_unsigned_entries_aggregate_and_validate(tmp_path, validate_module):
    for name in REQUIRED_NAMES:
        entry = _clean_entry(name)
        entry.update(authenticode_status="NotSigned", authenticode_signer="",
                     authenticode_timestamp_valid=False)
        (tmp_path / f"{name}.json").write_text(json.dumps(entry), encoding="utf-8")

    matrix_path = tmp_path / "vm_matrix.json"
    assert vm_matrix_aggregate.main([
        "--allow-unsigned", "--inputs", str(tmp_path), "--output", str(matrix_path),
    ]) == 0
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    assert (matrix["pass_count"], matrix["fail_count"]) == (3, 0)
    args = ["--matrix", str(matrix_path)]
    assert validate_module.main([*args, "--allow-unsigned"]) == 0
    assert validate_module.main(args) == 1


@pytest.mark.parametrize(("change", "message"), [
    ({"authenticode_status": "HashMismatch"}, "HashMismatch"),
    ({"authenticode_status": "UnknownError"}, "UnknownError"),
    ({"authenticode_signer": "unexpected signer"}, "contains signer"),
    ({"authenticode_timestamp_valid": True}, "timestamp evidence"),
    ({"defender_scan_verdict": "found"}, "Defender verdict"),
    ({"launch_exit_code": 1}, "launch exit code"),
])
def test_v1_unsigned_policy_retains_other_checks(validate_module, change, message):
    matrix = _clean_matrix()
    matrix["vms"][0].update(authenticode_status="NotSigned", authenticode_signer="",
                            authenticode_timestamp_valid=False)
    matrix["vms"][0].update(change)
    matrix.update(pass_count=2, fail_count=1)
    with pytest.raises(validate_module.MatrixInvalid, match=message):
        validate_module.validate(matrix, required_vms=REQUIRED_NAMES,
                                 max_sig_age_hours=48, allow_unsigned=True)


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
        _set_signature_age(matrix["vms"][2], 72)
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
        _set_signature_age(matrix["vms"][2], 72)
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


class TestBindingAndFreshness:
    """The matrix names one stub and one source commit, is fresh, and its VM
    names match the reported Windows family (round-2 release tooling)."""

    def _validate(self, module, matrix, **kwargs):
        module.validate(matrix, required_vms=("w10-22h2", "w11-23h2", "w11-24h2"),
                        max_sig_age_hours=48, **kwargs)

    def test_bound_matrix_passes_with_matching_expectations(self, validate_module):
        self._validate(validate_module, _clean_matrix(),
                       expected_stub_sha256=STUB_HASH,
                       expected_artifact_sha256=SAMPLE_HASH)

    def test_guest_hash_binds_each_vm_to_the_host_artifact(self, validate_module):
        matrix = _clean_matrix()
        for entry in matrix["vms"]:
            entry["guest_artifact_sha256"] = SAMPLE_HASH
        self._validate(validate_module, matrix, require_guest_hash=True)

        matrix["vms"][1]["guest_artifact_sha256"] = "d" * 64
        with pytest.raises(validate_module.MatrixInvalid, match="guest artifact SHA-256 differs"):
            self._validate(validate_module, matrix, require_guest_hash=True)

    @pytest.mark.parametrize(("index", "wrong_build", "expected"), [
        (1, "10.0.26100.1", "10.0.22631"),
        (2, "10.0.26200.1", "10.0.26100"),
    ])
    def test_release_labels_require_the_exact_base_build(
        self, validate_module, index, wrong_build, expected,
    ):
        matrix = _clean_matrix()
        matrix["vms"][index]["windows_version"] += ".1"
        self._validate(validate_module, matrix)
        matrix["vms"][index]["windows_version"] = wrong_build
        with pytest.raises(validate_module.MatrixInvalid, match=rf"expected {expected}"):
            self._validate(validate_module, matrix)

    def test_matrix_for_another_stub_is_rejected(self, validate_module):
        with pytest.raises(validate_module.MatrixInvalid, match="not the stub being judged"):
            self._validate(validate_module, _clean_matrix(),
                           expected_stub_sha256="d" * 64)

    def test_matrix_for_another_artifact_is_rejected(self, validate_module):
        with pytest.raises(validate_module.MatrixInvalid, match="not the release artifact"):
            self._validate(validate_module, _clean_matrix(),
                           expected_artifact_sha256="e" * 64)

    @pytest.mark.parametrize("field,value", [("stub_sha256", "d" * 64),
                                             ("source_commit", "d" * 40)])
    def test_mixed_stub_or_commit_across_vms_fails(self, validate_module, field, value):
        matrix = _clean_matrix()
        matrix["vms"][2][field] = value
        with pytest.raises(validate_module.MatrixInvalid, match=f"{field} differs"):
            self._validate(validate_module, matrix)

    def test_stale_evidence_fails(self, validate_module):
        matrix = _clean_matrix(now=_now_utc() - timedelta(days=20))
        with pytest.raises(validate_module.MatrixInvalid, match="old"):
            self._validate(validate_module, matrix)

    def test_stale_limit_is_configurable(self, validate_module):
        matrix = _clean_matrix(now=_now_utc() - timedelta(days=20))
        self._validate(validate_module, matrix, max_evidence_age_hours=24 * 30)

    def test_future_evidence_fails(self, validate_module):
        matrix = _clean_matrix(now=_now_utc() + timedelta(hours=5))
        with pytest.raises(validate_module.MatrixInvalid, match="future"):
            self._validate(validate_module, matrix)

    def test_windows_family_must_match_vm_name(self, validate_module):
        matrix = _clean_matrix()
        matrix["vms"][0]["windows_version"] = "10.0.26100"      # W10 VM running W11
        with pytest.raises(validate_module.MatrixInvalid, match="not Windows 10"):
            self._validate(validate_module, matrix)

    def test_case_insensitive_duplicate_vm_names_fail(self, validate_module):
        matrix = _clean_matrix()
        duplicate = dict(matrix["vms"][0])
        duplicate["vm_name"] = matrix["vms"][0]["vm_name"].swapcase()
        matrix["vms"].append(duplicate)
        with pytest.raises(validate_module.MatrixInvalid, match="duplicate VM evidence"):
            self._validate(validate_module, matrix)

    def test_signature_age_must_agree_with_guest_timestamps(self, validate_module):
        matrix = _clean_matrix()
        matrix["vms"][0]["defender_signature_age_hours"] = 0
        with pytest.raises(validate_module.MatrixInvalid, match="disagrees with the timestamps"):
            self._validate(validate_module, matrix)

    def test_signature_ceiling_uses_timestamp_derived_age(self, validate_module):
        matrix = _clean_matrix()
        entry = matrix["vms"][0]
        captured = datetime.fromisoformat(
            entry["evidence_captured_at"].replace("Z", "+00:00"))
        entry["defender_signature_date"] = _iso(captured - timedelta(hours=72))
        entry["defender_signature_age_hours"] = 72
        matrix["pass_count"] = 2
        matrix["fail_count"] = 1
        with pytest.raises(validate_module.MatrixInvalid, match="72h exceeds ceiling 48h"):
            self._validate(validate_module, matrix)

    @pytest.mark.parametrize("field,value", [
        ("launch_exit_code", True),
        ("launch_duration_ms", False),
        ("defender_signature_age_hours", True),
        ("vm_snapshot", ""),
        ("defender_scan_output", None),
        ("launch_crash_dump_path", 7),
    ])
    def test_weakly_typed_per_vm_fields_are_malformed(self, validate_module, field, value):
        matrix = _clean_matrix()
        matrix["vms"][0][field] = value
        with pytest.raises(validate_module.MatrixMalformed, match=field):
            self._validate(validate_module, matrix)

    @pytest.mark.parametrize("field,value", [("stub_sha256", "XYZ"),
                                             ("source_commit", "abc123")])
    def test_malformed_binding_fields(self, validate_module, field, value):
        matrix = _clean_matrix()
        matrix[field] = value
        with pytest.raises(validate_module.MatrixMalformed, match=field):
            self._validate(validate_module, matrix)


def _write_entry(tmp_path: Path, entry: dict, name: str) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(entry), encoding="utf-8")
    return path


def test_aggregate_rejects_case_insensitive_duplicate_vm_names(tmp_path):
    first = _clean_entry("W10-22H2")
    second = _clean_entry("W10-22H2")
    second["vm_name"] = "w10-22h2"
    paths = [
        _write_entry(tmp_path, first, "first.json"),
        _write_entry(tmp_path, second, "second.json"),
    ]
    with pytest.raises(vm_matrix_aggregate.AggregationError, match="duplicate vm_name"):
        vm_matrix_aggregate.aggregate(paths)


def test_aggregate_validates_per_vm_field_types_before_comparing(tmp_path):
    entry = _clean_entry("W10-22H2")
    entry["artifact_sha256"] = None
    path = _write_entry(tmp_path, entry, "bad.json")
    with pytest.raises(vm_matrix_aggregate.AggregationError, match="artifact_sha256"):
        vm_matrix_aggregate.aggregate([path])
