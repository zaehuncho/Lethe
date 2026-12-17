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
# The release guest (W11-25H2) plus two optional guests.
REQUIRED_NAMES = ("W10-22H2", "W11-24H2", "W11-25H2")
WINDOWS_BUILDS = {
    "W10-22H2": "10.0.19045",
    "W11-24H2": "10.0.26100",
    "W11-25H2": "10.0.26200",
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
        assert any("W11-24H2" in msg and "found" in msg for msg in exc.value.failures)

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
            "--required", "w10-22h2,w11-24h2,w11-25h2",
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
            "--required", "w10-22h2,w11-24h2,w11-25h2",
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
        module.validate(matrix, required_vms=("w10-22h2", "w11-24h2", "w11-25h2"),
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
        (1, "10.0.26200.1", "10.0.26100"),
        (2, "10.0.26100.1", "10.0.26200"),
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


class TestSingleReleaseGuest:
    """The release gate needs one clean Windows 11 guest, W11-24H2 or W11-25H2.
    Other guests are optional, but a guest that is present still has to pass."""

    def _single(self, name="W11-25H2"):
        entry = _clean_entry(name)
        return {
            "schema": 1,
            "artifact_sha256": SAMPLE_HASH,
            "stub_sha256": STUB_HASH,
            "source_commit": SOURCE_COMMIT,
            "aggregated_at": _iso(_now_utc()),
            "vms": [entry],
            "pass_count": 1,
            "fail_count": 0,
        }

    def _default_required(self, module):
        return tuple(module.DEFAULT_REQUIRED.split(","))

    def test_default_requires_one_current_windows_11_guest(self, validate_module):
        assert self._default_required(validate_module) == ("w11-24h2|w11-25h2",)

    @pytest.mark.parametrize("name", ["W11-24H2", "W11-25H2"])
    def test_either_guest_passes_the_default(self, validate_module, tmp_path, name):
        validate_module.validate(self._single(name),
                                 required_vms=self._default_required(validate_module),
                                 max_sig_age_hours=48)
        path = tmp_path / "vm_matrix.json"
        path.write_text(json.dumps(self._single(name)), encoding="utf-8")
        assert validate_module.main(["--matrix", str(path), "--format", "json"]) == 0

    def test_an_older_guest_alone_does_not_satisfy_the_default(self, validate_module):
        with pytest.raises(validate_module.MatrixInvalid, match="missing required VM"):
            validate_module.validate(self._single("W10-22H2"),
                                     required_vms=self._default_required(validate_module),
                                     max_sig_age_hours=48)

    def test_an_explicit_25h2_requirement_rejects_a_24h2_guest(self, validate_module):
        with pytest.raises(validate_module.MatrixInvalid, match="missing required VM"):
            validate_module.validate(self._single("W11-24H2"), required_vms=("w11-25h2",),
                                     max_sig_age_hours=48)

    def test_24h2_label_requires_build_26100(self, validate_module):
        matrix = self._single("W11-24H2")
        matrix["vms"][0]["windows_version"] = "10.0.26200.1"
        with pytest.raises(validate_module.MatrixInvalid, match=r"expected 10\.0\.26100"):
            validate_module.validate(matrix, required_vms=self._default_required(validate_module),
                                     max_sig_age_hours=48)

    def test_25h2_label_requires_build_26200(self, validate_module):
        matrix = self._single()
        matrix["vms"][0]["windows_version"] = "10.0.26100.4061"
        with pytest.raises(validate_module.MatrixInvalid, match=r"expected 10\.0\.26200"):
            validate_module.validate(matrix, required_vms=self._default_required(validate_module),
                                     max_sig_age_hours=48)

    def test_a_failing_optional_guest_still_blocks(self, validate_module):
        matrix = _clean_matrix()
        matrix["vms"][0]["defender_scan_verdict"] = "found"   # optional W10 guest
        matrix = _recount(matrix)
        with pytest.raises(validate_module.MatrixInvalid) as exc:
            validate_module.validate(matrix, required_vms=self._default_required(validate_module),
                                     max_sig_age_hours=48)
        assert any("W10-22H2" in msg and "found" in msg for msg in exc.value.failures)


def test_aggregate_names_a_stopped_defender_as_the_cause(tmp_path):
    entry = _clean_entry("W11-25H2")
    entry["defender_scan_verdict"] = "error"
    entry["defender_scan_output"] = "Defender is not running in this guest; no scan was performed.\n\n"
    entry["defender_signature_date"] = ""
    entry["defender_signature_age_hours"] = -1
    path = _write_entry(tmp_path, entry, "w11.json")
    with pytest.raises(vm_matrix_aggregate.AggregationError,
                       match="Defender scan failed in the guest: Defender is not running"):
        vm_matrix_aggregate.aggregate([path])


# --- DLL qualification (vm_matrix_run.ps1 -DllHost) -------------------------

HOST_HASH = "d" * 64
DLL_NAME = "sample_dll.dll"
SCHEMA_PATH = ROOT / "scripts" / "vm_matrix_schema.json"


def _dll_entry(name: str, **overrides) -> dict:
    entry = _clean_entry(name)
    entry.update(artifact_kind="dll", dll_name=DLL_NAME, host_sha256=HOST_HASH,
                 guest_artifact_sha256=SAMPLE_HASH, guest_host_sha256=HOST_HASH)
    entry.update(overrides)
    return entry


def _dll_matrix(**entry_overrides) -> dict:
    matrix = _clean_matrix()
    matrix["vms"] = [_dll_entry(name, **entry_overrides) for name in REQUIRED_NAMES]
    matrix.update(artifact_kind="dll", dll_name=DLL_NAME, host_sha256=HOST_HASH)
    return matrix


def _validate_all(module, matrix, **kwargs):
    module.validate(matrix, required_vms=tuple(n.lower() for n in REQUIRED_NAMES),
                    max_sig_age_hours=48, **kwargs)


class TestDllMatrix:
    def test_dll_evidence_aggregates_and_validates(self, tmp_path, validate_module):
        for name in REQUIRED_NAMES:
            _write_entry(tmp_path, _dll_entry(name), f"{name}.json")
        matrix_path = tmp_path / "out" / "vm_matrix_dll.json"
        assert vm_matrix_aggregate.main([
            "--inputs", str(tmp_path), "--output", str(matrix_path)]) == 0
        matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
        assert matrix["artifact_kind"] == "dll"
        assert matrix["dll_name"] == DLL_NAME
        assert matrix["host_sha256"] == HOST_HASH
        assert (matrix["pass_count"], matrix["fail_count"]) == (3, 0)
        _validate_all(validate_module, matrix, require_guest_hash=True,
                      expected_artifact_kind="dll", expected_artifact_sha256=SAMPLE_HASH)
        args = ["--matrix", str(matrix_path), "--required", "w10-22h2,w11-24h2,w11-25h2"]
        assert validate_module.main([*args, "--require-guest-hash",
                                     "--expected-artifact-kind", "dll"]) == 0
        assert validate_module.main([*args, "--expected-artifact-kind", "exe"]) == 1

    def test_exe_aggregate_records_its_kind(self, tmp_path):
        paths = [_write_entry(tmp_path, _clean_entry(name), f"{name}.json")
                 for name in REQUIRED_NAMES]
        matrix = vm_matrix_aggregate.aggregate(paths)
        assert matrix["artifact_kind"] == "exe"
        assert not {"dll_name", "host_sha256", "guest_host_sha256"} & matrix.keys()

    def test_dll_matrix_refused_where_an_exe_is_expected(self, validate_module):
        with pytest.raises(validate_module.MatrixInvalid) as exc:
            _validate_all(validate_module, _dll_matrix(), expected_artifact_kind="exe")
        assert any("'dll'" in msg and "'exe'" in msg for msg in exc.value.failures)

    def test_exe_matrix_refused_where_a_dll_is_expected(self, validate_module):
        with pytest.raises(validate_module.MatrixInvalid,
                           match="qualifies a packed EXE .* not the expected DLL"):
            _validate_all(validate_module, _clean_matrix(), expected_artifact_kind="dll")

    def test_unknown_expected_kind_is_a_caller_error(self, validate_module):
        with pytest.raises(ValueError, match="expected_artifact_kind"):
            _validate_all(validate_module, _clean_matrix(), expected_artifact_kind="sys")

    def test_old_evidence_without_kind_validates_as_exe(self, validate_module, tmp_path):
        matrix = _clean_matrix()
        assert "artifact_kind" not in matrix
        assert all("artifact_kind" not in entry for entry in matrix["vms"])
        _validate_all(validate_module, matrix)
        _validate_all(validate_module, matrix, expected_artifact_kind="exe")
        # An explicit "exe" on some entries mixes with absent ones.
        matrix["vms"][0]["artifact_kind"] = "exe"
        matrix["artifact_kind"] = "exe"
        _validate_all(validate_module, matrix, expected_artifact_kind="exe")
        path = tmp_path / "vm_matrix.json"
        path.write_text(json.dumps(_clean_matrix()), encoding="utf-8")
        assert validate_module.main([
            "--matrix", str(path), "--required", "w10-22h2,w11-24h2,w11-25h2",
            "--expected-artifact-kind", "exe"]) == 0

    def test_entry_kind_must_match_the_matrix(self, validate_module):
        matrix = _dll_matrix()
        entry = matrix["vms"][1]
        for field in ("dll_name", "host_sha256", "guest_host_sha256"):
            del entry[field]
        entry["artifact_kind"] = "exe"
        with pytest.raises(validate_module.MatrixInvalid,
                           match="W11-24H2: artifact_kind 'exe' differs from the matrix"):
            _validate_all(validate_module, matrix)

    def test_aggregate_refuses_mixed_kinds(self, tmp_path):
        paths = [_write_entry(tmp_path, _clean_entry("W10-22H2"), "exe.json"),
                 _write_entry(tmp_path, _dll_entry("W11-24H2"), "dll.json")]
        with pytest.raises(vm_matrix_aggregate.AggregationError,
                           match="disagree on artifact_kind: dll, exe"):
            vm_matrix_aggregate.aggregate(paths)

    @pytest.mark.parametrize(("field", "value"), [
        ("host_sha256", "e" * 64),
        ("dll_name", "other.dll"),
    ])
    def test_aggregate_refuses_mixed_dll_or_host(self, tmp_path, field, value):
        paths = [_write_entry(tmp_path, _dll_entry("W10-22H2"), "a.json"),
                 _write_entry(tmp_path, _dll_entry("W11-24H2", **{field: value}), "b.json")]
        with pytest.raises(vm_matrix_aggregate.AggregationError,
                           match=f"disagree on {field}"):
            vm_matrix_aggregate.aggregate(paths)

    def test_host_hash_mismatch_refused(self, validate_module):
        matrix = _dll_matrix()
        matrix["vms"][2]["host_sha256"] = "e" * 64
        matrix["vms"][2]["guest_host_sha256"] = "e" * 64
        with pytest.raises(validate_module.MatrixInvalid,
                           match="W11-25H2: host_sha256 mismatch"):
            _validate_all(validate_module, matrix)

    def test_guest_host_hash_mismatch_refused(self, validate_module):
        matrix = _dll_matrix()
        matrix["vms"][0]["guest_host_sha256"] = "e" * 64
        for require in (False, True):
            with pytest.raises(validate_module.MatrixInvalid,
                               match="W10-22H2: guest DLL host SHA-256 differs"):
                _validate_all(validate_module, matrix, require_guest_hash=require)

    def test_dll_name_mismatch_refused(self, validate_module):
        matrix = _dll_matrix()
        matrix["vms"][0]["dll_name"] = "other.dll"
        with pytest.raises(validate_module.MatrixInvalid, match="dll_name 'other.dll' differs"):
            _validate_all(validate_module, matrix)

    @pytest.mark.parametrize("require_guest_hash", [False, True])
    @pytest.mark.parametrize("field", ["guest_host_sha256", "host_sha256", "dll_name"])
    def test_dll_entry_without_its_fields_is_malformed(
            self, validate_module, tmp_path, field, require_guest_hash):
        matrix = _dll_matrix()
        del matrix["vms"][0][field]
        with pytest.raises(validate_module.MatrixMalformed,
                           match=f"vms\\[0\\]: DLL capture missing fields: {field}"):
            _validate_all(validate_module, matrix, require_guest_hash=require_guest_hash)
        entry = _dll_entry("W11-24H2")
        del entry[field]
        with pytest.raises(vm_matrix_aggregate.AggregationError, match=field):
            vm_matrix_aggregate.aggregate([_write_entry(tmp_path, entry, "w11.json")])

    @pytest.mark.parametrize("field", ["host_sha256", "dll_name"])
    def test_dll_matrix_without_its_fields_is_malformed(self, validate_module, field):
        matrix = _dll_matrix()
        del matrix[field]
        with pytest.raises(validate_module.MatrixMalformed,
                           match=f"top-level: DLL capture missing fields: {field}"):
            _validate_all(validate_module, matrix)

    @pytest.mark.parametrize("field,value", [
        ("dll_name", DLL_NAME), ("host_sha256", HOST_HASH), ("guest_host_sha256", HOST_HASH),
    ])
    def test_dll_fields_on_an_exe_entry_are_malformed(self, validate_module, tmp_path, field, value):
        for kind in (None, "exe"):
            matrix = _clean_matrix()
            if kind:
                matrix["vms"][1]["artifact_kind"] = kind
            matrix["vms"][1][field] = value
            with pytest.raises(validate_module.MatrixMalformed,
                               match=f"vms\\[1\\]: DLL-only field\\(s\\) {field} present"):
                _validate_all(validate_module, matrix)
        entry = _clean_entry("W11-24H2")
        entry[field] = value
        with pytest.raises(vm_matrix_aggregate.AggregationError, match="DLL-only field"):
            vm_matrix_aggregate.aggregate([_write_entry(tmp_path, entry, "w11.json")])

    @pytest.mark.parametrize("field", ["dll_name", "host_sha256"])
    def test_dll_fields_on_an_exe_matrix_are_malformed(self, validate_module, field):
        matrix = _clean_matrix()
        matrix[field] = DLL_NAME if field == "dll_name" else HOST_HASH
        with pytest.raises(validate_module.MatrixMalformed, match="top-level: DLL-only field"):
            _validate_all(validate_module, matrix)

    @pytest.mark.parametrize("where", ["entry", "matrix"])
    def test_unknown_kind_is_malformed(self, validate_module, where):
        matrix = _clean_matrix()
        (matrix["vms"][0] if where == "entry" else matrix)["artifact_kind"] = "DLL"
        with pytest.raises(validate_module.MatrixMalformed, match="artifact_kind invalid: 'DLL'"):
            _validate_all(validate_module, matrix)

    @pytest.mark.parametrize("field,value", [
        ("host_sha256", "D" * 64),
        ("host_sha256", "d" * 63),
        ("guest_host_sha256", None),
        ("guest_host_sha256", "x" * 64),
    ])
    def test_dll_hash_fields_must_be_lowercase_sha256(self, validate_module, field, value):
        matrix = _dll_matrix(**{field: value})
        with pytest.raises(validate_module.MatrixMalformed,
                           match=f"{field}: invalid lowercase SHA-256"):
            _validate_all(validate_module, matrix)

    @pytest.mark.parametrize("bad_name", [
        r"C:\staging\sample_dll.dll", "sub/sample_dll.dll", r"..\sample_dll.dll",
        "sample_dll.exe", "sample_dll", ".dll", "sample:stream.dll", "a\nb.dll", 7, None,
    ])
    def test_dll_name_must_be_a_plain_dll_file_name(self, validate_module, bad_name):
        matrix = _dll_matrix(dll_name=bad_name)
        with pytest.raises(validate_module.MatrixMalformed, match="dll_name: must be a plain"):
            _validate_all(validate_module, matrix)

    @pytest.mark.parametrize("good_name", ["sample_dll.dll", "Lethe Sample.DLL", "a.b-c_d.Dll"])
    def test_dll_name_accepts_plain_names(self, validate_module, good_name):
        matrix = _dll_matrix(dll_name=good_name)
        matrix["dll_name"] = good_name
        _validate_all(validate_module, matrix, expected_artifact_kind="dll")

    def test_dll_cli_json_report_names_the_dll_and_host(self, validate_module, tmp_path, capsys):
        path = tmp_path / "vm_matrix_dll.json"
        path.write_text(json.dumps(_dll_matrix()), encoding="utf-8")
        assert validate_module.main([
            "--matrix", str(path), "--required", "w10-22h2,w11-24h2,w11-25h2",
            "--format", "json", "--expected-artifact-kind", "dll"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["artifact_kind"] == "dll"
        assert report["dll_name"] == DLL_NAME
        assert report["host_sha256"] == HOST_HASH

    def test_cli_rejects_an_unknown_expected_kind(self, validate_module, tmp_path):
        with pytest.raises(SystemExit):
            validate_module.main(["--matrix", str(tmp_path / "m.json"),
                                  "--expected-artifact-kind", "sys"])

    def test_dll_matrix_keeps_the_existing_checks(self, validate_module):
        matrix = _dll_matrix()
        matrix["vms"][1]["guest_artifact_sha256"] = "e" * 64
        matrix["vms"][2]["launch_exit_code"] = 3
        matrix.update(pass_count=2, fail_count=1)
        with pytest.raises(validate_module.MatrixInvalid) as exc:
            _validate_all(validate_module, matrix, require_guest_hash=True)
        assert any("guest artifact SHA-256 differs" in msg for msg in exc.value.failures)
        assert any("W11-25H2: launch exit code is 3" in msg for msg in exc.value.failures)


class TestSchemaDescribesTheDllFields:
    """jsonschema is not a dependency; check the schema text stays in step."""

    def _schema(self):
        return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    def test_new_fields_are_declared_and_closed(self):
        schema = self._schema()
        per_vm = schema["$defs"]["per_vm_evidence"]
        assert schema["additionalProperties"] is False
        assert per_vm["additionalProperties"] is False
        assert {"artifact_kind", "dll_name", "host_sha256"} <= schema["properties"].keys()
        assert {"artifact_kind", "dll_name", "host_sha256", "guest_host_sha256"} <= (
            per_vm["properties"].keys())
        # artifact_kind is optional, so evidence written before it stays valid.
        assert "artifact_kind" not in schema["required"]
        assert "artifact_kind" not in per_vm["required"]
        assert schema["$defs"]["artifact_kind"]["enum"] == ["exe", "dll"]
        entry_rule = schema["$defs"]["dll_entry_fields"]
        assert entry_rule["then"]["required"] == ["dll_name", "host_sha256", "guest_host_sha256"]
        assert schema["$defs"]["dll_matrix_fields"]["then"]["required"] == [
            "dll_name", "host_sha256"]
        assert per_vm["allOf"][0] == {"$ref": "#/$defs/dll_entry_fields"}
        assert schema["allOf"][0] == {"$ref": "#/$defs/dll_matrix_fields"}

    @pytest.mark.parametrize("name", [
        "sample_dll.dll", "X.DLL", r"a\b.dll", "a/b.dll", "c:x.dll", "x.exe", ".dll", "a\x01.dll",
    ])
    def test_dll_name_pattern_matches_the_validator(self, validate_module, name):
        import re
        pattern = re.compile(self._schema()["$defs"]["dll_name"]["pattern"])
        assert bool(pattern.search(name)) == bool(validate_module.DLL_NAME_RE.fullmatch(name))


# --- Feature matrices (vm_matrix_run.ps1 -Feature) ----------------------------

FEATURE = "hardening.anti_debug"
FEATURE_IDS = (
    "hardening.anti_debug",
    "hardening.memory_guard",
    "hardening.memory_guard_bind",
    "hardening.tamper_monitor",
    "hardening.process_hardening",
    "virtualization.selected_functions",
    "hardening.strict_dll_search",
    "virtualization.paged_format",
    "virtualization.whole_program",
    "obfuscation.compile_time",
)


def _feature_entry(name: str, feature: str = FEATURE, **overrides) -> dict:
    entry = _clean_entry(name)
    entry.update(artifact_kind="exe", feature=feature, guest_artifact_sha256=SAMPLE_HASH)
    entry.update(overrides)
    return entry


def _feature_matrix(feature: str = FEATURE, *, top_level: bool = True) -> dict:
    matrix = _clean_matrix()
    matrix["vms"] = [_feature_entry(name, feature) for name in REQUIRED_NAMES]
    matrix["artifact_kind"] = "exe"
    if top_level:
        matrix["feature"] = feature
    return matrix


class TestFeatureMatrix:
    def test_feature_ids_are_the_contract(self, validate_module):
        assert validate_module.FEATURE_IDS == FEATURE_IDS
        assert [validate_module.feature_evidence_name(f) for f in FEATURE_IDS] == [
            "vm_matrix_feature_anti_debug.json",
            "vm_matrix_feature_memory_guard.json",
            "vm_matrix_feature_memory_guard_bind.json",
            "vm_matrix_feature_tamper_monitor.json",
            "vm_matrix_feature_process_hardening.json",
            "vm_matrix_feature_virtualization.json",
            "vm_matrix_feature_strict_dll_search.json",
            "vm_matrix_feature_virtualization_paged.json",
            "vm_matrix_feature_virtualization_all.json",
            "vm_matrix_feature_obfuscation.json",
        ]
        with pytest.raises(ValueError, match="unknown feature"):
            validate_module.feature_evidence_name("hardening.runtime_layers")

    @pytest.mark.parametrize("feature", FEATURE_IDS)
    def test_feature_evidence_aggregates_and_validates(self, tmp_path, validate_module, feature):
        for name in REQUIRED_NAMES:
            _write_entry(tmp_path, _feature_entry(name, feature), f"{name}.json")
        suffix = feature.split(".", 1)[1]
        matrix_path = tmp_path / "out" / f"vm_matrix_feature_{suffix}.json"
        assert vm_matrix_aggregate.main([
            "--inputs", str(tmp_path), "--output", str(matrix_path)]) == 0
        matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
        assert matrix["feature"] == feature
        assert matrix["artifact_kind"] == "exe"
        assert all(entry["feature"] == feature for entry in matrix["vms"])
        _validate_all(validate_module, matrix, require_guest_hash=True,
                      expected_artifact_kind="exe", expected_feature=feature)
        # Without expected_feature the matrix is judged as before.
        _validate_all(validate_module, matrix)
        args = ["--matrix", str(matrix_path), "--required", "w10-22h2,w11-24h2,w11-25h2"]
        assert validate_module.main([*args, "--require-guest-hash",
                                     "--expected-feature", feature]) == 0
        other = next(f for f in FEATURE_IDS if f != feature)
        assert validate_module.main([*args, "--expected-feature", other]) == 3

    def test_entry_without_feature_is_malformed_when_one_is_expected(self, validate_module):
        matrix = _feature_matrix()
        del matrix["vms"][1]["feature"]
        with pytest.raises(validate_module.MatrixMalformed,
                           match=r"vms\[1\]: feature missing \(expected 'hardening.anti_debug'\)"):
            _validate_all(validate_module, matrix, expected_feature=FEATURE)

    def test_entry_with_another_feature_is_malformed_when_one_is_expected(self, validate_module):
        matrix = _feature_matrix()
        matrix["vms"][2]["feature"] = "hardening.memory_guard"
        with pytest.raises(validate_module.MatrixMalformed,
                           match=r"vms\[2\].feature is 'hardening.memory_guard', "
                                 r"expected 'hardening.anti_debug'"):
            _validate_all(validate_module, matrix, expected_feature=FEATURE)

    def test_release_matrix_is_malformed_where_a_feature_is_expected(self, validate_module):
        with pytest.raises(validate_module.MatrixMalformed, match=r"vms\[0\]: feature missing"):
            _validate_all(validate_module, _clean_matrix(), expected_feature=FEATURE)

    def test_top_level_feature_must_match_the_expected_one(self, validate_module):
        matrix = _feature_matrix()
        matrix["feature"] = "hardening.tamper_monitor"
        with pytest.raises(validate_module.MatrixMalformed,
                           match="top-level.feature is 'hardening.tamper_monitor'"):
            _validate_all(validate_module, matrix, expected_feature=FEATURE)

    def test_entries_alone_satisfy_the_expected_feature(self, validate_module):
        # The contract is per entry; a matrix that does not repeat the feature
        # at the top level still validates.
        _validate_all(validate_module, _feature_matrix(top_level=False),
                      expected_feature=FEATURE)

    def test_unknown_expected_feature_is_a_caller_error(self, validate_module, tmp_path):
        with pytest.raises(ValueError, match="expected_feature"):
            _validate_all(validate_module, _feature_matrix(),
                          expected_feature="hardening.runtime_layers")
        with pytest.raises(SystemExit):
            validate_module.main(["--matrix", str(tmp_path / "m.json"),
                                  "--expected-feature", "hardening.runtime_layers"])

    @pytest.mark.parametrize("where", ["entry", "matrix"])
    @pytest.mark.parametrize("value", ["hardening.runtime_layers", "anti_debug", "", 1, None])
    def test_unknown_feature_value_is_malformed(self, validate_module, where, value):
        matrix = _feature_matrix()
        (matrix["vms"][0] if where == "entry" else matrix)["feature"] = value
        with pytest.raises(validate_module.MatrixMalformed, match="feature invalid"):
            _validate_all(validate_module, matrix)

    def test_feature_on_dll_evidence_is_malformed(self, validate_module, tmp_path):
        matrix = _dll_matrix(feature=FEATURE)
        with pytest.raises(validate_module.MatrixMalformed,
                           match=r"vms\[0\]: feature 'hardening.anti_debug' needs artifact_kind 'exe'"):
            _validate_all(validate_module, matrix)
        matrix = _dll_matrix()
        matrix["feature"] = FEATURE
        with pytest.raises(validate_module.MatrixMalformed,
                           match="top-level: feature 'hardening.anti_debug' needs artifact_kind"):
            _validate_all(validate_module, matrix)
        entry = _dll_entry("W11-24H2", feature=FEATURE)
        with pytest.raises(vm_matrix_aggregate.AggregationError, match="needs artifact_kind 'exe'"):
            vm_matrix_aggregate.aggregate([_write_entry(tmp_path, entry, "w11.json")])

    def test_feature_without_artifact_kind_is_exe_evidence(self, validate_module):
        matrix = _feature_matrix()
        for record in (matrix, *matrix["vms"]):
            del record["artifact_kind"]
        _validate_all(validate_module, matrix, expected_artifact_kind="exe",
                      expected_feature=FEATURE)

    def test_mixed_features_fail_without_expected_feature(self, validate_module):
        matrix = _feature_matrix(top_level=False)
        matrix["vms"][0]["feature"] = "hardening.memory_guard"
        with pytest.raises(validate_module.MatrixInvalid) as exc:
            _validate_all(validate_module, matrix)
        assert any("feature 'hardening.memory_guard' differs from the matrix" in msg
                   for msg in exc.value.failures)
        # A release entry mixed into a feature matrix is caught the same way.
        matrix = _feature_matrix()
        del matrix["vms"][1]["feature"]
        with pytest.raises(validate_module.MatrixInvalid,
                           match="W11-24H2: feature None differs from the matrix"):
            _validate_all(validate_module, matrix)

    def test_aggregate_refuses_mixed_features(self, tmp_path):
        paths = [_write_entry(tmp_path, _feature_entry("W10-22H2"), "a.json"),
                 _write_entry(tmp_path, _feature_entry("W11-24H2", "hardening.memory_guard"),
                              "b.json")]
        with pytest.raises(vm_matrix_aggregate.AggregationError,
                           match="disagree on feature: hardening.anti_debug, hardening.memory_guard"):
            vm_matrix_aggregate.aggregate(paths)

    def test_aggregate_refuses_a_release_entry_in_a_feature_directory(self, tmp_path):
        paths = [_write_entry(tmp_path, _feature_entry("W10-22H2"), "a.json"),
                 _write_entry(tmp_path, _clean_entry("W11-24H2"), "b.json")]
        with pytest.raises(vm_matrix_aggregate.AggregationError,
                           match="disagree on feature: None, hardening.anti_debug"):
            vm_matrix_aggregate.aggregate(paths)

    def test_release_matrices_carry_no_feature(self, tmp_path):
        exe = vm_matrix_aggregate.aggregate(
            [_write_entry(tmp_path, _clean_entry("W11-24H2"), "exe.json")])
        dll = vm_matrix_aggregate.aggregate(
            [_write_entry(tmp_path, _dll_entry("W11-25H2"), "dll.json")])
        assert "feature" not in exe and "feature" not in dll

    def test_feature_matrix_keeps_the_existing_checks(self, validate_module):
        matrix = _feature_matrix()
        matrix["vms"][2]["launch_exit_code"] = 13
        matrix["vms"][0]["defender_scan_verdict"] = "found"
        matrix.update(pass_count=1, fail_count=2)
        with pytest.raises(validate_module.MatrixInvalid) as exc:
            _validate_all(validate_module, matrix, expected_feature=FEATURE)
        assert any("W11-25H2: launch exit code is 13" in msg for msg in exc.value.failures)
        assert any("W10-22H2: Defender verdict is 'found'" in msg for msg in exc.value.failures)

    def test_cli_reports_the_feature(self, validate_module, tmp_path, capsys):
        path = tmp_path / "vm_matrix_feature_anti_debug.json"
        path.write_text(json.dumps(_feature_matrix()), encoding="utf-8")
        args = ["--matrix", str(path), "--required", "w10-22h2,w11-24h2,w11-25h2",
                "--expected-feature", FEATURE]
        assert validate_module.main([*args, "--format", "json"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["feature"] == FEATURE and report["artifact_kind"] == "exe"
        assert validate_module.main(args) == 0
        assert f"feature={FEATURE}" in capsys.readouterr().out
        # A release matrix's report has no feature.
        path.write_text(json.dumps(_clean_matrix()), encoding="utf-8")
        assert validate_module.main([*args[:4], "--format", "json"]) == 0
        assert "feature" not in json.loads(capsys.readouterr().out)


class TestSchemaDescribesTheFeatureField:
    def _schema(self):
        return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    def test_feature_is_declared_optional_and_matches_the_validator(self, validate_module):
        schema = self._schema()
        per_vm = schema["$defs"]["per_vm_evidence"]
        assert schema["properties"]["feature"] == {"$ref": "#/$defs/feature"}
        assert per_vm["properties"]["feature"] == {"$ref": "#/$defs/feature"}
        assert "feature" not in schema["required"] and "feature" not in per_vm["required"]
        assert tuple(schema["$defs"]["feature"]["enum"]) == validate_module.FEATURE_IDS
        rule = {"$ref": "#/$defs/feature_needs_exe"}
        assert rule in schema["allOf"] and rule in per_vm["allOf"]
        needs_exe = schema["$defs"]["feature_needs_exe"]
        assert needs_exe["if"] == {"required": ["feature"]}
        assert needs_exe["then"] == {"properties": {"artifact_kind": {"const": "exe"}}}
