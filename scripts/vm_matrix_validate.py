#!/usr/bin/env python3
"""Validate an aggregated vm_matrix.json against the release-engineering contract.

Consumed by ``tools/production_gate.py`` to flip
``release.clean_vm_matrix`` from ``unverified`` to ``proven``.

Exit codes:
    0  -- matrix is valid for release; every required VM passes every check
    1  -- matrix is invalid or incomplete; one diff line per failure on stderr
    2  -- matrix file is missing or unreadable
    3  -- matrix contents are structurally malformed (schema violation)

CLI::

    python scripts/vm_matrix_validate.py
    python scripts/vm_matrix_validate.py --matrix release-evidence/vm_matrix.json
    python scripts/vm_matrix_validate.py --required w10-22h2,w11-23h2,w11-24h2
    python scripts/vm_matrix_validate.py --max-signature-age-hours 48
    python scripts/vm_matrix_validate.py --max-evidence-age-hours 336 \
        --expected-stub-sha256 <hex> --expected-artifact-sha256 <hex>

Binding: every entry records the stub it was packed with (stub_sha256) and the
source commit (source_commit); all entries must agree, the evidence must be
fresh, and the VM name's W10/W11 family must match the reported build. The
production gate additionally checks the stub hash against the stub it judges
and the commit against the checked-out tree.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MATRIX = ROOT / "release-evidence" / "vm_matrix.json"
DEFAULT_REQUIRED = "w10-22h2,w11-23h2,w11-24h2"
DEFAULT_MAX_SIG_AGE_HOURS = 48
DEFAULT_MAX_EVIDENCE_AGE_HOURS = 14 * 24
CLOCK_SKEW_HOURS = 1
WINDOWS_11_FIRST_BUILD = 22000
# Windows release-health base builds. Cumulative update revisions may vary.
WINDOWS_BUILD_BY_VM = {
    "w10-22h2": 19045,
    "w11-23h2": 22631,
    "w11-24h2": 26100,
}

SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
COMMIT_RE = re.compile(r"\A[0-9a-f]{40}\Z")
VM_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
WIN_VER_RE = re.compile(r"\A[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?\Z")

PER_VM_REQUIRED_FIELDS: tuple[str, ...] = (
    "schema",
    "vm_name",
    "vm_snapshot",
    "artifact_sha256",
    "stub_sha256",
    "source_commit",
    "windows_version",
    "defender_signature_date",
    "defender_signature_age_hours",
    "defender_scan_verdict",
    "defender_scan_output",
    "authenticode_status",
    "authenticode_signer",
    "authenticode_timestamp_valid",
    "launch_exit_code",
    "launch_crash_dump_path",
    "launch_duration_ms",
    "evidence_captured_at",
)

TOP_LEVEL_REQUIRED_FIELDS: tuple[str, ...] = (
    "schema",
    "artifact_sha256",
    "stub_sha256",
    "source_commit",
    "aggregated_at",
    "vms",
    "pass_count",
    "fail_count",
)


class MatrixMalformed(ValueError):
    """The matrix structure violates the schema contract (exit 3)."""


class MatrixInvalid(ValueError):
    """The matrix is well-formed but fails release criteria (exit 1).

    Carries a list of one-line diff messages.
    """

    def __init__(self, failures: list[str]) -> None:
        super().__init__("; ".join(failures))
        self.failures = failures


def _parse_iso8601(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise MatrixMalformed(f"{field}: expected ISO-8601 string, got {type(value).__name__}")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise MatrixMalformed(f"{field}: invalid ISO-8601 timestamp: {value!r} ({exc})") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _check_schema(matrix: dict[str, Any]) -> None:
    for field in TOP_LEVEL_REQUIRED_FIELDS:
        if field not in matrix:
            raise MatrixMalformed(f"top-level matrix missing field: {field}")
    if matrix["schema"] != 1:
        raise MatrixMalformed(f"top-level schema must be 1, got {matrix['schema']!r}")
    if not isinstance(matrix["artifact_sha256"], str) or not SHA256_RE.fullmatch(matrix["artifact_sha256"]):
        raise MatrixMalformed("top-level artifact_sha256 must be lowercase SHA-256")
    if not isinstance(matrix["stub_sha256"], str) or not SHA256_RE.fullmatch(matrix["stub_sha256"]):
        raise MatrixMalformed("top-level stub_sha256 must be lowercase SHA-256")
    if not isinstance(matrix["source_commit"], str) or not COMMIT_RE.fullmatch(matrix["source_commit"]):
        raise MatrixMalformed("top-level source_commit must be a full lowercase git commit")
    _parse_iso8601(matrix["aggregated_at"], "aggregated_at")
    if not isinstance(matrix["vms"], list) or not matrix["vms"]:
        raise MatrixMalformed("vms must be a non-empty list")
    if type(matrix["pass_count"]) is not int or matrix["pass_count"] < 0:
        raise MatrixMalformed("pass_count must be a non-negative integer")
    if type(matrix["fail_count"]) is not int or matrix["fail_count"] < 0:
        raise MatrixMalformed("fail_count must be a non-negative integer")


def _check_per_vm_shape(entry: dict[str, Any], index: int) -> None:
    label = f"vms[{index}]"
    if not isinstance(entry, dict):
        raise MatrixMalformed(f"{label}: must be an object")
    missing = [field for field in PER_VM_REQUIRED_FIELDS if field not in entry]
    if missing:
        raise MatrixMalformed(f"{label}: missing fields: {', '.join(missing)}")
    if entry["schema"] != 1:
        raise MatrixMalformed(f"{label}.schema must be 1, got {entry['schema']!r}")
    for key, pattern, desc in (
        ("artifact_sha256", SHA256_RE, "lowercase SHA-256"),
        ("stub_sha256", SHA256_RE, "lowercase SHA-256"),
        ("source_commit", COMMIT_RE, "full lowercase git commit"),
        ("vm_name", VM_NAME_RE, "VM identifier"),
        ("windows_version", WIN_VER_RE, "Windows build string"),
    ):
        value = entry.get(key)
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise MatrixMalformed(f"{label}.{key}: invalid {desc}: {value!r}")
    if "guest_artifact_sha256" in entry:
        guest_hash = entry["guest_artifact_sha256"]
        if not isinstance(guest_hash, str) or not SHA256_RE.fullmatch(guest_hash):
            raise MatrixMalformed(f"{label}.guest_artifact_sha256: invalid lowercase SHA-256")
    if not isinstance(entry["vm_snapshot"], str) or not entry["vm_snapshot"].strip():
        raise MatrixMalformed(f"{label}.vm_snapshot must be a non-empty string")
    if not isinstance(entry["defender_scan_output"], str):
        raise MatrixMalformed(f"{label}.defender_scan_output must be a string")
    if entry["launch_crash_dump_path"] is not None and not isinstance(entry["launch_crash_dump_path"], str):
        raise MatrixMalformed(f"{label}.launch_crash_dump_path must be null or a string")
    if entry["defender_scan_verdict"] not in {"clean", "found", "error"}:
        raise MatrixMalformed(f"{label}.defender_scan_verdict invalid: {entry['defender_scan_verdict']!r}")
    if entry["authenticode_status"] not in {"Valid", "HashMismatch", "NotSigned", "UnknownError"}:
        raise MatrixMalformed(f"{label}.authenticode_status invalid: {entry['authenticode_status']!r}")
    if not isinstance(entry["authenticode_signer"], str):
        raise MatrixMalformed(f"{label}.authenticode_signer must be a string")
    if not isinstance(entry["authenticode_timestamp_valid"], bool):
        raise MatrixMalformed(f"{label}.authenticode_timestamp_valid must be boolean")
    if type(entry["launch_exit_code"]) is not int:
        raise MatrixMalformed(f"{label}.launch_exit_code must be integer")
    if type(entry["launch_duration_ms"]) is not int or entry["launch_duration_ms"] < 0:
        raise MatrixMalformed(f"{label}.launch_duration_ms must be a non-negative integer")
    if type(entry["defender_signature_age_hours"]) is not int or entry["defender_signature_age_hours"] < 0:
        raise MatrixMalformed(f"{label}.defender_signature_age_hours must be a non-negative integer")
    _parse_iso8601(entry["defender_signature_date"], f"{label}.defender_signature_date")
    _parse_iso8601(entry["evidence_captured_at"], f"{label}.evidence_captured_at")


def _windows_build_problem(name: str, version: str) -> str:
    """Check exact builds for the named release VMs and family for custom labels."""
    build = int(version.split(".")[2])
    lowered = name.lower()
    if lowered.startswith("w10") and build >= WINDOWS_11_FIRST_BUILD:
        return f"{name}: reports Windows 11 build {version}, not Windows 10"
    if lowered.startswith("w11") and build < WINDOWS_11_FIRST_BUILD:
        return f"{name}: reports Windows 10 build {version}, not Windows 11"
    expected_build = WINDOWS_BUILD_BY_VM.get(lowered)
    if expected_build is not None and (build != expected_build or not version.startswith("10.0.")):
        return f"{name}: reports Windows build {version}, expected 10.0.{expected_build}"
    return ""


def measured_signature_age_hours(entry: dict[str, Any]) -> float:
    """Hours between the two guest-captured timestamps (positive or negative)."""
    signature_date = _parse_iso8601(
        entry["defender_signature_date"], "defender_signature_date")
    captured = _parse_iso8601(
        entry["evidence_captured_at"], "evidence_captured_at")
    return (captured - signature_date).total_seconds() / 3600.0


def authenticode_problem(entry: dict[str, Any], *, allow_unsigned: bool) -> str:
    status = entry["authenticode_status"]
    if allow_unsigned and status == "NotSigned":
        if entry["authenticode_signer"] == "" and entry["authenticode_timestamp_valid"] is False:
            return ""
        return "Authenticode entry for an unsigned artifact contains signer or timestamp evidence"
    if status != "Valid":
        return f"Authenticode status is {status!r} (expected 'Valid')"
    if entry["authenticode_timestamp_valid"] is not True:
        return "Authenticode timestamp is not valid at capture time"
    return ""


def validate(
    matrix: dict[str, Any],
    *,
    required_vms: tuple[str, ...],
    max_sig_age_hours: int,
    max_evidence_age_hours: int = DEFAULT_MAX_EVIDENCE_AGE_HOURS,
    now: datetime | None = None,
    expected_stub_sha256: str | None = None,
    expected_artifact_sha256: str | None = None,
    allow_unsigned: bool = False,
    require_guest_hash: bool = False,
) -> None:
    """Raise MatrixMalformed (exit 3) or MatrixInvalid (exit 1); return None on pass."""
    _check_schema(matrix)
    for index, entry in enumerate(matrix["vms"]):
        _check_per_vm_shape(entry, index)

    failures: list[str] = []
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

    # Binding: one stub and one source commit for the whole matrix, optionally
    # pinned to the stub / artifact the caller is judging.
    for field in ("stub_sha256", "source_commit"):
        for entry in matrix["vms"]:
            if entry[field] != matrix[field]:
                failures.append(f"{entry['vm_name']}: {field} differs from the matrix")
    if expected_stub_sha256 is not None and matrix["stub_sha256"] != expected_stub_sha256:
        failures.append(
            f"matrix was captured with stub {matrix['stub_sha256'][:12]}..., "
            f"not the stub being judged ({expected_stub_sha256[:12]}...)")
    if (expected_artifact_sha256 is not None
            and matrix["artifact_sha256"] != expected_artifact_sha256):
        failures.append(
            f"matrix covers artifact {matrix['artifact_sha256'][:12]}..., "
            f"not the release artifact ({expected_artifact_sha256[:12]}...)")

    # Freshness, VM identity, and internally derived Defender signature age.
    derived_signature_ages: dict[int, int] = {}
    for index, entry in enumerate(matrix["vms"]):
        captured = _parse_iso8601(entry["evidence_captured_at"],
                                  f"{entry['vm_name']}.evidence_captured_at")
        age_hours = (current - captured).total_seconds() / 3600.0
        if age_hours < -CLOCK_SKEW_HOURS:
            failures.append(f"{entry['vm_name']}: evidence is dated in the future")
        elif age_hours > max_evidence_age_hours:
            failures.append(
                f"{entry['vm_name']}: evidence is {int(age_hours)}h old "
                f"(limit {max_evidence_age_hours}h)")
        problem = _windows_build_problem(entry["vm_name"], entry["windows_version"])
        if problem:
            failures.append(problem)

        signature_age = measured_signature_age_hours(entry)
        if signature_age < -CLOCK_SKEW_HOURS:
            failures.append(f"{entry['vm_name']}: Defender signature date is after the capture time")
            derived_signature_ages[index] = entry["defender_signature_age_hours"]
        else:
            derived = max(0, int(signature_age))
            derived_signature_ages[index] = derived
            if abs(entry["defender_signature_age_hours"] - derived) > 1:
                failures.append(
                    f"{entry['vm_name']}: Defender signature age "
                    f"{entry['defender_signature_age_hours']}h disagrees with the timestamps "
                    f"({derived}h)")

    # Required VM coverage and guest identity are case-insensitive.
    vm_names = [entry["vm_name"].lower() for entry in matrix["vms"]]
    duplicate_names = sorted({name for name in vm_names if vm_names.count(name) > 1})
    for name in duplicate_names:
        failures.append(f"duplicate VM evidence for: {name}")
    present = set(vm_names)
    missing = [name for name in required_vms if name.lower() not in present]
    if missing:
        failures.append(f"missing required VM(s): {', '.join(missing)}")

    # All per-VM artifact hashes must match the top-level.
    expected_hash = matrix["artifact_sha256"]
    for entry in matrix["vms"]:
        if entry["artifact_sha256"] != expected_hash:
            failures.append(
                f"{entry['vm_name']}: artifact_sha256 mismatch "
                f"(top={expected_hash[:12]}..., vm={entry['artifact_sha256'][:12]}...)"
            )
        guest_hash = entry.get("guest_artifact_sha256")
        if guest_hash is None:
            if require_guest_hash:
                failures.append(f"{entry['vm_name']}: missing guest artifact SHA-256")
        elif guest_hash != expected_hash:
            failures.append(f"{entry['vm_name']}: guest artifact SHA-256 differs from the host artifact")

    # Per-VM release criteria.
    observed_pass = 0
    for index, entry in enumerate(matrix["vms"]):
        name = entry["vm_name"]
        earlier_failures = len(failures)
        if entry["defender_scan_verdict"] != "clean":
            failures.append(
                f"{name}: Defender verdict is {entry['defender_scan_verdict']!r} (expected 'clean')"
            )
        signature_problem = authenticode_problem(entry, allow_unsigned=allow_unsigned)
        if signature_problem:
            failures.append(f"{name}: {signature_problem}")
        if entry["launch_exit_code"] != 0:
            failures.append(
                f"{name}: launch exit code is {entry['launch_exit_code']} (expected 0)"
            )
        derived_signature_age = derived_signature_ages.get(
            index, entry["defender_signature_age_hours"])
        if derived_signature_age > max_sig_age_hours:
            failures.append(
                f"{name}: Defender signature age "
                f"{derived_signature_age}h exceeds ceiling {max_sig_age_hours}h"
            )

        if len(failures) == earlier_failures:
            observed_pass += 1

    # pass_count / fail_count agree with observed criteria.
    observed_fail = len(matrix["vms"]) - observed_pass
    if matrix["pass_count"] != observed_pass or matrix["fail_count"] != observed_fail:
        failures.append(
            f"pass/fail counts drift from observations: "
            f"declared pass={matrix['pass_count']} fail={matrix['fail_count']}, "
            f"observed pass={observed_pass} fail={observed_fail}"
        )

    if failures:
        raise MatrixInvalid(failures)


def _resolve_required(value: str) -> tuple[str, ...]:
    return tuple(sorted({token.strip() for token in value.split(",") if token.strip()}))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX)
    parser.add_argument(
        "--required",
        type=str,
        default=DEFAULT_REQUIRED,
        help="Comma-separated required VM names (case-insensitive). "
        f"Default: {DEFAULT_REQUIRED}",
    )
    parser.add_argument(
        "--max-signature-age-hours",
        type=int,
        default=DEFAULT_MAX_SIG_AGE_HOURS,
        help="Defender signature age ceiling in hours "
        f"(default {DEFAULT_MAX_SIG_AGE_HOURS}).",
    )
    parser.add_argument(
        "--max-evidence-age-hours",
        type=int,
        default=DEFAULT_MAX_EVIDENCE_AGE_HOURS,
        help="Reject per-VM evidence older than this "
        f"(default {DEFAULT_MAX_EVIDENCE_AGE_HOURS}).",
    )
    parser.add_argument("--expected-stub-sha256", type=str, default=None)
    parser.add_argument("--expected-artifact-sha256", type=str, default=None)
    parser.add_argument("--allow-unsigned", action="store_true",
                        help="allow a recorded NotSigned status for the v1 EXE qualification")
    parser.add_argument("--require-guest-hash", action="store_true",
                        help="require each guest to have verified the artifact SHA-256")
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    matrix_path = args.matrix.resolve()
    if not matrix_path.is_file():
        if args.format == "json":
            print(json.dumps({
                "schema": 1,
                "ready": False,
                "error": f"matrix file not found: {matrix_path}",
            }, sort_keys=True))
        else:
            print(f"vm_matrix_validate: matrix file not found: {matrix_path}", file=sys.stderr)
        return 2
    try:
        matrix = json.loads(matrix_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        if args.format == "json":
            print(json.dumps({
                "schema": 1,
                "ready": False,
                "error": f"cannot read matrix: {exc}",
            }, sort_keys=True))
        else:
            print(f"vm_matrix_validate: cannot read matrix: {exc}", file=sys.stderr)
        return 2

    required = _resolve_required(args.required)
    try:
        validate(matrix, required_vms=required, max_sig_age_hours=args.max_signature_age_hours,
                 max_evidence_age_hours=args.max_evidence_age_hours,
                 expected_stub_sha256=args.expected_stub_sha256,
                 expected_artifact_sha256=args.expected_artifact_sha256,
                 allow_unsigned=args.allow_unsigned,
                 require_guest_hash=args.require_guest_hash)
    except MatrixMalformed as exc:
        if args.format == "json":
            print(json.dumps({"schema": 1, "ready": False, "error": str(exc)}, sort_keys=True))
        else:
            print(f"vm_matrix_validate: MALFORMED\n  - {exc}", file=sys.stderr)
        return 3
    except MatrixInvalid as exc:
        if args.format == "json":
            print(json.dumps({
                "schema": 1,
                "ready": False,
                "failures": exc.failures,
            }, sort_keys=True))
        else:
            print("vm_matrix_validate: FAIL", file=sys.stderr)
            for line in exc.failures:
                print(f"  - {line}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(json.dumps({
            "schema": 1,
            "ready": True,
            "artifact_sha256": matrix["artifact_sha256"],
            "vms": [entry["vm_name"] for entry in matrix["vms"]],
            "pass_count": matrix["pass_count"],
        }, sort_keys=True))
    else:
        names = ", ".join(entry["vm_name"] for entry in matrix["vms"])
        print(
            f"vm_matrix_validate: PASS "
            f"(artifact={matrix['artifact_sha256'][:12]}..., vms=[{names}])"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
