#!/usr/bin/env python3
"""Aggregate per-VM clean-VM compatibility evidence into one vm_matrix.json.

Reads every ``*.json`` file in ``--inputs <dir>`` that conforms to the
``per_vm_evidence`` definition of ``scripts/vm_matrix_schema.json``.

Writes the aggregated structure to ``--output <path>`` (default
``release-evidence/vm_matrix.json``) with:

* ``schema`` pinned at 1
* ``artifact_kind`` -- ``"exe"`` or ``"dll"``, carried from the per-VM entries
  (an entry without the field is an EXE capture; all must agree)
* ``artifact_sha256``, ``stub_sha256`` and ``source_commit`` carried from the
  per-VM entries (all must agree; a mismatch fails the aggregation rather than
  letting a mixed matrix ship)
* for a DLL matrix, ``dll_name`` and ``host_sha256`` (the host EXE that loaded
  the DLL), carried the same way
* for a feature matrix (``vm_matrix_run.ps1 -Feature``), ``feature`` -- the
  ``hardening.<suffix>`` row it qualifies, carried the same way (every entry
  must name the same feature, or none may)
* ``aggregated_at`` set to the invocation's UTC timestamp
* ``vms`` -- the per-VM entries in deterministic ``vm_name`` order
* ``pass_count`` / ``fail_count`` -- a quick heuristic count; authoritative
  release readiness is decided by ``scripts/vm_matrix_validate.py``, not here

Exit codes:
    0  -- aggregated file written
    1  -- input is missing, empty, malformed, or artifact_sha256 disagrees
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """json object_pairs_hook: a repeated key is an error, not last-one-wins
    (red-team R3-PROV-10: two readers could otherwise see different values)."""
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError(f"duplicate JSON key {key!r}")
        seen[key] = value
    return seen


def _loads_strict(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_unique_keys)

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.vm_matrix_validate import (
    DLL_MATRIX_FIELDS,
    MatrixMalformed,
    _check_per_vm_shape,
    artifact_kind,
    authenticode_problem,
    measured_signature_age_hours,
)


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


class AggregationError(ValueError):
    """Per-VM input is malformed or inconsistent with the matrix contract."""


def _load_per_vm(path: Path) -> dict[str, Any]:
    try:
        data = _loads_strict(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise AggregationError(f"{path}: cannot read as JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise AggregationError(f"{path}: per-VM evidence root must be an object")
    missing = [field for field in PER_VM_REQUIRED_FIELDS if field not in data]
    if missing:
        raise AggregationError(f"{path}: missing fields: {', '.join(missing)}")
    if data.get("schema") != 1:
        raise AggregationError(f"{path}: schema must be 1, got {data.get('schema')!r}")
    try:
        _check_per_vm_shape(data, 0)
    except MatrixMalformed as exc:
        # A guest without a running Defender reports no signatures, which then
        # fails the shape check; name the cause, not the empty field.
        output = data.get("defender_scan_output")
        if (data.get("defender_scan_verdict") == "error" and isinstance(output, str)
                and output.strip()):
            raise AggregationError(
                f"{path}: Defender scan failed in the guest: "
                f"{output.strip().splitlines()[0]} ({exc})") from exc
        raise AggregationError(f"{path}: {exc}") from exc
    return data


def _is_entry_pass(entry: dict[str, Any], max_sig_age_hours: int, *, allow_unsigned: bool) -> bool:
    measured_age = measured_signature_age_hours(entry)
    declared_age = entry["defender_signature_age_hours"]
    return (
        entry.get("defender_scan_verdict") == "clean"
        and not authenticode_problem(entry, allow_unsigned=allow_unsigned)
        and entry.get("launch_exit_code") == 0
        and 0 <= measured_age <= max_sig_age_hours
        and abs(declared_age - max(0, int(measured_age))) <= 1
    )


def aggregate(
    inputs: Iterable[Path],
    *,
    max_sig_age_hours: int = 48,
    allow_unsigned: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    for path in inputs:
        entries.append(_load_per_vm(path))
    if not entries:
        raise AggregationError("no per-VM evidence inputs supplied")

    carried: dict[str, str] = {}
    for field in ("artifact_sha256", "stub_sha256", "source_commit"):
        values = {entry[field] for entry in entries}
        if len(values) != 1:
            raise AggregationError(
                f"per-VM entries disagree on {field}: " + ", ".join(sorted(values))
            )
        (carried[field],) = values

    # One matrix qualifies one kind of artifact (evidence without the field
    # is an EXE capture); a DLL matrix also names one DLL and one host EXE.
    kinds = {artifact_kind(entry) for entry in entries}
    if len(kinds) != 1:
        raise AggregationError(
            "per-VM entries disagree on artifact_kind: " + ", ".join(sorted(kinds)))
    (kind,) = kinds
    dll_carried: dict[str, str] = {}
    if kind == "dll":
        for field in DLL_MATRIX_FIELDS:
            values = {entry[field] for entry in entries}
            if len(values) != 1:
                raise AggregationError(
                    f"per-VM entries disagree on {field}: " + ", ".join(sorted(values)))
            (dll_carried[field],) = values

    # A feature matrix qualifies one hardening row: every entry names the same
    # feature, or none does (a release EXE or DLL matrix).
    features = {entry.get("feature") for entry in entries}
    if len(features) != 1:
        raise AggregationError(
            "per-VM entries disagree on feature: "
            + ", ".join(sorted(str(value) for value in features)))
    (feature,) = features
    feature_carried = {} if feature is None else {"feature": feature}

    seen_vms: set[str] = set()
    for entry in entries:
        name = entry["vm_name"]
        key = name.lower()
        if key in seen_vms:
            raise AggregationError(f"duplicate vm_name: {name}")
        seen_vms.add(key)

    entries.sort(key=lambda item: item["vm_name"])
    pass_count = sum(
        1 for entry in entries
        if _is_entry_pass(entry, max_sig_age_hours, allow_unsigned=allow_unsigned)
    )
    fail_count = len(entries) - pass_count

    aggregated_at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return {
        "schema": 1,
        "artifact_kind": kind,
        "artifact_sha256": carried["artifact_sha256"],
        **dll_carried,
        **feature_carried,
        "stub_sha256": carried["stub_sha256"],
        "source_commit": carried["source_commit"],
        "aggregated_at": aggregated_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "vms": entries,
        "pass_count": pass_count,
        "fail_count": fail_count,
    }


def _resolve_inputs(input_dir: Path) -> list[Path]:
    if not input_dir.is_dir():
        raise AggregationError(f"inputs directory not found: {input_dir}")
    return sorted(p for p in input_dir.iterdir() if p.suffix.lower() == ".json" and p.is_file())


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--inputs",
        type=Path,
        required=True,
        help="Directory containing per-VM evidence JSONs (one *.json per VM).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("release-evidence") / "vm_matrix.json",
        help="Destination path for the aggregated vm_matrix.json.",
    )
    parser.add_argument(
        "--max-signature-age-hours",
        type=int,
        default=48,
        help="Defender signature age ceiling used to compute pass_count (default 48).",
    )
    parser.add_argument("--allow-unsigned", action="store_true",
                        help="count a recorded NotSigned status as acceptable for v1")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        inputs = _resolve_inputs(args.inputs.resolve())
        aggregated = aggregate(inputs, max_sig_age_hours=args.max_signature_age_hours,
                               allow_unsigned=args.allow_unsigned)
    except AggregationError as exc:
        print(f"vm_matrix_aggregate: {exc}", file=sys.stderr)
        return 1

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(aggregated, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"vm_matrix_aggregate: wrote {args.output} "
        f"(vms={len(aggregated['vms'])}, pass={aggregated['pass_count']}, fail={aggregated['fail_count']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
