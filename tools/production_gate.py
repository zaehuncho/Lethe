#!/usr/bin/env python3
"""Fail closed until Lethe's declared EXE/DLL production contract is proven."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from packer import report
from packer.container import V1_EXE_SCOPE


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MATRIX = ROOT / "docs" / "production_compatibility.json"
DEFAULT_VM_MATRIX = ROOT / "release-evidence" / "vm_matrix.json"
DEFAULT_RELEASE_VMS = ("w10-22h2", "w11-23h2", "w11-24h2")
VALID_TARGETS = frozenset(("exe", "dll"))
V1_EXE_EXCLUDED_FEATURES = frozenset((
    "virtualization.selected_functions",
    "hardening.runtime_layers",
))
VALID_STATUSES = frozenset(
    ("proven", "failing", "blocked", "partial", "experimental", "unverified")
)
ID_PATTERN = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*\Z")

# Feature id whose declared status is promoted dynamically from the clean-VM
# compatibility matrix evidence file. See docs/RELEASE_ENGINEERING_V2.md §6.4
# and scripts/vm_matrix_validate.py for the contract.
CLEAN_VM_FEATURE_ID = "release.clean_vm_matrix"

# Feature id whose status is derived from the native stub itself rather than
# declared: the tracked prebuilt's manifest, or, during a promotion run, the
# candidate stub together with the native evidence it produced.
STUB_PROVENANCE_FEATURE_ID = "provenance.fresh_native_stub"
DEFAULT_PREBUILT_STUB = ROOT / "stub" / "prebuilt" / "lethe_stub_x64.dll"


class MatrixError(ValueError):
    """The compatibility declaration is malformed or internally dishonest."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise MatrixError(message)


def load_matrix(path: Path) -> dict[str, Any]:
    try:
        matrix = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MatrixError(f"cannot read compatibility matrix {path}: {exc}") from exc
    _require(isinstance(matrix, dict), "matrix root must be an object")
    _require(matrix.get("schema") == 1, "matrix schema must be 1")
    declared_statuses = matrix.get("status_values")
    _require(
        isinstance(declared_statuses, list)
        and set(declared_statuses) == VALID_STATUSES,
        "matrix status_values do not match the gate contract",
    )
    features = matrix.get("features")
    _require(isinstance(features, list) and features, "matrix features must be non-empty")

    seen: set[str] = set()
    for index, feature in enumerate(features):
        label = f"feature[{index}]"
        _require(isinstance(feature, dict), f"{label} must be an object")
        feature_id = feature.get("id")
        _require(
            isinstance(feature_id, str) and ID_PATTERN.fullmatch(feature_id) is not None,
            f"{label} has an invalid id",
        )
        _require(feature_id not in seen, f"duplicate feature id: {feature_id}")
        seen.add(feature_id)
        _require(
            isinstance(feature.get("title"), str) and feature["title"].strip(),
            f"{feature_id}: title is required",
        )
        applies_to = feature.get("applies_to")
        _require(
            isinstance(applies_to, list)
            and applies_to
            and len(applies_to) == len(set(applies_to))
            and set(applies_to) <= VALID_TARGETS,
            f"{feature_id}: applies_to must contain unique exe/dll targets",
        )
        _require(
            isinstance(feature.get("required"), bool),
            f"{feature_id}: required must be boolean",
        )
        status = feature.get("status")
        _require(status in VALID_STATUSES, f"{feature_id}: invalid status {status!r}")
        native_checks = feature.get("native_checks", [])
        _require(
            isinstance(native_checks, list)
            and len(native_checks) == len(set(native_checks))
            and all(
                isinstance(check, str) and ID_PATTERN.fullmatch(check) is not None
                for check in native_checks
            ),
            f"{feature_id}: native_checks must contain unique check ids",
        )
        evidence = feature.get("evidence")
        _require(isinstance(evidence, list) and evidence, f"{feature_id}: evidence is required")
        for evidence_index, item in enumerate(evidence):
            _require(
                isinstance(item, dict),
                f"{feature_id}: evidence[{evidence_index}] must be an object",
            )
            evidence_path = item.get("path")
            _require(
                isinstance(evidence_path, str) and evidence_path.strip(),
                f"{feature_id}: evidence[{evidence_index}] path is required",
            )
            resolved = (ROOT / evidence_path).resolve()
            try:
                resolved.relative_to(ROOT.resolve())
            except ValueError as exc:
                raise MatrixError(
                    f"{feature_id}: evidence path escapes repository: {evidence_path}"
                ) from exc
            _require(resolved.is_file(), f"{feature_id}: missing evidence path {evidence_path}")
            _require(
                isinstance(item.get("type"), str) and item["type"].strip(),
                f"{feature_id}: evidence[{evidence_index}] type is required",
            )
            _require(
                isinstance(item.get("claim"), str) and item["claim"].strip(),
                f"{feature_id}: evidence[{evidence_index}] claim is required",
            )
        if feature["required"] and status != "proven":
            _require(
                isinstance(feature.get("blocker"), str) and feature["blocker"].strip(),
                f"{feature_id}: required non-proven feature needs a blocker",
            )
    return matrix


def load_evidence(path: Path) -> dict[str, Any]:
    try:
        evidence = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MatrixError(f"cannot read native evidence {path}: {exc}") from exc
    _require(isinstance(evidence, dict), "native evidence root must be an object")
    _require(evidence.get("schema") == 1, "native evidence schema must be 1")
    _require(
        isinstance(evidence.get("tracked_source_dirty"), bool),
        "native evidence tracked_source_dirty must be boolean",
    )
    source_commit = evidence.get("source_commit")
    _require(
        isinstance(source_commit, str)
        and re.fullmatch(r"[0-9a-f]{40}", source_commit) is not None,
        "native evidence source_commit must be a full lowercase Git id",
    )
    stub_path_value = evidence.get("stub_path")
    stub_sha256 = evidence.get("stub_sha256")
    _require(
        isinstance(stub_path_value, str) and stub_path_value,
        "native evidence stub_path is required",
    )
    _require(
        isinstance(stub_sha256, str)
        and re.fullmatch(r"[0-9a-f]{64}", stub_sha256) is not None,
        "native evidence stub_sha256 must be lowercase SHA-256",
    )
    stub_path = Path(stub_path_value)
    _require(stub_path.is_file(), f"native evidence stub is missing: {stub_path}")
    actual_stub_sha256 = hashlib.sha256(stub_path.read_bytes()).hexdigest()
    _require(
        actual_stub_sha256 == stub_sha256,
        "native evidence stub SHA-256 does not match the current artifact",
    )
    tests = evidence.get("tests")
    _require(isinstance(tests, list) and tests, "native evidence tests must be non-empty")
    by_id: dict[str, str] = {}
    for index, item in enumerate(tests):
        _require(isinstance(item, dict), f"native evidence test[{index}] must be an object")
        check_id = item.get("id")
        status = item.get("status")
        _require(
            isinstance(check_id, str) and ID_PATTERN.fullmatch(check_id) is not None,
            f"native evidence test[{index}] has invalid id",
        )
        _require(check_id not in by_id, f"duplicate native evidence id: {check_id}")
        _require(status in ("passed", "failed"), f"{check_id}: invalid evidence status")
        by_id[check_id] = status
    passed = sum(status == "passed" for status in by_id.values())
    _require(evidence.get("passed") == passed, "native evidence passed count is inconsistent")
    _require(evidence.get("total") == len(by_id), "native evidence total count is inconsistent")
    _require(
        evidence.get("ready") is (passed == len(by_id)),
        "native evidence ready state is inconsistent",
    )
    return {**evidence, "by_id": by_id}


# Paths that cannot change a packed artifact: the evidence itself, docs, and the
# published prebuilt (the matrix already pins its bytes through stub_sha256).
VM_MATRIX_COMMIT_IGNORED_PATHS = ("release-evidence", "docs", "stub/prebuilt")


def vm_matrix_commit_problem(commit: str, root: Path = ROOT) -> str:
    """'' when ``commit`` is an ancestor of HEAD and the tree differs from it
    only under release-evidence/, docs/ or stub/prebuilt/; otherwise why not."""
    git = ["git", "-c", f"safe.directory={root.as_posix()}", "-C", str(root)]
    try:
        ancestor = subprocess.run(
            git + ["merge-base", "--is-ancestor", commit, "HEAD"],
            capture_output=True, text=True, check=False, timeout=60)
        if ancestor.returncode != 0:
            return f"source commit {commit[:12]} is not an ancestor of HEAD"
        diff = subprocess.run(
            git + ["diff", "--quiet", commit, "HEAD", "--", "."]
            + [f":(exclude){path}" for path in VM_MATRIX_COMMIT_IGNORED_PATHS],
            capture_output=True, text=True, check=False, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        return f"cannot verify the matrix source commit with git: {exc}"
    if diff.returncode == 1:
        return (f"source tree changed since the matrix commit {commit[:12]} "
                "(outside release-evidence/, docs/ and stub/prebuilt/)")
    if diff.returncode != 0:
        return f"cannot compare the matrix source commit {commit[:12]} with HEAD"
    return ""


def apply_vm_matrix_promotion(
    matrix: dict[str, Any],
    vm_matrix_path: Path | None,
    *,
    required_vms: tuple[str, ...] = DEFAULT_RELEASE_VMS,
    max_signature_age_hours: int = 48,
    max_evidence_age_hours: int | None = None,
    expected_stub_sha256: str | None = None,
    expected_artifact_sha256: str | None = None,
    source_commit_check: Any = None,
    allow_unsigned: bool = False,
    require_guest_hash: bool = False,
) -> dict[str, Any]:
    """Mutate ``release.clean_vm_matrix`` status based on a vm_matrix.json file.

    ``expected_stub_sha256`` / ``expected_artifact_sha256`` bind the matrix to
    the stub and release artifact being judged, and ``source_commit_check``
    (``commit -> problem or ''``) to the checked-out tree; the command-line
    gate always supplies the stub and commit checks.

    Transitions:

    * ``vm_matrix_path`` is None or file does not exist -> row is forced back
      to ``unverified`` even if the declaration claimed ``proven``.
    * File exists and ``vm_matrix_validate.validate`` succeeds -> row is
      promoted to ``proven``.
    * File exists but is malformed -> row becomes ``blocked`` with a diagnostic.
    * File exists but fails release criteria -> row becomes ``partial`` with a
      diagnostic listing the first failures.

    The ``matrix`` argument is mutated in place and also returned.
    """
    if vm_matrix_path is None or not vm_matrix_path.is_file():
        _apply_feature_status(
            matrix,
            CLEAN_VM_FEATURE_ID,
            status="unverified",
            blocker="clean-VM matrix evidence is missing",
        )
        return matrix

    # Local import so the gate stays usable even when the ``scripts`` folder
    # has not been added to sys.path (e.g. in a vendored distribution).
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "lethe_vm_matrix_validate", ROOT / "scripts" / "vm_matrix_validate.py"
    )
    if spec is None or spec.loader is None:
        return matrix
    validate_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(validate_module)

    try:
        payload = json.loads(vm_matrix_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        _apply_feature_status(
            matrix,
            CLEAN_VM_FEATURE_ID,
            status="blocked",
            blocker=f"vm_matrix.json cannot be read: {exc}",
        )
        return matrix

    try:
        limits = {} if max_evidence_age_hours is None else {
            "max_evidence_age_hours": max_evidence_age_hours}
        validate_module.validate(
            payload,
            required_vms=required_vms,
            max_sig_age_hours=max_signature_age_hours,
            expected_stub_sha256=expected_stub_sha256,
            expected_artifact_sha256=expected_artifact_sha256,
            allow_unsigned=allow_unsigned,
            require_guest_hash=require_guest_hash,
            **limits,
        )
        if source_commit_check is not None:
            problem = source_commit_check(payload["source_commit"])
            if problem:
                raise validate_module.MatrixInvalid([problem])
    except validate_module.MatrixMalformed as exc:
        _apply_feature_status(
            matrix,
            CLEAN_VM_FEATURE_ID,
            status="blocked",
            blocker=f"vm_matrix.json is malformed: {exc}",
        )
        return matrix
    except validate_module.MatrixInvalid as exc:
        failures = exc.failures[:3]
        summary = "; ".join(failures)
        if len(exc.failures) > len(failures):
            summary += f" (+{len(exc.failures) - len(failures)} more)"
        _apply_feature_status(
            matrix,
            CLEAN_VM_FEATURE_ID,
            status="partial",
            blocker=f"clean-VM matrix did not pass release criteria: {summary}",
        )
        return matrix

    _apply_feature_status(
        matrix,
        CLEAN_VM_FEATURE_ID,
        status="proven",
        blocker="",
    )
    return matrix


def _tracked_stub_problem(stub: Path, scope: str) -> str:
    """Return why the tracked prebuilt is not clean-source evidence, or ''."""
    manifest_path = stub.with_name(stub.stem + ".manifest.json")
    try:
        blob = stub.read_bytes()
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return f"tracked prebuilt or its manifest cannot be read: {exc}"
    if not isinstance(manifest, dict) or manifest.get("schema") != 1:
        return "tracked prebuilt manifest has an unsupported schema"
    if manifest.get("artifact") != stub.name:
        return "tracked prebuilt manifest names a different artifact"
    if manifest.get("size_bytes") != len(blob):
        return "tracked prebuilt size does not match its manifest"
    if manifest.get("sha256") != hashlib.sha256(blob).hexdigest():
        return "tracked prebuilt SHA-256 does not match its manifest"
    status = manifest.get("provenance_status")
    if status != "clean" or manifest.get("source_dirty") is not False:
        return (
            f"tracked prebuilt manifest is {status or 'unlabelled'} and cannot "
            "be used for a release artifact"
        )
    if manifest.get("production_scope") == V1_EXE_SCOPE and scope not in ("exe", V1_EXE_SCOPE):
        return "tracked prebuilt is qualified only for the v1 EXE profile"
    commit = manifest.get("source_commit")
    if not isinstance(commit, str) or re.fullmatch(r"[0-9a-f]{40}", commit) is None:
        return "tracked prebuilt manifest does not record a full source commit"
    problem = vm_matrix_commit_problem(commit)
    if problem:
        return f"tracked prebuilt native inputs are not bound to the current source: {problem}"
    return ""


def _candidate_stub_problem(stub: Path, evidence: dict[str, Any] | None) -> str:
    """Return why a promotion candidate is not clean-source evidence, or ''."""
    try:
        digest = hashlib.sha256(stub.read_bytes()).hexdigest()
    except OSError as exc:
        return f"candidate stub cannot be read: {exc}"
    if evidence is None:
        return "candidate stub was supplied without the native evidence it produced"
    if evidence["stub_sha256"] != digest:
        return "native evidence was produced by a different stub than the candidate"
    if evidence["tracked_source_dirty"]:
        return "candidate stub evidence came from a tracked-dirty source tree"
    if evidence.get("ready") is not True:
        return "candidate stub did not pass its native evidence run"
    return ""


def apply_stub_provenance(
    matrix: dict[str, Any],
    evidence: dict[str, Any] | None = None,
    *,
    prebuilt_stub: Path = DEFAULT_PREBUILT_STUB,
    candidate_stub: Path | None = None,
    scope: str = "all",
) -> dict[str, Any]:
    """Derive ``provenance.fresh_native_stub`` from the stub it describes.

    The declared status of this row cannot be trusted in either direction, so
    it is always recomputed:

    * Without ``candidate_stub``, the row is ``proven`` only when the tracked
      prebuilt's manifest records a clean-source build of exactly those bytes,
      and ``blocked`` otherwise.
    * With ``candidate_stub`` (a promotion run, before anything is published),
      the row is ``proven`` only when the supplied native evidence was produced
      by exactly that stub from a clean source tree and passed. This is what
      lets a fresh stub be promoted at all: the tracked prebuilt cannot become
      clean until promotion succeeds.

    Every other row is unaffected. The ``matrix`` argument is mutated in place
    and also returned.
    """
    if candidate_stub is not None:
        problem = _candidate_stub_problem(candidate_stub, evidence)
    else:
        problem = _tracked_stub_problem(prebuilt_stub, scope)
    _apply_feature_status(
        matrix,
        STUB_PROVENANCE_FEATURE_ID,
        status="blocked" if problem else "proven",
        blocker=problem,
    )
    return matrix


def _apply_feature_status(
    matrix: dict[str, Any],
    feature_id: str,
    *,
    status: str,
    blocker: str,
) -> None:
    for feature in matrix.get("features", []):
        if feature.get("id") == feature_id:
            feature["status"] = status
            if blocker:
                feature["blocker"] = blocker
            else:
                # Keep the declared blocker text as context, but strip it for
                # readability when the row has been promoted to ``proven``.
                feature.pop("blocker", None)
            return


def evaluate(
    matrix: dict[str, Any],
    scope: str,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    v1_exe = scope == V1_EXE_SCOPE
    targets = VALID_TARGETS if scope == "all" else frozenset(("exe" if v1_exe else scope,))
    selected = [
        feature
        for feature in matrix["features"]
        if feature["required"] and targets.intersection(feature["applies_to"])
        and not (v1_exe and feature["id"] in V1_EXE_EXCLUDED_FEATURES)
    ]
    _require(selected, f"scope {scope!r} selects no required features")
    blockers: list[dict[str, Any]] = []
    proven = 0
    for feature in selected:
        blocker = None
        if feature["status"] != "proven":
            blocker = {
                "id": feature["id"],
                "title": feature["title"],
                "status": feature["status"],
                "applies_to": feature["applies_to"],
                "blocker": feature.get("blocker", ""),
            }
        else:
            required_checks = feature.get("native_checks", [])
            if v1_exe:
                exe_checks = [check for check in required_checks if not check.startswith("dll.")]
                _require(not required_checks or bool(exe_checks),
                         f"{feature['id']}: v1 requires native EXE evidence")
                required_checks = exe_checks
            if required_checks and evidence is None:
                blocker = {
                    "id": feature["id"],
                    "title": feature["title"],
                    "status": "evidence-missing",
                    "applies_to": feature["applies_to"],
                    "blocker": "native evidence was not supplied for: "
                    + ", ".join(required_checks),
                }
            elif required_checks:
                failed = [
                    check
                    for check in required_checks
                    if evidence["by_id"].get(check) != "passed"
                ]
                if failed:
                    blocker = {
                        "id": feature["id"],
                        "title": feature["title"],
                        "status": "evidence-failed",
                        "applies_to": feature["applies_to"],
                        "blocker": "native evidence is missing or failed for: "
                        + ", ".join(failed),
                    }
        if blocker is None:
            proven += 1
        else:
            blockers.append(blocker)
    if evidence is not None and evidence["tracked_source_dirty"]:
        blockers.append({
            "id": "evidence.source_tree",
            "title": "Native evidence source provenance",
            "status": "evidence-dirty",
            "applies_to": sorted(targets),
            "blocker": "native evidence was produced from a tracked-dirty source tree",
        })
    return {
        "schema": 1,
        "scope": scope,
        "ready": not blockers,
        "required_features": len(selected),
        "proven_features": proven,
        "blocker_count": len(blockers),
        "blockers": blockers,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX)
    parser.add_argument("--scope", choices=("exe", "dll", "all", V1_EXE_SCOPE), default="all")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument(
        "--evidence",
        type=Path,
        help="JSON evidence emitted by tests/production_corpus.ps1",
    )
    parser.add_argument(
        "--vm-matrix",
        type=Path,
        default=DEFAULT_VM_MATRIX,
        help=(
            "Aggregated clean-VM compatibility evidence file produced by "
            "scripts/vm_matrix_aggregate.py. When present and valid, "
            f"promotes {CLEAN_VM_FEATURE_ID} to proven. Default: "
            f"{DEFAULT_VM_MATRIX.relative_to(ROOT).as_posix()}"
        ),
    )
    parser.add_argument(
        "--vm-matrix-required",
        type=str,
        default=",".join(DEFAULT_RELEASE_VMS),
        help="Comma-separated required VM names. v1 also requires the three release VMs.",
    )
    parser.add_argument(
        "--vm-matrix-max-signature-age-hours",
        type=int,
        default=48,
        help="Defender signature age ceiling used when validating --vm-matrix.",
    )
    parser.add_argument(
        "--vm-matrix-max-evidence-age-hours",
        type=int,
        default=14 * 24,
        help="Reject clean-VM evidence captured longer ago than this.",
    )
    parser.add_argument(
        "--release-artifact",
        type=Path,
        help="The exact packed artifact being qualified; the clean-VM matrix "
        "must have been captured for these bytes.",
    )
    parser.add_argument(
        "--candidate-stub",
        type=Path,
        help=(
            "Promotion run only: judge "
            f"{STUB_PROVENANCE_FEATURE_ID} against this freshly built stub "
            "and the --evidence it produced, instead of the tracked prebuilt."
        ),
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="validate schema/evidence paths without claiming production readiness",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        matrix = load_matrix(args.matrix.resolve())
        evidence = load_evidence(args.evidence.resolve()) if args.evidence else None
        vm_matrix_path = args.vm_matrix.resolve() if args.vm_matrix else None
        required_vms = tuple(
            sorted({token.strip() for token in args.vm_matrix_required.split(",") if token.strip()})
        )
        # The clean-VM matrix must describe the stub this run judges (the
        # promotion candidate, else the tracked prebuilt), the checked-out
        # source, and -- when named -- the release artifact itself.
        judged_stub = (args.candidate_stub.resolve() if args.candidate_stub
                       else DEFAULT_PREBUILT_STUB)
        try:
            judged_stub_sha256 = hashlib.sha256(judged_stub.read_bytes()).hexdigest()
        except OSError:
            judged_stub_sha256 = "0" * 64
        v1_exe = args.scope == V1_EXE_SCOPE
        if v1_exe:
            _require(set(DEFAULT_RELEASE_VMS).issubset(required_vms),
                     "v1 requires all release VMs: " + ", ".join(DEFAULT_RELEASE_VMS))
        if v1_exe and evidence is not None:
            _require(evidence.get("scope") == V1_EXE_SCOPE,
                     "native corpus evidence does not match the v1 EXE profile")
            _require(evidence["stub_sha256"] == judged_stub_sha256,
                     "v1 native evidence belongs to a different stub")
        if evidence is not None:
            problem = vm_matrix_commit_problem(evidence["source_commit"])
            _require(not problem, problem)

        release_artifact_sha256 = None
        if args.release_artifact:
            try:
                artifact = args.release_artifact.resolve().read_bytes()
            except OSError as exc:
                raise MatrixError(f"cannot read --release-artifact: {exc}") from exc
            if v1_exe:
                validation = report.validate_packed_bytes(artifact, v1_exe=True)
                _require(validation.ok, f"v1 release artifact rejected: {validation.reason}")
            release_artifact_sha256 = hashlib.sha256(artifact).hexdigest()

        if v1_exe and not release_artifact_sha256:
            _apply_feature_status(
                matrix, CLEAN_VM_FEATURE_ID, status="unverified",
                blocker="v1 requires --release-artifact with the exact packed x64 EXE",
            )
        else:
            apply_vm_matrix_promotion(
                matrix,
                vm_matrix_path if vm_matrix_path and vm_matrix_path.is_file() else None,
                required_vms=required_vms,
                max_signature_age_hours=args.vm_matrix_max_signature_age_hours,
                max_evidence_age_hours=args.vm_matrix_max_evidence_age_hours,
                expected_stub_sha256=judged_stub_sha256,
                expected_artifact_sha256=release_artifact_sha256,
                source_commit_check=vm_matrix_commit_problem,
                allow_unsigned=v1_exe,
                require_guest_hash=v1_exe,
            )
        apply_stub_provenance(
            matrix,
            evidence,
            candidate_stub=args.candidate_stub.resolve() if args.candidate_stub else None,
            scope=args.scope,
        )
        result = evaluate(matrix, args.scope, evidence)
    except MatrixError as exc:
        if args.format == "json":
            print(json.dumps({"schema": 1, "ready": False, "error": str(exc)}, sort_keys=True))
        else:
            print(f"Production compatibility gate: INVALID\n  - {exc}", file=sys.stderr)
        return 2

    if args.validate_only:
        if args.format == "json":
            print(json.dumps({**result, "validated_only": True}, sort_keys=True))
        else:
            print(
                "Production compatibility matrix: VALID "
                f"({len(matrix['features'])} declared features; readiness not asserted)"
            )
        return 0

    if args.format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
    elif result["ready"]:
        print(
            f"Production compatibility gate: PASS ({args.scope}; "
            f"{result['proven_features']}/{result['required_features']} proven)"
        )
    else:
        print(
            f"Production compatibility gate: RED ({args.scope}; "
            f"{result['proven_features']}/{result['required_features']} proven)",
            file=sys.stderr,
        )
        for blocker in result["blockers"]:
            print(
                f"  - {blocker['id']} [{blocker['status']}]: {blocker['blocker']}",
                file=sys.stderr,
            )
    return 0 if result["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
