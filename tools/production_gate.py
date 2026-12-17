#!/usr/bin/env python3
"""Fail closed until Lethe's declared EXE/DLL production contract is proven."""
from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import re
import struct
import subprocess
import sys
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from packer import container, report, stub_manifest
from packer.container import V1_SCOPE


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MATRIX = ROOT / "docs" / "production_compatibility.json"
DEFAULT_VM_MATRIX = ROOT / "release-evidence" / "vm_matrix.json"
DEFAULT_DLL_VM_MATRIX = ROOT / "release-evidence" / "vm_matrix_dll.json"
# Per-feature clean-VM matrices: vm_matrix_feature_<suffix>.json, where
# <suffix> is a hardening row id without its "hardening." prefix, or
# "virtualization" for virtualization.selected_functions (feature_suffix()).
DEFAULT_FEATURE_VM_MATRIX_DIR = ROOT / "release-evidence"
# Mirrors scripts/vm_matrix_validate.DEFAULT_REQUIRED: one clean Windows 11
# guest, 24H2 or 25H2. Extra guests are optional and must pass when present.
DEFAULT_RELEASE_VMS = ("w11-24h2|w11-25h2",)


def _requirement_covered(requirement: str, required: tuple[str, ...]) -> bool:
    """Same rule as vm_matrix_validate.requirement_covered: "a|b" is covered by
    "a|b", "a" or "b", since one specific alternative is stricter."""
    alternatives = {alt.strip().lower() for alt in requirement.split("|") if alt.strip()}
    return any(
        names and names <= alternatives
        for names in ({alt.strip().lower() for alt in name.split("|") if alt.strip()}
                      for name in required))


VALID_TARGETS = frozenset(("exe", "dll"))

# One row per promotable runtime feature -- the runtime-hardening options and
# selected-function virtualization (packer/container.HARDENING_FLAG_ROWS names
# the flags each one qualifies) -- ordered so that a row's prerequisites are
# judged before it. Each is proven by its own clean-VM capture.
VIRTUALIZATION_FEATURE_ID = "virtualization.selected_functions"
HARDENING_FEATURE_IDS = (
    VIRTUALIZATION_FEATURE_ID,
    "hardening.anti_debug",
    "hardening.memory_guard",
    "hardening.tamper_monitor",
    "hardening.process_hardening",
    "hardening.memory_guard_bind",
    "hardening.strict_dll_search",
    "virtualization.paged_format",
    "virtualization.whole_program",
    "obfuscation.compile_time",
)
# Capture suffix (release-evidence/vm_matrix_feature_<suffix>.json) of each
# feature row that is not hardening.<suffix>.
FEATURE_SUFFIXES: Mapping[str, str] = MappingProxyType({
    VIRTUALIZATION_FEATURE_ID: "virtualization",
    "virtualization.paged_format": "virtualization_paged",
    "virtualization.whole_program": "virtualization_all",
    "obfuscation.compile_time": "obfuscation",
})
# The integrity-bound memory guard folds anti-debug's debugger-attach state
# into its page keys and refines the memory guard itself, so it can be
# promoted into v1, or proven, only with or after both.
HARDENING_ROW_PREREQUISITES: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "hardening.memory_guard_bind": ("hardening.anti_debug", "hardening.memory_guard"),
    "hardening.strict_dll_search": ("hardening.process_hardening",),
    "virtualization.paged_format": (VIRTUALIZATION_FEATURE_ID,),
    "virtualization.whole_program": (VIRTUALIZATION_FEATURE_ID,),
})
# PackInfo flags a row's clean-VM capture must carry besides its own: the
# bind capture runs with the anti-debug state it folds and the guard it needs.
HARDENING_CAPTURE_EXTRA_FLAGS: Mapping[str, int] = MappingProxyType({
    "hardening.memory_guard_bind": container.FLAG_ANTIDEBUG | container.FLAG_MEMGUARD,
    "hardening.strict_dll_search": container.FLAG_PROCESS_HARDENING,
    "virtualization.paged_format": container.FLAG_PAGED_DVM,
    "virtualization.whole_program": container.FLAG_PAGED_DVM,
})

# Rows the v1 profile does not judge. A hardening row leaves this set only
# together with its listing in packer/container.V1_PROMOTED_ROWS (approved
# opt-in); v1_promotion_problem() and tests/test_v1_promotion.py hold the two
# in step.
V1_EXCLUDED_FEATURES: frozenset[str] = frozenset()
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


def hardening_capture_flags(row_id: str) -> int:
    """PackInfo flags a per-feature clean-VM capture of ``row_id`` must carry."""
    return (container.hardening_row_flags(row_id)
            | HARDENING_CAPTURE_EXTRA_FLAGS.get(row_id, 0))


def feature_suffix(row_id: str) -> str:
    """The capture suffix of a feature row: ``hardening.<suffix>``, or
    ``virtualization`` for the virtualization row."""
    if row_id in FEATURE_SUFFIXES:
        return FEATURE_SUFFIXES[row_id]
    if row_id.startswith("hardening.") and row_id in HARDENING_FEATURE_IDS:
        return row_id[len("hardening."):]
    raise ValueError(f"not a feature row with its own capture: {row_id}")


def feature_vm_matrix_path(row_id: str,
                           directory: Path = DEFAULT_FEATURE_VM_MATRIX_DIR) -> Path:
    """``<directory>/vm_matrix_feature_<suffix>.json`` for a feature row."""
    return directory / f"vm_matrix_feature_{feature_suffix(row_id)}.json"


def v1_promotion_problem(
    excluded: frozenset[str] | None = None,
    promoted: frozenset[str] | None = None,
) -> str:
    """'' when the gate and the packer agree on which hardening rows v1 admits.

    A row is promoted when packer/container.V1_PROMOTED_ROWS lists it (so its
    flags pass --v1-release) and it is absent from V1_EXCLUDED_FEATURES (so
    the v1 gate demands its evidence). Either one alone would let a flag ship
    unjudged, or judge a flag v1 refuses. A row's prerequisites must be
    promoted with or before it.
    """
    excluded = V1_EXCLUDED_FEATURES if excluded is None else excluded
    promoted = container.V1_PROMOTED_ROWS if promoted is None else promoted
    mapped = (set(container.HARDENING_FLAG_ROWS.values())
              | set(container.FLAGLESS_FEATURE_ROWS))
    if mapped != set(HARDENING_FEATURE_IDS):
        return ("packer/container.HARDENING_FLAG_ROWS and the gate's hardening rows "
                f"differ: {sorted(mapped ^ set(HARDENING_FEATURE_IDS))}")
    unknown = sorted(set(promoted) - set(HARDENING_FEATURE_IDS))
    if unknown:
        return f"V1_PROMOTED_ROWS names rows that are not hardening rows: {unknown}"
    for row in HARDENING_FEATURE_IDS:
        in_packer = row in promoted
        in_gate = row not in excluded
        if in_packer != in_gate:
            where = ("packer/container.V1_PROMOTED_ROWS lists it but "
                     "V1_EXCLUDED_FEATURES still excludes it") if in_packer else (
                    "V1_EXCLUDED_FEATURES admits it but "
                    "packer/container.V1_PROMOTED_ROWS does not list it")
            return f"{row}: promotion is half done ({where})"
        if in_packer:
            missing = [req for req in HARDENING_ROW_PREREQUISITES.get(row, ())
                       if req not in promoted]
            if missing:
                return (f"{row} can only be promoted with or after "
                        + ", ".join(missing))
    return ""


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
        evidence = stub_manifest.loads_strict(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, ValueError) as exc:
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
        and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", source_commit) is not None,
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
    expected_artifact_kind: str | None = None,
    label: str = "",
    feature_id: str = CLEAN_VM_FEATURE_ID,
    expected_feature: str | None = None,
    missing_status: str = "unverified",
) -> dict[str, Any]:
    """Mutate ``release.clean_vm_matrix`` status based on a vm_matrix.json file.

    ``expected_artifact_kind`` (``"exe"`` or ``"dll"``) requires the matrix to
    have been captured for that kind of artifact; ``label`` prefixes the
    blocker text (``"DLL "`` for the v1 DLL matrix).

    ``feature_id`` names the row to set (a per-feature matrix sets its
    hardening row), ``expected_feature`` is passed to the validator so a
    matrix captured for another feature, or for none, is malformed, and
    ``missing_status`` is the status an absent matrix leaves.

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
            feature_id,
            status=missing_status,
            blocker=f"{label}clean-VM matrix evidence is missing",
        )
        return matrix
    file_label = ("vm_matrix.json" if feature_id == CLEAN_VM_FEATURE_ID
                  else vm_matrix_path.name)

    validate_module = _load_vm_matrix_validator()
    if validate_module is None:
        return matrix

    try:
        payload = stub_manifest.loads_strict(vm_matrix_path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, ValueError) as exc:
        _apply_feature_status(
            matrix,
            feature_id,
            status="blocked",
            blocker=f"{label}{file_label} cannot be read: {exc}",
        )
        return matrix

    if expected_feature is not None and not _accepts_keyword(
            validate_module.validate, "expected_feature"):
        _apply_feature_status(
            matrix,
            feature_id,
            status="blocked",
            blocker=(f"{label}scripts/vm_matrix_validate.py cannot check a "
                     "per-feature matrix (no expected_feature limit)"),
        )
        return matrix

    try:
        limits = {} if max_evidence_age_hours is None else {
            "max_evidence_age_hours": max_evidence_age_hours}
        if expected_artifact_kind is not None:
            limits["expected_artifact_kind"] = expected_artifact_kind
        if expected_feature is not None:
            limits["expected_feature"] = expected_feature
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
            feature_id,
            status="blocked",
            blocker=f"{label}{file_label} is malformed: {exc}",
        )
        return matrix
    except validate_module.MatrixInvalid as exc:
        failures = exc.failures[:3]
        summary = "; ".join(failures)
        if len(exc.failures) > len(failures):
            summary += f" (+{len(exc.failures) - len(failures)} more)"
        _apply_feature_status(
            matrix,
            feature_id,
            status="partial",
            blocker=f"{label}clean-VM matrix did not pass release criteria: {summary}",
        )
        return matrix

    _apply_feature_status(
        matrix,
        feature_id,
        status="proven",
        blocker="",
    )
    return matrix


def _load_vm_matrix_validator() -> Any:
    """scripts/vm_matrix_validate.py as a module, or None if it cannot load.

    Loaded from its path so the gate stays usable even when the ``scripts``
    folder has not been added to sys.path (e.g. in a vendored distribution).
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "lethe_vm_matrix_validate", ROOT / "scripts" / "vm_matrix_validate.py"
    )
    if spec is None or spec.loader is None:
        return None
    validate_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(validate_module)
    return validate_module


def _accepts_keyword(function: Any, name: str) -> bool:
    try:
        parameters = inspect.signature(function).parameters
    except (TypeError, ValueError):
        return False
    return name in parameters or any(
        parameter.kind is inspect.Parameter.VAR_KEYWORD
        for parameter in parameters.values())


def _failed_native_checks(feature: dict[str, Any],
                          evidence: dict[str, Any] | None) -> list[str]:
    checks = feature.get("native_checks", [])
    if evidence is None:
        return list(checks)
    return [check for check in checks if evidence["by_id"].get(check) != "passed"]


def apply_hardening_promotion(
    matrix: dict[str, Any],
    evidence: dict[str, Any] | None,
    *,
    matrix_dir: Path | None = DEFAULT_FEATURE_VM_MATRIX_DIR,
    artifact_sha256: Mapping[str, str] | None = None,
    required_vms: tuple[str, ...] = DEFAULT_RELEASE_VMS,
    max_signature_age_hours: int = 48,
    max_evidence_age_hours: int | None = None,
    expected_stub_sha256: str | None = None,
    source_commit_check: Any = None,
) -> dict[str, Any]:
    """Derive each ``hardening.*`` row from its own evidence.

    A row becomes ``proven`` only when all of these hold:

    * its ``native_checks`` passed in the production-corpus ``evidence``;
    * ``--release-feature-artifact`` named the packed EXE it was captured for
      (``artifact_sha256[row]``; main() has already checked that artifact's
      PackInfo flags, kind and stub);
    * its prerequisite rows (``HARDENING_ROW_PREREQUISITES``) are proven;
    * its per-feature clean-VM matrix
      (``feature_vm_matrix_path(row, matrix_dir)``) validates for that
      feature, that artifact and the judged stub, the same way
      ``release.clean_vm_matrix`` is judged.

    Without a matrix and an artifact the row keeps its declared status (a
    declared ``proven`` is forced back to ``experimental``). Otherwise an
    unmet condition holds it at its declared non-proven status, or
    ``experimental``, with a blocker naming what is missing; a matrix that
    is present but malformed or failing sets ``blocked`` / ``partial`` as for
    the release matrix. Feature captures are test packs of a fixture, so an
    unsigned artifact is accepted and every guest must report its hash.
    """
    artifact_sha256 = artifact_sha256 or {}
    for row in HARDENING_FEATURE_IDS:
        feature = next((item for item in matrix.get("features", [])
                        if item.get("id") == row), None)
        if feature is None:
            continue
        declared = feature.get("status")
        held = declared if declared != "proven" else "experimental"
        path = feature_vm_matrix_path(row, matrix_dir) if matrix_dir is not None else None
        present = path is not None and path.is_file()
        artifact = artifact_sha256.get(row)
        if not present and artifact is None:
            if declared == "proven":
                _apply_feature_status(
                    matrix, row, status="experimental",
                    blocker=(f"per-feature clean-VM matrix "
                             f"{feature_vm_matrix_path(row, Path('release-evidence')).as_posix()} "
                             "and its --release-feature-artifact are missing"))
            continue
        problems: list[str] = []
        if not present:
            name = path.name if path is not None else feature_vm_matrix_path(row).name
            problems.append(f"per-feature clean-VM matrix {name} is missing")
        if artifact is None:
            problems.append(f"needs --release-feature-artifact {row}=PATH, the packed "
                            "EXE its clean-VM matrix was captured for")
        unmet = [req for req in HARDENING_ROW_PREREQUISITES.get(row, ())
                 if _feature_status(matrix, req) != "proven"]
        if unmet:
            problems.append("can only be proven with or after " + ", ".join(unmet))
        if not feature.get("native_checks"):
            problems.append("declares no native_checks")
        else:
            failed = _failed_native_checks(feature, evidence)
            if failed:
                problems.append("native evidence is missing or failed for: "
                                + ", ".join(failed))
        if problems:
            _apply_feature_status(matrix, row, status=held, blocker="; ".join(problems))
            continue
        apply_vm_matrix_promotion(
            matrix, path,
            required_vms=required_vms,
            max_signature_age_hours=max_signature_age_hours,
            max_evidence_age_hours=max_evidence_age_hours,
            expected_stub_sha256=expected_stub_sha256,
            expected_artifact_sha256=artifact,
            source_commit_check=source_commit_check,
            allow_unsigned=True,
            require_guest_hash=True,
            expected_artifact_kind="exe",
            label=f"{row} ",
            feature_id=row,
            expected_feature=row,
            missing_status=held,
        )
    return matrix


def release_artifact_stub_problem(artifact: bytes, stub: Path) -> str:
    """'' when ``artifact`` was packed with ``stub``, judged by the stub build id
    that tools/identify_lethe.py reads from both (a hash of the stub's code)."""
    from tools import identify_lethe
    try:
        stub_bytes = stub.read_bytes()
    except OSError as exc:
        return f"cannot read the stub being judged: {exc}"
    artifact_id = identify_lethe.identify(artifact).get("stub_build_id")
    stub_id = identify_lethe.identify(stub_bytes).get("stub_build_id")
    if not artifact_id:
        return "the release artifact carries no stub build id"
    if not stub_id:
        return "the stub being judged has no stub build id"
    if artifact_id != stub_id:
        return (f"the release artifact was packed with stub build {artifact_id[:16]}, "
                f"not with the stub being judged ({stub_id[:16]})")
    return ""


def _has_certificate_table(data: bytes) -> bool:
    """Whether a PE32+ image has an Authenticode certificate table."""
    try:
        pe = int.from_bytes(data[0x3C:0x40], "little")
        if data[pe:pe + 4] != b"PE\0\0":
            return False
        opt = pe + 24
        if int.from_bytes(data[opt:opt + 2], "little") != 0x20B:
            return False
        entry = opt + 112 + 4 * 8          # data directory 4: security
        return int.from_bytes(data[entry + 4:entry + 8], "little") > 0
    except (IndexError, ValueError):
        return False


def release_artifact_signature_problem(artifact: bytes, vm_matrix_path: Path) -> str:
    """'' when each guest's Authenticode status agrees with the artifact: a
    guest cannot report "Valid" for an unsigned file, or "NotSigned" for a
    signed one (red-team R3-PROV-9)."""
    try:
        payload = stub_manifest.loads_strict(vm_matrix_path.read_text(encoding="utf-8-sig"))
        statuses = {str(e.get("vm_name")): e.get("authenticode_status")
                    for e in payload.get("vms", []) if isinstance(e, dict)}
    except (OSError, UnicodeError, ValueError, AttributeError):
        return ""          # an unreadable matrix is reported by its own check
    signed = _has_certificate_table(artifact)
    for vm, status in sorted(statuses.items()):
        if signed and status == "NotSigned":
            return f"{vm} reports the release artifact unsigned, but it has a signature"
        if not signed and status not in ("NotSigned", None):
            return f"{vm} reports Authenticode {status} for an unsigned release artifact"
    return ""


def _source_commit_problem(commit: str, root: Path, sources_sha256: str | None = None) -> str:
    """'' when ``commit`` still describes the checkout's stub; otherwise why not.

    Two checks, both required: the stub's own native inputs
    (``stub_manifest.NATIVE_PROVENANCE_PATHS``) are unchanged since ``commit``,
    and nothing else that can change a packed artifact has changed either
    (``vm_matrix_commit_problem``).
    """
    problem = stub_manifest.native_source_drift(commit, root, sources_sha256)
    if problem:
        return problem
    return vm_matrix_commit_problem(commit, root)


def _tracked_stub_problem(stub: Path, scope: str, root: Path = ROOT) -> str:
    """Return why the tracked prebuilt is not clean-source evidence, or ''."""
    try:
        blob = stub.read_bytes()
        manifest = stub_manifest.load_manifest(stub)
    except OSError as exc:
        return f"tracked prebuilt cannot be read: {exc}"
    except stub_manifest.StubManifestError as exc:
        return f"tracked prebuilt {exc}"
    problem = stub_manifest.first_problem(manifest, blob, stub.name)
    if problem:
        return f"tracked prebuilt {problem}"
    if manifest.get("production_scope") == V1_SCOPE and scope not in ("exe", "dll", V1_SCOPE):
        return "tracked prebuilt is qualified only for the v1 profile"
    problem = _source_commit_problem(manifest["source_commit"], root,
                                     manifest.get("native_sources_sha256"))
    if problem:
        return f"tracked prebuilt native inputs are not bound to the current source: {problem}"
    return ""


def _candidate_stub_problem(
    stub: Path, evidence: dict[str, Any] | None, root: Path = ROOT
) -> str:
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
    problem = _source_commit_problem(evidence.get("source_commit"), root)
    if problem:
        return f"candidate stub evidence is not bound to the current source: {problem}"
    return ""


def apply_stub_provenance(
    matrix: dict[str, Any],
    evidence: dict[str, Any] | None = None,
    *,
    prebuilt_stub: Path = DEFAULT_PREBUILT_STUB,
    candidate_stub: Path | None = None,
    scope: str = "all",
    root: Path = ROOT,
) -> dict[str, Any]:
    """Derive ``provenance.fresh_native_stub`` from the stub it describes.

    The declared status of this row cannot be trusted in either direction, so
    it is always recomputed:

    * Without ``candidate_stub``, the row is ``proven`` only when the tracked
      prebuilt's manifest passes the shared release-manifest rules
      (``packer/stub_manifest.py``) for exactly those bytes and its source
      commit is an ancestor of HEAD with the stub's native inputs (and every
      other packing input) unchanged since; ``blocked`` otherwise.
    * With ``candidate_stub`` (a promotion run, before anything is published),
      the row is ``proven`` only when the supplied native evidence was produced
      by exactly that stub from a clean source tree, passed, and names a source
      commit that still describes the checkout by the same rule. This is what
      lets a fresh stub be promoted at all: the tracked prebuilt cannot become
      clean until promotion succeeds.

    Every other row is unaffected. The ``matrix`` argument is mutated in place
    and also returned.
    """
    if candidate_stub is not None:
        problem = _candidate_stub_problem(candidate_stub, evidence, root)
    else:
        problem = _tracked_stub_problem(prebuilt_stub, scope, root)
    _apply_feature_status(
        matrix,
        STUB_PROVENANCE_FEATURE_ID,
        status="blocked" if problem else "proven",
        blocker=problem,
    )
    return matrix


def _feature_status(matrix: dict[str, Any], feature_id: str) -> str | None:
    for feature in matrix.get("features", []):
        if feature.get("id") == feature_id:
            return feature.get("status")
    return None


def _pe_is_dll(data: bytes) -> bool:
    """IMAGE_FILE_DLL in the COFF header; False when the header is unreadable
    (the packed-output validation reports that)."""
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            return False
        return bool(struct.unpack_from("<H", data, e_lfanew + 22)[0] & 0x2000)
    except struct.error:
        return False


def _release_artifact_sha256(path: Path | None, flag: str, judged_stub: Path,
                             vm_matrix_path: Path | None, *, kind: str | None,
                             required_flags: int | None = None,
                             feature_v1: bool = False) -> str | None:
    """Check one release artifact and return its SHA-256 (None when absent).

    For v1 (``kind`` set) it must be a valid v1 pack of that kind. With
    ``required_flags`` (a per-feature capture) it must be a valid packed EXE
    whose PackInfo flags, as the packer's own validator reads them, include
    those bits; with ``feature_v1`` it must also be a valid v1 pack, the
    way a publisher who opts in to a promoted feature builds. It must come
    from the stub being judged: the evidence binds
    both hashes, but not one to the other (red-team R3-PROV-4). Each guest's
    Authenticode status must agree with it (R3-PROV-9)."""
    if path is None:
        return None
    try:
        artifact = path.resolve().read_bytes()
    except OSError as exc:
        raise MatrixError(f"cannot read {flag}: {exc}") from exc
    if required_flags is not None:
        validation = report.validate_packed_bytes(artifact, v1=feature_v1)
        _require(validation.ok, f"packed artifact rejected ({flag}): {validation.reason}")
        _require(not _pe_is_dll(artifact), f"{flag} must be a packed x64 EXE, not a DLL")
        missing = required_flags & ~validation.flags
        _require(not missing,
                 f"{flag} was not packed with the feature it qualifies "
                 f"(PackInfo flags 0x{validation.flags:x} lack 0x{missing:x})")
    if kind is not None:
        validation = report.validate_packed_bytes(artifact, v1=True)
        _require(validation.ok, f"v1 release artifact rejected ({flag}): {validation.reason}")
        is_dll = _pe_is_dll(artifact)
        _require(is_dll == (kind == "dll"),
                 f"{flag} must be a packed x64 {kind.upper()}, "
                 f"not a {'DLL' if is_dll else 'EXE'}")
    problem = release_artifact_stub_problem(artifact, judged_stub)
    _require(not problem, problem)
    if vm_matrix_path and vm_matrix_path.is_file():
        problem = release_artifact_signature_problem(artifact, vm_matrix_path)
        _require(not problem, problem)
    return hashlib.sha256(artifact).hexdigest()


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
    v1 = scope == V1_SCOPE
    targets = VALID_TARGETS if scope in ("all", V1_SCOPE) else frozenset((scope,))
    selected = [
        feature
        for feature in matrix["features"]
        if feature["required"] and targets.intersection(feature["applies_to"])
        and not (v1 and feature["id"] in V1_EXCLUDED_FEATURES)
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
    parser.add_argument("--scope", choices=("exe", "dll", "all", V1_SCOPE), default="all")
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
        help="Comma-separated required VM names; a|b accepts either. v1 always "
        "requires a release guest (w11-24h2|w11-25h2); more names add coverage.",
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
        "must have been captured for these bytes. For --scope v1, the packed "
        "x64 EXE.",
    )
    parser.add_argument(
        "--dll-vm-matrix",
        type=Path,
        default=DEFAULT_DLL_VM_MATRIX,
        help=(
            "--scope v1 only: the aggregated clean-VM matrix captured for "
            "--release-dll-artifact (vm_matrix_run.ps1 -DllHost). Default: "
            f"{DEFAULT_DLL_VM_MATRIX.relative_to(ROOT).as_posix()}"
        ),
    )
    parser.add_argument(
        "--release-dll-artifact",
        type=Path,
        help="--scope v1 only: the exact packed x64 DLL being qualified; the "
        "DLL clean-VM matrix must have been captured for these bytes.",
    )
    parser.add_argument(
        "--feature-vm-matrix-dir",
        type=Path,
        default=DEFAULT_FEATURE_VM_MATRIX_DIR,
        help=(
            "Directory of per-feature clean-VM matrices, "
            "vm_matrix_feature_<suffix>.json for each hardening.<suffix> row "
            "(vm_matrix_run.ps1 for one feature). Default: "
            f"{DEFAULT_FEATURE_VM_MATRIX_DIR.relative_to(ROOT).as_posix()}"
        ),
    )
    parser.add_argument(
        "--release-feature-artifact",
        action="append",
        default=[],
        metavar="ROW=PATH",
        help=(
            "The exact packed x64 EXE a hardening row's per-feature matrix was "
            "captured for, e.g. hardening.anti_debug=app.packed.exe; its "
            "PackInfo flags must include the row's options. Repeat per row."
        ),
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
        v1 = args.scope == V1_SCOPE
        # Every scope needs at least the release guests: a shorter list would
        # let one convenient guest prove "clean" (red-team R3-PROV-9).
        _require(all(_requirement_covered(req, required_vms)
                     for req in DEFAULT_RELEASE_VMS),
                 "the gate requires all release VMs: " + ", ".join(DEFAULT_RELEASE_VMS))
        if v1 and evidence is not None:
            _require(evidence.get("scope") == V1_SCOPE,
                     "native corpus evidence does not match the v1 profile")
            _require(evidence["stub_sha256"] == judged_stub_sha256,
                     "v1 native evidence belongs to a different stub")
        if evidence is not None:
            problem = vm_matrix_commit_problem(evidence["source_commit"])
            _require(not problem, problem)

        _require(v1 or not args.release_dll_artifact,
                 "--release-dll-artifact is for --scope v1")
        dll_vm_matrix_path = args.dll_vm_matrix.resolve() if args.dll_vm_matrix else None
        problem = v1_promotion_problem()
        _require(not problem, problem)
        feature_matrix_dir = (args.feature_vm_matrix_dir.resolve()
                              if args.feature_vm_matrix_dir else None)
        feature_artifact_sha256: dict[str, str] = {}
        for item in args.release_feature_artifact:
            row, sep, value = item.partition("=")
            row = row.strip()
            _require(sep == "=" and value.strip(),
                     f"--release-feature-artifact expects ROW=PATH, got {item!r}")
            _require(row in HARDENING_FEATURE_IDS,
                     f"--release-feature-artifact names an unknown hardening row: {row!r}")
            _require(row not in feature_artifact_sha256,
                     f"--release-feature-artifact names {row} twice")
            flag = f"--release-feature-artifact {row}"
            feature_artifact_sha256[row] = _release_artifact_sha256(
                Path(value.strip()), flag, judged_stub,
                feature_vm_matrix_path(row, feature_matrix_dir)
                if feature_matrix_dir is not None else None,
                kind=None, required_flags=hardening_capture_flags(row),
                feature_v1=v1)
        release_artifact_sha256 = _release_artifact_sha256(
            args.release_artifact, "--release-artifact", judged_stub, vm_matrix_path,
            kind="exe" if v1 else None)
        release_dll_artifact_sha256 = _release_artifact_sha256(
            args.release_dll_artifact, "--release-dll-artifact", judged_stub,
            dll_vm_matrix_path, kind="dll")

        promotion = dict(
            required_vms=required_vms,
            max_signature_age_hours=args.vm_matrix_max_signature_age_hours,
            max_evidence_age_hours=args.vm_matrix_max_evidence_age_hours,
            expected_stub_sha256=judged_stub_sha256,
            source_commit_check=vm_matrix_commit_problem,
            allow_unsigned=v1,
            require_guest_hash=v1,
        )
        if v1 and not (release_artifact_sha256 and release_dll_artifact_sha256):
            _apply_feature_status(
                matrix, CLEAN_VM_FEATURE_ID, status="unverified",
                blocker="v1 requires --release-artifact with the exact packed x64 EXE "
                        "and --release-dll-artifact with the exact packed x64 DLL",
            )
        else:
            apply_vm_matrix_promotion(
                matrix,
                vm_matrix_path if vm_matrix_path and vm_matrix_path.is_file() else None,
                expected_artifact_sha256=release_artifact_sha256,
                expected_artifact_kind="exe" if v1 else None,
                **promotion,
            )
            # v1 qualifies EXEs and DLLs: the row is proven only when the
            # DLL matrix passes too.
            if v1 and _feature_status(matrix, CLEAN_VM_FEATURE_ID) == "proven":
                apply_vm_matrix_promotion(
                    matrix,
                    dll_vm_matrix_path if dll_vm_matrix_path and dll_vm_matrix_path.is_file()
                    else None,
                    expected_artifact_sha256=release_dll_artifact_sha256,
                    expected_artifact_kind="dll",
                    label="DLL ",
                    **promotion,
                )
        apply_hardening_promotion(
            matrix,
            evidence,
            matrix_dir=feature_matrix_dir,
            artifact_sha256=feature_artifact_sha256,
            required_vms=required_vms,
            max_signature_age_hours=args.vm_matrix_max_signature_age_hours,
            max_evidence_age_hours=args.vm_matrix_max_evidence_age_hours,
            expected_stub_sha256=judged_stub_sha256,
            source_commit_check=vm_matrix_commit_problem,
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
