#!/usr/bin/env python3
"""Fail-closed checks for a Lethe public-release source tree."""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT))

from packer import stub_manifest
from packer.container import V1_SCOPE

STUB = ROOT / "stub" / "prebuilt" / "lethe_stub_x64.dll"
MANIFEST = stub_manifest.manifest_path_for(STUB)
REQUIRED_FILES = (
    "LICENSE",
    "README.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "THIRD_PARTY_NOTICES.md",
    "CHANGELOG.md",
    "pyproject.toml",
    "uv.lock",
    "docs/PRODUCTION_COMPATIBILITY.md",
    "docs/production_compatibility.json",
    "tools/production_gate.py",
    "tools/promote_stub.py",
    ".github/workflows/release-candidate.yml",
)
PRIVATE_FILES = {
    ".env",
    "IMPLEMENTATION_STATUS.md",
    "NEXTGEN_PROTECTION_PLAN.md",
    "NEXTGEN_PROTECTION_PLAN_fable.md",
    "OPERATIONS.md",
    "PHASE2_PHASE3_PLAN.md",
    "RUNBOOK.md",
}
SECRET_SUFFIXES = {".key", ".pem", ".pfx", ".p12", ".ppk", ".jks", ".keystore"}
THIRD_PARTY_TEXT_ALLOWLIST = {"stub/src/miniz.c", "stub/src/miniz.h"}
BLOCKED_PATTERNS = (
    re.compile(r"(?i)\b[A-Z]:\\Users\\"),
    re.compile(r"(?i)\b[\w.+-]+@(gmail|outlook|yahoo|protonmail)\.[a-z]{2,}\b"),
)
NATIVE_PROVENANCE_PATHS = stub_manifest.NATIVE_PROVENANCE_PATHS
BOOTSTRAP_NAME_NEUTRAL_SOURCES = (
    "bootstrap/shard_bootstrap.c",
    "bootstrap/broker_handoff.c",
    "bootstrap/broker_handoff.h",
    "bootstrap/broker_binding.h.in",
    "bootstrap/tests/broker_handoff_test.c",
)
HARD_CODED_PRODUCT_NAMES = ("Venice", "OrionActivate", "OrionNative")


def _git(*args: str) -> str:
    completed = subprocess.run(
        ["git", "-c", f"safe.directory={ROOT.as_posix()}", *args],
        cwd=ROOT, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        encoding="utf-8",
    )
    return completed.stdout


def _tracked_files() -> list[str]:
    return [line for line in _git("ls-files").splitlines() if line]


def _check_manifest(errors: list[str], stub: Path = STUB, root: Path = ROOT) -> None:
    """The shared release-manifest rules, plus this release's v1 EXE binding.

    ``packer/stub_manifest.py`` owns the field checks (also used by the packer
    and the production gate); every problem is reported, not just the first.
    """
    try:
        blob = stub.read_bytes()
        metadata = stub_manifest.load_manifest(stub)
    except (OSError, stub_manifest.StubManifestError) as exc:
        errors.append(f"cannot read prebuilt/manifest: {exc}")
        return

    errors.extend(f"prebuilt {problem}"
                  for problem in stub_manifest.manifest_problems(metadata, blob, stub.name))
    if not isinstance(metadata, dict):
        return
    if metadata.get("production_scope") != V1_SCOPE:
        errors.append("prebuilt manifest is not bound to the v1 production gate")
    source_commit = metadata.get("source_commit")
    if isinstance(source_commit, str) and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", source_commit):
        drift = stub_manifest.native_source_drift(
            source_commit, root, metadata.get("native_sources_sha256"))
        if drift:
            errors.append(f"prebuilt manifest is not bound to the current source: {drift}")


_USES_KEY = re.compile(r"""["']?\buses["']?\s*:""")
_USES_PINNED = re.compile(
    r"""^\s*(?:-\s+)?uses:\s+(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}|\./[A-Za-z0-9_./-]+)"""
    r"""(?:\s+#.*)?$""")
_RUN_KEY = re.compile(r"""^(\s*)(?:-\s+)?["']?run["']?\s*:(.*)$""")
_FORBIDDEN = (
    (re.compile(r"\bpull_request_target\b"), "pull_request_target runs fork code with secrets"),
    (re.compile(r"\bworkflow_run\b"), "workflow_run can act on a fork run's output"),
    (re.compile(r"\b(?:issue_comment|pull_request_review_comment)\b"),
     "comment triggers let anyone start a run"),
    (re.compile(r"\bwrite-all\b"), "write-all token permissions"),
    (re.compile(r"\bself-hosted\b"), "self-hosted runners in a public repository"),
    (re.compile(r"docker://"), "docker:// actions are not pinned by SHA"),
)


def _workflow_files() -> list[Path]:
    github = ROOT / ".github"
    files = list((github / "workflows").glob("*.y*ml"))
    files += list((github / "actions").glob("**/action.y*ml"))
    return sorted(files)


def _check_workflow_pins(errors: list[str]) -> None:
    """Line-based, so it accepts only one canonical spelling and rejects the
    rest: every ``uses:`` must be ``uses: owner/repo@<40-hex SHA>`` (or a local
    ``./path``) on one line, and no ``${{ }}`` expression may appear in a
    ``run:`` script, where it would be pasted into the shell unquoted."""
    for workflow in _workflow_files():
        name = workflow.relative_to(ROOT)
        lines = workflow.read_text(encoding="utf-8").splitlines()
        run_indent: int | None = None
        for line_no, line in enumerate(lines, 1):
            code = line.split(" #", 1)[0] if not line.lstrip().startswith("#") else ""
            if run_indent is not None:
                if code.strip() and len(line) - len(line.lstrip()) <= run_indent:
                    run_indent = None
                elif "${{" in line:
                    errors.append(f"{name}:{line_no}: ${{{{ }}}} expression inside a run script")
                    continue
            if _USES_KEY.search(line) and not _USES_PINNED.match(line):
                errors.append(f"{name}:{line_no}: action is not SHA-pinned in the canonical form")
            for pattern, why in _FORBIDDEN:
                if pattern.search(code):
                    errors.append(f"{name}:{line_no}: {why}")
            run = _RUN_KEY.match(line)
            if run:
                value = run.group(2).strip()
                if "${{" in value:
                    errors.append(f"{name}:{line_no}: ${{{{ }}}} expression inside a run script")
                if value[:1] in ("|", ">") or not value:
                    run_indent = len(run.group(1))


def _check_production_matrix(errors: list[str]) -> None:
    completed = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "production_gate.py"), "--validate-only"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        errors.append(f"production compatibility matrix is invalid: {detail}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-only", action="store_true",
                        help="check source policy during development without approving the stub")
    args = parser.parse_args(argv)
    errors: list[str] = []
    tracked = _tracked_files()
    tracked_set = set(tracked)

    for required in REQUIRED_FILES:
        if required not in tracked_set:
            errors.append(f"required publication file is not tracked: {required}")
    for path in sorted(PRIVATE_FILES & tracked_set):
        errors.append(f"private/internal file is tracked: {path}")
    for path in tracked:
        if Path(path).suffix.lower() in SECRET_SUFFIXES:
            errors.append(f"key/certificate material is tracked: {path}")

    for path in tracked:
        candidate = ROOT / path
        try:
            text = candidate.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        if path in THIRD_PARTY_TEXT_ALLOWLIST:
            continue
        for blocked in BLOCKED_PATTERNS:
            if blocked.search(text):
                errors.append(f"private user identifier appears in {path}")

    shard_source = (ROOT / "packer" / "orchestrator.py").read_text(encoding="utf-8")
    bootstrap_source = (ROOT / "bootstrap" / "shard_bootstrap.c").read_text(encoding="utf-8")
    if '_SHARD_API_HOST = "shard.example.invalid"' not in shard_source:
        errors.append("experimental Python shard client is not pinned to the reserved example host")
    forbidden_bootstrap_tokens = (
        "WinHttp", "CryptUnprotectData", "NV_RT_GATE", "shard_session.dat",
        "/api/shard/retrieve", "SetEnvironmentVariable",
    )
    for token in forbidden_bootstrap_tokens:
        if token in bootstrap_source:
            errors.append(
                f"V3 bootstrap must be pipe-only; forbidden legacy token {token!r} found")
    # Product names and executable names are build-time CMake settings
    # (LETHE_PRODUCT_DISPLAY_NAME, LETHE_BROKER_EXE_NAME, LETHE_PACKED_EXE_NAME);
    # none may be hard-coded in the bootstrap sources.
    for relative in BOOTSTRAP_NAME_NEUTRAL_SOURCES:
        text = (ROOT / relative).read_text(encoding="utf-8")
        for name in HARD_CODED_PRODUCT_NAMES:
            if name in text:
                errors.append(f"{relative} hard-codes the product name {name!r}")

    if not args.source_only:
        _check_manifest(errors)
    _check_workflow_pins(errors)
    _check_production_matrix(errors)

    if errors:
        print("Public release check: FAILED", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    label = "Source policy" if args.source_only else "Public release check"
    print(f"{label}: PASS ({len(tracked)} tracked files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
