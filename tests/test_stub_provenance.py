"""Reproducibility gate for the tracked native stub.

This test wraps ``tools/verify_stub_provenance.ps1`` and asserts that the
fresh build still reproduces the tracked prebuilt SHA-256 at the recorded
source commit with the recorded shuffle seed.

The verify script defines these exit codes:

* ``0`` — Verified; fresh hash matches the manifest's recorded sha256.
* ``1`` — Hard reproduction mismatch; investigate drift (test fails).
* ``2`` — Not verifiable in this environment (manifest still
  ``legacy-unverified`` / tree not at recorded commit / tree dirty); test
  is skipped with the script's own diagnostic.
* ``3`` — Toolchain missing (CMake, MSVC, locked Python); test is skipped.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "stub" / "prebuilt" / "lethe_stub_x64.manifest.json"
VERIFY_SCRIPT = ROOT / "tools" / "verify_stub_provenance.ps1"


def _resolve_powershell() -> str | None:
    for candidate in ("pwsh", "powershell"):
        path = shutil.which(candidate)
        if path:
            return path
    return None


def _run_verify(powershell: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            powershell,
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(VERIFY_SCRIPT),
        ],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=1800,
    )


@pytest.fixture(scope="module")
def verify_result() -> subprocess.CompletedProcess[str]:
    if os.name != "nt":
        pytest.skip("stub provenance verification requires a Windows x64 host")
    if not VERIFY_SCRIPT.is_file():
        pytest.skip(f"verify script missing: {VERIFY_SCRIPT}")
    if not MANIFEST.is_file():
        pytest.skip(f"stub manifest missing: {MANIFEST}")

    powershell = _resolve_powershell()
    if not powershell:
        pytest.skip("powershell / pwsh not on PATH")

    return _run_verify(powershell)


def test_stub_prebuilt_reproduces_from_source(
    verify_result: subprocess.CompletedProcess[str],
) -> None:
    """The tracked prebuilt rebuilds to the same SHA-256 from clean source.

    When the manifest is still ``legacy-unverified`` (or any non-``clean``
    provenance state), the verify script exits 2 and this test is skipped
    with its diagnostic — not failed. The test flips to active enforcement
    automatically once the manifest row is promoted per
    docs/RELEASE_ENGINEERING_V2.md §3.4.
    """
    diagnostic = (verify_result.stdout or "") + (verify_result.stderr or "")
    tail = "\n".join(diagnostic.strip().splitlines()[-20:])

    if verify_result.returncode == 2:
        pytest.skip(f"stub provenance not verifiable in this env:\n{tail}")
    if verify_result.returncode == 3:
        pytest.skip(f"stub provenance toolchain unavailable:\n{tail}")
    assert verify_result.returncode == 0, (
        f"verify_stub_provenance.ps1 exited {verify_result.returncode}\n{tail}"
    )


def test_stub_manifest_wellformed() -> None:
    """Manifest JSON parses and names the tracked artifact."""
    if not MANIFEST.is_file():
        pytest.skip(f"stub manifest missing: {MANIFEST}")
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert data.get("schema") == 1
    assert data.get("artifact") == "lethe_stub_x64.dll"
    assert isinstance(data.get("sha256"), str) and len(data["sha256"]) == 64
    assert isinstance(data.get("size_bytes"), int) and data["size_bytes"] > 0
    assert data.get("provenance_status") in {
        "clean",
        "dirty",
        "partial",
        "legacy-unverified",
    }
