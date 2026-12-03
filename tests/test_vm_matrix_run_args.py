"""Argument contract of scripts/vm_matrix_run.ps1 (no hypervisor is touched).

Every case fails during parameter binding or the name check, which run before
the script resolves Hyper-V or VMware, so these tests are safe on a machine
that has VMs.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "vm_matrix_run.ps1"
pytestmark = pytest.mark.skipif(
    os.name != "nt" or shutil.which("powershell.exe") is None,
    reason="Windows PowerShell is required")


def _run(tmp_path: Path, *extra: str, stub: Path | None = None
         ) -> subprocess.CompletedProcess[str]:
    artifact = tmp_path / "App.packed.exe"
    artifact.write_bytes(b"MZ artifact")
    if stub is None:
        stub = tmp_path / "lethe_stub_x64.dll"
        stub.write_bytes(b"MZ stub")
    return subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
         str(SCRIPT), "-VmSnapshot", "clean", "-Artifact", str(artifact),
         "-StubPath", str(stub), "-EvidenceOut", str(tmp_path / "out"), *extra],
        capture_output=True, text=True, check=False, timeout=120)


def test_source_commit_must_be_a_full_commit(tmp_path: Path) -> None:
    result = _run(tmp_path, "-TargetVm", "W11-24H2", "-SourceCommit", "abc123")
    assert result.returncode != 0
    assert re.search(r"SourceCommit|ValidatePattern|pattern", result.stdout + result.stderr)


def test_stub_path_is_mandatory_evidence(tmp_path: Path) -> None:
    result = _run(tmp_path, "-TargetVm", "W11-24H2", "-SourceCommit", "a" * 40,
                  stub=tmp_path / "missing.dll")
    assert result.returncode != 0
    assert "Stub not found" in result.stdout + result.stderr


def test_vmx_path_names_the_evidence_and_bad_names_fail_early(tmp_path: Path) -> None:
    result = _run(tmp_path, "-TargetVm", r"C:\vms\bad name!.vmx",
                  "-SourceCommit", "a" * 40)
    assert result.returncode != 0
    assert "'bad name!' is not a valid evidence name" in result.stdout + result.stderr
    result = _run(tmp_path, "-TargetVm", r"C:\vms\anything.vmx", "-VmName", "bad name!",
                  "-SourceCommit", "a" * 40)
    assert "'bad name!' is not a valid evidence name" in result.stdout + result.stderr


def test_script_records_binding_fields() -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    assert "stub_sha256 = $stubHash" in source
    assert "guest_artifact_sha256 = [string]$capture.guest_artifact_sha256" in source
    assert "source_commit = $SourceCommit" in source
    assert "vm_name = $vmLabel" in source
    # VMware: the launch runs inside the guest harness, with a timeout and a
    # crash-dump filter on the launch start time.
    assert "$proc.WaitForExit($timeoutSec * 1000)" in source
    assert "Where-Object { $_.LastWriteTime -ge $launchStart }" in source
    assert "'runProgramInGuest', $vmxPath, '-activeWindow', '-interactive', $guestArtifact" not in source
    # Hyper-V: one credential splat on every PowerShell Direct call.
    assert source.count("Invoke-Command -VMName $Vm @direct") == 3
    assert "StartInfo.RedirectStandardOutput" not in source
    assert "StartInfo.RedirectStandardError" not in source
    assert "TimeStamperCertificate.NotBefore" not in source
    assert "evidence_captured_at = $capturedAt.ToString" in source
    assert "$capturedAt = [string]$capture.evidence_captured_at" in source


@pytest.mark.parametrize("matching", [False, True])
def test_vmware_guest_checks_the_hash_before_launch(tmp_path: Path, matching: bool) -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    harness = source.split("$harness = @'\n", 1)[1].split("\n'@", 1)[0]
    hash_function = source.split("function Get-ArtifactSha256 {\n", 1)[1].split("\n}", 1)[0]
    artifact = tmp_path / "app [name]'literal.exe"
    evidence = tmp_path / "evidence.json"
    artifact.write_bytes(b"artifact used for the launch hash check")
    expected = hashlib.sha256(artifact.read_bytes()).hexdigest() if matching else "0" * 64
    harness = (
        harness.replace("__LETHE_GUEST_ARTIFACT__", str(artifact).replace("'", "''"))
        .replace("__LETHE_GUEST_EVIDENCE__", str(evidence).replace("'", "''"))
        .replace("__LETHE_EXPECTED_HASH__", expected)
        .replace("__LETHE_HASH_FUNCTION__", hash_function)
        .replace("__LETHE_TIMEOUT_SEC__", "1")
    )
    # Stop at the launch boundary without running the artifact or a hypervisor.
    harness_path = tmp_path / "guest.ps1"
    harness_path.write_text(
        "function Start-Process { [Console]::Error.WriteLine('reached launch'); exit 63 }\n"
        + harness,
        encoding="utf-8-sig",
    )
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(harness_path)],
        capture_output=True, text=True, check=False, timeout=30,
    )
    if matching:
        assert result.returncode == 63
        assert "reached launch" in result.stderr
    else:
        assert result.returncode == 1
        assert "Guest artifact SHA-256 differs" in result.stderr
        assert "reached launch" not in result.stderr
    assert not evidence.exists()
