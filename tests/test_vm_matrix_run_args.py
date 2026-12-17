"""Argument contract of scripts/vm_matrix_run.ps1 (no hypervisor is touched).

Every case fails during parameter binding or the name check, which run before
the script resolves Hyper-V or VMware, so these tests are safe on a machine
that has VMs.
"""
from __future__ import annotations

import hashlib
import json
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
        .replace("__LETHE_GUEST_HOST__", "")
        .replace("__LETHE_EXPECTED_HOST_HASH__", "")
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


def test_sandbox_capture_is_wired_and_fails_closed() -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    assert "[ValidateSet('hyperv', 'vmware', 'sandbox', 'auto')]" in source
    assert "'sandbox' { Capture-ViaSandbox" in source
    # Auto-detection never picks the Sandbox.
    resolve = source.split("function Resolve-Hypervisor {", 1)[1].split("\n}", 1)[0]
    assert "sandbox" not in resolve.lower()
    capture = source.split("function Capture-ViaSandbox {", 1)[1].split("\n}\n", 1)[0]
    # Every Sandbox it starts is stopped, and a second one is refused.
    assert "finally {" in capture and "@('stop', '--id', $id)" in capture
    assert "a Sandbox is already running" in capture
    # The harness runs as the signed-in user, not SYSTEM, and its evidence
    # is required.
    assert "-RunAs ExistingLogin" in capture
    assert "wrote no evidence" in capture
    # The window is started detached so it cannot hold a captured pipe open.
    assert "Start-Process -FilePath (Resolve-Wsb) -ArgumentList @('connect'" in capture


def test_harness_finds_defender_outside_programdata() -> None:
    harness = SCRIPT.read_text(encoding="utf-8").split("$harness = @'\n", 1)[1].split("\n'@", 1)[0]
    assert 'Join-Path $env:ProgramFiles "Windows Defender\\MpCmdRun.exe"' in harness
    assert "MpCmdRun.exe not found; no scan was performed." in harness


# --- DLL capture (-DllHost) ---------------------------------------------------

def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _source() -> str:
    return SCRIPT.read_text(encoding="utf-8")


def _hash_function_body(source: str) -> str:
    return source.split("function Get-ArtifactSha256 {\n", 1)[1].split("\n}", 1)[0]


def _run_dll(tmp_path: Path, *extra: str, artifact_name: str = "sample_dll.dll",
             host_name: str = "static_host.exe", host_exists: bool = True
             ) -> subprocess.CompletedProcess[str]:
    artifact = tmp_path / artifact_name
    artifact.write_bytes(b"MZ packed dll")
    host = tmp_path / host_name
    if host_exists:
        host.write_bytes(b"MZ host")
    stub = tmp_path / "lethe_stub_x64.dll"
    stub.write_bytes(b"MZ stub")
    return subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
         str(SCRIPT), "-TargetVm", "sandbox", "-VmSnapshot", "clean",
         "-Artifact", str(artifact), "-DllHost", str(host), "-StubPath", str(stub),
         "-SourceCommit", "a" * 40, "-EvidenceOut", str(tmp_path / "out"), *extra],
        capture_output=True, text=True, check=False, timeout=120)


def test_dll_host_must_exist(tmp_path: Path) -> None:
    result = _run_dll(tmp_path, host_exists=False)
    assert result.returncode != 0
    assert "DLL host not found" in result.stdout + result.stderr


def test_dll_host_needs_a_dll_artifact(tmp_path: Path) -> None:
    result = _run_dll(tmp_path, artifact_name="App.packed.exe")
    assert result.returncode != 0
    assert "-DllHost needs -Artifact to be a packed .dll" in result.stdout + result.stderr


def test_dll_host_must_be_an_exe(tmp_path: Path) -> None:
    result = _run_dll(tmp_path, host_name="static_host.dll")
    assert result.returncode != 0
    assert "-DllHost must be an .exe" in result.stdout + result.stderr


def test_dll_host_is_accepted_before_the_vm_is_touched(tmp_path: Path) -> None:
    # A good -DllHost passes its checks; the bad name then stops the run
    # before any hypervisor is resolved.
    result = _run_dll(tmp_path, "-VmName", "bad name!")
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert "'bad name!' is not a valid evidence name" in output
    assert "DllHost" not in output and "DLL host" not in output


# Stand-ins for everything the harness would do to the guest: no process is
# started, no scan is run. Each call that matters is logged.
_HARNESS_STUBS = r'''
$script:letheLog = __LOG__
function Write-LetheLog([string]$Line) { [IO.File]::AppendAllText($script:letheLog, $Line + "`n") }
function Start-Process {
    [CmdletBinding()]
    param([Parameter(Position = 0)][string]$FilePath, [object[]]$ArgumentList,
          [string]$WorkingDirectory, [switch]$PassThru, [switch]$NoNewWindow, [switch]$Wait,
          [string]$RedirectStandardOutput, [string]$RedirectStandardError, [string]$WindowStyle)
    if ($FilePath -like '*MpCmdRun.exe') {
        Write-LetheLog ('scan|' + ($ArgumentList -join ' '))
        [IO.File]::WriteAllText($RedirectStandardOutput, 'No threats')
        return [pscustomobject]@{ ExitCode = 0 }
    }
    Write-LetheLog "launch|$FilePath|$WorkingDirectory"
    __ON_LAUNCH__
    $p = [pscustomobject]@{ ExitCode = __EXIT_CODE__ }
    $p | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($ms) $true }
    $p | Add-Member -MemberType ScriptMethod -Name Kill -Value { }
    return $p
}
function Get-ChildItem {
    [CmdletBinding()]
    param([Parameter(Position = 0)][string]$Path, [switch]$Recurse, [string]$Filter)
    if ($Filter -eq 'MpCmdRun.exe') { return [pscustomobject]@{ FullName = 'C:\fake\Platform\MpCmdRun.exe' } }
}
function Get-MpThreatDetection { }
function Get-MpComputerStatus {
    [pscustomobject]@{ AMServiceEnabled = $true; AntivirusEnabled = $true
                       AntivirusSignatureLastUpdated = (Get-Date).AddHours(-2) }
}
function Get-AuthenticodeSignature {
    [CmdletBinding()] param([string]$LiteralPath)
    Write-LetheLog "authenticode|$LiteralPath"
    [pscustomobject]@{ Status = 'NotSigned'; SignerCertificate = $null; TimeStamperCertificate = $null }
}
function Get-CimInstance { [CmdletBinding()] param([string]$ClassName) [pscustomobject]@{ Version = '10.0.26100' } }
'''


def _run_full_harness(tmp_path: Path, *, dll: bool, host_hash: str | None = None,
                      on_launch: str = "", exit_code: int = 0):
    """Run the shared VMware / Sandbox harness end to end against stand-ins."""
    source = _source()
    harness = source.split("$harness = @'\n", 1)[1].split("\n'@", 1)[0]
    stage = tmp_path / "scan staging [1]'s"
    stage.mkdir()
    artifact = stage / ("sample_dll.dll" if dll else "App.packed.exe")
    artifact.write_bytes(b"packed artifact bytes")
    host = stage / "static_host.exe"
    if dll:
        host.write_bytes(b"host exe bytes")
    evidence = tmp_path / "evidence.json"
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")
    harness = (
        harness.replace("__LETHE_GUEST_ARTIFACT__", str(artifact).replace("'", "''"))
        .replace("__LETHE_GUEST_EVIDENCE__", str(evidence).replace("'", "''"))
        .replace("__LETHE_EXPECTED_HASH__", _sha256(artifact))
        .replace("__LETHE_GUEST_HOST__", str(host).replace("'", "''") if dll else "")
        .replace("__LETHE_EXPECTED_HOST_HASH__",
                 (host_hash or _sha256(host)) if dll else "")
        .replace("__LETHE_HASH_FUNCTION__", _hash_function_body(source))
        .replace("__LETHE_TIMEOUT_SEC__", "1")
    )
    stubs = (_HARNESS_STUBS.replace("__LOG__", _ps_quote(str(log)))
             .replace("__ON_LAUNCH__", on_launch).replace("__EXIT_CODE__", str(exit_code)))
    harness_path = tmp_path / "guest.ps1"
    harness_path.write_text(stubs + harness, encoding="utf-8-sig")
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(harness_path)],
        capture_output=True, text=True, check=False, timeout=60,
    )
    calls = log.read_text(encoding="utf-8").splitlines()
    data = (json.loads(evidence.read_text(encoding="utf-8-sig"))
            if evidence.exists() else None)
    return result, calls, data, artifact, host, stage


def test_harness_launches_the_host_and_scans_the_dll(tmp_path: Path) -> None:
    result, calls, data, dll, host, stage = _run_full_harness(tmp_path, dll=True, exit_code=0)
    assert result.returncode == 0, result.stderr
    launches = [c for c in calls if c.startswith("launch|")]
    assert launches == [f"launch|{host}|{stage}"]
    scans = [c for c in calls if c.startswith("scan|")]
    assert len(scans) == 1 and f'"{dll}"' in scans[0] and "static_host" not in scans[0]
    assert [c for c in calls if c.startswith("authenticode|")] == [f"authenticode|{dll}"]
    assert data is not None
    assert data["guest_artifact_sha256"] == _sha256(dll)
    assert data["guest_host_sha256"] == _sha256(host)
    assert data["launch_exit_code"] == 0
    assert data["defender_scan_verdict"] == "clean"
    assert data["authenticode_status"] == "NotSigned"


def test_harness_records_the_host_exit_code(tmp_path: Path) -> None:
    result, _, data, *_ = _run_full_harness(tmp_path, dll=True, exit_code=7)
    assert result.returncode == 0, result.stderr
    assert data is not None and data["launch_exit_code"] == 7


def test_harness_exe_capture_is_unchanged(tmp_path: Path) -> None:
    result, calls, data, artifact, _, _ = _run_full_harness(tmp_path, dll=False)
    assert result.returncode == 0, result.stderr
    # No working directory: the EXE launch is exactly what it was before -DllHost.
    assert [c for c in calls if c.startswith("launch|")] == [f"launch|{artifact}|"]
    assert [c for c in calls if c.startswith("authenticode|")] == [f"authenticode|{artifact}"]
    assert data is not None and "guest_host_sha256" not in data
    assert set(data) == {
        "guest_artifact_sha256", "launch_exit_code", "launch_duration_ms",
        "launch_crash_dump_path", "defender_signature_date", "defender_signature_age_hours",
        "defender_scan_verdict", "defender_scan_output", "authenticode_status",
        "authenticode_signer", "authenticode_timestamp_valid", "windows_version",
        "evidence_captured_at"}


def test_harness_refuses_a_host_that_differs_before_launch(tmp_path: Path) -> None:
    result, calls, data, *_ = _run_full_harness(tmp_path, dll=True, host_hash="0" * 64)
    assert result.returncode == 1
    assert "Guest DLL host SHA-256 differs from the host EXE before launch." in result.stderr
    assert not [c for c in calls if c.startswith("launch|")]
    assert data is None


def test_harness_refuses_a_host_that_changes_during_capture(tmp_path: Path) -> None:
    result, calls, data, *_ = _run_full_harness(
        tmp_path, dll=True, on_launch="[IO.File]::AppendAllText($FilePath, 'tampered')")
    assert result.returncode == 1
    assert "Guest DLL host SHA-256 changed during capture." in result.stderr
    assert [c for c in calls if c.startswith("launch|")]
    assert data is None


def _run_main(tmp_path: Path, *, dll: bool, guest_host_hash: str | None = None,
              feature: str = ""):
    """Run the script's main section with the capture replaced by a stand-in
    that returns what a guest harness would, to check the evidence written."""
    source = _source()
    main = source.split("# --- main ---", 1)[1]
    artifact = tmp_path / ("sample_dll.dll" if dll else "App.packed.exe")
    artifact.write_bytes(b"packed artifact")
    host = tmp_path / "static_host.exe"
    host.write_bytes(b"host exe")
    stub = tmp_path / "lethe_stub_x64.dll"
    stub.write_bytes(b"stub")
    out = tmp_path / "out"
    calls = tmp_path / "capture-call.json"
    guest_host = guest_host_hash or _sha256(host)
    dll_host = _ps_quote(str(host)) if dll else "''"
    prelude = f'''
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$TargetVm = 'sandbox'; $VmSnapshot = 'windows-sandbox-fresh'; $VmName = 'W11-24H2'
$Artifact = {_ps_quote(str(artifact))}; $StubPath = {_ps_quote(str(stub))}
$EvidenceOut = {_ps_quote(str(out))}; $SourceCommit = '{"a" * 40}'
$DllHost = {dll_host}
$Feature = {_ps_quote(feature)}
$Credential = $null; $Hypervisor = 'sandbox'; $GuestStagingDir = 'C:\\scan-staging'
$LaunchTimeoutSec = 300; $SkipRevert = $false
function Get-ArtifactSha256 {{
{_hash_function_body(source)}
}}
function Resolve-Hypervisor {{ param([string]$Requested) 'sandbox' }}
function Capture-ViaSandbox {{
    param([string]$HostArtifact, [string]$ExpectedArtifactSha256, [string]$GuestStaging,
          [int]$TimeoutSec, [string]$HostDllHost = '', [string]$ExpectedHostSha256 = '')
    @{{ HostArtifact = $HostArtifact; HostDllHost = $HostDllHost
        ExpectedHostSha256 = $ExpectedHostSha256 }} | ConvertTo-Json |
        Out-File -LiteralPath {_ps_quote(str(calls))} -Encoding utf8
    $now = (Get-Date).ToUniversalTime()
    $guest = @{{
        guest_artifact_sha256 = $ExpectedArtifactSha256
        launch_exit_code = 0; launch_duration_ms = 10; launch_crash_dump_path = $null
        defender_signature_date = $now.AddHours(-2).ToString('yyyy-MM-ddTHH:mm:ssZ')
        defender_signature_age_hours = 2; defender_scan_verdict = 'clean'
        defender_scan_output = 'No threats'; authenticode_status = 'NotSigned'
        authenticode_signer = ''; authenticode_timestamp_valid = $false
        windows_version = '10.0.26100'; evidence_captured_at = $now.ToString('yyyy-MM-ddTHH:mm:ssZ')
    }}
    if ($HostDllHost) {{ $guest.guest_host_sha256 = '{guest_host}' }}
    return ($guest | ConvertTo-Json | ConvertFrom-Json)
}}
'''
    script = tmp_path / "main.ps1"
    script.write_text(prelude + main, encoding="utf-8-sig")
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
        capture_output=True, text=True, check=False, timeout=60,
    )
    evidence_path = out / "W11-24H2.json"
    evidence = (json.loads(evidence_path.read_text(encoding="utf-8-sig"))
                if evidence_path.exists() else None)
    call = json.loads(calls.read_text(encoding="utf-8-sig")) if calls.exists() else None
    return result, evidence, evidence_path, call, artifact, host


OLD_EVIDENCE_FIELDS = {
    "schema", "vm_name", "vm_snapshot", "artifact_sha256", "guest_artifact_sha256",
    "stub_sha256", "source_commit", "windows_version", "defender_signature_date",
    "defender_signature_age_hours", "defender_scan_verdict", "defender_scan_output",
    "authenticode_status", "authenticode_signer", "authenticode_timestamp_valid",
    "launch_exit_code", "launch_crash_dump_path", "launch_duration_ms", "evidence_captured_at",
}


def test_exe_evidence_gains_only_artifact_kind(tmp_path: Path) -> None:
    from scripts import vm_matrix_aggregate
    result, evidence, path, call, artifact, _ = _run_main(tmp_path, dll=False)
    assert result.returncode == 0, result.stderr
    assert evidence is not None
    assert set(evidence) == OLD_EVIDENCE_FIELDS | {"artifact_kind"}
    assert evidence["artifact_kind"] == "exe"
    assert call == {"HostArtifact": str(artifact), "HostDllHost": "", "ExpectedHostSha256": ""}
    vm_matrix_aggregate._load_per_vm(path)


def test_dll_evidence_records_the_dll_and_host(tmp_path: Path) -> None:
    from scripts import vm_matrix_aggregate
    result, evidence, path, call, dll, host = _run_main(tmp_path, dll=True)
    assert result.returncode == 0, result.stderr
    assert evidence is not None
    assert set(evidence) == OLD_EVIDENCE_FIELDS | {
        "artifact_kind", "dll_name", "host_sha256", "guest_host_sha256"}
    assert evidence["artifact_kind"] == "dll"
    assert evidence["dll_name"] == "sample_dll.dll"
    assert evidence["artifact_sha256"] == _sha256(dll)
    assert evidence["host_sha256"] == evidence["guest_host_sha256"] == _sha256(host)
    assert call == {"HostArtifact": str(dll), "HostDllHost": str(host),
                    "ExpectedHostSha256": _sha256(host)}
    vm_matrix_aggregate._load_per_vm(path)


def test_dll_capture_fails_when_the_guest_host_hash_differs(tmp_path: Path) -> None:
    result, evidence, *_ = _run_main(tmp_path, dll=True, guest_host_hash="0" * 64)
    assert result.returncode != 0
    assert "Capture does not verify the guest DLL host SHA-256." in result.stdout + result.stderr
    assert evidence is None


def test_every_capture_path_stages_and_launches_the_host() -> None:
    source = _source()
    assert "[string]$DllHost = ''," in source
    # Every hypervisor receives the host.
    for call in ("'hyperv' { Capture-ViaHyperV", "'sandbox' { Capture-ViaSandbox",
                 "'vmware' { Capture-ViaVmware"):
        line = source.split(call, 1)[1].split("\n", 1)[0]
        assert line.rstrip().endswith("@hostArgs }"), line

    # Hyper-V: copies the host beside the DLL, verifies it, launches it from
    # the staging directory, and scans and checks the artifact.
    hyperv = source.split("function Capture-ViaHyperV {", 1)[1].split("\n}\n", 1)[0]
    assert ("Copy-VMFile -Name $Vm -SourcePath $HostDllHost -DestinationPath $guestHost"
            in hyperv)
    assert "Guest DLL host SHA-256 differs from the host EXE before launch." in hyperv
    assert "Guest DLL host SHA-256 changed during capture." in hyperv
    assert "$launchOptions['WorkingDirectory'] = Split-Path -Parent $GuestHost" in hyperv
    assert "Start-Process -FilePath $launchTarget -PassThru -WindowStyle Hidden @launchOptions" in hyperv
    assert "$quotedArtifact = '\"{0}\"' -f $GuestArtifact" in hyperv
    assert "[WildcardPattern]::Escape($GuestArtifact)" in hyperv
    assert "Get-AuthenticodeSignature -LiteralPath $GuestArtifact" in hyperv
    assert "$result['guest_host_sha256'] = $guestHostHash" in hyperv

    # VMware: copies the host into the guest and hands it to the harness.
    vmware = source.split("function Capture-ViaVmware {", 1)[1].split("\n}\n", 1)[0]
    assert "'copyFileFromHostToGuest', $vmxPath, $HostDllHost, $guestHost" in vmware
    assert "-GuestHost $guestHost -ExpectedHostSha256 $ExpectedHostSha256" in vmware

    # Windows Sandbox: maps the host in, copies it to the local staging
    # directory beside the DLL, and hands it to the harness.
    sandbox = source.split("function Capture-ViaSandbox {", 1)[1].split("\n}\n", 1)[0]
    assert "Copy-Item -LiteralPath $HostDllHost -Destination (Join-Path $inDir $hostName)" in sandbox
    assert "$guestHost = Join-Path $GuestStaging $hostName" in sandbox
    assert "Copy-Item -LiteralPath '{0}' -Destination '{1}' -Force" in sandbox
    assert "-GuestHost $guestHost -ExpectedHostSha256 $ExpectedHostSha256" in sandbox

    # The harness scans and checks the artifact, never the host.
    harness = source.split("$harness = @'\n", 1)[1].split("\n'@", 1)[0]
    assert "Start-Process -FilePath $gh -WorkingDirectory (Split-Path -Parent $gh)" in harness
    assert "$quotedArtifact = '\"{0}\"' -f $ga" in harness
    assert "[WildcardPattern]::Escape($ga)" in harness
    assert "Get-AuthenticodeSignature -LiteralPath $ga" in harness
    assert "-f $gh" not in harness and "-LiteralPath $gh" not in harness


def test_sandbox_prep_stages_the_host(tmp_path: Path) -> None:
    """Build the Sandbox prep script exactly as Capture-ViaSandbox does and run
    its copy lines against local folders."""
    source = _source()
    sandbox = source.split("function Capture-ViaSandbox {", 1)[1].split("\n}\n", 1)[0]
    prep_template = sandbox.split("$prep = @'\n", 1)[1].split("\n'@", 1)[0]
    staging_copy = [line for line in prep_template.splitlines()
                    if line.startswith(("New-Item", "Copy-Item"))]
    builder = sandbox.split("\n'@\n", 1)[1].split("Write-Verbose '[sandbox] turning on", 1)[0]
    mapped = tmp_path / "lethe-in"
    mapped.mkdir()
    (mapped / "sample_dll.dll").write_bytes(b"dll")
    (mapped / "static_host.exe").write_bytes(b"host")
    staging = tmp_path / "scan staging'1"
    builder = builder.replace("C:\\lethe-in\\", str(mapped) + "\\")
    script = f'''
$ErrorActionPreference = 'Stop'
$GuestStaging = {_ps_quote(str(staging))}
$artifactName = 'sample_dll.dll'
$guestArtifact = Join-Path $GuestStaging $artifactName
$HostDllHost = 'C:\\anywhere\\static_host.exe'
$hostName = 'static_host.exe'
$guestHost = Join-Path $GuestStaging $hostName
$prep = @'
{chr(10).join(staging_copy)}
'@
{builder}
Invoke-Expression $prep
'''
    path = tmp_path / "prep.ps1"
    path.write_text(script, encoding="utf-8-sig")
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(path)],
        capture_output=True, text=True, check=False, timeout=60)
    assert result.returncode == 0, result.stderr
    assert (staging / "sample_dll.dll").read_bytes() == b"dll"
    assert (staging / "static_host.exe").read_bytes() == b"host"


# --- Feature capture (-Feature) ----------------------------------------------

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


def test_feature_ids_match_the_validator() -> None:
    from scripts import vm_matrix_validate
    assert vm_matrix_validate.FEATURE_IDS == FEATURE_IDS
    source = _source()
    block = source.split("[ValidateSet('', 'hardening.anti_debug'", 1)[1].split(")]", 1)[0]
    assert tuple(re.findall(r"'((?:hardening|virtualization|obfuscation)\.[a-z_]+)'",
                            "'hardening.anti_debug'" + block)) == FEATURE_IDS


def test_unknown_feature_is_refused(tmp_path: Path) -> None:
    result = _run(tmp_path, "-TargetVm", "W11-24H2", "-SourceCommit", "a" * 40,
                  "-Feature", "hardening.runtime_layers")
    assert result.returncode != 0
    assert re.search(r"Feature|ValidateSet|does not belong to the set",
                     result.stdout + result.stderr)


def test_feature_cannot_qualify_a_dll(tmp_path: Path) -> None:
    result = _run_dll(tmp_path, "-Feature", "hardening.anti_debug")
    assert result.returncode != 0
    assert "-Feature qualifies a packed EXE; it cannot be combined with -DllHost." in (
        result.stdout + result.stderr)


@pytest.mark.parametrize("feature", FEATURE_IDS)
def test_feature_is_accepted_before_the_vm_is_touched(tmp_path: Path, feature: str) -> None:
    result = _run(tmp_path, "-TargetVm", "sandbox", "-VmName", "bad name!",
                  "-SourceCommit", "a" * 40, "-Feature", feature)
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert "'bad name!' is not a valid evidence name" in output
    assert "Feature" not in output


@pytest.mark.parametrize("feature", FEATURE_IDS)
def test_feature_evidence_names_the_row(tmp_path: Path, feature: str) -> None:
    from scripts import vm_matrix_aggregate
    result, evidence, path, call, artifact, _ = _run_main(tmp_path, dll=False, feature=feature)
    assert result.returncode == 0, result.stderr
    assert evidence is not None
    assert set(evidence) == OLD_EVIDENCE_FIELDS | {"artifact_kind", "feature"}
    assert evidence["artifact_kind"] == "exe"
    assert evidence["feature"] == feature
    # The capture is exactly the EXE capture.
    assert call == {"HostArtifact": str(artifact), "HostDllHost": "", "ExpectedHostSha256": ""}
    entry = vm_matrix_aggregate._load_per_vm(path)
    assert entry["feature"] == feature


def test_feature_is_recorded_on_every_hypervisor_path() -> None:
    source = _source()
    # One place writes it, after every capture path has returned, so Hyper-V,
    # VMware and Windows Sandbox record it alike; no capture function sees it.
    assert source.count("$entry['feature'] = $Feature") == 1
    main = source.split("# --- main ---", 1)[1]
    assert "if ($Feature) { $entry['feature'] = $Feature }" in main
    for name in ("Capture-ViaHyperV", "Capture-ViaVmware", "Capture-ViaSandbox"):
        body = source.split(f"function {name} {{", 1)[1].split("\n}\n", 1)[0]
        assert "Feature" not in body
