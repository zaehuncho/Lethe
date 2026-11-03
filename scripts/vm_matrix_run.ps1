<#
.SYNOPSIS
Capture one VM's clean-VM compatibility evidence for release-engineering v2 §6.4.

.DESCRIPTION
Rolls the named VM back to a baseline snapshot, uploads the packed artifact,
runs it, runs Windows Defender over it, verifies the Authenticode signature,
collects the result as a schema-1 evidence JSON written to -EvidenceOut.

Supports Hyper-V (default) and VMware Workstation (Pro / Player) via -Hypervisor.
Detection is automatic when -Hypervisor is omitted.

Writes a single per-VM evidence JSON matching scripts/vm_matrix_schema.json
(the per_vm_evidence $def). Aggregate several of these with
scripts/vm_matrix_aggregate.py, then validate with
scripts/vm_matrix_validate.py.

.PARAMETER TargetVm
Logical VM identifier, e.g. W10-22H2, W11-23H2, W11-24H2.

.PARAMETER VmSnapshot
Snapshot name to roll back to before running the artifact.

.PARAMETER Artifact
Absolute path on the host to the packed artifact to test.

.PARAMETER EvidenceOut
Directory (created if missing) where the per-VM evidence JSON is written.
The file is named "<TargetVm>.json".

.PARAMETER Hypervisor
Explicit hypervisor; omit to auto-detect. Values: hyperv, vmware.

.PARAMETER GuestStagingDir
Path inside the guest where the artifact will be copied.
Default: C:\scan-staging

.PARAMETER LaunchTimeoutSec
Wall-clock budget for running the artifact in the guest. Default 300.

.EXAMPLE
# Hyper-V
pwsh scripts/vm_matrix_run.ps1 `
    -TargetVm W11-24H2 `
    -VmSnapshot clean-2026-11-03 `
    -Artifact "C:\Users\aaron\Desktop\Lethe\release\MyApp.packed.exe" `
    -EvidenceOut "C:\Users\aaron\Desktop\Lethe\release-evidence\per-vm"

.EXAMPLE
# VMware Workstation (explicit)
pwsh scripts/vm_matrix_run.ps1 `
    -TargetVm W10-22H2 `
    -VmSnapshot clean-2026-11-03 `
    -Artifact "C:\Users\aaron\Desktop\Lethe\release\MyApp.packed.exe" `
    -EvidenceOut "C:\Users\aaron\Desktop\Lethe\release-evidence\per-vm" `
    -Hypervisor vmware
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$TargetVm,
    [Parameter(Mandatory = $true)][string]$VmSnapshot,
    [Parameter(Mandatory = $true)][string]$Artifact,
    [Parameter(Mandatory = $true)][string]$EvidenceOut,
    [ValidateSet('hyperv', 'vmware', 'auto')][string]$Hypervisor = 'auto',
    [string]$GuestStagingDir = 'C:\scan-staging',
    [int]$LaunchTimeoutSec = 300
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-UtcNow { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }

function Resolve-Hypervisor {
    param([string]$Requested)
    if ($Requested -ne 'auto') { return $Requested }
    $hv = Get-Command -Name 'Get-VM' -ErrorAction SilentlyContinue
    if ($hv) { return 'hyperv' }
    $vmrun = Get-Command -Name 'vmrun.exe' -ErrorAction SilentlyContinue
    if ($vmrun) { return 'vmware' }
    throw "Neither Hyper-V (Get-VM) nor VMware (vmrun.exe) is available; pass -Hypervisor explicitly."
}

function Get-ArtifactSha256 {
    param([string]$Path)
    (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
}

function Capture-ViaHyperV {
    param(
        [string]$Vm,
        [string]$Snapshot,
        [string]$HostArtifact,
        [string]$GuestStaging,
        [int]$TimeoutSec
    )
    Write-Verbose "[hyperv] restoring $Vm to snapshot $Snapshot"
    Restore-VMSnapshot -VMName $Vm -Name $Snapshot -Confirm:$false
    Start-VM -Name $Vm -ErrorAction SilentlyContinue | Out-Null
    while ((Get-VM -Name $Vm).State -ne 'Running') { Start-Sleep -Milliseconds 500 }
    # Give the integration services time to come up; probe Invoke-Command.
    $deadline = (Get-Date).AddSeconds(120)
    while ((Get-Date) -lt $deadline) {
        try { Invoke-Command -VMName $Vm -ScriptBlock { 1 } -ErrorAction Stop | Out-Null; break }
        catch { Start-Sleep -Seconds 2 }
    }

    $artifactName = Split-Path -Leaf $HostArtifact
    $guestArtifact = Join-Path $GuestStaging $artifactName

    # Prepare guest staging directory.
    Invoke-Command -VMName $Vm -ScriptBlock {
        param($Dir)
        if (-not (Test-Path $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
    } -ArgumentList $GuestStaging

    Copy-VMFile -Name $Vm -SourcePath $HostArtifact -DestinationPath $guestArtifact -CreateFullPath -FileSource Host -Force

    $launchStart = Get-Date
    $capture = Invoke-Command -VMName $Vm -ScriptBlock {
        param($GuestArtifact, $TimeoutSec)

        $launchStartUtc = (Get-Date).ToUniversalTime()
        $launchSw = [System.Diagnostics.Stopwatch]::StartNew()
        $launchExitCode = -1
        $crashDumpPath = $null
        try {
            $p = Start-Process -FilePath $GuestArtifact -PassThru -WindowStyle Hidden
            if ($p.WaitForExit($TimeoutSec * 1000)) {
                $launchExitCode = $p.ExitCode
            } else {
                $p.Kill(); $launchExitCode = -2
            }
        } catch {
            $launchExitCode = -3
        }
        $launchSw.Stop()

        # WER local dumps default location.
        $werDir = Join-Path $env:LOCALAPPDATA 'CrashDumps'
        if (Test-Path $werDir) {
            $dump = Get-ChildItem -Path $werDir -Filter '*.dmp' -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -ge $launchStartUtc.ToLocalTime() } |
                Sort-Object LastWriteTime -Descending |
                Select-Object -First 1
            if ($dump) { $crashDumpPath = $dump.FullName }
        }

        # Defender scan on just the staged artifact file.
        $mpCmd = Get-ChildItem 'C:\ProgramData\Microsoft\Windows Defender\Platform' -Recurse -Filter MpCmdRun.exe -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1
        $scanOutput = ''
        $scanExitCode = -1
        if ($mpCmd) {
            $proc = Start-Process -FilePath $mpCmd.FullName -ArgumentList @('-Scan','-ScanType','3','-File',$GuestArtifact,'-DisableRemediation') `
                -NoNewWindow -Wait -PassThru -RedirectStandardOutput ([IO.Path]::GetTempFileName()) -RedirectStandardError ([IO.Path]::GetTempFileName())
            $scanExitCode = $proc.ExitCode
            $outPath = $proc.StartInfo.RedirectStandardOutput
            $errPath = $proc.StartInfo.RedirectStandardError
            $scanOutput = ((Get-Content -Raw $outPath 2>$null) + "`n" + (Get-Content -Raw $errPath 2>$null))
            Remove-Item $outPath -ErrorAction SilentlyContinue
            Remove-Item $errPath -ErrorAction SilentlyContinue
            # Truncate at 64 KiB for schema.
            if ($scanOutput.Length -gt 65536) { $scanOutput = $scanOutput.Substring(0, 65536) }
        } else {
            $scanOutput = 'MpCmdRun.exe not found in C:\ProgramData\Microsoft\Windows Defender\Platform; Defender absent or disabled.'
            $scanExitCode = 127
        }

        $detections = @(Get-MpThreatDetection -ErrorAction SilentlyContinue |
            Where-Object { $_.Resources -like "*$GuestArtifact*" })
        $verdict = if ($detections.Count -gt 0) { 'found' } elseif ($scanExitCode -eq 0) { 'clean' } else { 'error' }

        $mpStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
        $sigDate = if ($mpStatus) { $mpStatus.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null }
        $sigAgeHours = if ($mpStatus) { [int]([math]::Floor(((Get-Date).ToUniversalTime() - $mpStatus.AntivirusSignatureLastUpdated.ToUniversalTime()).TotalHours)) } else { -1 }

        $sig = Get-AuthenticodeSignature -FilePath $GuestArtifact -ErrorAction SilentlyContinue
        $auStatus = if ($sig) { $sig.Status.ToString() } else { 'UnknownError' }
        $auSigner = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }
        $auTsValid = $false
        if ($sig -and $sig.TimeStamperCertificate) {
            $now = Get-Date
            $auTsValid = ($sig.TimeStamperCertificate.NotBefore -le $now) -and ($now -le $sig.TimeStamperCertificate.NotAfter)
        }

        $winVer = (Get-CimInstance -ClassName Win32_OperatingSystem).Version
        if ($winVer -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$') { $winVer = '0.0.0' }

        return @{
            launch_exit_code = $launchExitCode
            launch_duration_ms = [int]$launchSw.ElapsedMilliseconds
            launch_crash_dump_path = $crashDumpPath
            defender_signature_date = $sigDate
            defender_signature_age_hours = $sigAgeHours
            defender_scan_verdict = $verdict
            defender_scan_output = $scanOutput
            authenticode_status = $auStatus
            authenticode_signer = $auSigner
            authenticode_timestamp_valid = $auTsValid
            windows_version = $winVer
        }
    } -ArgumentList $guestArtifact, $TimeoutSec

    return $capture
}

function Capture-ViaVmware {
    param(
        [string]$Vm,
        [string]$Snapshot,
        [string]$HostArtifact,
        [string]$GuestStaging,
        [int]$TimeoutSec
    )
    # VMware uses .vmx paths rather than names. If -TargetVm is not a path,
    # look it up in common inventory directories.
    $vmxPath = $Vm
    if (-not (Test-Path $vmxPath)) {
        $candidates = @()
        foreach ($root in @("$env:USERPROFILE\Documents\Virtual Machines", 'C:\Virtual Machines')) {
            if (Test-Path $root) {
                $candidates += Get-ChildItem -Path $root -Recurse -Filter "$Vm.vmx" -ErrorAction SilentlyContinue
            }
        }
        if ($candidates.Count -eq 0) { throw "VMware: cannot locate $Vm.vmx; pass -TargetVm as a .vmx path." }
        $vmxPath = $candidates[0].FullName
    }
    Write-Verbose "[vmware] reverting $vmxPath to snapshot $Snapshot"
    & vmrun.exe -T ws revertToSnapshot $vmxPath $Snapshot | Out-Null
    & vmrun.exe -T ws start $vmxPath nogui | Out-Null

    $artifactName = Split-Path -Leaf $HostArtifact
    $guestArtifact = Join-Path $GuestStaging $artifactName

    # Need guest credentials for file copy and runProgramInGuest. These must
    # be supplied via environment variables so they're not captured in logs.
    $guestUser = $env:LETHE_VMWARE_GUEST_USER
    $guestPass = $env:LETHE_VMWARE_GUEST_PASS
    if (-not $guestUser -or -not $guestPass) {
        throw "VMware path requires LETHE_VMWARE_GUEST_USER and LETHE_VMWARE_GUEST_PASS environment variables for guest ops."
    }

    & vmrun.exe -T ws -gu $guestUser -gp $guestPass createDirectoryInGuest $vmxPath $GuestStaging 2>$null | Out-Null
    & vmrun.exe -T ws -gu $guestUser -gp $guestPass copyFileFromHostToGuest $vmxPath $HostArtifact $guestArtifact | Out-Null

    $launchSw = [System.Diagnostics.Stopwatch]::StartNew()
    # runProgramInGuest -activeWindow -interactive is the closest to a normal launch.
    $runArgs = @('-T','ws','-gu',$guestUser,'-gp',$guestPass,'runProgramInGuest',$vmxPath,'-activeWindow','-interactive',$guestArtifact)
    $runProc = Start-Process -FilePath 'vmrun.exe' -ArgumentList $runArgs -PassThru -NoNewWindow -Wait
    $launchSw.Stop()
    $launchExitCode = $runProc.ExitCode

    # Pull a minimal evidence bundle back via a guest-side harness script written
    # inline. This mirrors the Hyper-V Invoke-Command block.
    $harness = @'
$ErrorActionPreference = "SilentlyContinue"
$ga = $env:LETHE_GUEST_ARTIFACT
$mpCmd = Get-ChildItem "C:\ProgramData\Microsoft\Windows Defender\Platform" -Recurse -Filter MpCmdRun.exe | Sort-Object FullName -Descending | Select-Object -First 1
$scanOutput = ""
$scanExit = -1
if ($mpCmd) {
    $p = Start-Process -FilePath $mpCmd.FullName -ArgumentList @("-Scan","-ScanType","3","-File",$ga,"-DisableRemediation") -NoNewWindow -Wait -PassThru -RedirectStandardOutput "C:\scan-staging\scan.out" -RedirectStandardError "C:\scan-staging\scan.err"
    $scanExit = $p.ExitCode
    $scanOutput = ((Get-Content -Raw "C:\scan-staging\scan.out" 2>$null) + "`n" + (Get-Content -Raw "C:\scan-staging\scan.err" 2>$null))
}
if ($scanOutput.Length -gt 65536) { $scanOutput = $scanOutput.Substring(0,65536) }
$det = @(Get-MpThreatDetection | Where-Object { $_.Resources -like "*$ga*" })
$verdict = if ($det.Count -gt 0) { "found" } elseif ($scanExit -eq 0) { "clean" } else { "error" }
$mp = Get-MpComputerStatus
$sigDate = if ($mp) { $mp.AntivirusSignatureLastUpdated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } else { $null }
$sigAge = if ($mp) { [int]([math]::Floor(((Get-Date).ToUniversalTime() - $mp.AntivirusSignatureLastUpdated.ToUniversalTime()).TotalHours)) } else { -1 }
$sig = Get-AuthenticodeSignature -FilePath $ga
$auStatus = if ($sig) { $sig.Status.ToString() } else { "UnknownError" }
$auSigner = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "" }
$auTsValid = $false
if ($sig -and $sig.TimeStamperCertificate) {
    $now = Get-Date
    $auTsValid = ($sig.TimeStamperCertificate.NotBefore -le $now) -and ($now -le $sig.TimeStamperCertificate.NotAfter)
}
$winVer = (Get-CimInstance -ClassName Win32_OperatingSystem).Version
$werDir = Join-Path $env:LOCALAPPDATA "CrashDumps"
$crash = $null
if (Test-Path $werDir) {
    $d = Get-ChildItem $werDir -Filter "*.dmp" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($d) { $crash = $d.FullName }
}
@{
    launch_crash_dump_path = $crash
    defender_signature_date = $sigDate
    defender_signature_age_hours = $sigAge
    defender_scan_verdict = $verdict
    defender_scan_output = $scanOutput
    authenticode_status = $auStatus
    authenticode_signer = $auSigner
    authenticode_timestamp_valid = $auTsValid
    windows_version = $winVer
} | ConvertTo-Json -Depth 4 -Compress | Out-File -FilePath "C:\scan-staging\evidence.json" -Encoding utf8
'@
    $harnessHost = Join-Path ([IO.Path]::GetTempPath()) "lethe-vm-matrix-harness-$([Guid]::NewGuid().ToString('N')).ps1"
    $harnessGuest = Join-Path $GuestStaging 'harness.ps1'
    Set-Content -Path $harnessHost -Value $harness -Encoding utf8
    & vmrun.exe -T ws -gu $guestUser -gp $guestPass copyFileFromHostToGuest $vmxPath $harnessHost $harnessGuest | Out-Null
    & vmrun.exe -T ws -gu $guestUser -gp $guestPass runProgramInGuest $vmxPath -activeWindow -interactive 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' '-NoProfile' '-File' $harnessGuest | Out-Null

    $evidenceGuest = Join-Path $GuestStaging 'evidence.json'
    $evidenceHost = Join-Path ([IO.Path]::GetTempPath()) "lethe-vm-matrix-evidence-$([Guid]::NewGuid().ToString('N')).json"
    & vmrun.exe -T ws -gu $guestUser -gp $guestPass copyFileFromGuestToHost $vmxPath $evidenceGuest $evidenceHost | Out-Null
    $raw = Get-Content -Raw -Path $evidenceHost
    Remove-Item $evidenceHost -ErrorAction SilentlyContinue
    Remove-Item $harnessHost -ErrorAction SilentlyContinue
    $parsed = $raw | ConvertFrom-Json
    $parsed | Add-Member -NotePropertyName launch_exit_code -NotePropertyValue $launchExitCode -Force
    $parsed | Add-Member -NotePropertyName launch_duration_ms -NotePropertyValue ([int]$launchSw.ElapsedMilliseconds) -Force
    return $parsed
}

# --- main ---

if (-not (Test-Path $Artifact)) { throw "Artifact not found: $Artifact" }
if (-not (Test-Path $EvidenceOut)) { New-Item -ItemType Directory -Path $EvidenceOut -Force | Out-Null }

$hv = Resolve-Hypervisor -Requested $Hypervisor
$artifactHash = Get-ArtifactSha256 -Path $Artifact
$capturedAt = Get-UtcNow

Write-Verbose "[vm-matrix] hypervisor=$hv vm=$TargetVm snapshot=$VmSnapshot artifact_sha256=$artifactHash"

$capture = switch ($hv) {
    'hyperv' { Capture-ViaHyperV -Vm $TargetVm -Snapshot $VmSnapshot -HostArtifact $Artifact -GuestStaging $GuestStagingDir -TimeoutSec $LaunchTimeoutSec }
    'vmware' { Capture-ViaVmware -Vm $TargetVm -Snapshot $VmSnapshot -HostArtifact $Artifact -GuestStaging $GuestStagingDir -TimeoutSec $LaunchTimeoutSec }
}

$entry = [ordered]@{
    schema = 1
    vm_name = $TargetVm
    vm_snapshot = $VmSnapshot
    artifact_sha256 = $artifactHash
    windows_version = [string]$capture.windows_version
    defender_signature_date = [string]$capture.defender_signature_date
    defender_signature_age_hours = [int]$capture.defender_signature_age_hours
    defender_scan_verdict = [string]$capture.defender_scan_verdict
    defender_scan_output = [string]$capture.defender_scan_output
    authenticode_status = [string]$capture.authenticode_status
    authenticode_signer = [string]$capture.authenticode_signer
    authenticode_timestamp_valid = [bool]$capture.authenticode_timestamp_valid
    launch_exit_code = [int]$capture.launch_exit_code
    launch_crash_dump_path = $capture.launch_crash_dump_path
    launch_duration_ms = [int]$capture.launch_duration_ms
    evidence_captured_at = $capturedAt
}

$outFile = Join-Path $EvidenceOut ("{0}.json" -f $TargetVm)
$entry | ConvertTo-Json -Depth 6 | Out-File -FilePath $outFile -Encoding utf8
Write-Output $outFile
