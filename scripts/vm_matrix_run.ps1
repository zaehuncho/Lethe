<#
.SYNOPSIS
Capture one VM's clean-VM compatibility evidence for release-engineering v2 §6.4.

.DESCRIPTION
Rolls the named VM back to a baseline snapshot, uploads the packed artifact,
launches it, scans it with Windows Defender, records its Authenticode status,
collects the result as a schema-1 evidence JSON written to -EvidenceOut.

Supports Hyper-V (default) and VMware Workstation (Pro / Player) via -Hypervisor.
Detection is automatic when -Hypervisor is omitted.

Writes a single per-VM evidence JSON matching scripts/vm_matrix_schema.json
(the per_vm_evidence $def). Aggregate several of these with
scripts/vm_matrix_aggregate.py, then validate with
scripts/vm_matrix_validate.py.

.PARAMETER TargetVm
Hyper-V VM name, or VMware VM: a bare name looked up as <name>.vmx under the
usual inventory folders, or the full path to the .vmx file.

.PARAMETER VmName
Name recorded as vm_name in the evidence (the validator requires the release
names W10-22H2, W11-23H2, W11-24H2). Default: -TargetVm, or the .vmx file's
base name when -TargetVm is a .vmx path.

.PARAMETER StubPath
The exact native stub DLL the artifact was packed with. Its SHA-256 is
recorded as stub_sha256 so the gate can bind the matrix to the stub being
promoted.

.PARAMETER SourceCommit
Full 40-hex git commit the stub and artifact were built from
(git rev-parse HEAD). Recorded as source_commit.

.PARAMETER Credential
Hyper-V only: guest credential for PowerShell Direct (Invoke-Command -VMName).
Without it PowerShell prompts once per call.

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
Wall-clock budget for running the artifact in the guest. Default 300. On
timeout the process is killed and launch_exit_code is -2 (both hypervisors).

.EXAMPLE
# Hyper-V
pwsh scripts/vm_matrix_run.ps1 `
    -TargetVm W11-24H2 `
    -VmSnapshot clean-2026-11-03 `
    -Artifact "C:\src\Lethe\release\MyApp.packed.exe" `
    -StubPath "C:\src\Lethe\stub\build\Release\lethe_stub_x64.dll" `
    -SourceCommit (git rev-parse HEAD) `
    -EvidenceOut "C:\src\Lethe\release-evidence\per-vm" `
    -Credential (Get-Credential)

.EXAMPLE
# VMware Workstation (explicit)
pwsh scripts/vm_matrix_run.ps1 `
    -TargetVm W10-22H2 `
    -VmSnapshot clean-2026-11-03 `
    -Artifact "C:\src\Lethe\release\MyApp.packed.exe" `
    -StubPath "C:\src\Lethe\stub\build\Release\lethe_stub_x64.dll" `
    -SourceCommit (git rev-parse HEAD) `
    -EvidenceOut "C:\src\Lethe\release-evidence\per-vm" `
    -Hypervisor vmware
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$TargetVm,
    [Parameter(Mandatory = $true)][string]$VmSnapshot,
    [Parameter(Mandatory = $true)][string]$Artifact,
    [Parameter(Mandatory = $true)][string]$EvidenceOut,
    [Parameter(Mandatory = $true)][string]$StubPath,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-f]{40}$')][string]$SourceCommit,
    [string]$VmName = '',
    [System.Management.Automation.PSCredential]$Credential,
    [ValidateSet('hyperv', 'vmware', 'auto')][string]$Hypervisor = 'auto',
    [string]$GuestStagingDir = 'C:\scan-staging',
    [int]$LaunchTimeoutSec = 300,
    # VMware only: use the VM exactly as it is running now instead of reverting
    # to -VmSnapshot first. vmrun cannot take a live snapshot of an encrypted
    # VM, so this is the way to test a prepared, logged-in guest. Name the
    # state honestly in -VmSnapshot; the evidence records that string.
    [switch]$SkipRevert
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
    $ErrorActionPreference = 'Stop'
    $stream = [IO.File]::OpenRead($Path)
    try {
        $sha256 = [Security.Cryptography.SHA256]::Create()
        try {
            [BitConverter]::ToString($sha256.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
        } finally {
            $sha256.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
}

function Capture-ViaHyperV {
    param(
        [string]$Vm,
        [string]$Snapshot,
        [string]$HostArtifact,
        [string]$ExpectedArtifactSha256,
        [string]$GuestStaging,
        [int]$TimeoutSec,
        [System.Management.Automation.PSCredential]$Cred
    )
    $direct = @{}
    if ($Cred) { $direct['Credential'] = $Cred }
    Write-Verbose "[hyperv] restoring $Vm to snapshot $Snapshot"
    Restore-VMSnapshot -VMName $Vm -Name $Snapshot -Confirm:$false
    Start-VM -Name $Vm -ErrorAction SilentlyContinue | Out-Null
    while ((Get-VM -Name $Vm).State -ne 'Running') { Start-Sleep -Milliseconds 500 }
    # Give the integration services time to come up; probe Invoke-Command.
    $deadline = (Get-Date).AddSeconds(120)
    while ((Get-Date) -lt $deadline) {
        try { Invoke-Command -VMName $Vm @direct -ScriptBlock { 1 } -ErrorAction Stop | Out-Null; break }
        catch { Start-Sleep -Seconds 2 }
    }

    $artifactName = Split-Path -Leaf $HostArtifact
    $guestArtifact = Join-Path $GuestStaging $artifactName

    # Prepare guest staging directory.
    Invoke-Command -VMName $Vm @direct -ScriptBlock {
        param($Dir)
        if (-not (Test-Path $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
    } -ArgumentList $GuestStaging

    Copy-VMFile -Name $Vm -SourcePath $HostArtifact -DestinationPath $guestArtifact -CreateFullPath -FileSource Host -Force

    $launchStart = Get-Date
    $capture = Invoke-Command -VMName $Vm @direct -ErrorAction Stop -ScriptBlock {
        param($GuestArtifact, $TimeoutSec, $ExpectedArtifactSha256, $HashFunction)

        $hashArtifact = [scriptblock]::Create($HashFunction)
        $guestHash = & $hashArtifact $GuestArtifact
        if ($guestHash -cne $ExpectedArtifactSha256) {
            throw 'Guest artifact SHA-256 differs from the host artifact before launch.'
        }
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
            $quotedArtifact = '"{0}"' -f $GuestArtifact
            $proc = Start-Process -FilePath $mpCmd.FullName -ArgumentList @('-Scan','-ScanType','3','-File',$quotedArtifact,'-DisableRemediation') `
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

        $artifactPattern = '*' + [WildcardPattern]::Escape($GuestArtifact) + '*'
        $detections = @(Get-MpThreatDetection -ErrorAction SilentlyContinue |
            Where-Object { $_.Resources -like $artifactPattern })
        $mpStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
        # Same rule as the VMware harness: MpCmdRun can exit 0 without scanning
        # when the Defender service is stopped, which must not count as clean.
        $avOn = [bool]($mpStatus -and $mpStatus.AMServiceEnabled -and $mpStatus.AntivirusEnabled)
        if (-not $avOn) { $scanOutput = "Defender is not running in this guest; no scan was performed.`n" + $scanOutput }
        $verdict = if (-not $avOn) { 'error' } elseif ($detections.Count -gt 0) { 'found' } elseif ($scanExitCode -eq 0) { 'clean' } else { 'error' }

        $sigDate = if ($mpStatus) { $mpStatus.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null }
        $sigAgeHours = if ($mpStatus) { [int]([math]::Floor(((Get-Date).ToUniversalTime() - $mpStatus.AntivirusSignatureLastUpdated.ToUniversalTime()).TotalHours)) } else { -1 }

        $sig = Get-AuthenticodeSignature -LiteralPath $GuestArtifact -ErrorAction SilentlyContinue
        $auStatus = if ($sig) { $sig.Status.ToString() } else { 'UnknownError' }
        $auSigner = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }
        $auTsValid = $false
        if ($sig -and $sig.TimeStamperCertificate) {
            $now = Get-Date
            $auTsValid = ($sig.TimeStamperCertificate.NotBefore -le $now) -and ($now -le $sig.TimeStamperCertificate.NotAfter)
        }

        $winVer = (Get-CimInstance -ClassName Win32_OperatingSystem).Version
        if ($winVer -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$') { $winVer = '0.0.0' }

        $finalHash = & $hashArtifact $GuestArtifact
        if ($finalHash -cne $guestHash) {
            throw 'Guest artifact SHA-256 changed during capture.'
        }

        return @{
            guest_artifact_sha256 = $guestHash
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
    } -ArgumentList $guestArtifact, $TimeoutSec, $ExpectedArtifactSha256, (${function:Get-ArtifactSha256}.ToString())

    return $capture
}

# vmrun.exe is rarely on PATH; fall back to the default install locations.
function Resolve-Vmrun {
    $onPath = Get-Command vmrun.exe -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    foreach ($candidate in @(
            "$env:ProgramFiles\VMware\VMware Workstation\vmrun.exe",
            "${env:ProgramFiles(x86)}\VMware\VMware Workstation\vmrun.exe")) {
        if (Test-Path $candidate) { return $candidate }
    }
    throw 'VMware: vmrun.exe not found on PATH or in the default install directory.'
}

# Run one vmrun command. Encrypted VMs (any Windows 11 guest with a virtual
# TPM) need the VM password on every call; it comes from LETHE_VMWARE_VM_PASS
# so it never appears on a command line that is logged. A failed command
# throws unless -AllowFailure is given, so a broken step cannot be mistaken
# for evidence.
function Invoke-Vmrun {
    param([string[]]$Arguments, [switch]$AllowFailure)
    $prefix = @('-T', 'ws')
    if ($env:LETHE_VMWARE_VM_PASS) { $prefix += @('-vp', $env:LETHE_VMWARE_VM_PASS) }
    $output = & (Resolve-Vmrun) @prefix @Arguments 2>&1
    $code = $LASTEXITCODE
    if ($code -ne 0 -and -not $AllowFailure) {
        throw "vmrun $($Arguments[0]) failed (exit $code): $($output | Out-String)".Trim()
    }
    return [pscustomobject]@{ ExitCode = $code; Output = ($output | Out-String).Trim() }
}

function Capture-ViaVmware {
    param(
        [string]$Vm,
        [string]$Snapshot,
        [string]$HostArtifact,
        [string]$ExpectedArtifactSha256,
        [string]$GuestStaging,
        [int]$TimeoutSec,
        [switch]$NoRevert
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
    if (-not $NoRevert) {
        Invoke-Vmrun @('revertToSnapshot', $vmxPath, $Snapshot) | Out-Null
        Invoke-Vmrun @('start', $vmxPath, 'nogui') | Out-Null
    }

    # Guest operations fail until VMware Tools is up; wait for it.
    $toolsDeadline = (Get-Date).AddSeconds(300)
    do {
        $tools = Invoke-Vmrun @('checkToolsState', $vmxPath) -AllowFailure
        if ($tools.Output -match 'running') { break }
        Start-Sleep -Seconds 5
    } while ((Get-Date) -lt $toolsDeadline)
    if ($tools.Output -notmatch 'running') {
        throw "VMware: guest tools did not start within 300 s (state: $($tools.Output))."
    }

    $artifactName = Split-Path -Leaf $HostArtifact
    $guestArtifact = Join-Path $GuestStaging $artifactName

    # Need guest credentials for file copy and runProgramInGuest. These must
    # be supplied via environment variables so they're not captured in logs.
    $guestUser = $env:LETHE_VMWARE_GUEST_USER
    $guestPass = $env:LETHE_VMWARE_GUEST_PASS
    if (-not $guestUser -or -not $guestPass) {
        throw "VMware path requires LETHE_VMWARE_GUEST_USER and LETHE_VMWARE_GUEST_PASS environment variables for guest ops."
    }

    $guest = @('-gu', $guestUser, '-gp', $guestPass)
    # The directory survives in snapshots that already ran once.
    Invoke-Vmrun ($guest + @('createDirectoryInGuest', $vmxPath, $GuestStaging)) -AllowFailure | Out-Null
    Invoke-Vmrun ($guest + @('copyFileFromHostToGuest', $vmxPath, $HostArtifact, $guestArtifact)) | Out-Null

    # A guest-side harness (written inline) launches the artifact, so the launch
    # timeout is enforced inside the guest (vmrun itself has none) and only crash
    # dumps written after this launch are reported. It then collects the same
    # Defender / Authenticode / version evidence as the Hyper-V block. vmrun
    # runs it -activeWindow -interactive, the closest to a normal user launch.
    $harness = @'
$ErrorActionPreference = "SilentlyContinue"
$ga = '__LETHE_GUEST_ARTIFACT__'
$evidencePath = '__LETHE_GUEST_EVIDENCE__'
$expectedHash = '__LETHE_EXPECTED_HASH__'
$timeoutSec = __LETHE_TIMEOUT_SEC__
function Get-ArtifactSha256 {
__LETHE_HASH_FUNCTION__
}
try { $guestHash = Get-ArtifactSha256 $ga }
catch {
    [Console]::Error.WriteLine("Could not hash the guest artifact: $_")
    exit 1
}
if ($guestHash -cne $expectedHash) {
    [Console]::Error.WriteLine('Guest artifact SHA-256 differs from the host artifact before launch.')
    exit 1
}
$launchStart = Get-Date
$launchSw = [System.Diagnostics.Stopwatch]::StartNew()
$launchExit = -1
try {
    $proc = Start-Process -FilePath $ga -PassThru -ErrorAction Stop
    if ($proc.WaitForExit($timeoutSec * 1000)) { $launchExit = $proc.ExitCode }
    else { try { $proc.Kill() } catch {}; $launchExit = -2 }
} catch { $launchExit = -3 }
$launchSw.Stop()
$mpCmd = Get-ChildItem "C:\ProgramData\Microsoft\Windows Defender\Platform" -Recurse -Filter MpCmdRun.exe | Sort-Object FullName -Descending | Select-Object -First 1
$scanOutput = ""
$scanExit = -1
if ($mpCmd) {
    $scanStdout = "$evidencePath.scan.out"
    $scanStderr = "$evidencePath.scan.err"
    $quotedArtifact = '"{0}"' -f $ga
    $p = Start-Process -FilePath $mpCmd.FullName -ArgumentList @("-Scan","-ScanType","3","-File",$quotedArtifact,"-DisableRemediation") -NoNewWindow -Wait -PassThru -RedirectStandardOutput $scanStdout -RedirectStandardError $scanStderr
    $scanExit = $p.ExitCode
    $scanOutput = ((Get-Content -Raw -LiteralPath $scanStdout 2>$null) + "`n" + (Get-Content -Raw -LiteralPath $scanStderr 2>$null))
}
if ($scanOutput.Length -gt 65536) { $scanOutput = $scanOutput.Substring(0,65536) }
$artifactPattern = '*' + [WildcardPattern]::Escape($ga) + '*'
$det = @(Get-MpThreatDetection | Where-Object { $_.Resources -like $artifactPattern })
$mp = Get-MpComputerStatus
# A scan only counts when Defender is actually running. With the service
# stopped MpCmdRun can still exit 0 without scanning anything, which must not
# be recorded as "clean".
$avOn = [bool]($mp -and $mp.AMServiceEnabled -and $mp.AntivirusEnabled)
if (-not $avOn) { $scanOutput = "Defender is not running in this guest; no scan was performed.`n" + $scanOutput }
$verdict = if (-not $avOn) { "error" } elseif ($det.Count -gt 0) { "found" } elseif ($scanExit -eq 0) { "clean" } else { "error" }
$sigUpdated = if ($mp) { $mp.AntivirusSignatureLastUpdated } else { $null }
$sigDate = if ($sigUpdated) { $sigUpdated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } else { "" }
$sigAge = if ($sigUpdated) { [int]([math]::Floor(((Get-Date).ToUniversalTime() - $sigUpdated.ToUniversalTime()).TotalHours)) } else { -1 }
$sig = Get-AuthenticodeSignature -LiteralPath $ga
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
    $d = Get-ChildItem $werDir -Filter "*.dmp" -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $launchStart } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($d) { $crash = $d.FullName }
}
try { $finalHash = Get-ArtifactSha256 $ga }
catch {
    [Console]::Error.WriteLine("Could not hash the guest artifact after capture: $_")
    exit 1
}
if ($finalHash -cne $guestHash) {
    [Console]::Error.WriteLine('Guest artifact SHA-256 changed during capture.')
    exit 1
}

@{
    guest_artifact_sha256 = $guestHash
    launch_exit_code = $launchExit
    launch_duration_ms = [int]$launchSw.ElapsedMilliseconds
    launch_crash_dump_path = $crash
    defender_signature_date = $sigDate
    defender_signature_age_hours = $sigAge
    defender_scan_verdict = $verdict
    defender_scan_output = $scanOutput
    authenticode_status = $auStatus
    authenticode_signer = $auSigner
    authenticode_timestamp_valid = $auTsValid
    windows_version = $winVer
} | ConvertTo-Json -Depth 4 -Compress | Out-File -LiteralPath $evidencePath -Encoding utf8
'@
    $captureName = "lethe-vm-matrix-$([Guid]::NewGuid().ToString('N'))"
    $harnessHost = Join-Path ([IO.Path]::GetTempPath()) "$captureName.ps1"
    $evidenceHost = Join-Path ([IO.Path]::GetTempPath()) "$captureName.json"
    $harnessGuest = Join-Path $GuestStaging "$captureName.ps1"
    $evidenceGuest = Join-Path $GuestStaging "$captureName.json"
    # Use capture-specific paths to prevent a failed run from reusing guest evidence.
    $harness = $harness.Replace('__LETHE_GUEST_ARTIFACT__', $guestArtifact.Replace("'", "''")).Replace(
        '__LETHE_GUEST_EVIDENCE__', $evidenceGuest.Replace("'", "''")).Replace(
        '__LETHE_EXPECTED_HASH__', $ExpectedArtifactSha256).Replace(
        '__LETHE_HASH_FUNCTION__', ${function:Get-ArtifactSha256}.ToString()).Replace(
        '__LETHE_TIMEOUT_SEC__', [string][int]$TimeoutSec)
    try {
        Set-Content -LiteralPath $harnessHost -Value $harness -Encoding utf8
        Invoke-Vmrun ($guest + @('copyFileFromHostToGuest', $vmxPath, $harnessHost, $harnessGuest)) | Out-Null
        Invoke-Vmrun ($guest + @('runProgramInGuest', $vmxPath, '-activeWindow', '-interactive', 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $harnessGuest)) | Out-Null
        Invoke-Vmrun ($guest + @('copyFileFromGuestToHost', $vmxPath, $evidenceGuest, $evidenceHost)) | Out-Null
        return (Get-Content -Raw -LiteralPath $evidenceHost | ConvertFrom-Json)
    } finally {
        Remove-Item -LiteralPath $evidenceHost, $harnessHost -ErrorAction SilentlyContinue
    }
}

# --- main ---

if (-not (Test-Path -LiteralPath $Artifact -PathType Leaf)) { throw "Artifact not found: $Artifact" }
if (-not (Test-Path -LiteralPath $StubPath -PathType Leaf)) { throw "Stub not found: $StubPath" }
$Artifact = (Resolve-Path -LiteralPath $Artifact).ProviderPath
$StubPath = (Resolve-Path -LiteralPath $StubPath).ProviderPath
$vmLabel = if ($VmName) { $VmName }
           elseif ($TargetVm -match '\.vmx$') { [IO.Path]::GetFileNameWithoutExtension($TargetVm) }
           else { $TargetVm }
# Same pattern as scripts/vm_matrix_validate.py; fail before touching the VM.
if ($vmLabel -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') {
    throw "vm_name '$vmLabel' is not a valid evidence name; pass -VmName (e.g. W11-24H2)."
}
if (-not (Test-Path $EvidenceOut)) { New-Item -ItemType Directory -Path $EvidenceOut -Force | Out-Null }

$hv = Resolve-Hypervisor -Requested $Hypervisor
$artifactHash = Get-ArtifactSha256 -Path $Artifact
$stubHash = Get-ArtifactSha256 -Path $StubPath
$capturedAt = Get-UtcNow

Write-Verbose "[vm-matrix] hypervisor=$hv vm=$TargetVm snapshot=$VmSnapshot artifact_sha256=$artifactHash"

$capture = switch ($hv) {
    'hyperv' { Capture-ViaHyperV -Vm $TargetVm -Snapshot $VmSnapshot -HostArtifact $Artifact -ExpectedArtifactSha256 $artifactHash -GuestStaging $GuestStagingDir -TimeoutSec $LaunchTimeoutSec -Cred $Credential }
    'vmware' { Capture-ViaVmware -Vm $TargetVm -Snapshot $VmSnapshot -HostArtifact $Artifact -ExpectedArtifactSha256 $artifactHash -GuestStaging $GuestStagingDir -TimeoutSec $LaunchTimeoutSec -NoRevert:$SkipRevert }
}
if ([string]$capture.guest_artifact_sha256 -cne $artifactHash) {
    throw 'Capture does not verify the guest artifact SHA-256.'
}

$entry = [ordered]@{
    schema = 1
    vm_name = $vmLabel
    vm_snapshot = $VmSnapshot
    artifact_sha256 = $artifactHash
    guest_artifact_sha256 = [string]$capture.guest_artifact_sha256
    stub_sha256 = $stubHash
    source_commit = $SourceCommit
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

$outFile = Join-Path $EvidenceOut ("{0}.json" -f $vmLabel)
$entry | ConvertTo-Json -Depth 6 | Out-File -FilePath $outFile -Encoding utf8
Write-Output $outFile
