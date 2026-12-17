<#
.SYNOPSIS
Capture one VM's clean-VM compatibility evidence for release-engineering v2 §6.4.

.DESCRIPTION
Rolls the named VM back to a baseline snapshot, uploads the packed artifact,
launches it, scans it with Windows Defender, records its Authenticode status,
collects the result as a schema-1 evidence JSON written to -EvidenceOut.
With -DllHost the artifact is a packed DLL: the capture stages it beside a
host EXE, launches the host, and scans and checks the DLL. With -Feature the
artifact is a packed EXE built with one runtime-hardening feature, and the
evidence names that feature's gate row.

Supports Hyper-V (default), VMware Workstation (Pro / Player) and Windows
Sandbox via -Hypervisor. Hyper-V or VMware is detected when -Hypervisor is
omitted; Windows Sandbox is used only when named.

Windows Sandbox starts a fresh instance for each capture and stops it at the
end, so -VmSnapshot and -TargetVm only label the evidence. Defender is off in
a new Sandbox: the capture opens the Sandbox window (which signs in its
user), turns Defender on, refreshes its signatures from Microsoft, and copies
the artifact to local disk before the harness runs in that user's session. The Sandbox's Windows build is the one it reports,
which is not necessarily the host's. Close any open Sandbox first: only one
can run at a time.

Writes a single per-VM evidence JSON matching scripts/vm_matrix_schema.json
(the per_vm_evidence $def). Aggregate several of these with
scripts/vm_matrix_aggregate.py, then validate with
scripts/vm_matrix_validate.py.

.PARAMETER TargetVm
Hyper-V VM name, or VMware VM: a bare name looked up as <name>.vmx under the
usual inventory folders, or the full path to the .vmx file.

.PARAMETER VmName
Name recorded as vm_name in the evidence. The validator requires one guest
named W11-24H2 or W11-25H2; W10-22H2 is a recognised optional guest, and each
must report its exact base build. Default: -TargetVm, or the .vmx file's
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
Absolute path on the host to the packed artifact to test. With -DllHost this
is a packed DLL.

.PARAMETER DllHost
Qualify a packed DLL instead of a packed EXE. -Artifact is then the packed DLL
and -DllHost the host EXE that loads it by name (for the release sample,
sample_dll.dll and static_host.exe). Both are staged in the same guest
directory, the DLL under its own file name. The host is hashed on the host
and again in the guest before launch, and the capture fails if the two differ
or the host changes during the capture. The capture launches the host, with
the staging directory as its working directory, and records the host's exit
code as launch_exit_code (0 passes). The Defender scan, the threat-detection
lookup and the Authenticode status stay on the packed DLL. The evidence
records artifact_kind "dll", dll_name, host_sha256 and guest_host_sha256.
Without -DllHost, artifact_kind is "exe".

.PARAMETER Feature
Qualify one runtime-hardening feature: -Artifact is a packed EXE built with
that feature's flag, and the evidence records "feature" as this gate row id.
One of hardening.anti_debug, hardening.memory_guard,
hardening.memory_guard_bind, hardening.tamper_monitor,
hardening.process_hardening, hardening.strict_dll_search,
virtualization.selected_functions, virtualization.paged_format,
virtualization.whole_program, obfuscation.compile_time. The capture itself is the EXE capture, on every
hypervisor. Each feature is a separate capture into its own evidence
directory, aggregated into release-evidence/vm_matrix_feature_<suffix>.json.
Cannot be combined with -DllHost. scripts/vm_matrix_capture_all.ps1 runs
every capture, features included, in one go.

.PARAMETER EvidenceOut
Directory (created if missing) where the per-VM evidence JSON is written.
The file is named "<TargetVm>.json".

.PARAMETER Hypervisor
Explicit hypervisor; omit to auto-detect. Values: hyperv, vmware, sandbox.

.PARAMETER GuestStagingDir
Path inside the guest where the artifact will be copied.
Default: C:\scan-staging

.PARAMETER LaunchTimeoutSec
Wall-clock budget for running the artifact in the guest. Default 300. On
timeout the process is killed and launch_exit_code is -2 (both hypervisors).

.EXAMPLE
# Hyper-V
pwsh scripts/vm_matrix_run.ps1 `
    -TargetVm W11-25H2 `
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

.EXAMPLE
# Windows Sandbox (a fresh instance; the guest reports its own build)
powershell -File scripts/vm_matrix_run.ps1 `
    -TargetVm sandbox -VmName W11-24H2 `
    -VmSnapshot windows-sandbox-fresh `
    -Artifact "C:\src\Lethe\release\MyApp.packed.exe" `
    -StubPath "C:\src\Lethe\stub\build\Release\lethe_stub_x64.dll" `
    -SourceCommit (git rev-parse HEAD) `
    -EvidenceOut "C:\src\Lethe\release-evidence\per-vm" `
    -Hypervisor sandbox

.EXAMPLE
# Windows Sandbox, packed DLL: a separate capture into its own evidence
# directory, aggregated into its own matrix. The host EXE loads the DLL.
powershell -File scripts/vm_matrix_run.ps1 `
    -TargetVm sandbox -VmName W11-24H2 `
    -VmSnapshot windows-sandbox-fresh `
    -Artifact "C:\src\Lethe\release\dll\sample_dll.dll" `
    -DllHost "C:\src\Lethe\release\dll\static_host.exe" `
    -StubPath "C:\src\Lethe\stub\build\Release\lethe_stub_x64.dll" `
    -SourceCommit (git rev-parse HEAD) `
    -EvidenceOut "C:\src\Lethe\release-evidence\per-vm-dll" `
    -Hypervisor sandbox

.EXAMPLE
# Windows Sandbox, one hardening feature: a packed EXE built with
# --anti-debug on, captured into its own evidence directory.
powershell -File scripts/vm_matrix_run.ps1 `
    -TargetVm sandbox -VmName W11-24H2 `
    -VmSnapshot windows-sandbox-fresh `
    -Artifact "C:\src\Lethe\release\features\anti_debug.exe" `
    -Feature hardening.anti_debug `
    -StubPath "C:\src\Lethe\stub\build\Release\lethe_stub_x64.dll" `
    -SourceCommit (git rev-parse HEAD) `
    -EvidenceOut "C:\src\Lethe\release-evidence\per-vm-feature-anti_debug" `
    -Hypervisor sandbox
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$TargetVm,
    [Parameter(Mandatory = $true)][string]$VmSnapshot,
    [Parameter(Mandatory = $true)][string]$Artifact,
    [Parameter(Mandatory = $true)][string]$EvidenceOut,
    [Parameter(Mandatory = $true)][string]$StubPath,
    [Parameter(Mandatory = $true)][ValidatePattern('^([0-9a-f]{40}|[0-9a-f]{64})$')][string]$SourceCommit,
    [string]$VmName = '',
    [string]$DllHost = '',
    # Same ids as scripts/vm_matrix_validate.py FEATURE_IDS.
    [ValidateSet('', 'hardening.anti_debug', 'hardening.memory_guard', 'hardening.memory_guard_bind',
                 'hardening.tamper_monitor', 'hardening.process_hardening',
                 'virtualization.selected_functions', 'hardening.strict_dll_search', 'virtualization.paged_format', 'virtualization.whole_program', 'obfuscation.compile_time')]
    [string]$Feature = '',
    [System.Management.Automation.PSCredential]$Credential,
    [ValidateSet('hyperv', 'vmware', 'sandbox', 'auto')][string]$Hypervisor = 'auto',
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

# The guest-side harness (VMware and Windows Sandbox) launches the artifact, so the launch
# timeout is enforced inside the guest (vmrun itself has none) and only crash
# dumps written after this launch are reported. It then collects the same
# Defender / Authenticode / version evidence as the Hyper-V block. VMware
# runs it -activeWindow -interactive and Sandbox in the signed-in session, the
# closest each has to a normal user launch.
$harness = @'
$ErrorActionPreference = "SilentlyContinue"
$ga = '__LETHE_GUEST_ARTIFACT__'
$evidencePath = '__LETHE_GUEST_EVIDENCE__'
$expectedHash = '__LETHE_EXPECTED_HASH__'
# DLL capture only (empty for an EXE): the host EXE that loads the artifact.
$gh = '__LETHE_GUEST_HOST__'
$expectedHostHash = '__LETHE_EXPECTED_HOST_HASH__'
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
$guestHostHash = $null
if ($gh) {
try { $guestHostHash = Get-ArtifactSha256 $gh }
catch {
[Console]::Error.WriteLine("Could not hash the guest DLL host: $_")
exit 1
}
if ($guestHostHash -cne $expectedHostHash) {
[Console]::Error.WriteLine('Guest DLL host SHA-256 differs from the host EXE before launch.')
exit 1
}
}
$launchStart = Get-Date
$launchSw = [System.Diagnostics.Stopwatch]::StartNew()
$launchExit = -1
try {
# A DLL is launched through its host, from the staging directory.
if ($gh) { $proc = Start-Process -FilePath $gh -WorkingDirectory (Split-Path -Parent $gh) -PassThru -ErrorAction Stop }
else { $proc = Start-Process -FilePath $ga -PassThru -ErrorAction Stop }
if ($proc.WaitForExit($timeoutSec * 1000)) { $launchExit = $proc.ExitCode }
else { try { $proc.Kill() } catch {}; $launchExit = -2 }
} catch { $launchExit = -3 }
$launchSw.Stop()
# A platform update installs under ProgramData; a Defender that has had none
# (Windows Sandbox) runs from Program Files.
$mpCmd = Get-ChildItem "C:\ProgramData\Microsoft\Windows Defender\Platform" -Recurse -Filter MpCmdRun.exe | Sort-Object FullName -Descending | Select-Object -First 1
if (-not $mpCmd) { $mpCmd = Get-Item -LiteralPath (Join-Path $env:ProgramFiles "Windows Defender\MpCmdRun.exe") }
$scanOutput = ""
$scanExit = -1
if (-not $mpCmd) { $scanOutput = "MpCmdRun.exe not found; no scan was performed." }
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
$capturedAt = (Get-Date).ToUniversalTime()
$sigAge = if ($sigUpdated) { [int]([math]::Floor(($capturedAt - $sigUpdated.ToUniversalTime()).TotalHours)) } else { -1 }
$sig = Get-AuthenticodeSignature -LiteralPath $ga
$auStatus = if ($sig) { $sig.Status.ToString() } else { "UnknownError" }
$auSigner = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "" }
$auTsValid = [bool]($sig -and $sig.TimeStamperCertificate -and $auStatus -eq "Valid")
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
if ($gh) {
try { $finalHostHash = Get-ArtifactSha256 $gh }
catch {
[Console]::Error.WriteLine("Could not hash the guest DLL host after capture: $_")
exit 1
}
if ($finalHostHash -cne $guestHostHash) {
[Console]::Error.WriteLine('Guest DLL host SHA-256 changed during capture.')
exit 1
}
}

$evidence = @{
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
evidence_captured_at = $capturedAt.ToString("yyyy-MM-ddTHH:mm:ssZ")
}
if ($gh) { $evidence.guest_host_sha256 = $guestHostHash }
$evidence | ConvertTo-Json -Depth 4 -Compress | Out-File -LiteralPath $evidencePath -Encoding utf8
'@

function New-GuestHarness {
    param([string]$GuestArtifact, [string]$EvidencePath, [string]$ExpectedSha256, [int]$TimeoutSec,
          [string]$GuestHost = '', [string]$ExpectedHostSha256 = '')
    # Capture-specific paths, so a failed run cannot reuse guest evidence.
    # An empty -GuestHost leaves the harness launching the artifact itself.
    return $script:harness.Replace('__LETHE_GUEST_ARTIFACT__', $GuestArtifact.Replace("'", "''")).Replace(
        '__LETHE_GUEST_EVIDENCE__', $EvidencePath.Replace("'", "''")).Replace(
        '__LETHE_EXPECTED_HASH__', $ExpectedSha256).Replace(
        '__LETHE_GUEST_HOST__', $GuestHost.Replace("'", "''")).Replace(
        '__LETHE_EXPECTED_HOST_HASH__', $ExpectedHostSha256).Replace(
        '__LETHE_HASH_FUNCTION__', ${function:Get-ArtifactSha256}.ToString()).Replace(
        '__LETHE_TIMEOUT_SEC__', [string][int]$TimeoutSec)
}

function Capture-ViaHyperV {
    param(
        [string]$Vm,
        [string]$Snapshot,
        [string]$HostArtifact,
        [string]$ExpectedArtifactSha256,
        [string]$GuestStaging,
        [int]$TimeoutSec,
        [System.Management.Automation.PSCredential]$Cred,
        [string]$HostDllHost = '',
        [string]$ExpectedHostSha256 = ''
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
    # DLL capture: the host EXE goes into the same directory as the DLL.
    $guestHost = ''
    if ($HostDllHost) {
        $guestHost = Join-Path $GuestStaging (Split-Path -Leaf $HostDllHost)
        Copy-VMFile -Name $Vm -SourcePath $HostDllHost -DestinationPath $guestHost -CreateFullPath -FileSource Host -Force
    }

    $launchStart = Get-Date
    $capture = Invoke-Command -VMName $Vm @direct -ErrorAction Stop -ScriptBlock {
        param($GuestArtifact, $TimeoutSec, $ExpectedArtifactSha256, $HashFunction, $GuestHost, $ExpectedHostSha256)

        $hashArtifact = [scriptblock]::Create($HashFunction)
        $guestHash = & $hashArtifact $GuestArtifact
        if ($guestHash -cne $ExpectedArtifactSha256) {
            throw 'Guest artifact SHA-256 differs from the host artifact before launch.'
        }
        $guestHostHash = $null
        if ($GuestHost) {
            $guestHostHash = & $hashArtifact $GuestHost
            if ($guestHostHash -cne $ExpectedHostSha256) {
                throw 'Guest DLL host SHA-256 differs from the host EXE before launch.'
            }
        }
        # A DLL is launched through its host, from the staging directory.
        $launchTarget = $GuestArtifact
        $launchOptions = @{}
        if ($GuestHost) {
            $launchTarget = $GuestHost
            $launchOptions['WorkingDirectory'] = Split-Path -Parent $GuestHost
        }
        $launchStartUtc = (Get-Date).ToUniversalTime()
        $launchSw = [System.Diagnostics.Stopwatch]::StartNew()
        $launchExitCode = -1
        $crashDumpPath = $null
        try {
            $p = Start-Process -FilePath $launchTarget -PassThru -WindowStyle Hidden @launchOptions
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
        if (-not $mpCmd) { $mpCmd = Get-Item -LiteralPath (Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe') -ErrorAction SilentlyContinue }
        $scanOutput = ''
        $scanExitCode = -1
        if ($mpCmd) {
            $quotedArtifact = '"{0}"' -f $GuestArtifact
            $outPath = [IO.Path]::GetTempFileName()
            $errPath = [IO.Path]::GetTempFileName()
            $proc = Start-Process -FilePath $mpCmd.FullName -ArgumentList @('-Scan','-ScanType','3','-File',$quotedArtifact,'-DisableRemediation') `
                -NoNewWindow -Wait -PassThru -RedirectStandardOutput $outPath -RedirectStandardError $errPath
            $scanExitCode = $proc.ExitCode
            $scanOutput = ((Get-Content -Raw $outPath 2>$null) + "`n" + (Get-Content -Raw $errPath 2>$null))
            Remove-Item $outPath -ErrorAction SilentlyContinue
            Remove-Item $errPath -ErrorAction SilentlyContinue
            # Truncate at 64 KiB for schema.
            if ($scanOutput.Length -gt 65536) { $scanOutput = $scanOutput.Substring(0, 65536) }
        } else {
            $scanOutput = 'MpCmdRun.exe not found under ProgramData or Program Files; Defender absent or disabled.'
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

        $capturedAt = (Get-Date).ToUniversalTime()
        $sigDate = if ($mpStatus) { $mpStatus.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null }
        $sigAgeHours = if ($mpStatus) { [int]([math]::Floor(($capturedAt - $mpStatus.AntivirusSignatureLastUpdated.ToUniversalTime()).TotalHours)) } else { -1 }

        $sig = Get-AuthenticodeSignature -LiteralPath $GuestArtifact -ErrorAction SilentlyContinue
        $auStatus = if ($sig) { $sig.Status.ToString() } else { 'UnknownError' }
        $auSigner = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }
        $auTsValid = [bool]($sig -and $sig.TimeStamperCertificate -and $auStatus -eq 'Valid')

        $winVer = (Get-CimInstance -ClassName Win32_OperatingSystem).Version
        if ($winVer -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$') { $winVer = '0.0.0' }

        $finalHash = & $hashArtifact $GuestArtifact
        if ($finalHash -cne $guestHash) {
            throw 'Guest artifact SHA-256 changed during capture.'
        }
        if ($GuestHost) {
            $finalHostHash = & $hashArtifact $GuestHost
            if ($finalHostHash -cne $guestHostHash) {
                throw 'Guest DLL host SHA-256 changed during capture.'
            }
        }

        $result = @{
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
            evidence_captured_at = $capturedAt.ToString('yyyy-MM-ddTHH:mm:ssZ')
        }
        if ($GuestHost) { $result['guest_host_sha256'] = $guestHostHash }
        return $result
    } -ArgumentList $guestArtifact, $TimeoutSec, $ExpectedArtifactSha256, (${function:Get-ArtifactSha256}.ToString()), $guestHost, $ExpectedHostSha256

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
        # Name the vmrun command, not a leading option such as -gu.
        $verb = $null
        for ($i = 0; $i -lt $Arguments.Count; $i++) {
            if ($Arguments[$i] -like '-*') { $i++; continue }
            $verb = $Arguments[$i]; break
        }
        $text = ($output | Out-String).Trim()
        if ($text -match 'must be logged in interactively') {
            $text += ' -- sign in to the guest desktop as the guest user given (run whoami in the guest for the name; a Microsoft account uses its email address and account password, not the PIN).'
        }
        throw "vmrun $verb failed (exit $code): $text"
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
        [switch]$NoRevert,
        [string]$HostDllHost = '',
        [string]$ExpectedHostSha256 = ''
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
    if (-not $NoRevert) {
        Write-Verbose "[vmware] reverting $vmxPath to snapshot $Snapshot"
        Invoke-Vmrun @('revertToSnapshot', $vmxPath, $Snapshot) | Out-Null
        Invoke-Vmrun @('start', $vmxPath, 'nogui') | Out-Null
    } else {
        Write-Verbose "[vmware] -SkipRevert: using $vmxPath as it is running now"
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
    # DLL capture: the host EXE goes into the same directory as the DLL.
    $guestHost = ''
    if ($HostDllHost) {
        $guestHost = Join-Path $GuestStaging (Split-Path -Leaf $HostDllHost)
        Invoke-Vmrun ($guest + @('copyFileFromHostToGuest', $vmxPath, $HostDllHost, $guestHost)) | Out-Null
    }

    $captureName = "lethe-vm-matrix-$([Guid]::NewGuid().ToString('N'))"
    $harnessHost = Join-Path ([IO.Path]::GetTempPath()) "$captureName.ps1"
    $evidenceHost = Join-Path ([IO.Path]::GetTempPath()) "$captureName.json"
    $harnessGuest = Join-Path $GuestStaging "$captureName.ps1"
    $evidenceGuest = Join-Path $GuestStaging "$captureName.json"
    $harness = New-GuestHarness -GuestArtifact $guestArtifact -EvidencePath $evidenceGuest `
        -ExpectedSha256 $ExpectedArtifactSha256 -TimeoutSec $TimeoutSec `
        -GuestHost $guestHost -ExpectedHostSha256 $ExpectedHostSha256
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

function Resolve-Wsb {
    $wsb = Get-Command -Name 'wsb.exe' -ErrorAction SilentlyContinue
    if ($wsb) { return $wsb.Source }
    $candidate = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\wsb.exe'
    if (Test-Path -LiteralPath $candidate) { return $candidate }
    throw 'Windows Sandbox: wsb.exe not found. Turn on the Windows Sandbox feature (Windows 11 24H2 or later has the wsb command).'
}

function Invoke-Wsb {
    param([string[]]$WsbArgs, [switch]$AllowFailure)
    $exe = Resolve-Wsb
    # Windows PowerShell 5 turns a native program's stderr into a terminating
    # error under -ErrorAction Stop; wsb writes there while a Sandbox boots.
    $ErrorActionPreference = 'Continue'
    $out = (& $exe @WsbArgs 2>&1 | ForEach-Object { "$_" }) -join "`n"
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    # wsb exec reports the guest process's exit code in its output.
    $guestCode = if ($out -match 'Process exited with code:\s*(-?\d+)') { [int]$Matches[1] } else { $null }
    $failed = ($code -ne 0) -or ($null -ne $guestCode -and $guestCode -ne 0)
    if ($failed -and -not $AllowFailure) {
        throw "Windows Sandbox: wsb $($WsbArgs[0]) failed (exit $code$(if ($null -ne $guestCode) { ", guest exit $guestCode" })): $($out.Trim())"
    }
    return @{ Code = $code; GuestCode = $guestCode; Output = $out }
}

function Invoke-SandboxPowerShell {
    param([string]$Id, [string]$Script, [ValidateSet('System', 'ExistingLogin')][string]$RunAs, [switch]$AllowFailure)
    # -EncodedCommand: Windows PowerShell 5 splits a quoted argument to a
    # native program, so a plain -Command string does not survive the trip.
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Script))
    return Invoke-Wsb @('exec', '--id', $Id, '-r', $RunAs, '-c',
        "powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand $encoded") -AllowFailure:$AllowFailure
}

function Capture-ViaSandbox {
    param(
        [string]$HostArtifact,
        [string]$ExpectedArtifactSha256,
        [string]$GuestStaging,
        [int]$TimeoutSec,
        [string]$HostDllHost = '',
        [string]$ExpectedHostSha256 = ''
    )
    $running = (Invoke-Wsb @('list', '--raw') -AllowFailure).Output
    if ($running -match '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-') {
        throw 'Windows Sandbox: a Sandbox is already running. Close it first; only one can run at a time.'
    }

    $captureName = "lethe-vm-matrix-$([Guid]::NewGuid().ToString('N'))"
    $work = Join-Path ([IO.Path]::GetTempPath()) $captureName
    $inDir = Join-Path $work 'in'
    $outDir = Join-Path $work 'out'
    New-Item -ItemType Directory -Path $inDir, $outDir -Force | Out-Null
    $artifactName = Split-Path -Leaf $HostArtifact
    $guestArtifact = Join-Path $GuestStaging $artifactName
    # DLL capture: the host EXE is staged in the same directory as the DLL.
    $hostName = ''
    $guestHost = ''
    if ($HostDllHost) {
        $hostName = Split-Path -Leaf $HostDllHost
        $guestHost = Join-Path $GuestStaging $hostName
    }
    $evidenceGuest = "C:\lethe-out\$captureName.json"
    $id = $null
    try {
        # Files are mapped before the Sandbox starts: one added later is not
        # seen inside it.
        Copy-Item -LiteralPath $HostArtifact -Destination (Join-Path $inDir $artifactName)
        if ($HostDllHost) {
            Copy-Item -LiteralPath $HostDllHost -Destination (Join-Path $inDir $hostName)
        }
        $harness = New-GuestHarness -GuestArtifact $guestArtifact -EvidencePath $evidenceGuest `
            -ExpectedSha256 $ExpectedArtifactSha256 -TimeoutSec $TimeoutSec `
            -GuestHost $guestHost -ExpectedHostSha256 $ExpectedHostSha256
        Set-Content -LiteralPath (Join-Path $inDir 'harness.ps1') -Value $harness -Encoding utf8

        $config = @"
<Configuration>
  <Networking>Enable</Networking>
  <MappedFolders>
    <MappedFolder><HostFolder>$inDir</HostFolder><SandboxFolder>C:\lethe-in</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>$outDir</HostFolder><SandboxFolder>C:\lethe-out</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>
  </MappedFolders>
</Configuration>
"@
        Write-Verbose '[sandbox] starting a fresh Windows Sandbox'
        $started = (Invoke-Wsb @('start', '--raw', '-c', $config)).Output
        if ($started -notmatch '"Id"\s*:\s*"([0-9a-fA-F-]{36})"') {
            throw "Windows Sandbox: wsb start did not return an id: $($started.Trim())"
        }
        $id = $Matches[1]

        # Nobody is signed in until the Sandbox window connects; opening it
        # signs in the Sandbox's user, whose session the harness runs in.
        # Started detached: the window inherits any pipe it is given and holds
        # it open until it closes, which would stall a captured call.
        Start-Process -FilePath (Resolve-Wsb) -ArgumentList @('connect', '--id', $id) -WindowStyle Hidden | Out-Null
        $deadline = (Get-Date).AddSeconds(180)
        do {
            $probe = Invoke-SandboxPowerShell -Id $id -RunAs ExistingLogin -Script 'exit 0' -AllowFailure
            if ($probe.Code -eq 0 -and $probe.GuestCode -eq 0) { break }
            Start-Sleep -Seconds 3
        } while ((Get-Date) -lt $deadline)
        if (-not ($probe.Code -eq 0 -and $probe.GuestCode -eq 0)) {
            throw "Windows Sandbox: the signed-in session was not ready within 180 s: $($probe.Output.Trim())"
        }

        # Defender is disabled in a new Sandbox. Turn it on, wait for real-time
        # protection, refresh signatures from Microsoft (Windows Update is off
        # in a Sandbox), and stage the artifact on local disk. If any of this
        # fails, the harness still runs and records what it finds: a stopped
        # Defender is verdict "error" and stale signatures fail validation.
        $prep = @'
$log = 'C:\lethe-out\prep.log'
"sc config: " + (sc.exe config WinDefend start= auto | Out-String) | Out-File $log
"sc start: " + (sc.exe start WinDefend | Out-String) | Out-File $log -Append
$deadline = (Get-Date).AddSeconds(180)
do {
    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($mp -and $mp.AMRunningMode -eq 'Normal' -and $mp.RealTimeProtectionEnabled) { break }
    Start-Sleep -Seconds 3
} while ((Get-Date) -lt $deadline)
"defender: " + ($mp | Select-Object AMRunningMode, RealTimeProtectionEnabled, AntivirusSignatureVersion | Out-String) | Out-File $log -Append
$mpCmd = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
"signature update: " + (& $mpCmd -SignatureUpdate -MMPC 2>&1 | Out-String) + "exit $LASTEXITCODE" | Out-File $log -Append
New-Item -ItemType Directory -Path '__LETHE_STAGING__' -Force | Out-Null
Copy-Item -LiteralPath '__LETHE_MAPPED_ARTIFACT__' -Destination '__LETHE_GUEST_ARTIFACT__' -Force
'@
        $prep = $prep.Replace('__LETHE_STAGING__', $GuestStaging.Replace("'", "''")).Replace(
            '__LETHE_MAPPED_ARTIFACT__', ("C:\lethe-in\$artifactName").Replace("'", "''")).Replace(
            '__LETHE_GUEST_ARTIFACT__', $guestArtifact.Replace("'", "''"))
        if ($HostDllHost) {
            $prep += "`nCopy-Item -LiteralPath '{0}' -Destination '{1}' -Force" -f `
                ("C:\lethe-in\$hostName").Replace("'", "''"), $guestHost.Replace("'", "''")
        }
        Write-Verbose '[sandbox] turning on Defender and refreshing signatures'
        Invoke-SandboxPowerShell -Id $id -RunAs System -Script $prep -AllowFailure | Out-Null
        $prepLog = Join-Path $outDir 'prep.log'
        if (Test-Path -LiteralPath $prepLog) { Write-Verbose (Get-Content -Raw -LiteralPath $prepLog) }

        Write-Verbose '[sandbox] running the harness in the signed-in session'
        Invoke-SandboxPowerShell -Id $id -RunAs ExistingLogin -AllowFailure `
            -Script "& 'C:\lethe-in\harness.ps1'; exit `$LASTEXITCODE" | Out-Null
        $evidenceHost = Join-Path $outDir "$captureName.json"
        if (-not (Test-Path -LiteralPath $evidenceHost)) {
            throw 'Windows Sandbox: the guest harness wrote no evidence (the artifact hash check or the harness failed).'
        }
        return (Get-Content -Raw -LiteralPath $evidenceHost | ConvertFrom-Json)
    } finally {
        if ($id) { Invoke-Wsb @('stop', '--id', $id) -AllowFailure | Out-Null }
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# --- main ---

if (-not (Test-Path -LiteralPath $Artifact -PathType Leaf)) { throw "Artifact not found: $Artifact" }
if (-not (Test-Path -LiteralPath $StubPath -PathType Leaf)) { throw "Stub not found: $StubPath" }
$Artifact = (Resolve-Path -LiteralPath $Artifact).ProviderPath
$StubPath = (Resolve-Path -LiteralPath $StubPath).ProviderPath
# -DllHost: the artifact is a packed DLL that the host EXE loads by its file
# name, so both are staged side by side under their own names.
$isDll = [bool]$DllHost
$artifactKind = if ($isDll) { 'dll' } else { 'exe' }
$dllName = ''
if ($isDll) {
    if (-not (Test-Path -LiteralPath $DllHost -PathType Leaf)) { throw "DLL host not found: $DllHost" }
    $DllHost = (Resolve-Path -LiteralPath $DllHost).ProviderPath
    $dllName = Split-Path -Leaf $Artifact
    # Same rule as scripts/vm_matrix_validate.py DLL_NAME_RE.
    if ($dllName -cnotmatch '^[^\\/:*?"<>|\x00-\x1f]+\.[dD][lL][lL]$') {
        throw "-DllHost needs -Artifact to be a packed .dll; got '$dllName'."
    }
    if ((Split-Path -Leaf $DllHost) -notmatch '\.exe$') {
        throw "-DllHost must be an .exe; got '$(Split-Path -Leaf $DllHost)'."
    }
}
# -Feature: a packed EXE built with one hardening feature. The capture is the
# EXE capture; only the evidence differs, by naming the feature's gate row.
if ($Feature -and $isDll) {
    throw "-Feature qualifies a packed EXE; it cannot be combined with -DllHost."
}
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
$hostHash = if ($isDll) { Get-ArtifactSha256 -Path $DllHost } else { '' }

Write-Verbose "[vm-matrix] hypervisor=$hv vm=$TargetVm snapshot=$VmSnapshot artifact_kind=$artifactKind artifact_sha256=$artifactHash"
if ($isDll) { Write-Verbose "[vm-matrix] dll_host=$DllHost host_sha256=$hostHash" }
if ($Feature) { Write-Verbose "[vm-matrix] feature=$Feature" }

# Empty for an EXE capture: each path then launches the artifact itself.
$hostArgs = @{ HostDllHost = $(if ($isDll) { $DllHost } else { '' }); ExpectedHostSha256 = $hostHash }
$capture = switch ($hv) {
    'hyperv' { Capture-ViaHyperV -Vm $TargetVm -Snapshot $VmSnapshot -HostArtifact $Artifact -ExpectedArtifactSha256 $artifactHash -GuestStaging $GuestStagingDir -TimeoutSec $LaunchTimeoutSec -Cred $Credential @hostArgs }
    'sandbox' { Capture-ViaSandbox -HostArtifact $Artifact -ExpectedArtifactSha256 $artifactHash -GuestStaging $GuestStagingDir -TimeoutSec $LaunchTimeoutSec @hostArgs }
    'vmware' { Capture-ViaVmware -Vm $TargetVm -Snapshot $VmSnapshot -HostArtifact $Artifact -ExpectedArtifactSha256 $artifactHash -GuestStaging $GuestStagingDir -TimeoutSec $LaunchTimeoutSec -NoRevert:$SkipRevert @hostArgs }
}
if ([string]$capture.guest_artifact_sha256 -cne $artifactHash) {
    throw 'Capture does not verify the guest artifact SHA-256.'
}
if ($isDll -and [string]$capture.guest_host_sha256 -cne $hostHash) {
    throw 'Capture does not verify the guest DLL host SHA-256.'
}
$capturedAt = [string]$capture.evidence_captured_at
if ($capturedAt -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') {
    throw 'Capture did not report a guest evidence_captured_at timestamp.'
}

$entry = [ordered]@{
    schema = 1
    vm_name = $vmLabel
    vm_snapshot = $VmSnapshot
    artifact_kind = $artifactKind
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
if ($isDll) {
    $entry['dll_name'] = $dllName
    $entry['host_sha256'] = $hostHash
    $entry['guest_host_sha256'] = [string]$capture.guest_host_sha256
}
if ($Feature) { $entry['feature'] = $Feature }

$outFile = Join-Path $EvidenceOut ("{0}.json" -f $vmLabel)
$entry | ConvertTo-Json -Depth 6 | Out-File -FilePath $outFile -Encoding utf8
Write-Output $outFile
