<#
.SYNOPSIS
Capture every clean-Windows matrix a release needs in one sitting: the packed
release EXE, the packed release DLL, each runtime-hardening feature and
selected-function virtualization.

.DESCRIPTION
Capture mode (the default) runs scripts/vm_matrix_run.ps1 once per capture,
one after another, against Windows Sandbox unless -Hypervisor says otherwise,
then aggregates and validates each capture into the file the production gate
reads:

  capture            artifact                         gate evidence
  exe                -ReleaseExe                      release-evidence/vm_matrix.json
  dll                -ReleaseDll through -DllHost     release-evidence/vm_matrix_dll.json
  <suffix>           <FeatureDir>/<suffix>.exe        release-evidence/vm_matrix_feature_<suffix>.json

where <suffix> is anti_debug, memory_guard, memory_guard_bind, tamper_monitor,
process_hardening or virtualization, and the feature capture records its gate
row ("hardening.<suffix>", or "virtualization.selected_functions") in its
evidence (vm_matrix_run.ps1 -Feature). Per-VM
evidence goes to release-evidence/per-vm, per-vm-dll and
per-vm-feature-<suffix>, the directories the runbook uses, so evidence from
another guest captured there separately is aggregated with it.

Every input is checked before the first capture starts. A capture that fails
does not stop the others; the summary at the end lists each capture's result
and the script exits 1 if any capture, aggregation or validation failed.

Windows Sandbox starts a fresh instance for each capture (about two minutes
each), needs no VM, snapshot, guest account or password, and must not already
be open. This script never prompts for, reads or passes a password. With
-Hypervisor vmware, vm_matrix_run.ps1 reads its guest credentials from the
environment exactly as it does when run on its own. Hyper-V is not offered:
PowerShell Direct prompts for a credential on every call without -Credential;
run vm_matrix_run.ps1 directly for Hyper-V.

Pack mode (-Pack) builds the per-feature EXEs instead: it packs -PackInput
once per feature with lethe.py, the candidate stub and that feature's flags,
into <FeatureDir>/<suffix>.exe, and writes <FeatureDir>/features.json, which
records the flags, the input, the stub and each output's SHA-256. Capture mode
checks each feature EXE against that file when it is present, so a feature
EXE that was rebuilt, swapped or packed with another stub is refused before
anything runs.

  suffix              lethe.py flags
  anti_debug          --anti-debug on
  memory_guard        --memory-guard --memory-guard-evict
  memory_guard_bind   --anti-debug on --memory-guard --memory-guard-bind
  tamper_monitor      --tamper-monitor
  process_hardening   --process-hardening
  virtualization      --selection-args <-VirtualizeArgs>
                      --acknowledge-unproven-indirect-targets, plus one
                      --virtualization-gap per -VirtualizationGap
  strict_dll_search   --process-hardening --strict-dll-search
  virtualization_paged
                      the virtualization flags plus --virtualize-paged
  virtualization_all  --virtualize-all --acknowledge-padding-gaps
                      --acknowledge-unproven-indirect-targets, plus one
                      --virtualization-gap per -VirtualizationGap
  obfuscation         no feature flag: packs -ObfuscatedInput, the obfuscated
                      build tools/obfuscation_fixture.py made and checked

Virtualization packs the functions a selection file names: run
tools/virtualization_select.py -PackInput --acknowledge-padding-gaps
--emit-args <file> and pass the file as -VirtualizeArgs. The selection tool
prints the coverage gaps that need a person's acknowledgement; check each one
and pass it as -VirtualizationGap 'RVA:SIZE:REASON' (several entries are
separated by ';', so a reason must not contain one). virtualization_all uses
the same gaps.

Compile-time obfuscation happens before packing, so the obfuscation feature
packs another input: run tools/obfuscation_fixture.py --out-dir <dir> and pass
<dir>/obfuscated.exe as -ObfuscatedInput and <dir>/obfuscation_fixture.json as
-ObfuscationRecord. Pack mode refuses a record that failed its checks or
names another build, and copies the record next to the feature EXEs.

-PackProfile v1-release (the default) adds --v1-release, the profile a promoted
feature ships in. lethe.py refuses a feature there until that feature is
approved for v1 builds; -PackProfile default packs without --v1-release.

.PARAMETER StubPath
The candidate native stub every artifact was packed with (Pack mode: packs
with). Its SHA-256 binds the evidence.

.PARAMETER SourceCommit
Capture mode: the full 40-hex commit the stub and artifacts were built from.

.PARAMETER ReleaseExe
Capture mode: the packed release EXE (capture "exe").

.PARAMETER ReleaseDll
Capture mode: the packed release DLL, under the file name its host imports
(capture "dll"). Needs -DllHost.

.PARAMETER DllHost
Capture mode: the unpacked host EXE that loads -ReleaseDll.

.PARAMETER FeatureDir
Directory of per-feature packed EXEs named <suffix>.exe. Pack mode writes
them there.

.PARAMETER Only
Run only these captures (Pack mode: pack only these features): exe, dll and
the feature suffixes. Default: every capture (every feature). Only the inputs
the selected captures use are required.

.PARAMETER EvidenceRoot
Where per-VM evidence and the matrices are written. Default: the
repository's release-evidence directory.

.PARAMETER VmName
Recorded as vm_name. Default W11-24H2; use W11-25H2 when the Sandbox reports
build 10.0.26200.

.PARAMETER TargetVm
Passed to vm_matrix_run.ps1. Default "sandbox" (a label only for Windows
Sandbox); a VMware VM name or .vmx path with -Hypervisor vmware.

.PARAMETER VmSnapshot
Passed to vm_matrix_run.ps1. Default "windows-sandbox-fresh" (a label only
for Windows Sandbox).

.PARAMETER Hypervisor
sandbox (default) or vmware.

.PARAMETER Required
The validator's --required guests. Default "w11-24h2|w11-25h2".

.PARAMETER LaunchTimeoutSec
Passed to vm_matrix_run.ps1 (Pack mode: the -SmokeRun timeout). Default 300.

.PARAMETER Python
The Python that runs lethe.py and the aggregator and validator. Default: the
repository's .venv, else python on PATH.

.PARAMETER Signed
The artifacts are Authenticode-signed: aggregate and validate without
--allow-unsigned, so each needs a Valid signature and timestamp.

.PARAMETER DryRun
Print the plan as JSON and stop: nothing is packed, captured, moved or
written.

.PARAMETER Pack
Pack the per-feature EXEs instead of capturing.

.PARAMETER PackInput
Pack mode: the unpacked EXE to pack once per feature. It must exit 0 on its
own when launched with no arguments, as the release EXE must: use the same
input as the release EXE.

.PARAMETER PackProfile
Pack mode: v1-release (default) or default (no --v1-release).

.PARAMETER SmokeRun
Pack mode: launch each packed feature EXE on this machine after packing and
fail unless it exits 0 within -LaunchTimeoutSec.

.EXAMPLE
# 1. Pack the per-feature EXEs from the release input with the candidate stub.
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\vm_matrix_capture_all.ps1 `
    -Pack -PackInput C:\src\App.exe -StubPath $stub -FeatureDir release\features -SmokeRun

.EXAMPLE
# 2. Capture everything in Windows Sandbox and write the gate's evidence files.
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\vm_matrix_capture_all.ps1 `
    -StubPath $stub -SourceCommit $commit `
    -ReleaseExe release\App.packed.exe `
    -ReleaseDll release\dll\sample_dll.dll -DllHost release\dll\static_host.exe `
    -FeatureDir release\features
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$StubPath,
    [ValidatePattern('^([0-9a-f]{40}|[0-9a-f]{64})?$')][string]$SourceCommit = '',
    [string]$ReleaseExe = '',
    [string]$ReleaseDll = '',
    [string]$DllHost = '',
    [string]$FeatureDir = '',
    # exe, dll and the feature suffixes; "a,b" also works with powershell -File.
    [string[]]$Only = @(),
    [string]$EvidenceRoot = '',
    [string]$VmName = 'W11-24H2',
    [string]$TargetVm = 'sandbox',
    [string]$VmSnapshot = 'windows-sandbox-fresh',
    [ValidateSet('sandbox', 'vmware')][string]$Hypervisor = 'sandbox',
    [string]$Required = 'w11-24h2|w11-25h2',
    [int]$LaunchTimeoutSec = 300,
    [string]$Python = '',
    [switch]$Signed,
    [switch]$DryRun,
    [switch]$Pack,
    [string]$PackInput = '',
    [ValidateSet('v1-release', 'default')][string]$PackProfile = 'v1-release',
    # Pack mode, virtualization: the selection-args file and the checked gaps.
    [string]$VirtualizeArgs = '',
    [string[]]$VirtualizationGap = @(),
    # Pack mode, obfuscation: tools/obfuscation_fixture.py's obfuscated build
    # and its record.
    [string]$ObfuscatedInput = '',
    [string]$ObfuscationRecord = '',
    [switch]$SmokeRun,
    # Tests only: a stand-in for scripts/vm_matrix_run.ps1 with its parameters.
    [string]$CaptureScript = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repoRoot = Split-Path -Parent $PSScriptRoot

# Same suffixes, in the same order, as scripts/vm_matrix_validate.py
# FEATURE_ROWS, with the gate row each capture qualifies.
$featureFlags = [ordered]@{
    anti_debug        = @('--anti-debug', 'on')
    memory_guard      = @('--memory-guard', '--memory-guard-evict')
    memory_guard_bind = @('--anti-debug', 'on', '--memory-guard', '--memory-guard-bind')
    tamper_monitor    = @('--tamper-monitor')
    process_hardening = @('--process-hardening')
    # Filled in Pack mode from -VirtualizeArgs and -VirtualizationGap.
    virtualization    = @()
    strict_dll_search = @('--process-hardening', '--strict-dll-search')
    virtualization_paged = @()
    virtualization_all = @()
    # Packs -ObfuscatedInput with the profile's flags alone.
    obfuscation       = @()
}
$featureRows = @{
    anti_debug        = 'hardening.anti_debug'
    memory_guard      = 'hardening.memory_guard'
    memory_guard_bind = 'hardening.memory_guard_bind'
    tamper_monitor    = 'hardening.tamper_monitor'
    process_hardening = 'hardening.process_hardening'
    virtualization    = 'virtualization.selected_functions'
    strict_dll_search = 'hardening.strict_dll_search'
    virtualization_paged = 'virtualization.paged_format'
    virtualization_all = 'virtualization.whole_program'
    obfuscation       = 'obfuscation.compile_time'
}
$manifestName = 'features.json'
$manifestSchema = 'lethe.vm_matrix_features/1'

function Get-FileSha256 {
    param([string]$Path)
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

function Resolve-InputFile {
    param([string]$Path, [string]$Label)
    if (-not $Path) { throw "$Label is required for the selected captures." }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "$Label not found: $Path" }
    return (Resolve-Path -LiteralPath $Path).ProviderPath
}

function Resolve-Python {
    param([string]$Requested)
    if ($Requested) { return $Requested }
    $venv = Join-Path $repoRoot '.venv\Scripts\python.exe'
    if (Test-Path -LiteralPath $venv -PathType Leaf) { return $venv }
    $onPath = Get-Command -Name 'python.exe' -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    throw 'No Python found: pass -Python, or create the repository .venv (uv sync).'
}

# Run a native program. Its stdout is returned, or with -Stream shown as it
# arrives (a Sandbox capture takes minutes); its stderr goes to the console.
# Windows PowerShell 5 can turn native stderr into a terminating error under
# -ErrorAction Stop, so the call runs with Continue.
function Invoke-NativeTool {
    param([string]$Exe, [string[]]$Arguments, [switch]$Stream)
    $ErrorActionPreference = 'Continue'
    $output = ''
    if ($Stream) { & $Exe @Arguments | Out-Host }
    else { $output = (@(& $Exe @Arguments) -join "`n") }
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    return [pscustomobject]@{ Code = $code; Output = $output }
}

$StubPath = Resolve-InputFile -Path $StubPath -Label '-StubPath'
$stubHash = Get-FileSha256 -Path $StubPath
$captureIds = @('exe', 'dll') + @($featureFlags.Keys)
$Only = @($Only | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($id in $Only) {
    if ($captureIds -notcontains $id) { throw "-Only: unknown capture '$id'; use $($captureIds -join ', ')." }
}
$selected = if ($Only.Count -gt 0) { @($Only) } else { $captureIds }
$selectedFeatures = @($featureFlags.Keys | Where-Object { $selected -contains $_ })

# --- Pack mode -----------------------------------------------------------------

if ($Pack) {
    if ($selected -contains 'exe' -or $selected -contains 'dll') {
        if ($Only.Count -gt 0) { throw '-Pack builds the feature EXEs only; -Only takes feature suffixes with -Pack.' }
    }
    if (-not $FeatureDir) { throw '-Pack needs -FeatureDir, where the feature EXEs are written.' }
    $PackInput = Resolve-InputFile -Path $PackInput -Label '-PackInput'
    if ($PackInput -notmatch '\.exe$') { throw "-PackInput must be an unpacked .exe; got '$PackInput'." }
    $FeatureDir = [IO.Path]::GetFullPath($FeatureDir)
    $py = Resolve-Python -Requested $Python
    $lethe = Join-Path $repoRoot 'lethe.py'
    $profileArgs = if ($PackProfile -eq 'v1-release') { @('--v1-release') } else { @() }
    # powershell -File passes an array parameter as one string: entries are
    # also split on ';', so a reason must not contain one.
    $gapFlags = @()
    foreach ($gap in @($VirtualizationGap | ForEach-Object { $_ -split ';' } |
            ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        $gapFlags += @('--virtualization-gap', $gap)
    }
    $experimentalVirtualization = if ($PackProfile -ne 'v1-release') {
        @('--enable-experimental-virtualization')
    } else { @() }
    $selectionFeatures = @($selectedFeatures | Where-Object { $_ -in @('virtualization', 'virtualization_paged') })
    if ($selectionFeatures.Count -gt 0) {
        if (-not $VirtualizeArgs) {
            throw ("-Pack builds $($selectionFeatures -join ' and ') from -VirtualizeArgs, a selection file from " +
                'tools/virtualization_select.py --emit-args; pass it, or -Only the other features.')
        }
        $VirtualizeArgs = Resolve-InputFile -Path $VirtualizeArgs -Label '-VirtualizeArgs'
        $virtualizationFlags = @('--selection-args', $VirtualizeArgs, '--acknowledge-unproven-indirect-targets') +
            $gapFlags + $experimentalVirtualization
        $featureFlags['virtualization'] = $virtualizationFlags
        $featureFlags['virtualization_paged'] = $virtualizationFlags + @('--virtualize-paged')
    } elseif ($VirtualizeArgs) {
        throw '-VirtualizeArgs applies only when virtualization or virtualization_paged is packed.'
    }
    if ($selectedFeatures -contains 'virtualization_all') {
        $featureFlags['virtualization_all'] = @('--virtualize-all', '--acknowledge-padding-gaps',
            '--acknowledge-unproven-indirect-targets') + $gapFlags + $experimentalVirtualization
    }
    if ($VirtualizationGap.Count -gt 0 -and $selectionFeatures.Count -eq 0 -and
            $selectedFeatures -notcontains 'virtualization_all') {
        throw '-VirtualizationGap applies only when a virtualization feature is packed.'
    }
    $featureInputs = @{}
    if ($selectedFeatures -contains 'obfuscation') {
        if (-not $ObfuscatedInput -or -not $ObfuscationRecord) {
            throw ('-Pack builds obfuscation.exe from -ObfuscatedInput and -ObfuscationRecord, the build and ' +
                'record tools/obfuscation_fixture.py writes; pass both, or -Only the other features.')
        }
        $ObfuscatedInput = Resolve-InputFile -Path $ObfuscatedInput -Label '-ObfuscatedInput'
        $ObfuscationRecord = Resolve-InputFile -Path $ObfuscationRecord -Label '-ObfuscationRecord'
        $record = Get-Content -Raw -LiteralPath $ObfuscationRecord | ConvertFrom-Json
        if (-not $record.ok) { throw "$ObfuscationRecord records a build that failed its checks." }
        if ($record.obfuscated.sha256 -ne (Get-FileSha256 -Path $ObfuscatedInput)) {
            throw "$ObfuscatedInput is not the obfuscated build $ObfuscationRecord records."
        }
        $featureInputs['obfuscation'] = $ObfuscatedInput
    } elseif ($ObfuscatedInput -or $ObfuscationRecord) {
        throw '-ObfuscatedInput and -ObfuscationRecord apply only when the obfuscation feature is packed.'
    }

    $plan = foreach ($suffix in $selectedFeatures) {
        $output = Join-Path $FeatureDir "$suffix.exe"
        $packSource = if ($featureInputs.ContainsKey($suffix)) { $featureInputs[$suffix] } else { $PackInput }
        [ordered]@{
            feature = $featureRows[$suffix]
            suffix = $suffix
            flags = @($featureFlags[$suffix])
            input = $packSource
            output = $output
            command = @($py, $lethe, '--json') + $profileArgs + @('--stub-path', $StubPath) +
                @($featureFlags[$suffix]) + @($packSource, $output)
        }
    }
    if ($DryRun) {
        [ordered]@{ mode = 'pack'; profile = $PackProfile; input = $PackInput; stub = $StubPath
                    stub_sha256 = $stubHash; feature_dir = $FeatureDir; packs = @($plan) } |
            ConvertTo-Json -Depth 6
        return
    }

    New-Item -ItemType Directory -Path $FeatureDir -Force | Out-Null
    $manifestPath = Join-Path $FeatureDir $manifestName
    $inputHash = Get-FileSha256 -Path $PackInput
    # Keep the entries of features not packed this time; drop the ones being
    # rebuilt until each pack succeeds, so a failed pack leaves no stale entry.
    # The file records one stub, input and profile for every entry, so the old
    # entries are kept only when all three match this run; otherwise they are
    # dropped and capture mode refuses those EXEs until they are packed again.
    $entries = [ordered]@{}
    if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
        $old = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
        $dropped = @()
        if ($old.schema -eq $manifestSchema -and $old.features) {
            $sameBuild = $old.stub_sha256 -eq $stubHash -and $old.input_sha256 -eq $inputHash -and
                $old.profile -eq $PackProfile
            foreach ($property in $old.features.PSObject.Properties) {
                if ($selectedFeatures -contains $property.Name) { continue }
                if ($sameBuild) { $entries[$property.Name] = $property.Value }
                else { $dropped += $property.Name }
            }
        }
        if ($dropped.Count -gt 0) {
            Write-Host ("[pack] dropped from ${manifestName}: $($dropped -join ', ') " +
                '(packed with another stub, input or profile; pack them again with this run''s inputs)')
        }
    }
    $failed = @()
    foreach ($item in $plan) {
        $suffix = $item.suffix
        Write-Host "[pack] $($item.feature): $($item.flags -join ' ')"
        $result = Invoke-NativeTool -Exe $item.command[0] -Arguments $item.command[1..($item.command.Count - 1)]
        $report = $null
        try { $report = $result.Output | ConvertFrom-Json } catch { $report = $null }
        if ($result.Code -ne 0 -or -not $report -or -not $report.ok) {
            $message = if ($report -and $report.error) { $report.error.message } else { $result.Output.Trim() }
            if ($PackProfile -eq 'v1-release' -and $message -match 'v1 requires experimental features off') {
                $message += ' (this tree does not yet allow the feature in --v1-release builds; ' +
                    '-PackProfile default packs it without --v1-release)'
            }
            Write-Host "[pack] $($item.feature): FAILED: $message"
            $failed += $suffix
            continue
        }
        if ($SmokeRun) {
            $proc = Start-Process -FilePath $item.output -WorkingDirectory $FeatureDir -PassThru -WindowStyle Hidden
            if (-not $proc.WaitForExit($LaunchTimeoutSec * 1000)) {
                try { $proc.Kill() } catch {}
                Write-Host "[pack] $($item.feature): FAILED: still running after $LaunchTimeoutSec s on this machine"
                $failed += $suffix
                continue
            }
            if ($proc.ExitCode -ne 0) {
                Write-Host "[pack] $($item.feature): FAILED: exited $($proc.ExitCode) on this machine (a capture needs 0)"
                $failed += $suffix
                continue
            }
        }
        $entries[$suffix] = [ordered]@{
            feature = $item.feature
            flags = @($item.flags)
            output = "$suffix.exe"
            output_sha256 = Get-FileSha256 -Path $item.output
        }
        if ($item.input -ne $PackInput) {
            $entries[$suffix]['input'] = $item.input
            $entries[$suffix]['input_sha256'] = Get-FileSha256 -Path $item.input
        }
        if ($suffix -eq 'obfuscation') {
            Copy-Item -LiteralPath $ObfuscationRecord -Destination (Join-Path $FeatureDir 'obfuscation_fixture.json') -Force
            $entries[$suffix]['record'] = 'obfuscation_fixture.json'
            $entries[$suffix]['record_sha256'] = Get-FileSha256 -Path $ObfuscationRecord
        }
        Write-Host "[pack] $($item.feature): $($item.output)"
    }
    [ordered]@{
        schema = $manifestSchema
        profile = $PackProfile
        input = $PackInput
        input_sha256 = $inputHash
        stub_sha256 = $stubHash
        features = $entries
    } | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $manifestPath -Encoding utf8
    if ($failed.Count -gt 0) {
        Write-Host "[pack] failed: $($failed -join ', ')"
        exit 1
    }
    Write-Host "[pack] wrote $manifestPath"
    return
}

# --- Capture mode --------------------------------------------------------------

if (-not $SourceCommit) { throw '-SourceCommit (git rev-parse HEAD of the build) is required.' }
if ($Hypervisor -eq 'vmware' -and $TargetVm -eq 'sandbox') {
    throw '-Hypervisor vmware needs -TargetVm (a VMware VM name or .vmx path) and -VmSnapshot.'
}
if (-not $EvidenceRoot) { $EvidenceRoot = Join-Path $repoRoot 'release-evidence' }
$EvidenceRoot = [IO.Path]::GetFullPath($EvidenceRoot)
if (-not $CaptureScript) { $CaptureScript = Join-Path $PSScriptRoot 'vm_matrix_run.ps1' }
$CaptureScript = Resolve-InputFile -Path $CaptureScript -Label '-CaptureScript'

$captures = @()
if ($selected -contains 'exe') {
    $exe = Resolve-InputFile -Path $ReleaseExe -Label '-ReleaseExe'
    $captures += [ordered]@{ id = 'exe'; kind = 'exe'; feature = ''; artifact = $exe; dll_host = ''
                             per_vm = Join-Path $EvidenceRoot 'per-vm'
                             matrix = Join-Path $EvidenceRoot 'vm_matrix.json' }
}
if ($selected -contains 'dll') {
    $dll = Resolve-InputFile -Path $ReleaseDll -Label '-ReleaseDll'
    $dllHostPath = Resolve-InputFile -Path $DllHost -Label '-DllHost'
    $captures += [ordered]@{ id = 'dll'; kind = 'dll'; feature = ''; artifact = $dll; dll_host = $dllHostPath
                             per_vm = Join-Path $EvidenceRoot 'per-vm-dll'
                             matrix = Join-Path $EvidenceRoot 'vm_matrix_dll.json' }
}
if ($selectedFeatures.Count -gt 0) {
    if (-not $FeatureDir) { throw '-FeatureDir is required for the selected feature captures.' }
    $FeatureDir = [IO.Path]::GetFullPath($FeatureDir)
    $manifest = $null
    $packProfileUsed = 'unknown'
    $manifestPath = Join-Path $FeatureDir $manifestName
    if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
        $manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
        if ($manifest.schema -ne $manifestSchema) { throw "$manifestPath is not a $manifestSchema file." }
        if ($manifest.stub_sha256 -ne $stubHash) {
            throw "The feature EXEs in $FeatureDir were packed with another stub ($($manifest.stub_sha256)), not -StubPath ($stubHash)."
        }
        $packProfileUsed = [string]$manifest.profile
        if ($packProfileUsed -ne 'v1-release') {
            Write-Warning "The feature EXEs in $FeatureDir were packed without --v1-release (-PackProfile $packProfileUsed)."
        }
    } else {
        Write-Warning "$manifestPath not found: the feature EXEs were not packed with -Pack, so their flags cannot be checked."
    }
    foreach ($suffix in $selectedFeatures) {
        $artifact = Resolve-InputFile -Path (Join-Path $FeatureDir "$suffix.exe") -Label "Feature EXE $suffix.exe"
        if ($manifest) {
            $entry = $manifest.features.PSObject.Properties[$suffix]
            if (-not $entry) { throw "$manifestPath has no entry for $suffix; pack it with -Pack." }
            if ($entry.Value.output_sha256 -ne (Get-FileSha256 -Path $artifact)) {
                throw "$artifact is not the EXE -Pack built for $($featureRows[$suffix]) (SHA-256 differs from $manifestName)."
            }
        }
        $captures += [ordered]@{ id = $suffix; kind = 'exe'; feature = $featureRows[$suffix]; artifact = $artifact
                                 dll_host = ''
                                 per_vm = Join-Path $EvidenceRoot "per-vm-feature-$suffix"
                                 matrix = Join-Path $EvidenceRoot "vm_matrix_feature_$suffix.json" }
    }
}

# Each capture must qualify a different file: evidence for one build cannot
# stand in for another feature's.
$seen = @{}
foreach ($capture in $captures) {
    $capture['artifact_sha256'] = Get-FileSha256 -Path $capture.artifact
    if ($seen.ContainsKey($capture.artifact_sha256)) {
        throw "Captures '$($seen[$capture.artifact_sha256])' and '$($capture.id)' have the same artifact ($($capture.artifact)); each needs its own packed file."
    }
    $seen[$capture.artifact_sha256] = $capture.id
}

$py = Resolve-Python -Requested $Python
$unsignedArgs = if ($Signed) { @() } else { @('--allow-unsigned') }
foreach ($capture in $captures) {
    $run = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $CaptureScript,
             '-Hypervisor', $Hypervisor, '-TargetVm', $TargetVm, '-VmName', $VmName,
             '-VmSnapshot', $VmSnapshot, '-Artifact', $capture.artifact,
             '-StubPath', $StubPath, '-SourceCommit', $SourceCommit,
             '-EvidenceOut', $capture.per_vm, '-LaunchTimeoutSec', [string]$LaunchTimeoutSec)
    if ($capture.dll_host) { $run += @('-DllHost', $capture.dll_host) }
    if ($capture.feature) { $run += @('-Feature', $capture.feature) }
    if ($VerbosePreference -eq 'Continue') { $run += '-Verbose' }
    $capture['run'] = $run
    $capture['aggregate'] = @((Join-Path $PSScriptRoot 'vm_matrix_aggregate.py')) + $unsignedArgs +
        @('--inputs', $capture.per_vm, '--output', $capture.matrix)
    $validate = @((Join-Path $PSScriptRoot 'vm_matrix_validate.py')) + $unsignedArgs +
        @('--require-guest-hash', '--matrix', $capture.matrix, '--required', $Required,
          '--expected-stub-sha256', $stubHash,
          '--expected-artifact-sha256', $capture.artifact_sha256,
          '--expected-artifact-kind', $capture.kind)
    if ($capture.feature) { $validate += @('--expected-feature', $capture.feature) }
    $capture['validate'] = $validate
}

if ($DryRun) {
    $featurePack = if ($selectedFeatures.Count -gt 0) { $packProfileUsed } else { $null }
    [ordered]@{ mode = 'capture'; hypervisor = $Hypervisor; vm_name = $VmName; python = $py
                stub_sha256 = $stubHash; source_commit = $SourceCommit; evidence_root = $EvidenceRoot
                feature_pack_profile = $featurePack; captures = @($captures) } | ConvertTo-Json -Depth 6
    return
}

$results = @()
foreach ($capture in $captures) {
    $label = if ($capture.feature) { $capture.feature } else { $capture.id }
    $status = 'ok'
    Write-Host "[capture] $label`: $($capture.artifact)"
    # A failed capture must not leave this guest's earlier evidence to be
    # aggregated as if it were new: set it aside first.
    $evidenceFile = Join-Path $capture.per_vm "$VmName.json"
    if (Test-Path -LiteralPath $evidenceFile -PathType Leaf) {
        Move-Item -LiteralPath $evidenceFile -Destination "$evidenceFile.previous" -Force
    }
    $result = Invoke-NativeTool -Exe 'powershell.exe' -Arguments $capture.run -Stream
    if ($result.Code -ne 0) {
        $status = "capture failed (exit $($result.Code))"
    } else {
        $aggregate = Invoke-NativeTool -Exe $py -Arguments $capture.aggregate -Stream
        if ($aggregate.Code -ne 0) {
            $status = "aggregation failed (exit $($aggregate.Code))"
        } else {
            $check = Invoke-NativeTool -Exe $py -Arguments $capture.validate -Stream
            if ($check.Code -ne 0) { $status = "validation failed (exit $($check.Code))" }
        }
    }
    Write-Host "[capture] $label`: $status"
    $results += [pscustomobject]@{ Capture = $label; Result = $status; Evidence = $capture.matrix }
}

Write-Host ''
Write-Host ($results | Format-Table -AutoSize | Out-String).TrimEnd()
if (@($results | Where-Object { $_.Result -ne 'ok' }).Count -gt 0) { exit 1 }
