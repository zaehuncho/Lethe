<#
.SYNOPSIS
    Verify the tracked native stub against its recorded provenance manifest.

.DESCRIPTION
    Re-derives the lethe_stub_x64.dll prebuilt from source and compares the
    freshly-built SHA-256 against the manifest's recorded hash.

    This script is the enduring half of the Release Engineering v2 §3.4 /
    §4 closure recipe for the fresh_native_stub provenance row. Once the
    manifest records provenance_status="clean" with a source_commit and
    dvm_shuffle_seed, this script's exit code is the authoritative gate
    that the tracked prebuilt is still reproducible from source.

.PARAMETER ManifestPath
    Path to the manifest JSON. Defaults to stub/prebuilt/lethe_stub_x64.manifest.json
    under the repository root.

.PARAMETER StageDir
    Optional override for the temporary build stage directory. Default is a
    scratch directory under the repo root prefixed .verify-stub-provenance-.

.PARAMETER KeepStage
    If set, leaves the stage directory in place after verification (useful
    for forensic inspection on mismatch).

.EXITCODES
    0 = Verified. Fresh build hash matches the manifest's recorded sha256.
    1 = Hard reproduction mismatch. Hashes differ — investigate drift.
    2 = Not verifiable. Manifest is legacy-unverified / dirty / partial, or
        the working tree is not at the manifest's recorded source_commit
        with a clean status, or the manifest lacks the fields needed to
        reproduce (dvm_shuffle_seed in particular).
    3 = Environment unusable. Toolchain (CMake, MSVC, PowerShell) or
        locked Python interpreter is missing or unsupported.
#>
[CmdletBinding()]
param(
    [string]$ManifestPath = '',
    [string]$StageDir     = '',
    [switch]$KeepStage
)

$ErrorActionPreference = 'Stop'

$ToolDir = $PSScriptRoot
$RepoDir = Split-Path $ToolDir -Parent

if (-not $ManifestPath) {
    $ManifestPath = Join-Path $RepoDir 'stub\prebuilt\lethe_stub_x64.manifest.json'
}

function Write-Diagnostic([string]$Message) {
    Write-Host "verify-stub-provenance: $Message"
}

function Exit-WithCode([int]$Code, [string]$Reason) {
    Write-Diagnostic "exit $Code -- $Reason"
    exit $Code
}

if (-not (Test-Path -LiteralPath $ManifestPath)) {
    Exit-WithCode 2 "manifest not found: $ManifestPath"
}

try {
    $Manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
} catch {
    Exit-WithCode 2 "manifest is not valid JSON: $_"
}

$ArtifactName = $Manifest.artifact
$ExpectedHash = ($Manifest.sha256   | Out-String).Trim().ToLowerInvariant()
$Provenance   = ($Manifest.provenance_status | Out-String).Trim()
$SourceCommit = ($Manifest.source_commit     | Out-String).Trim()
$ShuffleSeed  = ($Manifest.dvm_shuffle_seed  | Out-String).Trim()

Write-Diagnostic "manifest = $ManifestPath"
Write-Diagnostic "artifact = $ArtifactName"
Write-Diagnostic "expected sha256 = $ExpectedHash"
Write-Diagnostic "provenance_status = $Provenance"

switch ($Provenance) {
    'clean' { }
    'legacy-unverified' {
        Exit-WithCode 2 "manifest row is legacy-unverified; promotion must happen first (docs/RELEASE_ENGINEERING_V2.md §3.4)"
    }
    'dirty' {
        Exit-WithCode 2 "manifest records a dirty source build; not reproducible from committed source"
    }
    'partial' {
        Exit-WithCode 2 "manifest records partial provenance (missing source commit); not reproducible"
    }
    default {
        Exit-WithCode 2 "unrecognized provenance_status: $Provenance"
    }
}

# From here on, provenance_status == 'clean'. Validate the fields we need.
if (-not $SourceCommit -or $SourceCommit -eq 'null' -or $SourceCommit -notmatch '^[0-9a-f]{40}$') {
    Exit-WithCode 2 "clean manifest missing or malformed source_commit: '$SourceCommit'"
}
if (-not $ShuffleSeed -or $ShuffleSeed -eq 'null' -or $ShuffleSeed -notmatch '^[0-9a-fA-F]+$' -or ($ShuffleSeed.Length % 2) -ne 0) {
    Exit-WithCode 2 "clean manifest missing or malformed dvm_shuffle_seed: '$ShuffleSeed'"
}

# Toolchain preflight.
foreach ($bin in @('git','cmake','powershell')) {
    if (-not (Get-Command $bin -ErrorAction SilentlyContinue)) {
        Exit-WithCode 3 "required program not on PATH: $bin"
    }
}
$LockedPython = Join-Path $RepoDir '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $LockedPython)) {
    Exit-WithCode 3 "locked interpreter missing: $LockedPython (run 'uv sync --frozen --group dev')"
}

# Confirm the working tree is at the manifest's source_commit with clean status.
Push-Location $RepoDir
try {
    $Head = (& git -c "safe.directory=$RepoDir" rev-parse HEAD 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $Head) {
        Exit-WithCode 2 "unable to read HEAD of $RepoDir"
    }
    $Head = $Head.Trim()
    if ($Head -ne $SourceCommit) {
        Exit-WithCode 2 "HEAD $Head != manifest.source_commit $SourceCommit; check out the recorded commit first"
    }
    $Dirty = & git -c "safe.directory=$RepoDir" status --porcelain=v1 --untracked-files=all 2>$null
    if ($LASTEXITCODE -ne 0) {
        Exit-WithCode 2 "git status failed in $RepoDir"
    }
    if ($Dirty.Trim()) {
        Exit-WithCode 2 "source tree is not clean; verification requires a clean checkout at $SourceCommit"
    }
} finally {
    Pop-Location
}

# Allocate a scratch stage dir. Keep stage dir names bounded in length so
# nested MSBuild paths don't blow MAX_PATH.
if (-not $StageDir) {
    $Suffix = $SourceCommit.Substring(0, 12)
    $StageDir = Join-Path $RepoDir ".verify-stub-provenance-$Suffix"
}
if (Test-Path -LiteralPath $StageDir) {
    Exit-WithCode 2 "stage directory already exists: $StageDir (remove it and retry, or pass -StageDir)"
}
New-Item -ItemType Directory -Path $StageDir | Out-Null

$StageBuild = Join-Path $StageDir 'build'
Write-Diagnostic "configuring fresh build at $StageBuild with shuffle_seed=$ShuffleSeed"

$CMakeArgs = @(
    '-S', (Join-Path $RepoDir 'stub'),
    '-B', $StageBuild,
    '-G', 'Visual Studio 17 2022',
    '-A', 'x64',
    '-DBUILD_TESTING=ON',
    "-DPython3_EXECUTABLE=$LockedPython",
    "-DDVM_SHUFFLE_SEED=$ShuffleSeed",
    '-DCMAKE_C_FLAGS=/W4 /WX /Brepro',
    '-DCMAKE_C_FLAGS_RELEASE=/O2 /DNDEBUG /Brepro',
    '-DCMAKE_SHARED_LINKER_FLAGS_RELEASE=/INCREMENTAL:NO /Brepro',
    '-DCMAKE_EXE_LINKER_FLAGS_RELEASE=/INCREMENTAL:NO /Brepro'
)

try {
    & cmake @CMakeArgs
    if ($LASTEXITCODE -ne 0) {
        Exit-WithCode 3 "cmake configure failed (exit $LASTEXITCODE)"
    }

    & cmake --build $StageBuild --config Release --parallel 2
    if ($LASTEXITCODE -ne 0) {
        Exit-WithCode 3 "cmake build failed (exit $LASTEXITCODE)"
    }

    $Built = Join-Path $StageBuild "Release\$ArtifactName"
    if (-not (Test-Path -LiteralPath $Built)) {
        Exit-WithCode 3 "fresh build did not produce $Built"
    }

    $BuiltHash = (Get-FileHash -LiteralPath $Built -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Diagnostic "fresh sha256   = $BuiltHash"

    if ($BuiltHash -ne $ExpectedHash) {
        Write-Host ""
        Write-Host "SHA-256 MISMATCH"
        Write-Host "  tracked:  $ExpectedHash"
        Write-Host "  rebuilt:  $BuiltHash"
        Write-Host "  stage:    $StageDir"
        Exit-WithCode 1 "fresh build does not reproduce the tracked prebuilt"
    }

    Write-Host ""
    Write-Host "VERIFIED: fresh build reproduces the tracked prebuilt."
    Write-Host "  sha256:   $ExpectedHash"
    Write-Host "  source:   $SourceCommit"
    Write-Host "  seed:     $ShuffleSeed"
    Exit-WithCode 0 "fresh build hash matches recorded manifest sha256"
} finally {
    if (-not $KeepStage -and (Test-Path -LiteralPath $StageDir)) {
        try {
            Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue
        } catch { }
    }
}
