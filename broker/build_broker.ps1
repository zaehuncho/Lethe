<#
.SYNOPSIS
  Build the native shard broker (lethe_broker.exe) and run its CTest suite.

.EXAMPLE
  .\broker\build_broker.ps1            # Release build + CTest
  .\broker\build_broker.ps1 -Clean -SkipTests
#>
param(
    [switch]$Clean,
    [switch]$SkipTests,
    [string]$Config = "Release"
)
$ErrorActionPreference = "Stop"
$source = $PSScriptRoot
$build = Join-Path $source "build"
if ($Clean -and (Test-Path $build)) { Remove-Item -Recurse -Force $build }

cmake -S $source -B $build -G "Visual Studio 17 2022" -A x64
if ($LASTEXITCODE -ne 0) { throw "cmake configure failed" }
cmake --build $build --config $Config --parallel
if ($LASTEXITCODE -ne 0) { throw "build failed" }
if (-not $SkipTests) {
    ctest --test-dir $build -C $Config --output-on-failure
    if ($LASTEXITCODE -ne 0) { throw "CTest failed" }
}
Write-Host "built $(Join-Path $build "$Config\lethe_broker.exe")"
