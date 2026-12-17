<#
.SYNOPSIS
  Build lethe-obf.exe (and optionally the experimental pass-plugin DLL) on
  Windows against an extracted LLVM 18 release package.

.DESCRIPTION
  Imports the Visual Studio x64 developer environment into this process only
  (Windows SDK headers/libs, rc.exe, mt.exe), then configures with Ninja and the
  LLVM package's own clang-cl + lld-link -- the toolchain the package's static
  libraries were built with. Nothing is installed and PATH is not changed
  outside this process.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File obfuscation\build_windows.ps1 -LlvmRoot D:\llvm-18.1.8
#>
param(
  # Root of clang+llvm-18.1.8-x86_64-pc-windows-msvc (contains bin\, lib\cmake\llvm\).
  [string]$LlvmRoot = $(if ($env:LETHE_LLVM_ROOT) { $env:LETHE_LLVM_ROOT } else { 'D:\llvm-18.1.8' }),
  [string]$BuildDir = (Join-Path $PSScriptRoot 'build'),
  # Also build LetheObfuscation.dll. Experimental on Windows: see BUILD.md.
  [switch]$Plugin
)
$ErrorActionPreference = 'Stop'

$llvmCmake = Join-Path $LlvmRoot 'lib\cmake\llvm'
$clangCl = Join-Path $LlvmRoot 'bin\clang-cl.exe'
$lldLink = Join-Path $LlvmRoot 'bin\lld-link.exe'
foreach ($p in @((Join-Path $llvmCmake 'LLVMConfig.cmake'), $clangCl, $lldLink)) {
  if (-not (Test-Path $p)) { throw "missing $p -- is -LlvmRoot an LLVM 18 dev package?" }
}

# --- import the VS x64 developer environment into this process --------------
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw "vswhere.exe not found; install Visual Studio 2022 with the C++ workload" }
$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vsPath) { throw "no Visual Studio installation with the x64 C++ tools found" }
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
$envDump = & cmd.exe /d /s /c "`"$vcvars`" >nul 2>&1 && set"
if ($LASTEXITCODE -ne 0) { throw "vcvars64.bat failed" }
foreach ($line in $envDump) {
  $i = $line.IndexOf('=')
  if ($i -gt 0) { [Environment]::SetEnvironmentVariable($line.Substring(0, $i), $line.Substring($i + 1), 'Process') }
}

$pluginFlag = if ($Plugin) { 'ON' } else { 'OFF' }
$cmakeArgs = @(
  '-S', $PSScriptRoot, '-B', $BuildDir, '-G', 'Ninja',
  '-DCMAKE_BUILD_TYPE=Release',
  "-DCMAKE_CXX_COMPILER=$($clangCl -replace '\\','/')",
  "-DCMAKE_LINKER=$($lldLink -replace '\\','/')",
  "-DLLVM_DIR=$($llvmCmake -replace '\\','/')",
  "-DLETHE_BUILD_PLUGIN=$pluginFlag"
)
& cmake @cmakeArgs
if ($LASTEXITCODE -ne 0) { throw "cmake configure failed" }
& cmake --build $BuildDir
if ($LASTEXITCODE -ne 0) { throw "cmake build failed" }
Write-Host "built: $(Join-Path $BuildDir 'lethe-obf.exe')"
