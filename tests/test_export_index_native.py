"""Native loader proofs that need a freshly built stub.

1. Sorted export-name index.  stub/src/pe_loader.c resolves by-hash imports
   through a per-module sorted (hash, name index) table instead of a linear
   scan.  A stub built with the test seam LETHE_PE_LOADER_TEST_EXPORT_INDEX
   compares both lookups for every export name of every module loaded in the
   packed process before it unpacks, fails startup on any difference, and
   reports how many names it compared.
2. Relocation delta above 32 bits (docs/PE_UNIVERSAL_READINESS.md §7).  A
   high-entropy DYNAMICBASE EXE with preferred base 0x140000000 is loaded by
   Windows near 0x7FF..., so its DIR64 delta exceeds 2^32; the packed image must
   still call through a relocated function pointer and report the delta.

The seam only adds the pre-unpack comparison, so (2) exercises the ordinary
relocation path.  Opt-in (it builds a full stub): LETHE_RUN_NATIVE_EXPORT_INDEX=1.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_GATE = "LETHE_RUN_NATIVE_EXPORT_INDEX"

EXPORT_FIXTURE = r"""
#include <windows.h>
#include <stdio.h>
int main(void)
{
    char checked[32] = "";
    DWORD n = GetEnvironmentVariableA("LETHE_EXPORT_INDEX_CHECKED", checked,
                                      sizeof(checked));
    SYSTEMTIME st;
    void *block = HeapAlloc(GetProcessHeap(), 0, 64);  /* kernel32 -> ntdll forwarder */
    GetSystemTime(&st);
    printf("export-index fixture ok heap=%d checked=%s\n",
           block != NULL && HeapFree(GetProcessHeap(), 0, block), n ? checked : "none");
    return MessageBeep(0xFFFFFFFF) ? 0 : 0;
}
"""

RELOC_FIXTURE = r"""
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
extern IMAGE_DOS_HEADER __ImageBase;
#define PREFERRED_BASE UINT64_C(0x140000000)
static unsigned target(void) { return 0x51A7C0DEu; }
typedef unsigned (*fn_t)(void);
static fn_t volatile g_pointer = target;           /* DIR64 relocation */
int main(void)
{
    uint64_t base = (uint64_t)(uintptr_t)&__ImageBase;
    uint64_t delta = base - PREFERRED_BASE;
    int ok = g_pointer() == 0x51A7C0DEu;
    printf("reloc-delta ok=%d high=%d\n", ok, delta > UINT64_C(0xFFFFFFFF));
    return ok ? 0 : 3;
}
"""


def _run(command: list[str], cwd: Path) -> str:
    completed = subprocess.run(command, cwd=str(cwd), capture_output=True,
                               text=True, check=False, timeout=600)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    return completed.stdout


def _build_exe(tmp_path: Path, name: str, source: str, link_flags: str) -> Path:
    work = tmp_path / name
    work.mkdir()
    (work / f"{name}.c").write_text(source, encoding="ascii")
    (work / "CMakeLists.txt").write_text(
        f"cmake_minimum_required(VERSION 3.20)\nproject({name} C)\n"
        f"add_executable({name} {name}.c)\n"
        f"set_property(TARGET {name} PROPERTY MSVC_RUNTIME_LIBRARY MultiThreaded)\n"
        f"target_link_libraries({name} PRIVATE user32)\n"
        f"target_link_options({name} PRIVATE {link_flags})\n", encoding="ascii")
    _run(["cmake", "-S", str(work), "-B", str(work / "build"), "-G",
          "Visual Studio 17 2022", "-A", "x64"], ROOT)
    _run(["cmake", "--build", str(work / "build"), "--config", "Release"], ROOT)
    return work / "build" / "Release" / f"{name}.exe"


@pytest.fixture(scope="module")
def seam_stub(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if os.name != "nt":
        pytest.skip("the production stub is Windows-only")
    if os.environ.get(_GATE) != "1":
        pytest.skip(f"set {_GATE}=1 to build the export-index test stub")
    if not shutil.which("cmake"):
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    stub_build = tmp_path_factory.mktemp("seam_stub")
    _run(["cmake", "-S", str(ROOT / "stub"), "-B", str(stub_build), "-G",
          "Visual Studio 17 2022", "-A", "x64", "-DBUILD_TESTING=OFF",
          f"-DPython3_EXECUTABLE={sys.executable}",
          "-DCMAKE_C_FLAGS=/DLETHE_PE_LOADER_TEST_EXPORT_INDEX"], ROOT)
    _run(["cmake", "--build", str(stub_build), "--config", "Release"], ROOT)
    return stub_build / "Release" / "lethe_stub_x64.dll"


def _pack_and_run(original: Path, stub: Path, tmp_path: Path):
    packed = tmp_path / (original.stem + ".packed.exe")
    _run([sys.executable, str(ROOT / "lethe.py"), "--stub-path", str(stub),
          str(original), str(packed)], ROOT)
    reference = subprocess.run([str(original)], capture_output=True, text=True,
                               check=False, timeout=60)
    result = subprocess.run([str(packed)], capture_output=True, text=True,
                            check=False, timeout=60)
    return reference, result


def test_sorted_export_index_matches_linear_scan_for_every_loaded_export(
        seam_stub: Path, tmp_path: Path) -> None:
    original = _build_exe(tmp_path, "export_index", EXPORT_FIXTURE, "/DYNAMICBASE")
    reference, result = _pack_and_run(original, seam_stub, tmp_path)
    assert reference.returncode == 0
    assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
    assert "checked=none" in reference.stdout
    match = re.search(r"checked=(\d+)", result.stdout)
    assert match, result.stdout
    print(f"export names compared: {match.group(1)}")
    assert int(match.group(1)) >= 1000
    assert result.stdout.replace(f"checked={match.group(1)}", "checked=none") == (
        reference.stdout)


def test_dir64_relocation_with_delta_above_32_bits(seam_stub: Path,
                                                   tmp_path: Path) -> None:
    original = _build_exe(tmp_path, "reloc_delta", RELOC_FIXTURE,
                          "/DYNAMICBASE /HIGHENTROPYVA /BASE:0x140000000")
    reference, result = _pack_and_run(original, seam_stub, tmp_path)
    assert reference.returncode == 0, reference.stdout
    assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
    print(f"original: {reference.stdout.strip()} packed: {result.stdout.strip()}")
    assert result.stdout == reference.stdout
    assert "ok=1 high=1" in result.stdout
