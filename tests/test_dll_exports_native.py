"""Native DLL-mode export proofs (docs/PE_UNIVERSAL_READINESS.md §4).

One fixture DLL is packed in DLL mode and loaded two ways, side by side with
the unpacked original:

- 600 named exports, 40 ordinal-only exports (NONAME), and forwarded exports,
  one into kernel32 and one into a companion fixture DLL;
- a static-import consumer resolves named, ordinal-only and forwarded imports
  through the Windows loader before the DLL's entry point runs;
- a dynamic consumer resolves every name and every ordinal through
  GetProcAddress and calls each.

A second DLL carries two selected-virtualized functions (a loop and a
128-bit multiply mix) and is called through GetProcAddress, so the Daedalus
thunk and paged VM run inside a packed DLL.

Opt-in, because it builds a full stub and the native fixtures:
LETHE_RUN_NATIVE_DLL_EXPORTS=1. LETHE_NATIVE_STUB=<path> reuses a built stub
that has a <stub>.manifest.json with a 32-byte dvm_shuffle_seed (build_stub.ps1
and tools/bench/build_bench_stub.py both write one).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_GATE = "LETHE_RUN_NATIVE_DLL_EXPORTS"
NAMED = 600
ORDINALS = 40
ORDINAL_BASE = 1000


def _dll_source() -> str:
    named = "\n".join(
        f"__declspec(dllexport) unsigned f{i:03d}(void) {{ return {i * 7 + 1}u; }}"
        for i in range(NAMED))
    ordinal = "\n".join(
        f"unsigned o{i:02d}(void) {{ return {100000 + i * 13}u; }}"
        for i in range(ORDINALS))
    return f"""#include <windows.h>
/* Forwarders: into kernel32, and into the companion fixture DLL. */
#pragma comment(linker, "/EXPORT:FwdGetCurrentProcessId=kernel32.GetCurrentProcessId")
#pragma comment(linker, "/EXPORT:FwdCompanion=fwdtarget.companion_value")
{named}
{ordinal}
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved)
{{
    (void)h; (void)reason; (void)reserved;
    return TRUE;
}}
"""


def _dll_def() -> str:
    lines = ["LIBRARY exports_dll", "EXPORTS"]
    lines += [f"    o{i:02d} @{ORDINAL_BASE + i} NONAME" for i in range(ORDINALS)]
    return "\n".join(lines) + "\n"


COMPANION = """#include <windows.h>
__declspec(dllexport) unsigned companion_value(void) { return 0xC0FFEEu; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { (void)h; (void)r; (void)p; return TRUE; }
"""

STATIC_CONSUMER = f"""#include <windows.h>
#include <stdio.h>
__declspec(dllimport) unsigned f000(void);
__declspec(dllimport) unsigned f321(void);
__declspec(dllimport) unsigned f{NAMED - 1:03d}(void);
__declspec(dllimport) unsigned o00(void);
__declspec(dllimport) unsigned o{ORDINALS - 1:02d}(void);
__declspec(dllimport) DWORD FwdGetCurrentProcessId(void);
__declspec(dllimport) unsigned FwdCompanion(void);
int main(void)
{{
    printf("static named=%u,%u,%u ordinal=%u,%u fwd_pid=%d fwd_companion=%#x\\n",
           f000(), f321(), f{NAMED - 1:03d}(), o00(), o{ORDINALS - 1:02d}(),
           FwdGetCurrentProcessId() == GetCurrentProcessId(), FwdCompanion());
    return 0;
}}
"""

DYNAMIC_CONSUMER = f"""#include <windows.h>
#include <stdio.h>
typedef unsigned (*fn_t)(void);
int main(int argc, char **argv)
{{
    HMODULE m;
    unsigned long long named = 0, ordinal = 0;
    int missing = 0, i;
    char name[16];
    FARPROC pid, companion;
    if (argc != 2) return 2;
    m = LoadLibraryA(argv[1]);
    if (!m) {{ printf("load failed %lu\\n", GetLastError()); return 3; }}
    for (i = 0; i < {NAMED}; ++i) {{
        fn_t f;
        wsprintfA(name, "f%03d", i);
        f = (fn_t)(void *)GetProcAddress(m, name);
        if (f) named += f(); else ++missing;
    }}
    for (i = 0; i < {ORDINALS}; ++i) {{
        fn_t f = (fn_t)(void *)GetProcAddress(m, MAKEINTRESOURCEA({ORDINAL_BASE} + i));
        if (f) ordinal += f(); else ++missing;
    }}
    pid = GetProcAddress(m, "FwdGetCurrentProcessId");
    companion = GetProcAddress(m, "FwdCompanion");
    printf("dynamic named_sum=%llu ordinal_sum=%llu missing=%d fwd_pid=%d "
           "fwd_companion=%#x absent=%d\\n",
           named, ordinal, missing,
           pid && ((DWORD (WINAPI *)(void))(void *)pid)() == GetCurrentProcessId(),
           companion ? ((fn_t)(void *)companion)() : 0u,
           GetProcAddress(m, "f{NAMED:03d}") == NULL);
    FreeLibrary(m);
    return missing ? 4 : 0;
}}
"""


VIRT_ASM = r"""
.code
PUBLIC dv_loop
dv_loop PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov rax, rdx
dv_loop_top:
    add rax, rcx
    xor rax, 5A5Ah
    shl rax, 1
    dec rcx
    jnz dv_loop_top
    add rsp, 28h
    ret
dv_loop ENDP

PUBLIC dv_mix
dv_mix PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov r8, rdx
    xor r10d, r10d
    xor r11d, r11d
    mov rax, rcx
    mul r8
    setc r10b
    seto r11b
    shl r11, 8
    or r10, r11
    mov r9, rax
    xor r9, rdx
    xor r9, r10
    mov rax, -17
    mov r8, 19
    imul r8
    xor rax, rdx
    xor rax, r9
    add rsp, 28h
    ret
dv_mix ENDP
END
"""

VIRT_DLL_C = """#include <windows.h>
BOOL WINAPI DllEntry(HINSTANCE h, DWORD r, LPVOID p) { (void)h; (void)r; (void)p; return TRUE; }
"""

VIRT_HOST = r"""#include <windows.h>
#include <stdio.h>
typedef unsigned long long u64;
typedef u64 (*fn2)(u64, u64);
int main(int argc, char **argv)
{
    static const u64 a[] = {1, 7, 0x10000, 0xFFFFFFFFFFFFFFFFull, 0x123456789ABCDEFull};
    static const u64 b[] = {3, 0xDEADBEEF, 2, 0xFFFFFFFFFFFFFFFFull, 0x1000};
    HMODULE m;
    fn2 loop, mix;
    u64 acc = 0;
    int i;
    if (argc != 2) return 2;
    m = LoadLibraryA(argv[1]);
    if (!m) { printf("load failed %lu\n", GetLastError()); return 3; }
    loop = (fn2)(void *)GetProcAddress(m, "dv_loop");
    mix = (fn2)(void *)GetProcAddress(m, "dv_mix");
    if (!loop || !mix) return 4;
    for (i = 0; i < 5; ++i) {
        u64 x = loop(1 + (a[i] & 0xFF), b[i]);
        u64 y = mix(a[i], b[i]);
        printf("i=%d loop=%016llx mix=%016llx\n", i, x, y);
        acc ^= x + y;
    }
    for (i = 0; i < 20000; ++i)
        acc += mix(acc, (u64)i) ^ loop(17, acc);
    printf("acc=%016llx\n", acc);
    FreeLibrary(m);
    return 0;
}
"""


def _run(command: list[str], cwd: Path, env: dict[str, str] | None = None) -> str:
    completed = subprocess.run(command, cwd=str(cwd), capture_output=True, text=True,
                               check=False, timeout=900, env=env)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    return completed.stdout


@pytest.fixture(scope="module")
def stub_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if os.name != "nt":
        pytest.skip("the production stub is Windows-only")
    if os.environ.get(_GATE) != "1":
        pytest.skip(f"set {_GATE}=1 to build the native DLL export fixtures")
    if not shutil.which("cmake"):
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    stub = os.environ.get("LETHE_NATIVE_STUB")
    if stub:
        return Path(stub).resolve()
    work = tmp_path_factory.mktemp("dll_stub")
    _run([sys.executable, str(ROOT / "tools" / "bench" / "build_bench_stub.py"),
          "--name", "native", "--seed", "a5" * 32, "--out", str(work)], ROOT)
    return work / "stubs" / "native.dll"


@pytest.fixture(scope="module")
def native(tmp_path_factory: pytest.TempPathFactory, stub_path: Path) -> dict[str, Path]:
    work = tmp_path_factory.mktemp("dll_exports")
    src = work / "src"
    src.mkdir()
    (src / "exports_dll.c").write_text(_dll_source(), encoding="ascii")
    (src / "exports_dll.def").write_text(_dll_def(), encoding="ascii")
    (src / "fwdtarget.c").write_text(COMPANION, encoding="ascii")
    (src / "static_consumer.c").write_text(STATIC_CONSUMER, encoding="ascii")
    (src / "dynamic_consumer.c").write_text(DYNAMIC_CONSUMER, encoding="ascii")
    (src / "CMakeLists.txt").write_text("""cmake_minimum_required(VERSION 3.20)
project(dll_exports C)
set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded)
add_library(fwdtarget SHARED fwdtarget.c)
add_library(exports_dll SHARED exports_dll.c exports_dll.def)
add_executable(static_consumer static_consumer.c)
target_link_libraries(static_consumer PRIVATE exports_dll)
add_executable(dynamic_consumer dynamic_consumer.c)
target_link_libraries(dynamic_consumer PRIVATE user32)
foreach(t fwdtarget exports_dll static_consumer dynamic_consumer)
    set_target_properties(${t} PROPERTIES RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/out")
endforeach()
""", encoding="ascii")
    _run(["cmake", "-S", str(src), "-B", str(work / "build"), "-G",
          "Visual Studio 17 2022", "-A", "x64"], ROOT)
    _run(["cmake", "--build", str(work / "build"), "--config", "Release"], ROOT)
    out = work / "build" / "out"
    packed_dir = work / "packed"
    packed_dir.mkdir()
    for name in ("fwdtarget.dll", "static_consumer.exe", "dynamic_consumer.exe"):
        shutil.copy2(out / name, packed_dir / name)
    _run([sys.executable, str(ROOT / "lethe.py"), "--enable-experimental-dll",
          "--stub-path", str(stub_path), str(out / "exports_dll.dll"),
          str(packed_dir / "exports_dll.dll")], ROOT)
    return {"original": out, "packed": packed_dir}


def _exec(directory: Path, exe: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(directory / exe), *args], cwd=str(directory),
                          capture_output=True, text=True, check=False, timeout=120)


def test_static_consumer_resolves_named_ordinal_and_forwarded_imports(
        native: dict[str, Path]) -> None:
    reference = _exec(native["original"], "static_consumer.exe")
    packed = _exec(native["packed"], "static_consumer.exe")
    print(f"original: {reference.stdout.strip()}\npacked:   {packed.stdout.strip()}")
    assert reference.returncode == 0, reference.stdout + reference.stderr
    assert packed.returncode == reference.returncode, (packed.returncode, packed.stderr)
    assert packed.stdout == reference.stdout
    assert f"named=1,{321 * 7 + 1},{(NAMED - 1) * 7 + 1}" in packed.stdout
    assert f"ordinal=100000,{100000 + (ORDINALS - 1) * 13}" in packed.stdout
    assert "fwd_pid=1 fwd_companion=0xc0ffee" in packed.stdout


def test_dynamic_consumer_resolves_every_name_ordinal_and_forwarder(
        native: dict[str, Path]) -> None:
    reference = _exec(native["original"], "dynamic_consumer.exe",
                      str(native["original"] / "exports_dll.dll"))
    packed = _exec(native["packed"], "dynamic_consumer.exe",
                   str(native["packed"] / "exports_dll.dll"))
    print(f"original: {reference.stdout.strip()}\npacked:   {packed.stdout.strip()}")
    assert reference.returncode == 0, reference.stdout + reference.stderr
    assert packed.returncode == 0, (packed.returncode, packed.stdout, packed.stderr)
    assert packed.stdout == reference.stdout
    named = sum(i * 7 + 1 for i in range(NAMED))
    ordinal = sum(100000 + i * 13 for i in range(ORDINALS))
    assert f"named_sum={named} ordinal_sum={ordinal} missing=0" in packed.stdout
    assert "fwd_pid=1 fwd_companion=0xc0ffee absent=1" in packed.stdout


def _virtualization_args(dll: Path) -> list[str]:
    from lifter import direct_control_flow, virtualization_plan  # noqa: PLC0415
    from packer import assemble, pe_analyze  # noqa: PLC0415

    parsed = pe_analyze.analyze_pe(str(dll))
    image = assemble._StubImage(dll.read_bytes())
    specs = []
    for name in ("dv_loop", "dv_mix"):
        rva = image.find_export_rva(name)
        records = [item for item in parsed.runtime_functions if item.begin_rva == rva]
        assert rva is not None and len(records) == 1, name
        specs.append(virtualization_plan.FunctionSpec(
            name, records[0].begin_rva, records[0].end_rva - records[0].begin_rva))
    proof = direct_control_flow.analyze_direct_control_flow(
        parsed, tuple(specs), production=False)
    argv = ["--enable-experimental-virtualization",
            "--acknowledge-unproven-indirect-targets"]
    for spec in specs:
        argv += ["--virtualize-function", f"{spec.name}:0x{spec.rva:X}:0x{spec.size:X}"]
    for gap in proof.coverage_gaps:
        argv += ["--virtualization-gap", f"0x{gap.rva:X}:0x{gap.size:X}:fixture linker gap"]
    return argv


def test_virtualized_functions_run_inside_a_packed_dll(
        tmp_path: Path, stub_path: Path) -> None:
    if not stub_path.with_name(stub_path.name + ".manifest.json").is_file():
        pytest.skip("LETHE_NATIVE_STUB has no manifest with a shuffle seed")
    src = tmp_path / "src"
    src.mkdir()
    (src / "virt.asm").write_text(VIRT_ASM, encoding="ascii")
    (src / "virt_dll.c").write_text(VIRT_DLL_C, encoding="ascii")
    (src / "virt_host.c").write_text(VIRT_HOST, encoding="ascii")
    (src / "CMakeLists.txt").write_text("""cmake_minimum_required(VERSION 3.20)
project(dll_virt LANGUAGES C ASM_MASM)
set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded)
add_library(virt_dll SHARED virt_dll.c virt.asm)
set_source_files_properties(virt_dll.c PROPERTIES COMPILE_OPTIONS "/GS-")
target_link_options(virt_dll PRIVATE /NODEFAULTLIB /ENTRY:DllEntry /INCREMENTAL:NO
    /OPT:NOICF /EXPORT:dv_loop /EXPORT:dv_mix)
target_link_libraries(virt_dll PRIVATE kernel32.lib)
add_executable(virt_host virt_host.c)
foreach(t virt_dll virt_host)
    set_target_properties(${t} PROPERTIES RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/out")
endforeach()
""", encoding="ascii")
    _run(["cmake", "-S", str(src), "-B", str(tmp_path / "build"), "-G",
          "Visual Studio 17 2022", "-A", "x64"], ROOT)
    _run(["cmake", "--build", str(tmp_path / "build"), "--config", "Release"], ROOT)
    out = tmp_path / "build" / "out"
    original = out / "virt_dll.dll"
    packed = tmp_path / "virt_dll.packed.dll"
    _run([sys.executable, str(ROOT / "lethe.py"), "--enable-experimental-dll",
          "--stub-path", str(stub_path), *_virtualization_args(original),
          str(original), str(packed)], ROOT)
    reference = _exec(out, "virt_host.exe", str(original))
    result = _exec(out, "virt_host.exe", str(packed))
    print(f"original: {reference.stdout.splitlines()[-1]}\npacked:   "
          f"{(result.stdout.splitlines() or ['<none>'])[-1]}")
    assert reference.returncode == 0, reference.stdout + reference.stderr
    assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
    assert result.stdout == reference.stdout
