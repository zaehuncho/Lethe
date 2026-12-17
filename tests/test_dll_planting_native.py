"""DLL planting the original program is not exposed to (red-team RR-3, RR-11, RR-14).

RR-3:  every packed EXE statically imported bcrypt.dll, which is not a KnownDLL,
       so a bcrypt.dll planted next to the EXE loaded before the stub ran (and on
       KR2 packs saw the shard). The packed import table may now name only
       KnownDLLs; CNG is bound at run time from System32.
RR-11: the stub loaded the protected EXE's imports, and forwarder targets, with
       plain LoadLibraryA, ignoring DependentLoadFlags (the EXE's own and the
       forwarding module's), so a planted DLL won where the original loads the
       System32 copy.
RR-14: --process-hardening applied its search-path settings only after every
       import was loaded, and its PreferSystem32Images claim does not hold when
       the policy is set at run time. A LoadLibrary the program makes later by
       bare name still searches the application folder first; that stays the
       compatible default, and --strict-dll-search (System32 only once the
       imports are loaded) is the opt-in answer (docs/PROCESS_HARDENING.md).

Source contracts always run. The native proofs need LETHE_NATIVE_STUB_PATH and
LETHE_NATIVE_SAMPLE_EXE (and CMake + MSVC for the hosts that set
DependentLoadFlags). Every planted DLL here is a harmless probe written under
the test's tmp_path.
"""
from __future__ import annotations

import ctypes
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
STUB = ROOT / "stub"
SRC = STUB / "src"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# --------------------------------------------------------------- source contracts

def test_stub_link_set_names_no_searchable_dll() -> None:
    """RR-3: the stub (whose imports become the packed EXE's) links no bcrypt."""
    cmake = _read(STUB / "CMakeLists.txt")
    link = re.search(
        r"target_link_libraries\s*\(\s*lethe_stub_x64\s+PRIVATE([^)]*)\)",
        cmake, re.DOTALL)
    assert link
    tokens = [t.strip('"').lower() for t in link.group(1).split()]
    assert "kernel32" in tokens
    assert not any(t == "bcrypt" or t.endswith("/bcrypt.lib") or t == "bcrypt.lib"
                   for t in tokens), tokens
    assert "LETHE_CSPRNG_STATIC_PROCESS_PRNG" in cmake
    assert "src/bcryptprimitives.def" in cmake

    sources = re.findall(r"(?<![\w/])(?:src|\.\./bootstrap)/[A-Za-z0-9_.-]+\.c\b",
                         cmake[:cmake.index("target_include_directories(lethe_stub_x64")])
    compiled = {s: _read(STUB / s) for s in sources}
    assert "../bootstrap/key_release_crypto.c" in compiled
    for name, text in compiled.items():
        assert not re.search(r'#pragma\s+comment\s*\(\s*lib\s*,\s*"bcrypt"',
                             text, re.IGNORECASE), name
        assert "#include <bcrypt.h>" not in text, name
        assert "BCryptGenRandom(" not in text, name
    for name in ("src/launch_release.c", "../bootstrap/key_release_crypto.c"):
        assert '#include "system_bcrypt.h"' in compiled[name], name


def test_system_bcrypt_binds_system32_by_full_path() -> None:
    header = _read(ROOT / "bootstrap" / "system_bcrypt.h")
    assert "GetSystemDirectoryW" in header
    assert "LoadLibraryExW(path, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32)" in header
    assert "LoadLibraryA" not in header
    # No InitOnce callback: a stub function called back through ntdll is not a
    # CFG target of a CFG host.
    assert "InitOnceExecuteOnce" not in header


def test_loader_applies_dependent_load_flags_and_hardening_order() -> None:
    """RR-11, RR-14: no plain LoadLibraryA; flags honoured; search pinned first."""
    loader = _read(SRC / "pe_loader.c")
    assert "LoadLibraryA(" not in loader
    assert "load_import_dll(dll_name, s_import_load_flags, NULL)" in loader
    assert "image_dependent_load_flags(exporter), exporter)" in loader
    assert re.search(r"LoadLibraryExA\(name, NULL, PL_LOAD_SEARCH_SYSTEM32\)", loader)

    main = loader[loader.index("/* 6. resolve imports */"):]
    pin = main.index("antidump_harden_dll_search(cpi->is_dll) != 0")
    flags = main.index("image_dependent_load_flags(base)")
    resolve = main.index("resolve_imports(base, meta_buf + cpi->imports_off")
    policies = main.index("antidump_harden_early(cpi->is_dll) != 0")
    assert pin < resolve and flags < resolve < policies

    antidump = _read(SRC / "antidump.c")
    body = re.search(
        r"int\s+antidump_harden_dll_search\s*\(int\s+is_dll\)\s*\{(?P<b>.*?)\n\}",
        antidump, re.DOTALL)
    assert body and re.search(r"if\s*\(is_dll\)\s*return\s+1\s*;", body.group("b"))


def test_strict_dll_search_runs_after_imports_and_policies() -> None:
    """RR-14: the System32-only pin comes after the imports and the re-pin."""
    loader = _read(SRC / "pe_loader.c")
    main = loader[loader.index("/* 6. resolve imports */"):]
    resolve = main.index("resolve_imports(base, meta_buf + cpi->imports_off")
    policies = main.index("antidump_harden_early(cpi->is_dll) != 0")
    strict = main.index("antidump_restrict_dll_search(cpi->is_dll) != 0")
    assert resolve < policies < strict
    assert re.search(r"\(cpi->flags & LETHE_FLAG_STRICT_DLL_SEARCH\)\s*&&\s*"
                     r"!\(cpi->flags & LETHE_FLAG_PROCESS_HARDENING\)\)\s*return 1;",
                     loader)

    antidump = _read(SRC / "antidump.c")
    body = re.search(
        r"int\s+antidump_restrict_dll_search\s*\(int\s+is_dll\)\s*\{(?P<b>.*?)\n\}",
        antidump, re.DOTALL)
    assert body
    assert re.search(r"if\s*\(is_dll\)\s*return\s+1\s*;", body.group("b"))
    assert ("set_default_dll_directories(AD_LOAD_LIBRARY_SEARCH_SYSTEM32);"
            in body.group("b"))


def test_hardening_comments_do_not_overclaim() -> None:
    """RR-14: the two comments the review quoted are corrected."""
    antidump = _read(SRC / "antidump.c")
    assert "defeats app-dir planting" not in antidump
    assert "cannot be hijacked via app-directory planting" not in antidump
    assert "only works\n *     when a launcher sets it at process creation" in antidump
    assert "the stub links only kernel32" not in _read(SRC / "antidebug.c")


# ------------------------------------------------------------------ native proofs

def _native(name: str) -> Path:
    if os.name != "nt":
        pytest.skip("the production stub is Windows-only")
    raw = os.environ.get(name)
    if not raw:
        pytest.skip(f"{name} is required for the native DLL-planting proofs")
    path = Path(raw).resolve()
    if not path.is_file():
        pytest.skip(f"{name} does not name a file: {path}")
    return path


def _is_known_dll(name: str) -> bool:
    """True when \\KnownDlls\\<name> exists (the loader maps it from there)."""
    from ctypes import wintypes

    class UnicodeString(ctypes.Structure):
        _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT),
                    ("Buffer", wintypes.LPWSTR)]

    class ObjectAttributes(ctypes.Structure):
        _fields_ = [("Length", wintypes.ULONG), ("RootDirectory", wintypes.HANDLE),
                    ("ObjectName", ctypes.POINTER(UnicodeString)),
                    ("Attributes", wintypes.ULONG), ("SecurityDescriptor", ctypes.c_void_p),
                    ("SecurityQualityOfService", ctypes.c_void_p)]

    path = "\\KnownDlls\\" + name
    text = ctypes.create_unicode_buffer(path)
    us = UnicodeString(len(path) * 2, len(path) * 2 + 2,
                       ctypes.cast(text, wintypes.LPWSTR))
    oa = ObjectAttributes(ctypes.sizeof(ObjectAttributes), None, ctypes.pointer(us),
                          0x40, None, None)                     # OBJ_CASE_INSENSITIVE
    handle = wintypes.HANDLE()
    ntdll = ctypes.WinDLL("ntdll")
    status = ntdll.NtOpenSection(ctypes.byref(handle), 0x1, ctypes.byref(oa))  # SECTION_QUERY
    if status == 0:
        ctypes.WinDLL("kernel32").CloseHandle(handle)
        return True
    return False


def _import_dll_names(path: Path) -> list[str]:
    """DLL names in a PE32+ file's import directory (the loader's view)."""
    data = path.read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    count = struct.unpack_from("<H", data, pe + 6)[0]
    opt = pe + 24
    sections = opt + struct.unpack_from("<H", data, pe + 20)[0]
    imp_rva = struct.unpack_from("<I", data, opt + 0x78)[0]

    def offset(rva: int) -> int:
        for i in range(count):
            vsize, va, raw_size, raw = struct.unpack_from(
                "<IIII", data, sections + 40 * i + 8)
            if va <= rva < va + max(vsize, raw_size):
                return raw + rva - va
        raise AssertionError(f"RVA 0x{rva:X} is not in any section")

    names, pos = [], offset(imp_rva)
    while True:
        oft, _t, _f, name_rva, ft = struct.unpack_from("<IIIII", data, pos)
        if not (oft or name_rva or ft):
            return names
        start = offset(name_rva)
        names.append(data[start:data.index(b"\0", start)].decode("ascii"))
        pos += 20


def _pack(original: Path, packed: Path, stub: Path, *flags: str) -> None:
    packed.parent.mkdir(parents=True, exist_ok=True)
    done = subprocess.run([sys.executable, str(ROOT / "lethe.py"), str(original),
                           str(packed), "--stub-path", str(stub), *flags],
                          cwd=str(ROOT), capture_output=True, text=True, timeout=600)
    assert done.returncode == 0, done.stdout + done.stderr


def _run(exe: Path, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(exe)], cwd=str(exe.parent), capture_output=True,
                          text=True, timeout=timeout, check=False)


def test_packed_exe_imports_only_known_dlls(tmp_path: Path) -> None:
    """RR-3: the packed EXE's import table names only KnownDLLs."""
    stub = _native("LETHE_NATIVE_STUB_PATH")
    sample = _native("LETHE_NATIVE_SAMPLE_EXE")
    packed = tmp_path / "sample.packed.exe"
    _pack(sample, packed, stub)
    names = _import_dll_names(packed)
    assert names
    assert [n for n in names if not _is_known_dll(n)] == [], names
    assert "bcrypt.dll" not in {n.lower() for n in names}


def test_planted_bcrypt_next_to_packed_exe_is_not_loaded(tmp_path: Path) -> None:
    """RR-3: a bcrypt.dll in the application folder is never loaded.

    The plant is a renamed System32 DLL without BCrypt exports: a static bcrypt
    import would fail to bind against it (0xC0000139) before the stub ran."""
    stub = _native("LETHE_NATIVE_STUB_PATH")
    sample = _native("LETHE_NATIVE_SAMPLE_EXE")
    expected = _run(sample)
    app = tmp_path / "app"
    packed = app / "sample.exe"
    for name in ("--process-hardening",), ():
        _pack(sample, packed, stub, *name)
        shutil.copy2(Path(os.environ.get("SystemRoot", r"C:\Windows")) /
                     "System32" / "version.dll", app / "bcrypt.dll")
        ran = _run(packed)
        assert ran.returncode == expected.returncode, (name, ran.returncode,
                                                       ran.stdout, ran.stderr)
        assert ran.stdout == expected.stdout


PLANT_C = r"""
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
/* Harmless probe: answers with a sentinel so the host can tell which copy it
   bound. Exported under both names the hosts import. */
DWORD WINAPI plant_size(LPCWSTR f, LPDWORD h)
{ (void)f; if (h) *h = 0; return 4321; }
DWORD WINAPI plant_psn(void *p, UINT32 c, void *r, UINT32 t, UINT32 n, void *o,
                       UINT32 *x)
{ (void)p; (void)c; (void)r; (void)t; (void)n; (void)o; (void)x; return 4321; }
#pragma comment(linker, "/EXPORT:GetFileVersionInfoSizeW=plant_size")
#pragma comment(linker, "/EXPORT:ProcessSocketNotifications=plant_psn")
"""

HOST_C = r"""
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <winver.h>
#include <stdio.h>
/* Exit 0 when the import is bound to the System32 copy, 3 when it is bound to
   anything else (a planted copy next to the EXE). */
int main(void)
{
    char path[MAX_PATH] = "", sys32[MAX_PATH] = "";
    HMODULE m = NULL;
    int planted = 0;
    UINT n = GetSystemDirectoryA(sys32, MAX_PATH);
#ifdef HOST_WS2
    /* ws2_32 forwards this export to mswsock; ws2_32 itself carries
       DependentLoadFlags 0x800, so the loader takes mswsock from System32. */
    const char *target = (const char *)(void *)ProcessSocketNotifications;
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, target, &m))
        return 4;
#else
    planted = GetFileVersionInfoSizeW(L"C:\\Windows\\System32\\kernel32.dll",
                                      NULL) == 4321;
    m = GetModuleHandleA("version.dll");
#endif
    if (m)
        GetModuleFileNameA(m, path, MAX_PATH);
    printf("bound %s\n", path);
    return (!planted && n && CompareStringA(LOCALE_INVARIANT, NORM_IGNORECASE, path,
                                            (int)n, sys32, (int)n) == CSTR_EQUAL)
           ? 0 : 3;
}
"""


@pytest.fixture(scope="module")
def planting_hosts(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    _native("LETHE_NATIVE_STUB_PATH")
    if not shutil.which("cmake"):
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    work = tmp_path_factory.mktemp("planting_hosts")
    (work / "plant.c").write_text(PLANT_C, encoding="ascii")
    (work / "host.c").write_text(HOST_C, encoding="ascii")
    (work / "CMakeLists.txt").write_text(r"""
cmake_minimum_required(VERSION 3.20)
project(planting C)
add_library(plant SHARED plant.c)
foreach(t host_version host_version_dlf host_ws2)
    add_executable(${t} host.c)
    set_property(TARGET ${t} PROPERTY MSVC_RUNTIME_LIBRARY MultiThreaded)
endforeach()
target_link_libraries(host_version PRIVATE version)
target_link_libraries(host_version_dlf PRIVATE version)
target_link_options(host_version_dlf PRIVATE /DEPENDENTLOADFLAG:0x800)
target_compile_definitions(host_ws2 PRIVATE HOST_WS2)
target_link_libraries(host_ws2 PRIVATE ws2_32)
""".lstrip(), encoding="ascii")
    for cmd in (["cmake", "-S", str(work), "-B", str(work / "build"), "-G",
                 "Visual Studio 17 2022", "-A", "x64"],
                ["cmake", "--build", str(work / "build"), "--config", "Release"]):
        done = subprocess.run(cmd, cwd=str(work), capture_output=True, text=True,
                              timeout=600, check=False)
        assert done.returncode == 0, done.stdout + done.stderr
    out = work / "build" / "Release"
    return {name: out / f"{name}.exe"
            for name in ("host_version", "host_version_dlf", "host_ws2")} | {
                "plant": out / "plant.dll"}


def _planted_run(tmp_path: Path, exe: Path, plant: Path, plant_as: str,
                 tag: str) -> tuple[subprocess.CompletedProcess[str],
                                    subprocess.CompletedProcess[str]]:
    """(run without a plant, run with plant.dll copied in as `plant_as`)."""
    folder = tmp_path / tag
    folder.mkdir()
    target = folder / exe.name
    shutil.copy2(exe, target)
    clean = _run(target)
    shutil.copy2(plant, folder / plant_as)
    return clean, _run(target)


@pytest.mark.parametrize("host,plant_as", [
    ("host_version_dlf", "version.dll"),   # the EXE's own /DEPENDENTLOADFLAG:0x800
    ("host_ws2", "mswsock.dll"),           # ws2_32's DependentLoadFlags, forwarder
])
def test_packed_exe_honours_dependent_load_flags(planting_hosts, tmp_path: Path,
                                                 host: str, plant_as: str) -> None:
    """RR-11: where the original binds System32 despite a plant, so does the pack."""
    stub = _native("LETHE_NATIVE_STUB_PATH")
    original = planting_hosts[host]
    clean, planted = _planted_run(tmp_path, original, planting_hosts["plant"],
                                  plant_as, "orig")
    assert (clean.returncode, planted.returncode) == (0, 0), (clean, planted)

    packed = tmp_path / "pack" / original.name
    _pack(original, packed, stub)
    clean, planted = _planted_run(tmp_path, packed, planting_hosts["plant"],
                                  plant_as, "packed")
    assert clean.returncode == 0, (clean.stdout, clean.stderr)
    assert planted.returncode == 0, (planted.returncode, planted.stdout)


@pytest.mark.parametrize("flags", [
    ("--process-hardening",),
    ("--process-hardening", "--strict-dll-search"),
], ids=["default", "strict"])
def test_process_hardening_takes_system32_copy_of_static_imports(
        planting_hosts, tmp_path: Path, flags: tuple[str, ...]) -> None:
    """RR-14: with --process-hardening a planted version.dll no longer wins.

    The original (no flags, no launcher policy) loads the plant: this is the
    protection the option documents, not parity."""
    stub = _native("LETHE_NATIVE_STUB_PATH")
    original = planting_hosts["host_version"]
    _clean, planted = _planted_run(tmp_path, original, planting_hosts["plant"],
                                   "version.dll", "orig")
    assert planted.returncode == 3, planted.stdout          # the plant won

    packed = tmp_path / "pack" / original.name
    _pack(original, packed, stub, *flags)
    clean, planted = _planted_run(tmp_path, packed, planting_hosts["plant"],
                                  "version.dll", "packed_ph")
    assert clean.returncode == 0, (clean.stdout, clean.stderr)
    assert planted.returncode == 0, (planted.returncode, planted.stdout)


# ------------------------------------------- later bare-name loads (RR-14 residual)

OWN_C = r"""
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
/* The publisher's own DLL, shipped next to the EXE (no System32 namesake). */
__declspec(dllexport) int own_probe(void) { return 1234; }
"""

DYNLOAD_C = r"""
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#ifdef HOST_OWN_STATIC
__declspec(dllimport) int own_probe(void);
#endif
/* Prints which file each load bound (NONE when it failed). The host imports no
   version.dll, so the first version.dll load happens here, after startup. */
static void show(const char *what, HMODULE m)
{
    char path[MAX_PATH] = "NONE";
    if (m)
        GetModuleFileNameA(m, path, MAX_PATH);
    printf("%s=%s\n", what, path);
}
int main(void)
{
#ifdef HOST_OWN_STATIC
    printf("static=%d\n", own_probe());
#endif
    show("version", LoadLibraryA("version.dll"));
    show("own_bare", LoadLibraryA("own.dll"));
    /* The explicit app-folder load: LOAD_LIBRARY_SEARCH_APPLICATION_DIR |
       LOAD_LIBRARY_SEARCH_SYSTEM32. APPLICATION_DIR alone also confines the
       DLL's own imports (vcruntime140.dll here) to the app folder. */
    show("own_appdir", LoadLibraryExA("own.dll", NULL, 0x00000A00));
    return 0;
}
"""


@pytest.fixture(scope="module")
def search_hosts(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    _native("LETHE_NATIVE_STUB_PATH")
    if not shutil.which("cmake"):
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    work = tmp_path_factory.mktemp("search_hosts")
    (work / "plant.c").write_text(PLANT_C, encoding="ascii")
    (work / "own.c").write_text(OWN_C, encoding="ascii")
    (work / "dynload.c").write_text(DYNLOAD_C, encoding="ascii")
    (work / "CMakeLists.txt").write_text(r"""
cmake_minimum_required(VERSION 3.20)
project(search C)
add_library(plant SHARED plant.c)
add_library(own SHARED own.c)
foreach(t host_dynload host_own_static)
    add_executable(${t} dynload.c)
    set_property(TARGET ${t} PROPERTY MSVC_RUNTIME_LIBRARY MultiThreaded)
endforeach()
target_compile_definitions(host_own_static PRIVATE HOST_OWN_STATIC)
target_link_libraries(host_own_static PRIVATE own)
""".lstrip(), encoding="ascii")
    for cmd in (["cmake", "-S", str(work), "-B", str(work / "build"), "-G",
                 "Visual Studio 17 2022", "-A", "x64"],
                ["cmake", "--build", str(work / "build"), "--config", "Release"]):
        done = subprocess.run(cmd, cwd=str(work), capture_output=True, text=True,
                              timeout=600, check=False)
        assert done.returncode == 0, done.stdout + done.stderr
    out = work / "build" / "Release"
    return {"host_dynload": out / "host_dynload.exe",
            "host_own_static": out / "host_own_static.exe",
            "plant": out / "plant.dll", "own": out / "own.dll"}


def _search_run(folder: Path, exe: Path, hosts: dict[str, Path]) -> dict[str, str]:
    """Run `exe` from `folder` with own.dll and a planted version.dll beside it.

    Returns each load's verdict: "app" (the application folder), "system32",
    "none" (the load failed) or the static probe's value."""
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / exe.name
    if exe.resolve() != target.resolve():
        shutil.copy2(exe, target)
    shutil.copy2(hosts["own"], folder / "own.dll")
    shutil.copy2(hosts["plant"], folder / "version.dll")
    ran = _run(target)
    assert ran.returncode == 0, (ran.returncode, ran.stdout, ran.stderr)
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    verdict = {}
    for line in ran.stdout.splitlines():
        key, _, value = line.partition("=")
        if key == "static":
            verdict[key] = value
        elif value == "NONE":
            verdict[key] = "none"
        elif Path(value).parent.resolve() == folder.resolve():
            verdict[key] = "app"
        elif Path(value).parent.resolve() == system32.resolve():
            verdict[key] = "system32"
        else:
            verdict[key] = value
    return verdict


def test_bare_name_load_after_startup_baseline(search_hosts, tmp_path: Path) -> None:
    """The unprotected original takes the plant: the threat RR-14 names."""
    got = _search_run(tmp_path / "orig", search_hosts["host_dynload"], search_hosts)
    assert got == {"version": "app", "own_bare": "app", "own_appdir": "app"}, got


def test_process_hardening_default_keeps_app_folder_first(search_hosts,
                                                          tmp_path: Path) -> None:
    """RR-14 position: the compatible default still searches the app folder first.

    This pins the documented trade-off (docs/PROCESS_HARDENING.md): a later
    bare-name load of a system DLL name takes a same-named DLL next to the EXE,
    and the program's own DLLs keep loading by bare name. If this starts
    failing, the default changed and the docs must change with it."""
    stub = _native("LETHE_NATIVE_STUB_PATH")
    packed = tmp_path / "pack" / "host_dynload.exe"
    _pack(search_hosts["host_dynload"], packed, stub, "--process-hardening")
    got = _search_run(tmp_path / "run", packed, search_hosts)
    assert got == {"version": "app", "own_bare": "app", "own_appdir": "app"}, got


def test_strict_dll_search_takes_system32_for_later_bare_name_loads(
        search_hosts, tmp_path: Path) -> None:
    """RR-14: with --strict-dll-search a later bare-name load of a system DLL
    name binds System32 although a same-named DLL sits next to the EXE.

    The documented cost: the program's own not-yet-loaded DLL no longer loads by
    bare name; the explicit LOAD_LIBRARY_SEARCH_APPLICATION_DIR |
    LOAD_LIBRARY_SEARCH_SYSTEM32 load still does."""
    stub = _native("LETHE_NATIVE_STUB_PATH")
    packed = tmp_path / "pack" / "host_dynload.exe"
    _pack(search_hosts["host_dynload"], packed, stub, "--process-hardening",
          "--strict-dll-search")
    got = _search_run(tmp_path / "run", packed, search_hosts)
    assert got == {"version": "system32", "own_bare": "none", "own_appdir": "app"}, got


def test_strict_dll_search_keeps_the_programs_own_static_imports(
        search_hosts, tmp_path: Path) -> None:
    """RR-14: the EXE's own app-folder imports still load under strict search,
    and a bare-name load of one of them finds the loaded copy."""
    stub = _native("LETHE_NATIVE_STUB_PATH")
    original = search_hosts["host_own_static"]
    expected = _search_run(tmp_path / "orig", original, search_hosts)
    assert expected == {"static": "1234", "version": "app", "own_bare": "app",
                        "own_appdir": "app"}, expected

    packed = tmp_path / "pack" / original.name
    _pack(original, packed, stub, "--process-hardening", "--strict-dll-search")
    got = _search_run(tmp_path / "run", packed, search_hosts)
    assert got == {"static": "1234", "version": "system32", "own_bare": "app",
                   "own_appdir": "app"}, got


# ------------------------------- imports of the publisher's own DLLs (both modes)

DEP_C = r"""
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winver.h>
/* The publisher's own DLL, shipped next to the EXE; it imports version.dll. */
__declspec(dllexport) DWORD dep_probe(void)
{ return GetFileVersionInfoSizeW(L"C:\\Windows\\System32\\kernel32.dll", NULL); }
"""

DEPHOST_C = r"""
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
__declspec(dllimport) DWORD dep_probe(void);
/* Prints the probe's answer (4321 from the plant) and the bound version.dll. */
int main(void)
{
    char path[MAX_PATH] = "NONE";
    DWORD r = dep_probe();
    HMODULE m = GetModuleHandleA("version.dll");
    if (m)
        GetModuleFileNameA(m, path, MAX_PATH);
    printf("probe=%lu\nversion=%s\n", r, path);
    return 0;
}
"""


@pytest.fixture(scope="module")
def dep_hosts(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    _native("LETHE_NATIVE_STUB_PATH")
    if not shutil.which("cmake"):
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    work = tmp_path_factory.mktemp("dep_hosts")
    (work / "plant.c").write_text(PLANT_C, encoding="ascii")
    (work / "dep.c").write_text(DEP_C, encoding="ascii")
    (work / "host.c").write_text(DEPHOST_C, encoding="ascii")
    (work / "CMakeLists.txt").write_text(r"""
cmake_minimum_required(VERSION 3.20)
project(dephosts C)
add_library(plant SHARED plant.c)
add_library(dep SHARED dep.c)
target_link_libraries(dep PRIVATE version)
add_library(dep_dlf SHARED dep.c)
target_link_libraries(dep_dlf PRIVATE version)
target_link_options(dep_dlf PRIVATE /DEPENDENTLOADFLAG:0x800)
add_executable(host_dep host.c)
set_property(TARGET host_dep PROPERTY MSVC_RUNTIME_LIBRARY MultiThreaded)
target_link_libraries(host_dep PRIVATE dep)
""".lstrip(), encoding="ascii")
    for cmd in (["cmake", "-S", str(work), "-B", str(work / "build"), "-G",
                 "Visual Studio 17 2022", "-A", "x64"],
                ["cmake", "--build", str(work / "build"), "--config", "Release"]):
        done = subprocess.run(cmd, cwd=str(work), capture_output=True, text=True,
                              timeout=600, check=False)
        assert done.returncode == 0, done.stdout + done.stderr
    out = work / "build" / "Release"
    return {"host_dep": out / "host_dep.exe", "plant": out / "plant.dll",
            "dep": out / "dep.dll", "dep_dlf": out / "dep_dlf.dll"}


def _dep_run(folder: Path, exe: Path, dep: Path, plant: Path) -> str:
    """Run `exe` with `dep` beside it as dep.dll and a planted version.dll.

    Returns where dep.dll's version.dll import bound: "app" or "system32"."""
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / exe.name
    shutil.copy2(exe, target)
    shutil.copy2(dep, folder / "dep.dll")
    shutil.copy2(plant, folder / "version.dll")
    ran = _run(target)
    assert ran.returncode == 0, (ran.returncode, ran.stdout, ran.stderr)
    out = dict(line.partition("=")[::2] for line in ran.stdout.splitlines())
    bound = Path(out["version"]).parent.resolve()
    system32 = (Path(os.environ.get("SystemRoot", r"C:\Windows")) /
                "System32").resolve()
    if bound == folder.resolve():
        assert out["probe"] == "4321", out
        return "app"
    assert bound == system32 and out["probe"] != "4321", out
    return "system32"


@pytest.mark.parametrize("flags", [
    None,
    ("--process-hardening",),
    ("--process-hardening", "--strict-dll-search"),
], ids=["original", "default", "strict"])
def test_own_dll_imports_search_app_folder_first_in_every_mode(
        dep_hosts, tmp_path: Path, flags: tuple[str, ...] | None) -> None:
    """RR-14 review: neither mode covers the imports of the publisher's own DLLs.

    The EXE imports the publisher's dep.dll from the application folder and
    dep.dll imports version.dll. The Windows loader resolves dep.dll's import
    with the default search, application folder first, and the strict pin comes
    only after the EXE's imports, so the plant binds in every mode, as in the
    original. This pins the gap docs/PROCESS_HARDENING.md ("What neither mode
    covers") states; if it starts failing, the docs must change with it.

    The publisher-side fix holds in every mode: dep.dll linked with
    /DEPENDENTLOADFLAG:0x800 binds the System32 copy."""
    exe = dep_hosts["host_dep"]
    if flags is not None:
        stub = _native("LETHE_NATIVE_STUB_PATH")
        packed = tmp_path / "pack" / exe.name
        _pack(exe, packed, stub, *flags)
        exe = packed
    assert _dep_run(tmp_path / "plain", exe, dep_hosts["dep"],
                    dep_hosts["plant"]) == "app"
    assert _dep_run(tmp_path / "dlf", exe, dep_hosts["dep_dlf"],
                    dep_hosts["plant"]) == "system32"
