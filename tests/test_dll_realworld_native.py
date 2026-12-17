"""Real-DLL proofs for DLL mode (the internal DLL promotion work list item D).

1. CPython. A minimal copy of the interpreter that runs these tests
   (python.exe, its DLLs and the standard library, no site-packages) is made
   twice. In one copy python312.dll, python3.dll (forwarders only), SQLite,
   OpenSSL, libffi and the extension modules listed in ``PACKED`` are packed in
   DLL mode. CPython's own regression tests for those modules run in both
   copies and must report the same totals and succeed.

2. C++. A DLL built with /EHsc and the static CRT throws std::runtime_error
   across its boundary to a C++ host, starts std::thread workers that use
   thread_local state and a std::mutex, and returns a std::string. Packed and
   unpacked output must match.

Opt-in (minutes, builds native code): LETHE_RUN_NATIVE_DLL_REALWORLD=1.
LETHE_NATIVE_STUB=<path> names the stub (otherwise one is built).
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
_GATE = "LETHE_RUN_NATIVE_DLL_REALWORLD"

PACKED = [
    "python312.dll", "python3.dll",
    "DLLs/sqlite3.dll", "DLLs/_sqlite3.pyd", "DLLs/libcrypto-3.dll", "DLLs/libssl-3.dll",
    "DLLs/_ssl.pyd", "DLLs/_hashlib.pyd", "DLLs/libffi-8.dll", "DLLs/_ctypes.pyd",
    "DLLs/_bz2.pyd", "DLLs/_lzma.pyd", "DLLs/_decimal.pyd", "DLLs/_socket.pyd",
    "DLLs/select.pyd", "DLLs/pyexpat.pyd", "DLLs/unicodedata.pyd", "DLLs/_elementtree.pyd",
    "DLLs/_asyncio.pyd", "DLLs/_overlapped.pyd", "DLLs/_queue.pyd", "DLLs/_uuid.pyd",
]
SUITES = ["test_sqlite3", "test_ssl", "test_ctypes", "test_hashlib", "test_bz2", "test_lzma",
          "test_decimal", "test_socket", "test_select", "test_unicodedata", "test_xml_etree_c",
          "test_asyncio", "test_uuid", "test_queue", "test_capi", "test_threading"]

CXX_DLL = r"""#include <windows.h>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

static std::mutex g_lock;
static unsigned long long g_sum;
thread_local unsigned t_calls = 100;

extern "C" __declspec(dllexport) void cxx_throw(int code)
{
    if (code) throw std::runtime_error("cxx error " + std::to_string(code));
}

extern "C" __declspec(dllexport) unsigned long long cxx_threads(unsigned n)
{
    std::vector<std::thread> workers;
    g_sum = 0;
    for (unsigned i = 0; i < n; ++i)
        workers.emplace_back([i] {
            unsigned long long local = 0;
            for (unsigned k = 0; k < 1000; ++k) local += (unsigned long long)(++t_calls) * (i + 1);
            std::lock_guard<std::mutex> hold(g_lock);
            g_sum += local;
        });
    for (auto &w : workers) w.join();
    return g_sum;
}

extern "C" __declspec(dllexport) std::string *cxx_text(void)
{
    return new std::string("thread_local=" + std::to_string(t_calls));
}
"""

CXX_HOST = r"""#include <windows.h>
#include <cstdio>
#include <stdexcept>
#include <string>

typedef void (*throw_fn)(int);
typedef unsigned long long (*threads_fn)(unsigned);
typedef std::string *(*text_fn)(void);

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    HMODULE m = LoadLibraryA(argv[1]);
    if (!m) { std::printf("load failed %lu\n", GetLastError()); return 3; }
    auto thr = (throw_fn)(void *)GetProcAddress(m, "cxx_throw");
    auto threads = (threads_fn)(void *)GetProcAddress(m, "cxx_threads");
    auto text = (text_fn)(void *)GetProcAddress(m, "cxx_text");
    if (!thr || !threads || !text) return 4;
    for (int code = 0; code < 3; ++code) {
        try { thr(code); std::printf("code %d: no throw\n", code); }
        catch (const std::runtime_error &e) { std::printf("code %d: caught \"%s\"\n", code, e.what()); }
    }
    for (unsigned n = 1; n <= 16; n *= 2) std::printf("threads %u sum %llu\n", n, threads(n));
    std::string *s = text();
    std::printf("%s\n", s->c_str());
    delete s;
    FreeLibrary(m);
    return 0;
}
"""

CXX_CMAKE = """cmake_minimum_required(VERSION 3.20)
project(cxx_dll CXX)
set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded)
add_compile_options(/EHsc)
add_library(cxx SHARED cxx.cpp)
add_executable(cxx_host host.cpp)
foreach(t cxx cxx_host)
    set_target_properties(${t} PROPERTIES RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/out")
endforeach()
"""


def _run(command: list[str], cwd: Path, timeout: int = 900) -> str:
    completed = subprocess.run(command, cwd=str(cwd), capture_output=True, text=True,
                               check=False, timeout=timeout)
    assert completed.returncode == 0, completed.stdout + completed.stderr
    return completed.stdout


@pytest.fixture(scope="module")
def stub_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if os.name != "nt":
        pytest.skip("the production stub is Windows-only")
    if os.environ.get(_GATE) != "1":
        pytest.skip(f"set {_GATE}=1 to run the real-DLL proofs")
    if not shutil.which("cmake"):
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    stub = os.environ.get("LETHE_NATIVE_STUB")
    if stub:
        return Path(stub).resolve()
    work = tmp_path_factory.mktemp("realworld_stub")
    _run([sys.executable, str(ROOT / "tools" / "bench" / "build_bench_stub.py"),
          "--name", "native", "--seed", "a5" * 32, "--out", str(work)], ROOT)
    return work / "stubs" / "native.dll"


def _pack(stub: Path, source: Path, dest: Path) -> None:
    _run([sys.executable, str(ROOT / "lethe.py"), "--dll",
          "--stub-path", str(stub), str(source), str(dest)], ROOT)


def _python_copy(base: Path, dest: Path) -> None:
    dest.mkdir(parents=True)
    for name in ("python.exe", "python312.dll", "python3.dll",
                 "vcruntime140.dll", "vcruntime140_1.dll"):
        shutil.copy2(base / name, dest / name)
    shutil.copytree(base / "DLLs", dest / "DLLs")
    shutil.copytree(base / "Lib", dest / "Lib",
                    ignore=shutil.ignore_patterns("site-packages", "__pycache__"))
    (dest / "Lib" / "site-packages").mkdir()


_TOTALS = re.compile(r"Total tests: run=([\d,]+) (?:skipped=([\d,]+))?")


def _suite(python_dir: Path) -> tuple[str, str]:
    completed = subprocess.run(
        [str(python_dir / "python.exe"), "-m", "test", *SUITES, "-j", "6", "--timeout", "900"],
        cwd=str(python_dir), capture_output=True, text=True, check=False, timeout=3000)
    out = completed.stdout + completed.stderr
    totals = _TOTALS.search(out)
    assert completed.returncode == 0 and "Result: SUCCESS" in out, out[-4000:]
    assert totals, out[-2000:]
    return totals.group(1), totals.group(2) or "0"


def test_cpython_regression_suites_pass_with_packed_dlls(
        stub_path: Path, tmp_path_factory: pytest.TempPathFactory) -> None:
    base = Path(sys.base_prefix)
    if not (base / "python312.dll").is_file():
        pytest.skip("needs a CPython 3.12 install with python312.dll")
    if not (base / "Lib" / "test" / "test_sqlite3").is_dir():
        pytest.skip("the CPython install has no regression tests")
    work = tmp_path_factory.mktemp("realworld_python")
    original, packed = work / "orig", work / "packed"
    _python_copy(base, original)
    _python_copy(base, packed)
    for rel in PACKED:
        _pack(stub_path, original / rel, packed / rel)
    smoke = _run([str(packed / "python.exe"), "-c",
                  "import sqlite3, ssl, ctypes, hashlib; "
                  "print(sqlite3.sqlite_version, hashlib.sha256(b'x').hexdigest()[:8])"], packed)
    assert smoke.split()[1] == "2d711642", smoke
    assert _suite(packed) == _suite(original)


def test_cxx_dll_exceptions_threads_and_thread_local(
        stub_path: Path, tmp_path_factory: pytest.TempPathFactory) -> None:
    work = tmp_path_factory.mktemp("realworld_cxx")
    src = work / "src"
    src.mkdir()
    for name, text in (("cxx.cpp", CXX_DLL), ("host.cpp", CXX_HOST),
                       ("CMakeLists.txt", CXX_CMAKE)):
        (src / name).write_text(text, encoding="ascii")
    _run(["cmake", "-S", str(src), "-B", str(work / "build"), "-G",
          "Visual Studio 17 2022", "-A", "x64"], ROOT)
    _run(["cmake", "--build", str(work / "build"), "--config", "Release"], ROOT)
    out = work / "build" / "out"
    packed = work / "packed"
    packed.mkdir()
    shutil.copy2(out / "cxx_host.exe", packed / "cxx_host.exe")
    _pack(stub_path, out / "cxx.dll", packed / "cxx.dll")
    original = _run([str(out / "cxx_host.exe"), str(out / "cxx.dll")], out, timeout=120)
    assert 'code 2: caught "cxx error 2"' in original
    assert "threads 16 sum" in original
    assert _run([str(packed / "cxx_host.exe"), str(packed / "cxx.dll")], packed,
                timeout=120) == original
