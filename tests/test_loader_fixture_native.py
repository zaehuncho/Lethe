"""Native regressions that need their own fixtures (built with CMake + MSVC):

- RR-13: after start-up the protected TLS callback recipe is read-only, so a
  write primitive in the protected program can no longer redirect a callback
  to a function its CFG table does not list;
- RR-31: an export whose name collides with the imported one under the 32-bit
  import hash is never taken in its place, on the linear and the indexed
  export lookup.

Needs LETHE_NATIVE_STUB_PATH, cmake and the Visual Studio x64 toolchain.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from packer import container, orchestrator
from tools import handler_shape_audit

pytestmark = pytest.mark.skipif(os.name != "nt", reason="native loader is Windows-only")

TLS_HIJACK = r"""
#include <windows.h>
#include <stdio.h>

__declspec(thread) int g_tls_value = 1234;
static volatile LONG g_attach = 0;
static volatile LONG g_secret_ran = 0;

static VOID NTAPI fixture_tls_callback(PVOID module, DWORD reason, PVOID reserved)
{
    (void)module; (void)reserved;
    if (reason == DLL_THREAD_ATTACH)
        InterlockedIncrement(&g_attach);
}
#pragma section(".CRT$XLB", long, read)
__declspec(allocate(".CRT$XLB")) PIMAGE_TLS_CALLBACK const g_fixture_tls =
    fixture_tls_callback;
#pragma comment(linker, "/INCLUDE:g_fixture_tls")

/* Called directly only: not a CFG target of the original. */
__declspec(noinline) VOID NTAPI secret_fn(PVOID a, DWORD b, PVOID c)
{
    (void)a; (void)b; (void)c;
    InterlockedExchange(&g_secret_ran, 1);
}

static DWORD WINAPI thread_proc(LPVOID p) { (void)p; return 0; }

/* The stub's ProtectedTlsRecipe: {raw_size, total_size, callback_count,
 * allocation_size, callback RVAs...}, in a private allocation. */
static DWORD *find_recipe_slot(DWORD callback_rva, DWORD *protect)
{
    MEMORY_BASIC_INFORMATION mbi;
    unsigned char *p = NULL;
    while (VirtualQuery(p, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
            (mbi.Protect == PAGE_READWRITE || mbi.Protect == PAGE_READONLY) &&
            mbi.RegionSize >= 4096) {
            DWORD *h = (DWORD *)mbi.BaseAddress;
            if (h[2] >= 1 && h[2] < 64 && h[3] >= 16 && h[3] <= mbi.RegionSize &&
                h[1] >= h[0]) {
                DWORD i;
                for (i = 0; i < h[2]; ++i) {
                    if (h[4 + i] == callback_rva) {
                        *protect = mbi.Protect;
                        return &h[4 + i];
                    }
                }
            }
        }
        p = (unsigned char *)mbi.BaseAddress + mbi.RegionSize;
        if ((ULONG_PTR)p >= 0x7FFFFFFF0000ull)
            break;
    }
    return NULL;
}

int main(void)
{
    unsigned char *base = (unsigned char *)GetModuleHandleW(NULL);
    DWORD callback_rva = (DWORD)((unsigned char *)(void *)fixture_tls_callback - base);
    DWORD secret_rva = (DWORD)((unsigned char *)(void *)secret_fn - base);
    DWORD protect = 0;
    DWORD *slot = find_recipe_slot(callback_rva, &protect);
    HANDLE thread;
    int wrote = 0;

    if (g_tls_value != 1234)
        return 19;
    if (!slot) {
        printf("no recipe\n");
        return 20;
    }
    __try {
        *(volatile DWORD *)slot = secret_rva;   /* the attacker's one write */
        wrote = 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        wrote = 0;
    }
    printf("recipe protect=%lx wrote=%d\n", protect, wrote);
    thread = CreateThread(NULL, 0, thread_proc, NULL, 0, NULL);
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
    if (g_secret_ran)
        return 77;
    return wrote ? 22 : 21;
}
"""

COLLISION_DLL = r"""
int __cdecl ib_real(void)   { return 1111; }
int __cdecl ib_decoy(void)  { return 6666; }
int __cdecl ib_other1(void) { return 1; }
int __cdecl ib_other2(void) { return 2; }
int __cdecl ib_other3(void) { return 3; }
"""

COLLISION_DEF = """LIBRARY coll
EXPORTS
    IbRealFunction=ib_real
    IbAGUdeGE=ib_decoy
    IbOther1=ib_other1
    IbOther2=ib_other2
    IbOther3=ib_other3
"""

COLLISION_HOST = r"""
__declspec(dllimport) int __cdecl IbRealFunction(void);
#ifdef IB_FOUR
__declspec(dllimport) int __cdecl IbOther1(void);
__declspec(dllimport) int __cdecl IbOther2(void);
__declspec(dllimport) int __cdecl IbOther3(void);
#endif
int main(void)
{
    int r = IbRealFunction();
#ifdef IB_FOUR
    if (IbOther1() + IbOther2() + IbOther3() != 6)
        return 65;
#endif
    return r == 1111 ? 0 : 66;
}
"""

CMAKE = """cmake_minimum_required(VERSION 3.20)
project(lethe_loader_fixtures C)
add_executable(tls_hijack tls_hijack.c)
target_compile_options(tls_hijack PRIVATE /guard:cf)
target_link_options(tls_hijack PRIVATE /guard:cf /DYNAMICBASE)
add_library(coll SHARED coll.c coll.def)
add_executable(coll_host1 coll_host.c)
target_link_libraries(coll_host1 PRIVATE coll)
add_executable(coll_host4 coll_host.c)
target_compile_definitions(coll_host4 PRIVATE IB_FOUR)
target_link_libraries(coll_host4 PRIVATE coll)
"""


def _stub() -> Path:
    raw = os.environ.get("LETHE_NATIVE_STUB_PATH")
    if not raw or not Path(raw).is_file():
        pytest.skip("LETHE_NATIVE_STUB_PATH is required for the native loader fixtures")
    return Path(raw).resolve()


def _run(command: list[str], cwd: Path) -> None:
    completed = subprocess.run(command, cwd=str(cwd), stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, timeout=600)
    assert completed.returncode == 0, completed.stdout[-4000:]


@pytest.fixture(scope="module")
def fixtures(tmp_path_factory) -> Path:
    if not shutil.which("cmake") or handler_shape_audit.find_msvc() is None:
        pytest.skip("CMake plus the Visual Studio x64 toolchain are required")
    _stub()
    work = tmp_path_factory.mktemp("loader_fixtures")
    source = work / "src"
    build = work / "build"
    source.mkdir()
    (source / "tls_hijack.c").write_text(TLS_HIJACK, encoding="ascii")
    (source / "coll.c").write_text(COLLISION_DLL, encoding="ascii")
    (source / "coll.def").write_text(COLLISION_DEF, encoding="ascii")
    (source / "coll_host.c").write_text(COLLISION_HOST, encoding="ascii")
    (source / "CMakeLists.txt").write_text(CMAKE, encoding="ascii")
    _run(["cmake", "-S", str(source), "-B", str(build),
          "-G", "Visual Studio 17 2022", "-A", "x64"], work)
    _run(["cmake", "--build", str(build), "--config", "Release"], work)
    return build / "Release"


def _pack(source: Path, output: Path) -> None:
    result = orchestrator.pack_file(str(source), orchestrator.PackOptions(
        output_path=str(output), is_dll=False, stub_path=str(_stub())))
    assert result.ok, result.error


def _exit_code(exe: Path) -> int:
    completed = subprocess.run([str(exe)], cwd=str(exe.parent), capture_output=True,
                               timeout=60, stdin=subprocess.DEVNULL)
    return completed.returncode & 0xFFFFFFFF


def test_tls_callback_recipe_is_read_only_after_start(fixtures: Path, tmp_path: Path) -> None:
    """Before: the recipe was a read-write heap block; the fixture's write
    redirected its callback to secret_fn, which ran on the next thread (77)."""
    original = fixtures / "tls_hijack.exe"
    packed = tmp_path / "tls_hijack.exe"
    _pack(original, packed)
    assert _exit_code(original) == 20          # the original has no recipe
    assert _exit_code(packed) == 21            # found, read-only, write faulted


@pytest.mark.parametrize("host", ["coll_host1.exe", "coll_host4.exe"])
def test_import_hash_collision_resolves_the_imported_name(
        fixtures: Path, tmp_path: Path, host: str) -> None:
    """IbAGUdeGE collides with IbRealFunction under the import hash and sorts
    first. Before: the packed host called the decoy (66) on both lookups."""
    assert container._import_hash("IbAGUdeGE") == container._import_hash("IbRealFunction")
    shutil.copy(fixtures / "coll.dll", tmp_path / "coll.dll")
    packed = tmp_path / host
    _pack(fixtures / host, packed)
    assert _exit_code(fixtures / host) == 0
    assert _exit_code(packed) == 0
